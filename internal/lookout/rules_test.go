package lookout

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"lookout/kb"
)

func shipped(t *testing.T) []*Rule {
	t.Helper()
	rules, refused := Load(kb.Rules, "/nonexistent")
	if len(refused) > 0 {
		t.Fatalf("shipped rules refused: %v", refused)
	}
	return rules
}

type sample struct {
	file        string
	n           int
	id          string // "!" nothing, "-x" not x, "" no expectation
	source, txt string
}

func samples(t *testing.T, file string, tabbed bool) (list []sample) {
	t.Helper()
	f, err := os.Open(filepath.Join("../../test/testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in := bufio.NewScanner(f)
	for n := 1; in.Scan(); n++ {
		l := in.Text()
		if l == "" || l[0] == '#' {
			continue
		}
		s := sample{file: file, n: n, source: "syslog", txt: l}
		if tabbed {
			p := strings.SplitN(l, "\t", 3)
			s.id, s.source, s.txt = p[0], p[1], p[2]
		}
		list = append(list, s)
	}
	if err := in.Err(); err != nil {
		t.Fatal(err) // a part of the samples must not pass for all of them
	}
	return list
}

func ids(hits []*Rule) (out []string) {
	for _, r := range hits {
		out = append(out, r.ID)
	}
	sort.Strings(out)
	return out
}

func classOf(source string) (string, bool) {
	switch {
	case source == "container":
		return "docker", true
	case strings.HasPrefix(source, "vm:"):
		return "libvirt", false
	}
	return source, false
}

func TestMOSSamples(t *testing.T) {
	rules := shipped(t)
	seen := map[string]bool{}
	for _, s := range samples(t, "mos-samples.txt", true) {
		class, container := classOf(s.source)
		got := ids(Match(rules, s.txt, class, container, nil))
		switch {
		case s.id == "!":
			if len(got) > 0 {
				t.Errorf("line %d must match nothing, got %v", s.n, got)
			}
		case !slices.Contains(got, s.id):
			t.Errorf("line %d: want %s, got %v", s.n, s.id, got)
		default:
			seen[s.id] = true
		}
	}
	// Every entry that is not from the Unraid plugin has a sample.
	for _, r := range rules {
		if !strings.HasPrefix(r.Source, "unraid-lookout rules.json: ") && !seen[r.ID] {
			t.Errorf("no sample for %s", r.ID)
		}
	}
}

// Lines the Unraid plugin's tests expect of a rule that MOS keeps must still hit it.
func TestSharedSamples(t *testing.T) {
	rules := shipped(t)
	have := map[string]bool{}
	for _, r := range rules {
		have[r.ID] = true
	}
	// Narrowed or reworded on purpose: the line is one that only Unraid writes.
	unraidOnly := []struct{ id, text string }{
		{"login-failure", "webGUI:"},                           // Unraid's web interface
		{"nginx-error", "auth request unexpected status: 504"}, // Unraid keeps its own entry for this
		{"parity-recurring-errors", "sync done."},              // MOS's driver gives no error count there
	}
	hit := 0
	for _, s := range samples(t, "unraid-samples.txt", true) {
		class, container := classOf(s.source)
		got := ids(Match(rules, s.txt, class, container, nil))
		if class == "docker" {
			got = append(got, ids(Match(rules, s.txt, class, true, nil))...)
		}
		if slices.ContainsFunc(unraidOnly, func(u struct{ id, text string }) bool {
			return strings.TrimPrefix(s.id, "-") == u.id && strings.Contains(s.txt, u.text)
		}) {
			continue
		}
		switch {
		case s.id == "!":
			if len(got) > 0 {
				t.Errorf("line %d must match nothing, got %v", s.n, got)
			}
		case strings.HasPrefix(s.id, "-"):
			if slices.Contains(got, s.id[1:]) {
				t.Errorf("line %d must not match %s", s.n, s.id[1:])
			}
		case have[s.id]:
			hit++
			if !slices.Contains(got, s.id) {
				t.Errorf("line %d: want %s, got %v: %s", s.n, s.id, got, s.txt)
			}
		}
	}
	if hit < 60 {
		t.Errorf("only %d shared samples were checked", hit)
	}
}

// The same rules and lines through the PHP engine and this one.
func TestSameAsPHPEngine(t *testing.T) {
	data, err := os.ReadFile("../../test/testdata/unraid-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	rules, refused := Load(data, "/nonexistent")
	// One pattern looks ahead, which Go's regular expressions do not do.
	if len(refused) != 1 || refused[0].ID != "btrfs-no-space-plenty-free" {
		t.Fatalf("refused: %v", refused)
	}
	php := map[string]string{}
	out, err := os.ReadFile("../../test/testdata/php-hits.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		p := strings.Split(l, "\t")
		php[p[0]+":"+p[1]] = p[2]
	}
	all := samples(t, "unraid-samples.txt", true)
	files, err := filepath.Glob("../../test/testdata/oom-*.log")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}
	for _, f := range files {
		all = append(all, samples(t, filepath.Base(f), false)...)
	}
	recent := map[string][]string{}
	compared := 0
	for _, s := range all {
		class, _ := classOf(s.source)
		got := ids(Match(rules, s.txt, class, false, recent[s.source]))
		recent[s.source] = append(recent[s.source], s.txt)
		if len(recent[s.source]) > recentLines {
			recent[s.source] = recent[s.source][1:]
		}
		want, ok := php[s.file+":"+strconv.Itoa(s.n)]
		if !ok {
			t.Fatalf("no PHP result for %s:%d", s.file, s.n)
		}
		want = strings.Trim(strings.ReplaceAll(","+want+",", ",btrfs-no-space-plenty-free,", ","), ",")
		compared++
		if g := strings.Join(got, ","); g != want {
			t.Errorf("%s:%d: Go %q, PHP %q: %s", s.file, s.n, g, want, s.txt)
		}
	}
	t.Logf("%d lines compared", compared)
}

// The shortcut that skips a pattern must never hide a match.
func TestShortcutHidesNothing(t *testing.T) {
	fast := shipped(t)
	slow := shipped(t)
	with := 0
	for i, r := range slow {
		if fast[i].need != nil {
			with++
		}
		r.need = nil
	}
	all := append(samples(t, "unraid-samples.txt", true), samples(t, "mos-samples.txt", true)...)
	for _, s := range all {
		for _, line := range []string{s.txt, strings.ToUpper(s.txt), strings.ToLower(s.txt)} {
			class, container := classOf(s.source)
			a, b := ids(Match(fast, line, class, container, nil)), ids(Match(slow, line, class, container, nil))
			if !slices.Equal(a, b) {
				t.Errorf("%s: with shortcut %v, without %v", line, a, b)
			}
		}
	}
	if with < len(fast)/2 {
		t.Errorf("only %d of %d rules have a shortcut", with, len(fast))
	}
}

func TestKnowledgeBase(t *testing.T) {
	for _, r := range shipped(t) {
		if r.Name == "" || r.Category == "" || r.Description == "" || r.Recommendation == "" || r.Source == "" {
			t.Errorf("%s: a field is empty", r.ID)
		}
		if !slices.Contains([]string{"certain", "likely", "possible"}, r.Confidence) {
			t.Errorf("%s: confidence %q", r.ID, r.Confidence)
		}
		if r.Harmless && r.Severity != "info" {
			t.Errorf("%s: harmless but %s", r.ID, r.Severity)
		}
		for _, word := range []string{"Unraid", "unraid", "Main >", "emhttp", "/mnt/cache", "shfs", "Community App"} {
			if strings.Contains(r.Description+r.Recommendation+r.Name+r.SettingPath, word) {
				t.Errorf("%s: names %q, which MOS does not have", r.ID, word)
			}
		}
	}
	// The file stays readable for the Unraid plugin: only its field types.
	var f struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(kb.Rules, &f); err != nil || len(f.Rules) < 100 {
		t.Fatal(err, len(f.Rules))
	}
}

func TestCustomRules(t *testing.T) {
	own := filepath.Join(t.TempDir(), "custom-rules.json")
	if err := os.WriteFile(own, []byte(`{"rules":[
		{"id":"mine","category":"power","name":"UPS\u001b[31m lost","pattern":"ups lost","severity":"warning","description":"d","recommendation":"r"},
		{"id":"md-read-error","pattern":".","severity":"critical"},
		{"id":"ahead","pattern":"a(?!b)"},
		{"id":"loud","pattern":"x","severity":"panic"},
		{"id":"bad id","pattern":"x"},
		{"id":"fast","pattern":"x","rate":{"count":1,"seconds":1}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, refused := Load(kb.Rules, own)
	if len(refused) != 5 {
		t.Fatalf("refused: %v", refused)
	}
	last := rules[len(rules)-1]
	if last.ID != "mine" || !last.Custom || last.Name != "UPS lost" {
		t.Fatalf("own rule: %+v", last)
	}
	if got := ids(Match(rules, "apcupsd: UPS lost", "syslog", false, nil)); !slices.Contains(got, "mine") {
		t.Fatal(got)
	}
}
