// Package lookout checks MOS's logs against a list of known lines.
package lookout

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

const (
	maxPattern     = 1000
	maxCustomBytes = 1 << 20
	maxCustomRules = 200
	recentLines    = 5 // lines of one source that exclude_previous looks back over
)

var rank = map[string]int{"info": 0, "warning": 1, "critical": 2}

// The log classes a rule may name in log_sources.
var classes = []string{"syslog", "docker", "libvirt", "api", "mergerfs", "snapraid"}

// Rate makes a rule count only in a burst: Count lines within Seconds; the
// burst goes on until Gap seconds pass without one.
type Rate struct {
	Count   int `json:"count"`
	Seconds int `json:"seconds"`
	Gap     int `json:"gap,omitempty"`
}

// Rule is one known line.
type Rule struct {
	ID              string   `json:"id"`
	Category        string   `json:"category"`
	Name            string   `json:"name"`
	Pattern         string   `json:"pattern"`
	ExcludePattern  string   `json:"exclude_pattern,omitempty"`
	ExcludePrevious string   `json:"exclude_previous,omitempty"`
	LogSources      []string `json:"log_sources,omitempty"`
	Severity        string   `json:"severity"`
	Confidence      string   `json:"confidence,omitempty"`
	Harmless        bool     `json:"harmless,omitempty"`
	Description     string   `json:"description"`
	Recommendation  string   `json:"recommendation"`
	SettingPath     string   `json:"setting_path,omitempty"`
	Source          string   `json:"source,omitempty"`
	Containers      bool     `json:"containers,omitempty"` // reads container output, and nothing else
	Rate            *Rate    `json:"rate,omitempty"`
	Custom          bool     `json:"custom,omitempty"`

	re, not, prev *regexp.Regexp
	need          []string // a match holds one of these, in lower case; none: no shortcut
}

// Refused is a rule that is not used, and why.
type Refused struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

var ruleID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,80}$`)

func compile(pattern string) (*regexp.Regexp, error) { return regexp.Compile("(?i)" + pattern) }

// prepare checks one rule field by field and compiles it.
func (r *Rule) prepare() (err error) {
	if !ruleID.MatchString(r.ID) {
		return errors.New("id must be 1 to 80 of A-Z a-z 0-9 . _ : -")
	}
	if r.Pattern == "" {
		return errors.New("pattern is missing")
	}
	for _, p := range []string{r.Pattern, r.ExcludePattern, r.ExcludePrevious} {
		if len(p) > maxPattern {
			return fmt.Errorf("a pattern is longer than %d characters", maxPattern)
		}
	}
	if r.Severity == "" {
		r.Severity = "info"
	}
	if _, ok := rank[r.Severity]; !ok {
		return errors.New("severity must be info, warning or critical")
	}
	for _, s := range r.LogSources {
		if !slices.Contains(classes, s) {
			return fmt.Errorf("log_sources may hold %s", strings.Join(classes, ", "))
		}
	}
	if q := r.Rate; q != nil {
		if q.Gap == 0 {
			q.Gap = q.Seconds
		}
		if q.Count < 2 || q.Count > 1000 || q.Seconds < 10 || q.Seconds > 86400 || q.Gap < q.Seconds || q.Gap > 86400 {
			return errors.New("rate needs count 2 to 1000, seconds 10 to 86400 and gap from seconds to 86400")
		}
	}
	if r.re, err = compile(r.Pattern); err != nil {
		return fmt.Errorf("pattern: %w", err)
	}
	if r.ExcludePattern != "" {
		if r.not, err = compile(r.ExcludePattern); err != nil {
			return fmt.Errorf("exclude_pattern: %w", err)
		}
	}
	if r.ExcludePrevious != "" {
		if r.prev, err = compile(r.ExcludePrevious); err != nil {
			return fmt.Errorf("exclude_previous: %w", err)
		}
	}
	if tree, err := syntax.Parse(r.Pattern, syntax.Perl|syntax.FoldCase); err == nil {
		r.need = needed(tree)
	}
	return nil
}

// needed gives strings of which every match holds at least one, or nil. Testing
// for them first spares running the pattern on the many lines that cannot match.
func needed(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		// Only plain letters: of others, lower case does not cover what (?i) matches.
		if s := strings.ToLower(string(re.Rune)); len(s) >= 3 && !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) {
			return []string{s}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return needed(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return needed(re.Sub[0])
		}
	case syntax.OpConcat: // any part's strings will do: take the most telling
		var best []string
		for _, sub := range re.Sub {
			if n := needed(sub); n != nil && (best == nil || shortest(n) > shortest(best)) {
				best = n
			}
		}
		return best
	case syntax.OpAlternate: // every branch needs its own
		var all []string
		for _, sub := range re.Sub {
			n := needed(sub)
			if n == nil {
				return nil
			}
			all = append(all, n...)
		}
		return all
	}
	return nil
}

func shortest(list []string) int {
	n := len(list[0])
	for _, s := range list {
		n = min(n, len(s))
	}
	return n
}

type ruleFile struct {
	Rules []json.RawMessage `json:"rules"`
}

// Load compiles the shipped rules and, after them, the user's own file, in the
// same form. A rule of the user's cannot replace a shipped one.
func Load(shipped []byte, custom string) (rules []*Rule, refused []Refused) {
	seen := map[string]bool{}
	add := func(data []byte, own bool) {
		var f ruleFile
		if err := json.Unmarshal(data, &f); err != nil {
			refused = append(refused, Refused{"custom-rules.json", "not usable JSON: " + err.Error()})
			return
		}
		if own && len(f.Rules) > maxCustomRules {
			refused = append(refused, Refused{"custom-rules.json", fmt.Sprintf("only the first %d rules are read", maxCustomRules)})
			f.Rules = f.Rules[:maxCustomRules]
		}
		for i, raw := range f.Rules {
			r := &Rule{}
			err := json.Unmarshal(raw, r)
			if err == nil {
				err = r.prepare()
			}
			if err == nil && seen[r.ID] {
				err = errors.New("the id is already in use")
			}
			if err != nil {
				id := Clean(r.ID, 80)
				if id == "" {
					id = fmt.Sprintf("#%d", i+1)
				}
				refused = append(refused, Refused{id, Clean(err.Error(), 300)})
				continue
			}
			seen[r.ID] = true
			r.Custom = own
			if own {
				r.Name, r.Category = Clean(r.Name, 120), Clean(r.Category, 40)
				r.Description, r.Recommendation = Clean(r.Description, 2000), Clean(r.Recommendation, 2000)
				r.SettingPath, r.Source = Clean(r.SettingPath, 200), "your custom-rules.json"
			}
			rules = append(rules, r)
		}
	}
	add(shipped, false)
	data, err := readLimited(custom, maxCustomBytes)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		refused = append(refused, Refused{"custom-rules.json", err.Error()})
	default:
		add(data, true)
	}
	return rules, refused
}

func readLimited(path string, most int64) ([]byte, error) {
	f, err := openLog(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, most+1))
	if err == nil && int64(len(data)) > most {
		err = fmt.Errorf("%s is larger than %d bytes, so it is not read", path, most)
	}
	return data, err
}

// reads says whether a rule looks at lines of this class and origin.
func (r *Rule) reads(class string, container bool) bool {
	if container || r.Containers {
		return container && r.Containers
	}
	return len(r.LogSources) == 0 || slices.Contains(r.LogSources, class)
}

// Match gives the rules a line hits. before holds the lines of the same source
// just before it.
func Match(rules []*Rule, line, class string, container bool, before []string) []*Rule {
	low := strings.ToLower(line)
	low = strings.ReplaceAll(low, "ſ", "s") // (?i) takes the long s for an s
	var hits []*Rule
	for _, r := range rules {
		if !r.reads(class, container) {
			continue
		}
		if r.need != nil && !slices.ContainsFunc(r.need, func(s string) bool { return strings.Contains(low, s) }) {
			continue
		}
		if !r.re.MatchString(line) || r.not != nil && r.not.MatchString(line) {
			continue
		}
		if r.prev != nil && slices.ContainsFunc(before, r.prev.MatchString) {
			continue
		}
		hits = append(hits, r)
	}
	return hits
}
