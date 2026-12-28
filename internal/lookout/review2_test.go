package lookout

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// daemon stands in for docker logs as it behaves: --since gives the lines from
// that time on, and --tail then keeps only the last so many of those.
func daemon(t *testing.T) (docker, file string) {
	docker = filepath.Join(t.TempDir(), "docker")
	file = docker + ".out"
	set(t, docker, "#!/bin/sh\nsince= tail=\n"+
		"while [ $# -gt 0 ]; do case \"$1\" in --since) since=$2; shift;; --tail) tail=$2; shift;; esac; shift; done\n"+
		"awk -v s=\"$since\" '$1 >= s' "+file+" | if [ -n \"$tail\" ]; then tail -n \"$tail\"; else cat; fi\n")
	if err := os.Chmod(docker, 0o755); err != nil {
		t.Fatal(err)
	}
	return docker, file
}

// printed gives n lines of a container, the first at the second given.
func printed(second, n int, text string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "2026-12-27T10:%02d:%02d.%09dZ %s\n", second/60, second%60, i*10+1, text)
	}
	return b.String()
}

const locked = "SqliteError: database is locked"

func container(t *testing.T) (*rig, string) {
	r := newRig(t)
	r.now = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC) // before every line the tests print
	docker, out := daemon(t)
	r.e.Docker, r.e.Settings.Containers = docker, []string{"web"}
	return r, out
}

func TestContainerGivesEveryLineSinceTheLastCheck(t *testing.T) {
	for _, before := range []string{"", printed(0, 1, "started")} {
		r, out := container(t)
		set(t, out, before)
		r.scan()
		set(t, out, before+printed(1, 1, locked)+printed(2, 2500, "busy"))
		r.now = r.now.Add(time.Hour)
		r.scan()
		r.want("docker-sqlite-locked", 1, 1)
	}
}

func TestContainerPastTheLimitIsReadLaterAndSaid(t *testing.T) {
	r, out := container(t)
	set(t, out, printed(0, 1, "started"))
	r.scan()
	// The line that matters lies across the limit of one look.
	pad := strings.Repeat("x", 1000)
	one := len(printed(1, 1, pad))
	text := printed(0, 1, "started") + printed(1, containerMax/one-2, pad)
	read := len(text) - len(printed(0, 1, "started"))
	text += printed(2, 1, strings.Repeat("y", containerMax-40-read-len(printed(2, 1, ""))))
	set(t, out, text+printed(3, 1, locked))
	r.scan()
	if e := r.state.Sources["container:web"].Error; !strings.Contains(e, "next check") {
		t.Fatal("a look that stopped at the limit went unsaid:", e)
	}
	r.scan()
	r.want("docker-sqlite-locked", 1, 1)
	if e := r.state.Sources["container:web"].Error; e != "" {
		t.Fatal(e)
	}
}

func TestLeapDay(t *testing.T) {
	for _, now := range []time.Time{time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 3, 5, 0, 0, 0, 0, time.UTC)} {
		if got := lineTime("Feb 29 10:00:00 MOS kernel: x", now); !got.Equal(time.Date(2024, 2, 29, 10, 0, 0, 0, time.UTC)) {
			t.Fatal(now, got)
		}
	}
}

func TestShortcutFoldsAsThePatternDoes(t *testing.T) {
	rules := own(t, `{"id":"long-s","pattern":"disk trouble"},{"id":"greek","pattern":"σφάλμα"}`)
	for line, id := range map[string]string{"diſk trouble": "long-s", "ΣΦΆΛΜΑ": "greek"} {
		if got := ids(Match(rules, line, "syslog", false, nil)); len(got) != 1 || got[0] != id {
			t.Fatal(line, got)
		}
	}
}

func TestAdviceAndReach(t *testing.T) {
	rules := shipped(t)
	const at = `2026/12/28 10:00:00 [error] 9#9: *1 `
	slow := at + `upstream timed out (110: Connection timed out) while reading response header from upstream, upstream: "http://unix:/run/mos-api.sock:/api/v1/x"`
	if got := ids(Match(rules, slow, "syslog", false, nil)); len(got) != 1 || got[0] != "nginx-error" {
		t.Fatal("a time-out on the API socket:", got)
	}
	refused := at + `connect() to unix:/run/mos-api.sock failed (111: Connection refused)`
	if got := ids(Match(rules, refused, "syslog", false, nil)); len(got) != 1 || got[0] != "mos-nginx-api-unreachable" {
		t.Fatal(got)
	}
	for _, r := range rules {
		if r.ID == "btrfs-degraded" && (r.Severity != "info" || strings.Contains(strings.ToLower(r.Recommendation), "replace")) {
			t.Fatal("the line only says that the option is set:", r.Severity, r.Recommendation)
		}
	}
}
