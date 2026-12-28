package lookout

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lookout/kb"
)

type note struct{ title, message, priority string }

type rig struct {
	t     *testing.T
	root  string
	state *State
	e     Engine
	notes []note
	now   time.Time
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, root: t.TempDir(), state: &State{}, now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.Local)}
	s := DefaultSettings()
	s.Notify = "critical"
	r.e = Engine{Rules: shipped(t), Settings: s, LogRoot: r.root, Now: func() time.Time { return r.now },
		Notify: func(title, message, priority string) error {
			r.notes = append(r.notes, note{title, message, priority})
			return nil
		}}
	return r
}

func (r *rig) write(name, text string) {
	p := filepath.Join(r.root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) scan() {
	r.t.Helper()
	if err := r.e.Scan(context.Background(), r.state); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) count(rule string) (findings, lines int) {
	for _, f := range r.state.Findings {
		if f.Rule == rule {
			findings, lines = findings+1, lines+f.Count
		}
	}
	return findings, lines
}

func (r *rig) want(rule string, findings, lines int) {
	r.t.Helper()
	if f, l := r.count(rule); f != findings || l != lines {
		r.t.Fatalf("%s: %d findings with %d lines, want %d with %d", rule, f, l, findings, lines)
	}
}

const readError = "Dec 27 11:59:00 MOS kernel: nmd: disk3 read error, sector=99\n"

func TestIncremental(t *testing.T) {
	r := newRig(t)
	r.write("syslog", readError)
	r.scan()
	r.want("md-read-error", 1, 1)
	r.scan() // nothing new: nothing is read again
	r.want("md-read-error", 1, 1)
	r.write("syslog", readError[:40]) // still being written
	r.scan()
	r.want("md-read-error", 1, 1)
	r.write("syslog", readError[40:])
	r.scan()
	r.want("md-read-error", 1, 2)
}

func TestRotationAndTruncation(t *testing.T) {
	r := newRig(t)
	log := filepath.Join(r.root, "syslog")
	r.write("syslog", "start\n")
	r.scan()
	r.write("syslog", readError) // written just before the rotation
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	r.write("syslog", readError)
	r.scan()
	r.want("md-read-error", 1, 2)
	if err := os.Truncate(log, 0); err != nil {
		t.Fatal(err)
	}
	r.write("syslog", strings.Replace(readError, "11:59:00", "11:59:01", 1))
	r.scan()
	r.want("md-read-error", 1, 3)
	// Emptied and grown past where reading stood.
	if err := os.WriteFile(log, []byte(strings.Replace(readError, "11:59", "11:58", 1)+readError), 0o644); err != nil {
		t.Fatal(err)
	}
	r.scan()
	r.want("md-read-error", 1, 5)
}

func TestLongLines(t *testing.T) {
	r := newRig(t)
	r.write("syslog", "start\n")
	r.scan()
	// The tail of an overlong line is not read as a line of its own.
	r.write("syslog", "junk "+strings.Repeat("x", chunk)+" nmd: disk1 write error, sector=1"+strings.Repeat("y", 3*chunk))
	r.scan()
	r.write("syslog", " nmd: disk1 write error, sector=2\n"+readError)
	r.scan()
	r.want("md-write-error", 0, 0)
	r.want("md-read-error", 1, 1)
	r.write("syslog", "Dec 27 11:59:00 MOS kernel: nmd: disk1 write error, sector=3 "+strings.Repeat("z", 3*chunk)+"\n"+readError)
	r.scan()
	r.want("md-write-error", 1, 1)
	r.want("md-read-error", 1, 2)
	for _, f := range r.state.Findings {
		if len(f.Line) > maxLine {
			t.Fatal("stored line of", len(f.Line))
		}
	}
}

func TestBacklogIsBounded(t *testing.T) {
	r := newRig(t)
	line := "Dec 27 11:00:00 MOS kernel: nothing here\n"
	r.write("syslog", strings.Repeat(line, (firstMax+perScan)/len(line)))
	r.scan()
	st := r.state.Sources["syslog"]
	if st.Skipped == 0 || st.Left == 0 {
		t.Fatalf("%+v", st)
	}
	r.scan()
	r.scan()
	if st.Left != 0 {
		t.Fatalf("not caught up: %+v", st)
	}
}

func TestOnlyRegularFiles(t *testing.T) {
	r := newRig(t)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(readError), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(r.root, "syslog")); err != nil {
		t.Fatal(err)
	}
	r.scan()
	if len(r.state.Findings) != 0 {
		t.Fatal("a link was followed")
	}
}

func TestHostileLine(t *testing.T) {
	r := newRig(t)
	r.write("syslog", "start\n")
	r.scan()
	r.write("syslog", "Dec 27 11:59:00 MOS kernel: nmd: disk3 read error \x1b]0;own\x07\x1b[2J$(reboot) <img src=x onerror=1> \u202egnp\x00\xff\n")
	r.scan()
	if len(r.state.Findings) != 1 || len(r.notes) != 1 {
		t.Fatal(len(r.state.Findings), r.notes)
	}
	line := r.state.Findings[0].Line
	if strings.ContainsAny(line, "\x1b\x00\u202e\x07") || !strings.Contains(line, "$(reboot)") {
		t.Fatalf("%q", line)
	}
	for _, s := range []string{r.notes[0].title, r.notes[0].message} {
		if strings.Contains(s, "reboot") || strings.Contains(s, "onerror") {
			t.Fatal("the line went into the notification:", s)
		}
	}
}

func TestRepeatsAndFlood(t *testing.T) {
	r := newRig(t)
	for i := range 20 {
		r.write("syslog", "Dec 27 11:59:00 MOS kernel: nmd: disk3 read error, sector="+strconv.Itoa(i)+"\n")
	}
	r.scan()
	r.want("md-read-error", 1, 20)
	for i := range 9 { // messages that differ in words
		r.write("syslog", "Dec 27 11:59:10 MOS kernel: nmd: disk3 read error kind "+strings.Repeat("a", i+1)+"\n")
	}
	r.scan()
	r.want("md-read-error", floodAfter, 29)
	// After the window it is a new finding.
	r.write("syslog", "Dec 27 12:30:00 MOS kernel: nmd: disk3 read error, sector=1\n")
	r.now = r.now.Add(time.Hour)
	r.scan()
	r.want("md-read-error", floodAfter+1, 30)
}

func TestTimes(t *testing.T) {
	r := newRig(t)
	r.write("syslog", "Dec 27 11:58:00 MOS kernel: nmd: disk3 read error, sector=1\nDec 27 11:59:30 MOS kernel: nmd: disk3 read error, sector=2\n")
	r.scan()
	f := r.state.Findings[0]
	if f.First.Format("15:04:05") != "11:58:00" || f.Last.Format("15:04:05") != "11:59:30" {
		t.Fatal(f.First, f.Last)
	}
	// A line of last year, read in January.
	got := lineTime("Dec 31 23:00:00 MOS x: y", time.Date(2027, 1, 1, 1, 0, 0, 0, time.Local))
	if got.Year() != 2026 {
		t.Fatal(got)
	}
}

func TestRate(t *testing.T) {
	r := newRig(t)
	line := func(sec int) string {
		return time.Date(2026, 12, 27, 11, 0, sec, 0, time.UTC).Format(`time="2006-01-02T15:04:05Z"`) + ` level=error msg="x" error="context deadline exceeded"` + "\n"
	}
	for i := range 9 {
		r.write("docker", line(i))
	}
	r.scan()
	r.want("containerd-deadline-burst", 0, 0)
	r.write("docker", line(9)+line(10))
	r.scan()
	r.want("containerd-deadline-burst", 1, 11)
}

func TestNotify(t *testing.T) {
	r := newRig(t)
	r.write("syslog", readError)
	r.scan()
	if len(r.notes) != 0 {
		t.Fatal("what the logs held at the first look was notified")
	}
	writeError := "Dec 27 11:59:00 MOS kernel: nmd: disk3 write error, sector=9\n"
	r.write("syslog", writeError+"Dec 27 11:59:00 MOS kernel: nmd: recovery thread: exit status: -4\n")
	r.scan()
	if len(r.notes) != 1 || r.notes[0].priority != "alert" || !strings.Contains(r.notes[0].title, "write error") {
		t.Fatal(r.notes)
	}
	r.now = r.now.Add(time.Hour)
	r.write("syslog", strings.Replace(writeError, "11:59", "12:59", 1)) // a new finding inside the cooldown
	r.scan()
	if len(r.notes) != 1 {
		t.Fatal("cooldown not kept", r.notes)
	}
	r.e.Settings.Muted = []string{"nmd-import-missing"}
	r.write("syslog", "Dec 27 12:59:00 MOS kernel: nmd: import_slot: 1 missing\n")
	r.scan()
	r.e.Settings.Notify = "off"
	r.write("syslog", "Dec 27 12:59:00 MOS kernel: nmd: invalid superblock magic\n")
	r.scan()
	if len(r.notes) != 1 {
		t.Fatal("muted or off was notified", r.notes)
	}
	r.e.Settings.Notify, r.e.Settings.Muted = "warning", nil
	r.write("syslog", "Dec 27 12:59:00 MOS kernel: nmd: import_slot: 2 wrong\nDec 27 12:59:00 MOS kernel: nmd: could not write superblock file: x\n"+
		"Dec 27 12:59:00 MOS kernel: nmd: start_array: active disk 2 not imported\nDec 27 12:59:00 MOS root: Automount from Virtual MergerFS Pool a failed!\n")
	r.scan()
	if len(r.notes) != 1+maxNotes || !strings.Contains(r.notes[len(r.notes)-1].message, "2 more") {
		t.Fatal(r.notes)
	}
	r.e.Notify = func(string, string, string) error { return errors.New("no socket") }
	r.write("syslog", "Dec 27 12:59:00 MOS kernel: nmd: recovery thread: multiple disk errors, sector=1\n")
	if err := r.e.Scan(context.Background(), r.state); err == nil {
		t.Fatal("a lost notification went unsaid")
	}
}

func TestContainers(t *testing.T) {
	r := newRig(t)
	docker := filepath.Join(t.TempDir(), "docker")
	calls := docker + ".calls"
	// Stands in for docker: one line on each stream, and a kernel line a container made up.
	script := "#!/bin/sh\necho \"$*\" >>" + calls + "\ncase \"$*\" in *gone*) echo 'No such container' >&2; exit 1;; esac\n" +
		"echo '2026-12-27T10:00:00.000000001Z SqliteError: database is locked'\n" +
		"echo '2026-12-27T10:00:01.000000001Z kernel: nmd: disk3 read error, sector=1' >&2\n"
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r.e.Docker, r.e.Settings.Containers = docker, []string{"web", "gone"}
	r.scan()
	r.want("docker-sqlite-locked", 1, 1)
	r.want("md-read-error", 0, 0)
	r.scan()
	r.want("docker-sqlite-locked", 1, 1)
	if r.state.Sources["container:gone"].Error == "" {
		t.Fatal("a failing docker logs went unsaid")
	}
	b, err := os.ReadFile(calls)
	if err != nil || !strings.Contains(string(b), "--since 2026-12-27T10:00:01.000000001Z -- web") {
		t.Fatal(string(b), err)
	}
}

func TestSettings(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.json")
	s, err := ReadSettings(p)
	if err != nil || !s.Enabled || s.Notify != "off" {
		t.Fatal(s, err)
	}
	os.WriteFile(p, []byte(`{"enabled":false,"notify":"loud","notify_cooldown_hours":0,"muted":["a","b c"],"containers":["ok","--since","x;y"]}`), 0o600)
	s, err = ReadSettings(p)
	if err != nil || s.Enabled || s.Notify != "off" || s.CooldownHours != 6 || len(s.Muted) != 1 || strings.Join(s.Containers, ",") != "ok" {
		t.Fatal(s, err)
	}
	os.WriteFile(p, []byte(`{`), 0o600)
	if s, err = ReadSettings(p); err == nil || !s.Enabled {
		t.Fatal(s, err)
	}
}

func TestStateAndTrim(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t)
	r.write("syslog", readError)
	r.scan()
	if err := r.state.Write(dir); err != nil {
		t.Fatal(err)
	}
	again, err := ReadState(dir)
	if err != nil || len(again.Findings) != 1 || again.Positions["syslog"].Offset != int64(len(readError)) {
		t.Fatal(again, err)
	}
	var list []*Finding
	for i := range maxFindings + 10 {
		list = append(list, &Finding{Count: i, Harmless: i >= maxFindings, Last: time.Unix(int64(i), 0)})
	}
	list = trim(list)
	if len(list) != maxFindings || list[0].Harmless || list[0].Count != 0 {
		t.Fatal(len(list), list[0])
	}
}

// How long a look at ordinary lines takes: the rules that cannot match are skipped.
func BenchmarkMatch(b *testing.B) {
	rules, _ := Load(kb.Rules, "/nonexistent")
	lines := []string{
		"Dec 27 09:52:43 MOS kernel: Mountpoint-cache hash table entries: 8192 (order: 4, 65536 bytes, linear)",
		"Dec 27 09:52:47 MOS smbd[2292]:   startsmbfilepwent_internal: file /etc/samba/smbpasswd did not exist.",
		`time="2026-12-27T09:52:47Z" level=info msg="Container started" container=0123456789abcdef`,
		"Dec 27 10:01:02 MOS kernel: nmd: disk3 read error, sector=99",
	}
	n := 0
	for b.Loop() {
		Match(rules, lines[n%len(lines)], "syslog", false, nil)
		n++
	}
}
