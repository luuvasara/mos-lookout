package lookout

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lookout/kb"
)

// own compiles the shipped rules and a few of the test's own.
func own(t *testing.T, rules string) []*Rule {
	p := filepath.Join(t.TempDir(), "custom-rules.json")
	if err := os.WriteFile(p, []byte(`{"rules":[`+rules+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, refused := Load(kb.Rules, p)
	if len(refused) != 0 {
		t.Fatal(refused)
	}
	return list
}

// output stands in for docker: it prints the file the test writes.
func output(t *testing.T) (docker, file string) {
	docker = filepath.Join(t.TempDir(), "docker")
	file = docker + ".out"
	if err := os.WriteFile(docker, []byte("#!/bin/sh\nexec cat "+file+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return docker, file
}

func set(t *testing.T, file, text string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

const writeError = "Dec 27 11:59:00 MOS kernel: nmd: disk3 write error, sector=9\n"

func TestFailedNotificationIsSentLaterOnce(t *testing.T) {
	r := newRig(t)
	r.scan()
	send := r.e.Notify
	r.e.Notify = func(string, string, string) error { return errors.New("no socket") }
	r.write("syslog", writeError)
	for range 2 { // fails, and fails again with nothing new to read
		if err := r.e.Scan(context.Background(), r.state); err == nil {
			t.Fatal("a notification that was not sent went unsaid")
		}
	}
	dir := t.TempDir() // each look is a new process: what waits must be in the state file
	if err := r.state.Write(dir); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.state, err = ReadState(dir); err != nil {
		t.Fatal(err)
	}
	r.e.Notify = send
	r.scan()
	r.scan()
	if len(r.notes) != 1 || !strings.Contains(r.notes[0].title, "write error") || !strings.Contains(r.notes[0].message, "syslog") {
		t.Fatal(r.notes)
	}
}

func TestBacklogOfTheFirstLookIsNotNotified(t *testing.T) {
	r := newRig(t)
	filler := strings.Repeat("Dec 27 11:00:00 MOS root: nothing to see here, a line of ordinary length\n", perScan/70)
	r.write("syslog", filler+writeError)
	r.scan()
	if r.state.Sources["syslog"].Left == 0 {
		t.Fatal("the test needs more than one look")
	}
	r.scan()
	r.want("md-write-error", 1, 1)
	if len(r.notes) != 0 {
		t.Fatal("what the log held at the first look was notified", r.notes)
	}
	r.now = r.now.Add(time.Hour)
	r.write("syslog", strings.Replace(writeError, "11:59", "12:59", 1))
	r.write("docker", "time=x level=error msg=fine\n")
	r.scan()
	if len(r.notes) != 1 {
		t.Fatal(r.notes)
	}
}

func TestLogThatAppearsLaterIsNew(t *testing.T) {
	r := newRig(t)
	r.scan()
	r.write("syslog", writeError)
	r.scan()
	if len(r.notes) != 1 {
		t.Fatal(r.notes)
	}
}

func TestNewlySelectedContainerIsNotNotified(t *testing.T) {
	r := newRig(t)
	r.e.Settings.Notify = "warning"
	docker, out := output(t)
	r.e.Docker = docker
	r.scan()
	set(t, out, r.now.Add(-time.Hour).UTC().Format(time.RFC3339Nano)+" SqliteError: database is locked\n")
	r.e.Settings.Containers = []string{"web"}
	r.scan()
	r.want("docker-sqlite-locked", 1, 1)
	if len(r.notes) != 0 {
		t.Fatal("what the container had printed before it was chosen was notified", r.notes)
	}
	r.now = r.now.Add(2 * time.Hour)
	set(t, out, r.now.Add(-time.Minute).UTC().Format(time.RFC3339Nano)+" SqliteError: database is locked\n")
	r.scan()
	if len(r.notes) != 1 {
		t.Fatal(r.notes)
	}
}

func TestContainerLinesBefore(t *testing.T) {
	r := newRig(t)
	r.e.Rules = own(t, `{"id":"mine","containers":true,"pattern":"disk gone","exclude_previous":"unplugging"}`)
	docker, out := output(t)
	r.e.Docker, r.e.Settings.Containers = docker, []string{"web"}
	set(t, out, "2026-12-27T10:00:00Z unplugging on request\n")
	r.scan()
	set(t, out, "2026-12-27T10:00:01Z disk gone\n") // the line before it came at the look before
	r.scan()
	r.want("mine", 0, 0)
}

func TestSharedMessageHasTheWorstPriority(t *testing.T) {
	r := newRig(t)
	var rules []string
	for i := range 5 {
		rules = append(rules, fmt.Sprintf(`{"id":"own%d","name":"own %d","pattern":"trouble-%d$","severity":"critical"}`, i, i, i))
	}
	r.e.Rules = own(t, strings.Join(rules, ","))
	r.scan()
	for i := range 5 {
		r.write("syslog", fmt.Sprintf("Dec 27 11:59:00 MOS app: trouble-%d\n", i))
	}
	r.scan()
	if len(r.notes) != maxNotes {
		t.Fatal(r.notes)
	}
	for _, n := range r.notes {
		if n.priority != "alert" {
			t.Fatal("critical errors sent as", n.priority, n.message)
		}
	}
}

func TestContainersShareOneTimeLimit(t *testing.T) {
	r := newRig(t)
	docker := filepath.Join(t.TempDir(), "docker")
	// "slow" never ends and leaves a child holding the pipe; "good" answers.
	set(t, docker, "#!/bin/sh\ncase \"$*\" in *good) echo '2026-12-27T10:00:00Z SqliteError: database is locked';; *) sleep 30;; esac\n")
	if err := os.Chmod(docker, 0o755); err != nil {
		t.Fatal(err)
	}
	r.e.Docker, r.e.Settings.Containers = docker, []string{"slow1", "slow2", "slow3", "good"}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	start := time.Now()
	if err := r.e.Scan(ctx, r.state); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatal("took", d)
	}
	r.want("docker-sqlite-locked", 1, 1)
}
