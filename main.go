// mos-lookout checks MOS's logs against a list of known lines.
// usage: mos-lookout scan|status|rules|ack|clear|schedule|containers|check-rules|remove
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"lookout/internal/lookout"
	"lookout/kb"
)

// The places the program uses; tests point them elsewhere.
var (
	pluginDir  = "/boot/optional/plugins/lookout" // settings and own rules: written only by the user
	runDir     = "/var/lib/mos-lookout"           // findings and positions: in memory, like the logs
	logRoot    = "/var/log"
	ownLog     = "/var/log/mos-lookout.log"
	cronFile   = "/boot/config/system/cron.json"
	cronUpdate = "/usr/local/bin/mos-cron_update"
	socket     = "/var/run/mos-notify.sock"
	docker     = "/usr/bin/docker"
)

func settings() (lookout.Settings, error) {
	return lookout.ReadSettings(filepath.Join(pluginDir, "settings.json"))
}

func rules() ([]*lookout.Rule, []lookout.Refused) {
	return lookout.Load(kb.Rules, filepath.Join(pluginDir, "custom-rules.json"))
}

// notify hands MOS's notification service one message. The service is given
// JSON made here, not through the notify script, which does not quote.
func notify(title, message, priority string) error {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return fmt.Errorf("notification not sent: %w", err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	return json.NewEncoder(c).Encode(map[string]string{"title": title, "message": message, "priority": priority})
}

func show(out io.Writer, v any) error { return json.NewEncoder(out).Encode(v) }

// withState runs change on the state under the lock and saves it.
func withState(change func(*lookout.State) error) error {
	release, err := lookout.Lock(runDir)
	if err != nil {
		return err
	}
	defer release()
	s, err := lookout.ReadState(runDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "the findings could not be read and are started anew:", err)
	}
	err = change(s)
	return errors.Join(err, s.Write(runDir))
}

func scan(ctx context.Context, out io.Writer, report bool) error {
	// Damaged settings: the defaults apply, as the page says, and the cron log is told.
	set, settingsErr := settings()
	if !set.Enabled {
		if report {
			return show(out, map[string]string{"skipped": "Watching is switched off. Switch it on and save."})
		}
		return nil
	}
	// Cron appends here every minute; the log is in memory and stays small.
	if st, err := os.Lstat(ownLog); err == nil && st.Mode().IsRegular() && st.Size() > 1<<20 {
		if err := os.Truncate(ownLog, 0); err != nil {
			return err
		}
	}
	list, _ := rules()
	err := withState(func(s *lookout.State) error {
		e := lookout.Engine{Rules: list, Settings: set, LogRoot: logRoot, Docker: docker, Notify: notify, Now: time.Now}
		return e.Scan(ctx, s)
	})
	if !report {
		return errors.Join(settingsErr, err) // rules that are not used are listed on the page, not logged every minute
	}
	if err != nil {
		return err // the page shows the settings' trouble with the state
	}
	return show(out, map[string]bool{"scanned": true})
}

// status is what the page shows, without the lines read so far.
func status(out io.Writer) error {
	set, settingsErr := settings()
	list, refused := rules()
	// No lock: a running check may hold it for long, and the file is replaced in one step.
	s, stateErr := lookout.ReadState(runDir)
	sources := make([]*lookout.SourceState, 0, len(s.Sources))
	for _, v := range s.Sources {
		sources = append(sources, v)
	}
	slices.SortFunc(sources, func(a, b *lookout.SourceState) int { return strings.Compare(a.Name, b.Name) })
	findings := s.Findings
	if findings == nil {
		findings = []*lookout.Finding{}
	}
	warnings := []string{}
	for _, e := range []error{settingsErr, stateErr} {
		if e != nil {
			warnings = append(warnings, e.Error())
		}
	}
	if n := len(s.Pending); n > 0 && set.Enabled && set.Notify != "off" {
		warnings = append(warnings, fmt.Sprintf("%d notification(s) could not be sent yet, as MOS's notification service did not take them. "+
			"They are tried again at each check; Clear the list drops them.", n))
	}
	answer := map[string]any{"enabled": set.Enabled, "rules": len(list), "refused": refused, "sources": sources,
		"findings": findings, "warnings": warnings}
	if !s.Scanned.IsZero() {
		answer["scanned"] = s.Scanned
	}
	return show(out, answer)
}

const usage = "usage: mos-lookout scan [--report] | status | rules | ack ID | clear | schedule | containers | check-rules | remove"

func command(ctx context.Context, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch {
	case args[0] == "scan" && (len(args) == 1 || len(args) == 2 && args[1] == "--report"):
		return scan(ctx, out, len(args) == 2)
	case args[0] == "ack" && len(args) == 2:
		found := false
		err := withState(func(s *lookout.State) error {
			for _, f := range s.Findings {
				if f.ID == args[1] {
					f.Acked, found = !f.Acked, true
					if f.Acked { // seen on the page: no need to notify it later
						s.Pending = slices.DeleteFunc(s.Pending, func(p *lookout.Pending) bool { return p.Rule == f.Rule })
					}
				}
			}
			return nil
		})
		if err == nil && !found {
			err = errors.New("that finding is no longer in the list")
		}
		if err != nil {
			return err
		}
		return show(out, map[string]bool{"done": true})
	case len(args) != 1:
	case args[0] == "status":
		return status(out)
	case args[0] == "rules":
		list, refused := rules()
		return show(out, map[string]any{"rules": list, "refused": refused})
	case args[0] == "check-rules":
		list, refused := rules()
		fmt.Fprintf(out, "%d rules are used, %d are not\n", len(list), len(refused))
		for _, r := range refused {
			fmt.Fprintf(out, "  %s: %s\n", r.ID, r.Reason)
		}
		if len(refused) > 0 {
			return errors.New("some rules are not used")
		}
		return nil
	case args[0] == "clear": // the findings only: what was read stays read
		err := withState(func(s *lookout.State) error {
			s.Findings, s.Pending = nil, nil
			return nil
		})
		if err != nil {
			return err
		}
		return show(out, map[string]bool{"done": true})
	case args[0] == "schedule":
		// Damaged settings: the check is scheduled as the defaults say, and it is said.
		set, settingsErr := settings()
		if err := errors.Join(writeCron(set.Enabled), settingsErr); err != nil {
			return err
		}
		return show(out, map[string]bool{"scheduled": set.Enabled})
	case args[0] == "containers":
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, docker, "ps", "--all", "--format", "{{.Names}}").Output()
		if err != nil {
			return fmt.Errorf("docker did not list the containers: %w. Is Docker switched on?", err)
		}
		names := slices.DeleteFunc(strings.Fields(string(b)), func(n string) bool { return !lookout.ContainerName.MatchString(n) })
		slices.Sort(names)
		return show(out, map[string]any{"containers": names})
	case args[0] == "remove": // at uninstall
		// A schedule MOS was not told about keeps its note.
		if err := writeCron(false); err != nil {
			return err
		}
		return os.RemoveAll(runDir)
	}
	return errors.New(usage)
}

// answer runs one command and returns its exit status. A refusal is JSON on
// stderr: of a command that fails, MOS hands the page stderr and drops stdout.
func answer(ctx context.Context, stdout, stderr io.Writer, args []string) int {
	err := command(ctx, stdout, args)
	if err == nil {
		return 0
	}
	if show(stderr, map[string]string{"error": err.Error()}) != nil {
		fmt.Fprintln(stderr, err)
	}
	return 1
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := answer(ctx, os.Stdout, os.Stderr, os.Args[1:])
	stop()
	os.Exit(code)
}
