package lookout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Settings are the plugin's settings.json.
type Settings struct {
	Enabled       bool     `json:"enabled"`
	Notify        string   `json:"notify"` // off, critical or warning
	CooldownHours int      `json:"notify_cooldown_hours"`
	Muted         []string `json:"muted"`
	Containers    []string `json:"containers"`
}

// DefaultSettings watch and notify nothing.
func DefaultSettings() Settings {
	return Settings{Enabled: true, Notify: "off", CooldownHours: 6, Muted: []string{}, Containers: []string{}}
}

// ReadSettings reads the settings; a missing file means the defaults, and a
// value out of range its default.
func ReadSettings(path string) (Settings, error) {
	s := DefaultSettings()
	data, err := readLimited(path, 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	if err != nil {
		return DefaultSettings(), fmt.Errorf("%s cannot be used, so the defaults apply: the logs are checked, notifications are off, "+
			"no container is read and no error is muted. Open Settings on the Lookout page and press Save to write it anew (%w)", path, err)
	}
	d := DefaultSettings()
	if s.Notify != "critical" && s.Notify != "warning" {
		s.Notify = d.Notify
	}
	if s.CooldownHours < 1 || s.CooldownHours > 168 {
		s.CooldownHours = d.CooldownHours
	}
	s.Muted = slices.DeleteFunc(s.Muted, func(m string) bool { return !ruleID.MatchString(m) })
	s.Containers = slices.DeleteFunc(s.Containers, func(c string) bool { return !ContainerName.MatchString(c) })
	s.Containers = s.Containers[:min(len(s.Containers), maxContainers)]
	return s, nil
}

// SourceState says how the last look at one log went.
type SourceState struct {
	Name    string `json:"name"`
	Lines   int    `json:"lines"` // read since the server started
	Left    int64  `json:"left,omitempty"`
	Skipped int64  `json:"skipped,omitempty"`
	Error   string `json:"error,omitempty"`
}

// State is what is kept between two looks. It lives in memory, as the logs do.
type State struct {
	Scanned   time.Time            `json:"scanned"`
	Positions map[string]*Position `json:"positions"`
	Since     map[string]time.Time `json:"container_since"`
	Bursts    map[string]*Burst    `json:"bursts"`
	Notified  map[string]time.Time `json:"notified"`
	Pending   []*Pending           `json:"pending,omitempty"` // notifications not sent yet
	// Of each container: when it was first read, and its last lines.
	Watched  map[string]time.Time    `json:"container_watched"`
	Recent   map[string][]string     `json:"container_recent"`
	Sources  map[string]*SourceState `json:"sources"`
	Findings []*Finding              `json:"findings"`
}

// Pending is a notification that is due, one per rule at most.
type Pending struct {
	Rule   string `json:"rule_id"`
	Source string `json:"log_source"`
}

// Engine is one look at the logs.
type Engine struct {
	Rules    []*Rule
	Settings Settings
	LogRoot  string
	Docker   string
	Notify   func(title, message, priority string) error
	Now      func() time.Time
}

// All containers of one look share this; MOS gives the page 60 seconds.
const containersTime = 20 * time.Second

func (s *State) init() {
	if s.Positions == nil {
		s.Positions = map[string]*Position{}
	}
	if s.Since == nil {
		s.Since = map[string]time.Time{}
	}
	if s.Bursts == nil {
		s.Bursts = map[string]*Burst{}
	}
	if s.Notified == nil {
		s.Notified = map[string]time.Time{}
	}
	if s.Watched == nil {
		s.Watched = map[string]time.Time{}
	}
	if s.Recent == nil {
		s.Recent = map[string][]string{}
	}
	if s.Sources == nil {
		s.Sources = map[string]*SourceState{}
	}
}

// Scan reads what is new in every log. What a log held when the first look of a
// boot found it, and what a container printed before it was first read, is
// listed and not notified, however many looks it takes to read.
func (e *Engine) Scan(ctx context.Context, s *State) error {
	s.init()
	first := s.Scanned.IsZero()
	now := e.Now()
	var fresh []*Finding
	hit := func(source, class string, container, old bool, before []string, line string, at time.Time) {
		for _, r := range Match(e.Rules, line, class, container, before) {
			count, from := 1, time.Time{}
			if r.Rate != nil {
				b := s.Bursts[r.ID]
				if b == nil {
					b = &Burst{}
					s.Bursts[r.ID] = b
				}
				ok, held, start := b.burst(*r.Rate, at.Unix())
				if !ok {
					continue
				}
				count, from = 1+held, time.Unix(start, 0).In(at.Location())
			}
			if f := add(&s.Findings, r, source, line, at, count, from); f != nil && !old {
				fresh = append(fresh, f)
			}
		}
	}
	state := func(name string) *SourceState {
		if s.Sources[name] == nil {
			s.Sources[name] = &SourceState{Name: name}
		}
		st := s.Sources[name]
		st.Left, st.Error = 0, ""
		return st
	}
	present := map[string]bool{}
	for _, l := range Logs(e.LogRoot) {
		present[l.Name] = true
		p := s.Positions[l.Name]
		if p == nil {
			p = &Position{}
			if first {
				p.Old = -1 // as long as it is now; follow notes how long that is
			}
			s.Positions[l.Name] = p
		}
		st := state(l.Name)
		read, err := follow(l.Path, p, func(line string) {
			st.Lines++
			hit(l.Name, l.Class, false, p.Offset < p.Old, p.Recent, line, lineTime(line, now))
			p.Recent = keep(p.Recent, line)
		})
		st.Left, st.Skipped = read.Left, st.Skipped+read.Skipped
		if err != nil {
			st.Error = Clean(err.Error(), 300)
		}
	}
	e.containers(ctx, s, now, state, present, hit)
	// A log that is gone for a moment keeps its place; very many gone ones do not.
	if len(s.Positions) > maxPositions {
		maps.DeleteFunc(s.Positions, func(name string, _ *Position) bool { return !present[name] })
	}
	maps.DeleteFunc(s.Sources, func(name string, _ *SourceState) bool { return !present[name] })
	s.Scanned = now
	err := e.tell(s, fresh, now)
	s.Findings = trim(s.Findings)
	return err
}

// containers reads the chosen containers. Each gets an even part of the time
// that is left, so one that hangs does not take the others' turn.
func (e *Engine) containers(ctx context.Context, s *State, now time.Time, state func(string) *SourceState,
	present map[string]bool, hit func(string, string, bool, bool, []string, string, time.Time)) {
	chosen := e.Settings.Containers
	// One that is taken out and chosen again is new again.
	gone := func(c string) bool { return !slices.Contains(chosen, c) }
	maps.DeleteFunc(s.Since, func(c string, _ time.Time) bool { return gone(c) })
	maps.DeleteFunc(s.Watched, func(c string, _ time.Time) bool { return gone(c) })
	maps.DeleteFunc(s.Recent, func(c string, _ []string) bool { return gone(c) })
	end := time.Now().Add(containersTime)
	if t, ok := ctx.Deadline(); ok && t.Before(end) {
		end = t
	}
	for i, c := range chosen {
		name := "container:" + c
		present[name] = true
		st := state(name)
		watched, ok := s.Watched[c]
		if !ok {
			watched = now
			s.Watched[c] = now
		}
		part, cancel := context.WithTimeout(ctx, time.Until(end)/time.Duration(len(chosen)-i))
		last, more, err := containerLines(part, e.Docker, c, s.Since[c], func(line string, at time.Time) {
			st.Lines++
			hit(name, "docker", true, !at.After(watched), s.Recent[c], line, at)
			s.Recent[c] = keep(s.Recent[c], line)
		})
		late := part.Err() != nil
		cancel()
		if last.IsZero() && err == nil && !late {
			last = watched // nothing yet: what comes from here on is asked for in full
		}
		s.Since[c] = last
		switch {
		case late:
			st.Error = "docker logs took longer than its share of the check's time; what is left is read at the next check."
		case more:
			st.Error = "printed more than 4 MiB since the last check; the rest is read at the next checks, so it shows late."
		case err != nil:
			st.Error = Clean("docker logs failed: "+err.Error()+". Is the container still there and Docker running?", 300)
		}
	}
}

// keep adds a line to the last few of its source.
func keep(recent []string, line string) []string {
	recent = append(recent, cut(line, maxLine))
	return recent[max(0, len(recent)-recentLines):]
}

const maxPositions = 200

const maxPending = 50 // rules that wait for a notification, the worst kept

const maxNotes = 3 // notifications of one look; the rest share one

// tell notifies new serious findings, one per rule and cooldown. One that could
// not be sent waits in the state for the next look. The text is the rule's own:
// nothing of the log line goes out.
func (e *Engine) tell(s *State, fresh []*Finding, now time.Time) error {
	if e.Settings.Notify == "off" || e.Notify == nil {
		s.Pending = nil
		return nil
	}
	cooldown := time.Duration(e.Settings.CooldownHours) * time.Hour
	byID := map[string]*Rule{}
	for _, r := range e.Rules {
		byID[r.ID] = r
	}
	waits := map[string]bool{}
	for _, p := range s.Pending {
		waits[p.Rule] = true
	}
	for _, f := range fresh {
		t, told := s.Notified[f.Rule]
		if !waits[f.Rule] && (!told || now.Sub(t) >= cooldown) {
			s.Pending = append(s.Pending, &Pending{Rule: f.Rule, Source: f.Source})
			waits[f.Rule] = true
		}
	}
	// The settings and rules of now count, also for what waited.
	s.Pending = slices.DeleteFunc(s.Pending, func(p *Pending) bool {
		r := byID[p.Rule]
		return r == nil || r.Harmless || rank[r.Severity] < rank[e.Settings.Notify] || slices.Contains(e.Settings.Muted, r.ID)
	})
	slices.SortStableFunc(s.Pending, func(a, b *Pending) int { return rank[byID[b.Rule].Severity] - rank[byID[a.Rule].Severity] })
	s.Pending = s.Pending[:min(len(s.Pending), maxPending)]
	due := s.Pending
	var left []*Pending
	var failed []error
	// The first of a group is its worst, so it gives the priority.
	send := func(group []*Pending, title, message string) {
		priority := "warning"
		if byID[group[0].Rule].Severity == "critical" {
			priority = "alert"
		}
		if err := e.Notify(title, message, priority); err != nil {
			failed, left = append(failed, err), append(left, group...)
			return
		}
		for _, p := range group {
			s.Notified[p.Rule] = now
		}
	}
	for i, p := range due {
		r := byID[p.Rule]
		if i == maxNotes-1 && len(due) > maxNotes {
			names := make([]string, 0, len(due)-i)
			for _, p := range due[i:] {
				names = append(names, byID[p.Rule].Name)
			}
			send(due[i:], "Lookout", Clean(fmt.Sprintf("%d more new findings: %s", len(names), strings.Join(names, "; ")), 500))
			break
		}
		send(due[i:i+1], "Lookout: "+r.Name, Clean(fmt.Sprintf("Found in %s. %s What to check: %s", p.Source, r.Description, r.Recommendation), 800))
	}
	s.Pending = left
	return errors.Join(failed...)
}

// Lock keeps two looks, or a look and a change from the page, apart.
func Lock(dir string) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("another check is still running: %w. Try again in a minute", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ReadState reads the state; none, or a damaged one, starts anew.
func ReadState(dir string) (*State, error) {
	s := &State{}
	data, err := readLimited(filepath.Join(dir, "state.json"), 16<<20)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	} else if err == nil {
		err = json.Unmarshal(data, s)
	}
	if err != nil {
		s = &State{}
	}
	s.init()
	return s, err
}

// Write saves the state in one step.
func (s *State) Write(dir string) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "state.json.new")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "state.json"))
}
