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
		return DefaultSettings(), fmt.Errorf("%s cannot be used, so the defaults apply: %w. Save the settings again on the Lookout page", path, err)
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
	Scanned   time.Time               `json:"scanned"`
	Positions map[string]*Position    `json:"positions"`
	Since     map[string]time.Time    `json:"container_since"`
	Bursts    map[string]*Burst       `json:"bursts"`
	Notified  map[string]time.Time    `json:"notified"`
	Sources   map[string]*SourceState `json:"sources"`
	Findings  []*Finding              `json:"findings"`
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
	if s.Sources == nil {
		s.Sources = map[string]*SourceState{}
	}
}

// Scan reads what is new in every log. The first look of a boot lists what the
// logs hold already and notifies nothing.
func (e *Engine) Scan(ctx context.Context, s *State) error {
	s.init()
	first := s.Scanned.IsZero()
	now := e.Now()
	var fresh []*Finding
	hit := func(source, class string, container bool, before []string, line string, at time.Time) {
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
			if f := add(&s.Findings, r, source, line, at, count, from); f != nil {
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
			s.Positions[l.Name] = p
		}
		st := state(l.Name)
		read, err := follow(l.Path, p, func(line string) {
			st.Lines++
			hit(l.Name, l.Class, false, p.Recent, line, lineTime(line, now))
			p.Recent = append(p.Recent, cut(line, maxLine))
			if len(p.Recent) > recentLines {
				p.Recent = p.Recent[1:]
			}
		})
		st.Left, st.Skipped = read.Left, st.Skipped+read.Skipped
		if err != nil {
			st.Error = Clean(err.Error(), 300)
		}
	}
	for _, c := range e.Settings.Containers {
		name := "container:" + c
		present[name] = true
		st := state(name)
		last, err := containerLines(ctx, e.Docker, c, s.Since[c], func(line string, at time.Time) {
			st.Lines++
			hit(name, "docker", true, nil, line, at)
		})
		s.Since[c] = last
		if err != nil {
			st.Error = Clean("docker logs failed: "+err.Error()+". Is the container still there and Docker running?", 300)
		}
	}
	// A log that is gone for a moment keeps its place; very many gone ones do not.
	if len(s.Positions) > maxPositions {
		maps.DeleteFunc(s.Positions, func(name string, _ *Position) bool { return !present[name] })
	}
	maps.DeleteFunc(s.Sources, func(name string, _ *SourceState) bool { return !present[name] })
	s.Scanned = now
	var err error
	if !first {
		err = e.tell(s, fresh, now)
	}
	s.Findings = trim(s.Findings)
	return err
}

const maxPositions = 200

const maxNotes = 3 // notifications of one look; the rest share one

// tell notifies new serious findings, one per rule and cooldown. The text is
// the rule's own: nothing of the log line goes out.
func (e *Engine) tell(s *State, fresh []*Finding, now time.Time) error {
	if e.Settings.Notify == "off" || e.Notify == nil {
		return nil
	}
	cooldown := time.Duration(e.Settings.CooldownHours) * time.Hour
	byID := map[string]*Rule{}
	for _, r := range e.Rules {
		byID[r.ID] = r
	}
	var due []*Rule
	source := map[string]string{}
	for _, f := range fresh {
		r := byID[f.Rule]
		if r.Harmless || rank[r.Severity] < rank[e.Settings.Notify] || slices.Contains(e.Settings.Muted, r.ID) {
			continue
		}
		if t, ok := s.Notified[r.ID]; ok && now.Sub(t) < cooldown {
			continue
		}
		s.Notified[r.ID] = now
		source[r.ID] = f.Source
		due = append(due, r)
	}
	slices.SortStableFunc(due, func(a, b *Rule) int { return rank[b.Severity] - rank[a.Severity] })
	var failed []error
	send := func(title, message, priority string) {
		if err := e.Notify(title, message, priority); err != nil {
			failed = append(failed, err)
		}
	}
	for i, r := range due {
		if i == maxNotes-1 && len(due) > maxNotes {
			names := make([]string, 0, len(due)-i)
			for _, r := range due[i:] {
				names = append(names, r.Name)
			}
			send("Lookout", Clean(fmt.Sprintf("%d more new findings: %s", len(names), strings.Join(names, "; ")), 500), "warning")
			break
		}
		priority := "warning"
		if r.Severity == "critical" {
			priority = "alert"
		}
		send("Lookout: "+r.Name, Clean(fmt.Sprintf("Found in %s. %s What to check: %s", source[r.ID], r.Description, r.Recommendation), 800), priority)
	}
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
