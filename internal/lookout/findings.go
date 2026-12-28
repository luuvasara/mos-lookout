package lookout

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"
)

const (
	dedupWindow  = 300 * time.Second
	floodAfter   = 5 // different messages of a rule from one source before they share a finding
	maxFindings  = 500
	rateKeptEach = 4
)

// Finding is one known line that turned up, with its repeats.
type Finding struct {
	ID       string    `json:"id"`
	Rule     string    `json:"rule_id"`
	Name     string    `json:"name"`
	Severity string    `json:"severity"`
	Harmless bool      `json:"harmless,omitempty"`
	Source   string    `json:"log_source"`
	Line     string    `json:"log_line"`
	Count    int       `json:"count"`
	First    time.Time `json:"first_seen"`
	Last     time.Time `json:"last_seen"`
	Flood    bool      `json:"flood,omitempty"`
	Acked    bool      `json:"acknowledged,omitempty"`
	Key      string    `json:"key"`
}

// Burst is where a rule with a rate stands.
type Burst struct {
	Times []int64 `json:"times,omitempty"`
	From  int64   `json:"from,omitempty"`
	Last  int64   `json:"last,omitempty"`
}

func short(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// burst counts one line of a rated rule. ok says that it counts; held is the
// number of earlier lines of the burst that did not count on their own, and
// from the time of the first one.
func (b *Burst) burst(q Rate, at int64) (ok bool, held int, from int64) {
	if b.From != 0 && at <= b.Last+int64(q.Gap) && at >= b.From-int64(q.Gap) {
		b.Last = max(b.Last, at)
		return true, 0, b.From
	}
	b.From = 0
	b.Times = append(b.Times, at)
	slices.Sort(b.Times)
	if most := rateKeptEach * q.Count; len(b.Times) > most {
		b.Times = b.Times[len(b.Times)-most:]
	}
	for i := 0; i+q.Count-1 < len(b.Times); i++ {
		if b.Times[i+q.Count-1]-b.Times[i] <= int64(q.Seconds) {
			held, from = len(b.Times)-i-1, b.Times[i]
			b.From, b.Last, b.Times = from, b.Times[len(b.Times)-1], nil
			return true, held, from
		}
	}
	return false, 0, 0
}

// add counts a hit on its finding, or starts one. The same message within the
// window counts on; so does a flood of messages that differ. It returns the
// finding when it is a new one.
func add(list *[]*Finding, r *Rule, source, line string, at time.Time, count int, from time.Time) *Finding {
	key := short(r.ID + "\x00" + source + "\x00" + signature(line))
	window := dedupWindow
	if r.Rate != nil {
		key = short(r.ID + "\x00rate")
		window = max(window, time.Duration(r.Rate.Gap)*time.Second)
	}
	var same, last *Finding
	n := 0
	for _, f := range *list {
		if f.Rule != r.ID || r.Rate == nil && f.Source != source {
			continue
		}
		if at.Sub(f.Last) >= window || f.First.Sub(at) >= window {
			continue
		}
		n, last = n+1, f
		if f.Key == key {
			same = f
		}
	}
	if same == nil && n >= floodAfter {
		same, last.Flood = last, true
	}
	if same != nil {
		same.Count += count
		if at.After(same.Last) {
			same.Last, same.Line = at, cut(line, maxLine)
		}
		if at.Before(same.First) {
			same.First = at
		}
		return nil
	}
	f := &Finding{
		ID: short(key + "\x00" + at.Format(time.RFC3339Nano) + "\x00" + line), Rule: r.ID, Name: r.Name,
		Severity: r.Severity, Harmless: r.Harmless, Source: source, Line: cut(line, maxLine),
		Count: count, First: at, Last: at, Key: key,
	}
	if !from.IsZero() && from.Before(at) {
		f.First = from
	}
	*list = append(*list, f)
	return f
}

// trim drops the findings seen longest ago; harmless ones go first.
func trim(list []*Finding) []*Finding {
	if len(list) <= maxFindings {
		return list
	}
	slices.SortStableFunc(list, func(a, b *Finding) int {
		if a.Harmless != b.Harmless {
			if a.Harmless {
				return -1
			}
			return 1
		}
		return a.Last.Compare(b.Last)
	})
	return list[len(list)-maxFindings:]
}
