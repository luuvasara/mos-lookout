package lookout

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxMatch = 8192 // bytes of a line the rules see; syslog's own limit
	maxLine  = 500  // bytes of a line that is stored and shown
)

var escapes = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]?|\\][^\x07\x1b]*(?:\x07|\x1b\\\\)?|[PX^_][^\x1b]*(?:\x1b\\\\)?|[ -/]*[0-~]?)")

// Clean makes text from a log safe to store, show and print: escape sequences,
// control characters and direction overrides are taken out, a tab becomes a
// space, and the result is valid UTF-8 of at most most bytes. Anyone who can
// make a program write a log line controls that text.
func Clean(s string, most int) string {
	if len(s) > most*2 {
		s = s[:most*2]
	}
	s = strings.ToValidUTF8(s, "?")
	if strings.ContainsRune(s, '\x1b') {
		s = escapes.ReplaceAllString(s, "")
	}
	s = strings.Map(func(c rune) rune {
		switch {
		case c == '\t':
			return ' '
		case c < 0x20, c >= 0x7f && c <= 0x9f, c == 0x200e, c == 0x200f, c >= 0x2028 && c <= 0x202e, c >= 0x2066 && c <= 0x2069:
			return -1
		}
		return c
	}, s)
	return cut(s, most)
}

// cut keeps at most most bytes and never half a character.
func cut(s string, most int) string {
	if len(s) <= most {
		return s
	}
	for most > 0 && !utf8.RuneStart(s[most]) {
		most--
	}
	return s[:most]
}

var signatureParts = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`^[A-Z][a-z]{2} +\d+ [\d:]+ \S+ `), ""},
	{regexp.MustCompile(`^\[?\d{4}[-/]\d\d[-/]\d\d[T ][\d:.,]+[^\s\]]*\]? *`), ""},
	{regexp.MustCompile(`(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){3,}\b`), "#"},
	{regexp.MustCompile(`(?i)\b0x[0-9a-f]+\b|\b[0-9a-f]{8,}\b`), "#"},
	{regexp.MustCompile(`\d+`), "#"},
}

// signature is what stays the same when a message repeats.
func signature(line string) string {
	for _, p := range signatureParts {
		line = p.re.ReplaceAllString(line, p.to)
	}
	return cut(line, 200)
}

var stamps = []struct {
	re     *regexp.Regexp
	layout string
	year   bool // the line names no year
}{
	{regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) `), "Jan _2 15:04:05", true},
	{regexp.MustCompile(`^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\]`), "2006-01-02 15:04:05", false},
	{regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) `), "2006/01/02 15:04:05", false},
	{regexp.MustCompile(`^time="(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))"`), time.RFC3339Nano, false},
	{regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+[+-]\d{4})`), "2006-01-02 15:04:05.000-0700", false},
}

// latestYear gives a date without a year the latest year in which it exists and
// is not ahead of now; Feb 29 is only in a leap year.
func latestYear(t, now time.Time) time.Time {
	for year := now.Year(); ; year-- {
		d := time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
		if d.Month() == t.Month() && !d.After(now.Add(24*time.Hour)) || year <= now.Year()-8 {
			return d
		}
	}
}

// lineTime reads the time a line gives, or returns now.
func lineTime(line string, now time.Time) time.Time {
	for _, s := range stamps {
		m := s.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation(s.layout, m[1], now.Location())
		if err != nil {
			break
		}
		if s.year {
			t = latestYear(t, now)
		}
		if t.After(now) {
			return now
		}
		return t
	}
	return now
}
