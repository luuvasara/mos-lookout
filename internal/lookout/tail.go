package lookout

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

const (
	chunk    = 64 << 10 // a line without its newline past this is cut there
	firstMax = 16 << 20 // of a log seen for the first time, only the end this long
	behind   = 64 << 20 // further back than this is skipped
	perScan  = 8 << 20  // read of one log in one look; the rest comes next time
	headLen  = 64
)

// Position is how far one log has been read.
type Position struct {
	Ino    uint64   `json:"ino"`
	Offset int64    `json:"offset"`
	Head   string   `json:"head,omitempty"` // its first bytes: tells a log that was emptied and grew again
	Skip   bool     `json:"skip,omitempty"` // inside a line that was too long
	Recent []string `json:"recent,omitempty"`
	// What starts before Old was there at the first look; -1: not opened yet.
	Old int64 `json:"old,omitempty"`
}

// openLog opens a regular file and nothing else: no link, pipe or device.
func openLog(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New(path + " is not a regular file")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func inode(st fs.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Ino
	}
	return 0
}

func head(f *os.File) string {
	b := make([]byte, headLen)
	n, _ := f.ReadAt(b, 0) // a short file gives fewer bytes and io.EOF
	return hex.EncodeToString(b[:n])
}

// Read is what one look at a log did.
type Read struct {
	Bytes   int64 // read now
	Left    int64 // still to read
	Skipped int64 // left out for good
}

// follow hands each new, complete line of the log at path to line and moves p
// on. A log that was renamed to path.1 is read to its end first.
func follow(path string, p *Position, line func(string)) (r Read, err error) {
	f, err := openLog(path)
	if err != nil {
		return r, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return r, err
	}
	switch {
	case p.Ino == 0:
		old := p.Old
		if old < 0 {
			old = st.Size()
		}
		*p = Position{Recent: p.Recent, Old: old}
		if over := st.Size() - firstMax; over > 0 {
			p.Offset, p.Skip, r.Skipped = over, true, over
		}
	case p.Ino != inode(st):
		if old, err := openLog(path + ".1"); err == nil {
			if ost, err := old.Stat(); err == nil && inode(ost) == p.Ino && ost.Size() > p.Offset {
				n, err := read(old, p, ost.Size(), line)
				r.Bytes += n
				if err != nil {
					old.Close()
					return r, err
				}
				if ost.Size() > p.Offset && n > 0 {
					// Not at its end yet: go on with the old log next time.
					r.Left = ost.Size() - p.Offset
					old.Close()
					return r, nil
				}
			}
			old.Close()
		}
		*p = Position{Recent: p.Recent}
	case st.Size() < p.Offset || !strings.HasPrefix(head(f), p.Head):
		*p = Position{Recent: p.Recent}
	}
	p.Ino, p.Head = inode(st), head(f)
	if over := st.Size() - p.Offset - behind; over > 0 {
		p.Offset, p.Skip, r.Skipped = p.Offset+over, true, r.Skipped+over
	}
	n, err := read(f, p, st.Size(), line)
	r.Bytes += n
	r.Left = st.Size() - p.Offset
	return r, err
}

// read goes from p.Offset to size or for perScan bytes, whichever comes first,
// in a buffer of one size whatever the lines are like.
func read(f *os.File, p *Position, size int64, line func(string)) (int64, error) {
	if _, err := f.Seek(p.Offset, io.SeekStart); err != nil {
		return 0, err
	}
	in := bufio.NewReaderSize(io.LimitReader(f, size-p.Offset), chunk)
	var done int64
	for done < perScan {
		b, err := in.ReadSlice('\n')
		full := errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !full && !errors.Is(err, io.EOF) {
			return done, err
		}
		// A line still being written waits for its newline.
		if errors.Is(err, io.EOF) && !p.Skip {
			break
		}
		if !p.Skip {
			if s := Clean(string(bytes.TrimRight(b, "\r\n")), maxMatch); strings.TrimSpace(s) != "" {
				line(s)
			}
		}
		p.Skip = full || errors.Is(err, io.EOF) && p.Skip
		p.Offset += int64(len(b))
		done += int64(len(b))
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return done, nil
}
