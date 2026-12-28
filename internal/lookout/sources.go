package lookout

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Log is one log file that is watched, and the class its rules name.
type Log struct {
	Name, Path, Class string
}

const (
	maxGlob       = 50
	maxContainers = 20
	containerTail = "2000"
	containerMax  = 4 << 20
)

// The logs of MOS, under /var/log. A pattern with * names each file it finds.
var watched = []struct{ glob, class string }{
	{"syslog", "syslog"},
	{"auth", "syslog"}, // MOS writes logins here and not into syslog
	{"docker", "docker"},
	{"docker.log", "docker"},
	{"libvirt/libvirtd.log", "libvirt"},
	{"libvirt/qemu/*.log", "libvirt"},
	{"api", "api"},
	{"nginx/error.log", "syslog"},
	{"samba/*.log", "syslog"},
	{"mergerfs", "mergerfs"},
	{"snapraid/*", "snapraid"},
}

// Logs lists the logs that exist under root.
func Logs(root string) (list []Log) {
	for _, w := range watched {
		found := []string{filepath.Join(root, w.glob)}
		if strings.Contains(w.glob, "*") {
			found, _ = filepath.Glob(found[0]) // the only error is a bad pattern, and these are fixed
			found = slices.DeleteFunc(found, func(p string) bool { return rotated.MatchString(p) })
			found = found[:min(len(found), maxGlob)]
		}
		for _, p := range found {
			if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
				list = append(list, Log{Clean(strings.TrimPrefix(p, root+"/"), 120), p, w.class})
			}
		}
	}
	return list
}

var rotated = regexp.MustCompile(`\.(\d+|gz|xz|zst|old)$`)

// ContainerName is what Docker accepts as a name.
var ContainerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// containerLines gives the lines a container wrote after since, and the time of
// the last one. Docker writes each line with its time in front.
func containerLines(ctx context.Context, docker, name string, since time.Time, line func(string, time.Time)) (time.Time, error) {
	args := []string{"logs", "--timestamps", "--tail", containerTail}
	if !since.IsZero() {
		args = append(args, "--since", since.Format(time.RFC3339Nano))
	}
	cmd := exec.CommandContext(ctx, docker, append(args, "--", name)...)
	out, w, err := os.Pipe()
	if err != nil {
		return since, err
	}
	defer out.Close()
	cmd.Stdout, cmd.Stderr = w, w // a container's two streams come out on two
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// At the time limit the whole group goes: a child would keep the pipe open.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	err = cmd.Start()
	w.Close()
	if err != nil {
		return since, err
	}
	last := since
	in := bufio.NewReaderSize(io.LimitReader(out, containerMax), chunk)
	skip := false
	for {
		b, err := in.ReadSlice('\n')
		if len(b) > 0 && !skip {
			stamp, text, _ := strings.Cut(strings.TrimRight(string(b), "\r\n"), " ")
			// --since includes the line at that time, which was read before.
			if t, perr := time.Parse(time.RFC3339Nano, stamp); perr == nil && t.After(since) {
				if t.After(last) {
					last = t
				}
				if s := Clean(text, maxMatch); strings.TrimSpace(s) != "" {
					line(s, t.Local())
				}
			}
		}
		skip = err == bufio.ErrBufferFull
		if err != nil && !skip {
			break
		}
	}
	// What is past the limit is read and dropped, so that docker can end.
	_, _ = io.Copy(io.Discard, out) // the command's own error below says what failed
	return last, cmd.Wait()
}
