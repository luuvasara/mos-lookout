package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lookout/internal/lookout"
)

func scheduled(t *testing.T) {
	t.Helper()
	call(t, 0, "schedule")
}

func TestCronEntrySwitchedOffIsRepaired(t *testing.T) {
	sandbox(t)
	scheduled(t)
	put(t, cronFile, strings.Replace(get(t, cronFile), `"enabled": true`, `"enabled": false`, 1))
	scheduled(t)
	if list := get(t, cronFile); !strings.Contains(list, `"enabled": true`) || strings.Contains(list, `"enabled": false`) {
		t.Fatal(list)
	}
}

// The intent to tell MOS is noted before the list changes: a stop in between
// must not leave a changed list that nothing ever applies.
func TestCronIntentComesFirst(t *testing.T) {
	sandbox(t)
	put(t, cronFile, "[]")
	put(t, runDir, "in the way, so that nothing can be noted")
	call(t, 1, "schedule")
	if list := get(t, cronFile); list != "[]" {
		t.Fatal("changed without a note that MOS must be told", list)
	}
}

func TestFailedRemoveKeepsTheNote(t *testing.T) {
	sandbox(t)
	scheduled(t)
	put(t, cronUpdate, "#!/bin/sh\nexit 1\n")
	call(t, 1, "remove")
	if _, err := os.Stat(filepath.Join(runDir, "cron-pending")); err != nil {
		t.Fatal(err)
	}
}

func TestDamagedSettings(t *testing.T) {
	sandbox(t)
	put(t, filepath.Join(pluginDir, "settings.json"), "{")
	put(t, filepath.Join(logRoot, "syslog"), "Dec 27 11:59:00 MOS kernel: nmd: disk3 read error, sector=99\n")
	// The cron job runs and says it in its log, having checked with the defaults.
	if e := call(t, 1, "scan")["error"].(string); !strings.Contains(e, "settings.json") {
		t.Fatal(e)
	}
	s := call(t, 0, "status")
	w := s["warnings"].([]any)
	if s["scanned"] == nil || len(s["findings"].([]any)) != 1 || s["enabled"] != true ||
		len(w) != 1 || !strings.Contains(w[0].(string), "notifications are off") {
		t.Fatal(s)
	}
	call(t, 0, "scan", "--report")
	// What the page says is checked is also put into cron, as at a boot.
	call(t, 1, "schedule")
	if !strings.Contains(get(t, cronFile), "mos-lookout scan") {
		t.Fatal(get(t, cronFile))
	}
}

func TestStatusDoesNotWaitForTheLock(t *testing.T) {
	sandbox(t)
	release, err := lookout.Lock(runDir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call(t, 0, "status")
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		release()
		<-done
		t.Fatal("status waited for a running check")
	}
}

func TestWaitingNotificationIsSaidAndCleared(t *testing.T) {
	sandbox(t)
	put(t, filepath.Join(pluginDir, "settings.json"), `{"notify":"critical"}`)
	put(t, filepath.Join(logRoot, "syslog"), "")
	call(t, 0, "scan")
	put(t, filepath.Join(logRoot, "syslog"), "Dec 27 11:59:00 MOS kernel: nmd: disk3 write error, sector=9\n")
	call(t, 1, "scan") // no socket
	if w := call(t, 0, "status")["warnings"].([]any); len(w) != 1 || !strings.Contains(w[0].(string), "not be sent") {
		t.Fatal(w)
	}
	call(t, 0, "clear")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.(*net.UnixListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	call(t, 0, "scan")
	if c, err := l.Accept(); err == nil {
		c.Close()
		t.Fatal("a cleared finding was still notified")
	}
	if w := call(t, 0, "status")["warnings"].([]any); len(w) != 0 {
		t.Fatal(w)
	}
}
