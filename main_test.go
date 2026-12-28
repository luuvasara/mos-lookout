package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sandbox points every place the program uses into a folder of the test.
func sandbox(t *testing.T) string {
	d := t.TempDir()
	pluginDir, runDir, logRoot = filepath.Join(d, "plugin"), filepath.Join(d, "run"), filepath.Join(d, "log")
	cronFile, socket = filepath.Join(d, "boot/cron.json"), filepath.Join(d, "notify.sock")
	cronUpdate, ownLog = filepath.Join(d, "cron_update"), filepath.Join(d, "own.log")
	for _, p := range []string{pluginDir, logRoot, filepath.Dir(cronFile)} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put(t, cronUpdate, "#!/bin/sh\necho x >>"+cronUpdate+".calls\n")
	if err := os.Chmod(cronUpdate, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func call(t *testing.T, want int, args ...string) map[string]any {
	t.Helper()
	var out, errs strings.Builder
	if code := answer(context.Background(), &out, &errs, args); code != want {
		t.Fatalf("%v: exit %d, %s%s", args, code, out.String(), errs.String())
	}
	text := out.String()
	if want != 0 {
		text = errs.String()
	}
	v := map[string]any{}
	if err := json.Unmarshal([]byte(text), &v); err != nil && text != "" {
		t.Fatal(err, text)
	}
	return v
}

func TestCron(t *testing.T) {
	sandbox(t)
	put(t, cronFile, `[{"id":"other","name":"kept","schedule":"1 * * * *"}]`)
	call(t, 0, "schedule")
	list := get(t, cronFile)
	if !strings.Contains(list, `"other"`) || !strings.Contains(list, "/usr/bin/plugins/mos-lookout scan") {
		t.Fatal(list)
	}
	before, _ := os.Stat(cronFile)
	call(t, 0, "schedule") // unchanged: neither written nor applied again
	after, _ := os.Stat(cronFile)
	if !os.SameFile(before, after) || strings.Count(get(t, cronUpdate+".calls"), "x") != 1 {
		t.Fatal("written or applied twice")
	}
	os.RemoveAll(runDir) // a restart: the list is there, the crontab is not
	call(t, 0, "schedule")
	if strings.Count(get(t, cronUpdate+".calls"), "x") != 2 {
		t.Fatal("not applied after a restart")
	}
	put(t, filepath.Join(pluginDir, "settings.json"), `{"enabled":false}`)
	call(t, 0, "schedule")
	if list := get(t, cronFile); strings.Contains(list, "mos-lookout") || !strings.Contains(list, `"other"`) {
		t.Fatal(list)
	}
	put(t, cronFile, "{broken")
	put(t, filepath.Join(pluginDir, "settings.json"), `{"enabled":true}`)
	if e := call(t, 1, "schedule"); !strings.Contains(e["error"].(string), "cron list") || get(t, cronFile) != "{broken" {
		t.Fatal(e)
	}
}

func TestCommands(t *testing.T) {
	sandbox(t)
	if s := call(t, 0, "status"); s["scanned"] != nil || len(s["findings"].([]any)) != 0 {
		t.Fatal(s)
	}
	put(t, filepath.Join(logRoot, "syslog"), "Dec 27 11:59:00 MOS kernel: nmd: disk3 read error, sector=99\n")
	call(t, 0, "scan", "--report")
	s := call(t, 0, "status")
	f := s["findings"].([]any)[0].(map[string]any)
	if f["rule_id"] != "md-read-error" || s["scanned"] == nil || len(s["sources"].([]any)) != 1 {
		t.Fatal(s)
	}
	call(t, 0, "ack", f["id"].(string))
	if f := call(t, 0, "status")["findings"].([]any)[0].(map[string]any); f["acknowledged"] != true {
		t.Fatal(f)
	}
	call(t, 1, "ack", "nope")
	call(t, 0, "clear")
	call(t, 0, "scan", "--report") // cleared findings do not come back from lines already read
	if s := call(t, 0, "status"); len(s["findings"].([]any)) != 0 {
		t.Fatal(s)
	}
	if r := call(t, 0, "rules"); len(r["rules"].([]any)) < 100 {
		t.Fatal(r)
	}
	call(t, 1, "frobnicate")
	call(t, 1)
	call(t, 0, "remove")
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestNotifySocket(t *testing.T) {
	sandbox(t)
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan map[string]string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		m := map[string]string{}
		_ = json.NewDecoder(c).Decode(&m) // a failure leaves the map short, which the test sees
		got <- m
	}()
	if err := notify(`a "quoted" title`, "back\\slash", "alert"); err != nil {
		t.Fatal(err)
	}
	if m := <-got; m["title"] != `a "quoted" title` || m["message"] != "back\\slash" || m["priority"] != "alert" {
		t.Fatal(m)
	}
}
