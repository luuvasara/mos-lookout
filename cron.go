package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const jobID = "mos-lookout"

// writeCron puts the plugin's own entry into MOS's cron list, or removes it.
// Other entries are kept as they are. The list is on the flash drive, so it is
// written only when the entry changes.
func writeCron(on bool) error {
	if err := os.MkdirAll(filepath.Dir(cronFile), 0o755); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(cronFile))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	var list []map[string]any
	b, err := os.ReadFile(cronFile)
	if err == nil && len(strings.TrimSpace(string(b))) > 0 {
		err = json.Unmarshal(b, &list)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the schedule was not changed, as MOS's cron list %s cannot be read: %w. Repair that file, then save again", cronFile, err)
	}
	entry := map[string]any{"id": jobID, "name": "Lookout", "schedule": "* * * * *", "enabled": true, "scriptPath": nil,
		"command": "/usr/bin/plugins/mos-lookout scan >> " + ownLog + " 2>&1"}
	i := slices.IndexFunc(list, func(e map[string]any) bool { return e["id"] == jobID })
	pending := filepath.Join(runDir, "cron-pending")
	switch {
	case on && i >= 0 && list[i]["command"] == entry["command"] && list[i]["schedule"] == entry["schedule"] && list[i]["enabled"] == true:
		if _, err := os.Stat(pending); err != nil {
			return apply(pending, false)
		}
	case !on && i < 0:
		if _, err := os.Stat(pending); err != nil {
			return nil
		}
	default:
		list = slices.DeleteFunc(list, func(e map[string]any) bool { return e["id"] == jobID })
		if on {
			list = append(list, entry)
		}
		if list == nil {
			list = []map[string]any{}
		}
		// Noted first: a stop between the two leaves a note, not a change nobody applies.
		if err := note(pending); err != nil {
			return err
		}
		if err := replace(cronFile, list); err != nil {
			return err
		}
	}
	return apply(pending, true)
}

// apply tells MOS to take up the list. After a restart the crontab is new and
// empty, so MOS is told once per boot even when the list is unchanged.
func apply(pending string, always bool) error {
	applied := filepath.Join(runDir, "cron-applied")
	if _, err := os.Stat(applied); err == nil && !always {
		return nil
	}
	if err := note(pending); err != nil {
		return err
	}
	if out, err := exec.Command(cronUpdate).CombinedOutput(); err != nil {
		return fmt.Errorf("%s failed, so the schedule may not be active: %w %s", cronUpdate, err, out)
	}
	return errors.Join(os.Remove(pending), os.WriteFile(applied, nil, 0o600))
}

// note records that MOS has to be told of the list.
func note(pending string) error {
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(pending, nil, 0o600)
}

func replace(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "cron-*.mos-lookout")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(append(b, '\n'))
	err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}
