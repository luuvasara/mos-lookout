<img src="images/lookout.png" alt="Lookout icon" width="96" align="right">

# mos-lookout

A plugin for [MOS](https://docs.mos-official.net/), the Modular Operating System for NAS (network-attached storage) and homelab servers. It is a log checker: it reads the server's logs (syslog, Docker, libvirt, the MOS API, SnapRAID, Samba, nginx), finds lines that are known errors, and says for each what it means, what to check, how sure that is and whether it is harmless. It is made for troubleshooting disks, btrfs, ZFS, XFS, SMB shares, NVMe drives, containers and virtual machines without searching the web for every line.

## Why this plugin

The logs of a server are full of lines that look alarming, and many of them mean nothing. A few announce a failing disk or a damaged file system. MOS 0.6.4 shows the log; which line is which you find out by searching the web, one line at a time. This plugin was made to do that sorting, and to say how sure it is.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screenshot-1-dark.png">
  <img src="images/screenshot-1.png" alt="Lookout findings: known errors found in the logs with severity, count and time, one opened to show what it means, what to check and the log line">
</picture>

*Each finding says in plain words what the log line means and what to check.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screenshot-2-dark.png">
  <img src="images/screenshot-2.png" alt="Searchable list of the known errors Lookout looks for, each with its severity">
</picture>

*The whole list of known errors can be searched.*

## Install

Open Settings, System Configuration, MOS Hub Settings and add [mos-templates](https://github.com/luuvasara/mos-templates), the list of our plugins and app templates: `https://github.com/luuvasara/mos-templates`. Then install "Lookout" from the hub.

To build the package yourself: `./build.sh` (needs git and Docker) writes `dist/lookout-*.deb`. `./test.sh` runs the tests.

## Use

The plugin checks the logs once a minute and reads only new lines. The page has three tabs:

- **Findings**: what turned up, heaviest first, with how often and from when to when. Open a row for the meaning, what to check and the latest line.
- **Known errors**: every entry, with search.
- **Settings**: notifications (default off), containers whose output is checked too (default none), muted entries, watching on or off.

Lines that the logs already held at the first check after a restart are listed and not notified. The same goes for what a container had printed before you chose it. A notification that MOS does not take is tried again at the next check. If the settings file is damaged, the logs are checked with the defaults, notifications off, and the page says so.

From a terminal: `mos-lookout scan`, `status`, `rules`, `check-rules`, `clear`.

How sure an entry is: "certain" was checked against the source of the program or script that writes the line. Entries taken over from the Unraid plugin were not, and say so under "From"; none of them is marked certain.

## Your own entries

`/boot/optional/plugins/lookout/custom-rules.json`, at most 1 MiB and 200 entries:

```json
{"rules": [{
  "id": "my-ups-lost",
  "category": "power",
  "name": "UPS not reachable",
  "pattern": "Communications with UPS .* lost",
  "log_sources": ["syslog"],
  "severity": "warning",
  "description": "The server cannot ask the UPS for its state.",
  "recommendation": "Check the USB cable."
}]}
```

`pattern` is a [Go regular expression](https://pkg.go.dev/regexp/syntax), at most 1000 characters, matched without regard to case. It has no look-ahead. `exclude_pattern`, `exclude_previous` (skip when one of the five lines before matches), `rate` (`{"count":10,"seconds":300}`) and `containers` (the entry reads container output only) work as in the shipped list, `kb/rules.json`. `log_sources`: syslog, docker, libvirt, api, mergerfs, snapraid; left out, the entry reads all. A shipped entry cannot be replaced; mute it instead. `mos-lookout check-rules` says which entries are refused and why.

The form is that of [Lookout for Unraid](https://github.com/luuvasara/unraid-lookout), so entries can be moved between the two. That one ignores the extra fields, and does not read the classes api, mergerfs and snapraid.

## Privacy and wear

Nothing is sent off the server. Findings and reading positions are kept in memory, in `/var/lib/mos-lookout`, like MOS's logs: they start anew after a restart. The flash drive is written only when you save settings. Notifications hold the entry's text and the name of the log, never the log line.

## Limits

- Only known lines are found. An empty list does not mean that all is well.
- Times come from the log line; a line without one gets the time it was read.
- A log that is replaced twice between two checks loses the older part. Of a log seen for the first time, the last 16 MiB are read.
- A container can print any line, so only the entries about containers are applied to container output.
- Disks are named as the log names them; there is no table from a name to a drive.
- MOS's own log page is unchanged.

## Uninstall

Removing the plugin in MOS removes its cron job, its findings and its settings. No log is changed.

GPL-2.0, see `LICENSE`.
