# Culprit

Attributes what third-party software on macOS **runs, deletes, copies and reads**, and prints each
act as a command line you can replay. A privileged helper's `rm -rf` is still charged to its app,
and a Homebrew script to `brew`, not to the `bash` that runs it. Built on `eslogger`.

Use cases: vetting an installer before fleet deployment, turning what a maintenance tool
does into a script for the fleet, establishing what an app removed, documenting third-party
behaviour for an audit. Output is replayable evidence, not a verdict: no detection, baseline or
alerting.

It observes only: it never runs, blocks or modifies what it watches. It writes its own log and
report, plus a copy of every emitted line to the unified log ([Security](#security)).

**Requires** root, macOS 15+, `python3`, and Full Disk Access for the terminal (or `jamf`).

## Install

Verify the release asset against its `.sha256`:

```bash
shasum -a 256 -c culprit-vX.Y.Z.sh.sha256
```

## Quick start

```bash
sudo ./culprit.sh                                   # every third-party app and tool (default)
sudo ./culprit.sh /Applications/X.app --report      # one app, one structured report on stop
sudo ./culprit.sh com.vendor.app --mdm --detach     # bundle ID, fleet-portable paths, background
sudo ./culprit.sh brew                              # a CLI tool by name
sudo ./culprit.sh --destructive-only                # destructive and persistence acts, every third-party app and tool
```

`[app]`: bundle path, bundle ID, app name (resolved in `/Applications`), or CLI tool name or path.
Without it: `--all`, every third-party actor, Apple binaries excluded.

## What the output looks like

A real `--report --writes` run on the FortiClient VPN installer (`.mpkg`, macOS 27, user renamed
`alice`, lists cut at `…`):

```text
# ===== Culprit report — 136 distinct commands =====
# Marked (80 of 136):
# ⚠ destructive (52):
#   …
#   /bin/launchctl bootout system/com.fortinet.fortitray
#   …
#   rm -rf /Applications/FortiClient.app
#   …
# ⚠ persistence (28):
#   …
#   launchctl load -w com.fortinet.forticlient.vpn.plist
#   …
#   chflags simmutable /Applications/FortiClient.app
#   …
#   /bin/launchctl load /Library/LaunchDaemons//
#   …
# What survives a reboot (18):
#   …
#   system extension: /Library/SystemExtensions/2AB3D9AA-F576-4F2E-A1C2-B18890A3B86A/com.fortinet.forticlient.macos.vpn.nwextension.systemextension — via sysextd
#   …
#   Login item (daemon): /Library/LaunchDaemons/com.fortinet.forticlient.vpn.plist — via smd
#   …
# Files written (9):
#   …
#   new directory /Applications/FortiClient.app/ — 437 files — app: com.fortinet.forticlient
#   …
#   new directory /Library/Application Support/Fortinet/ — 14 files — app: Fortinet
#   …
# Owners set (2):
#   /Applications/FortiClient.app/… — 737 owner changes (501:20) — app: com.fortinet.forticlient
#   …

# ===== COMMANDS IN ORDER: review, keep only what to replay, never run it whole =====
…
/bin/sh /tmp/PKInstallSandbox.tVB2N8/Scripts/com.fortinet.forticlient.postinstall.zumBwB/postinstall /Volumes/FortiClient/Install.mpkg '/Library/Application Support/Fortinet/FortiClient/conf' / /
…
# ⚠ destructive, cwd /Applications
rm -Rf FortiClient.app
# argv[0] tar, executable /usr/bin/bsdtar
/usr/bin/bsdtar zxf FortiClient.tgz
…
# cwd /Library/LaunchDaemons
chown root:wheel com.fortinet.forticlient.vpn.plist
# ⚠ destructive
launchctl unload -w com.fortinet.forticlient.vpn.plist
launchctl load -w com.fortinet.forticlient.vpn.plist
…
chflags simmutable /Applications/FortiClient.app
…
/bin/launchctl load /Library/LaunchDaemons//
/bin/launchctl start ''
…
# ===== end of commands =====
```

Lines are printed exactly as run: `launchctl load /Library/LaunchDaemons//` and `launchctl start ''`
are the installer's own calls, empty names included. `cwd` names the folder a relative path
resolves against; `# via` names the process that did the work.
Missing: the `.pkg` payload itself, placed by Apple's installer ([Blind spots](#blind-spots)).

## Options

Main options; `--help` lists all.

| Option | Does |
|---|---|
| `--apps <list>` | comma-separated targets, `[app]` syntax |
| `--exclude <list>` | actors to drop under `--all` (name substring or Team ID) |
| `--writes` | also list files written, as information, not as commands |
| `--report` | capture silently, one structured report on stop, also saved in `/Library/Logs/Culprit/<app>_<date>_<time>/` (CLI only); reboot-safe |
| `--stable` | sorted, de-duplicated report, to `diff` two captures |
| `--mdm` | rewrite host paths into fleet-portable form (`/Users/$loggedInUser/…`) |
| `--ndjson` | NDJSON live stream (CLI only) |
| `--destructive-only` | destructive and persistence acts only |
| `--marks-only` | `⚠`-marked lines only |
| `--pkg-draft [file]` | experimental: script that builds a `.pkg` from what an installer wrote; needs `--report` (CLI only) |
| `--detach` | run in the background, detached from the terminal |
| `--duration <secs>` | stop after `<secs>` and render the report; required unattended |
| `-l`, `--log <path>` | log file (default `/var/log/culprit-v<version>.log`), one capture per file |
| `-v`, `--verbose` | timestamped, noise filter off, not paste-ready (CLI only) |
| `--debug` | raw JSON of the first event of each type, and what the noise filter drops (CLI only) |

**Jamf Pro**: detected automatically; parameters `$4`–`$11` are in the script header. *CLI only*
options have no Jamf parameter.

## Scope

Shell-outs (`exec`, always) plus native-syscall file operations (deletions, moves, copies (APFS
clones), links, permission changes and extended-attribute removals), each printed as the command
that reproduces it. Privacy (TCC) grants/revokes (macOS 15.4+), login-item adds/removes
(Background Task Management) and, with `--writes`, files written are reported as information,
since no command can replay them.
`--pkg-draft` (experimental): the generated script runs on the capture Mac.
Marks: `⚠ destructive`, `⚠ network`, `⚠ persistence`, `⚠ secret`, `⚠ system scope`.

## Blind spots

- **In-process work**: `URLSession`, `CFPreferences`/`NSUserDefaults` writes (as opposed to
  `defaults write`), edits to an already-open file.
- **File writes**: listed only with `--writes`, never as a command (the content is not in the
  event); without it, a plain `cp` or `rsync` shows only as the command that ran it.
- **An Apple binary acting for the user**: attribution needs a third-party actor, except for a
  file landing in a persistence location.
- **Extended attributes written** (removals are seen), **shell builtins**, and what the **noise
  filter** hides (`-v` shows it).
- **`--pkg-draft`**: the pkg lacks what the capture misses (API preferences, a nested `.pkg`'s
  payload), what is not a file (TCC, keychain, system extension approval) and first-launch work.

## Security

- **Command lines may hold user data**, tokens included.
- **Pasting is contained**: every word from the app is quoted, notes sit on their own `#` line, and
  a shell payload that is not plain words prints as the whole quoted call (`sh -c '…'`, or `$'…'`
  when it holds a quote), so nothing breaks out of its line. It still replays what the app did.
- **Every line also goes to the unified log** (`logger -t culprit`), system-wide and swept up by
  `sysdiagnose`. `--log` does not move that copy, and there is no flag to suppress it.
- **Commands typed in a third-party terminal** (iTerm2, Warp, VS Code) are captured, tokens and
  passwords included, under `--all`.
- **Put the log where the target does not sweep**: a cleaner app will delete it mid-run.

Report a vulnerability: [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. Pull requests are applied to the development tree and ship in
the next release, credited to their author.

## License

MIT, see [LICENSE](LICENSE). Release notes: [CHANGELOG](CHANGELOG.md).
