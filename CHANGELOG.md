# Changelog

## 1.0.7 — 2026-12-18

### Change
- **`--report` (CLI) also saves the report in a folder of its own**, `/Library/Logs/Culprit/<app>_<date>_<time>/`, readable without sudo; not under Jamf, nor with `--report-file`.
- **`--pkg-draft` takes its file as an option**: without one, `pkg-draft.zsh` and the `.pkg` it builds go beside the report. `--ndjson --report` writes there too, not in `<log>.report.txt`.
- **`--pkg-draft`: the draft opens with what the pkg cannot carry**, one `⚠` line and its remedy each: a nested pkg, system extension, download, licence, preferences, privacy change or login item.
- **`--pkg-draft`: a nested pkg's own commands, file operations and files are left out**, counted on a `left out:` line: that pkg brings them itself.
- **`--pkg-draft`: a command that cannot run on a target is commented**, with the reason: its program was deleted during the install, or it would undo what the payload installed.
- **`--pkg-draft`: `su` and `sudo -u` as the capture's user run as the console user** at install time.
- **`--pkg-draft`: the review list at the end adds package receipts, system extensions** and preferences modified since the capture started.
- **The report's `⚠` summary opens with `Marked (X of N)`**: every command is listed under COMMANDS IN ORDER.
- **The comment above a command puts the risk first**: `# ⚠ destructive, via shove, cwd /Applications`. The `prefix with sudo` note is gone; `run from` is now `cwd`.
- **`⚠ destructive` is for what erases**: no longer `chown`, `chgrp` or signal 0, and a native move only when it replaces a file or goes to the Trash.
- **`⚠ persistence` also marks `chflags simmutable`** (`schg`, `schange`), as a command or a system call.
- **A relative operand is marked from the command's folder**, e.g. `launchctl load -w x.plist` run from `/Library/LaunchDaemons`; the line stays as run.
- **Owner and flag changes in a directory born during the capture fold like modes** (`Owners set`, `Flags set`); a chown to root or a flags clear keeps its line.
- **A system extension is one line**: its inner files and sysextd's own database are left out.
- **A `.pkg` script is labelled with its package id** (`com.vendor.app`), not `postinstall`, and a relative login-item path is shown inside its app.
- **More noise left out (`-v` shows it)**: listings by a shell glob, a tool's own walk, a framework or Apple's installer, `installd`'s unpacking, atomic saves.
- **Temp files created during the capture, then deleted, are left out**, and so is a folder listing inside a root already reported as written (`-v` shows them).

### Fix
- **A whole folder moved onto a persistence location is `⚠ persistence`** and listed in *What survives a reboot*: on a clean Mac an installer puts `/Library/LaunchDaemons` in place at once.
- **`chown` and `chgrp` keep the name they were run under**: they are one file, and the other name replays the other command.
- **A command run through `sudo -u`, `su -c` or a script's shebang prints once**, with the user switch.
- **A command with a relative operand absorbs its own file events**: `rm -f a.tgz` no longer prints a second `sudo rm -f` with the full path.
- **An archive's extraction folds whole**, small ones included: bsdtar gives folders back their old birth date.
- **A folder is listed once in Files written**, its labels joined (`app: A, B`).
- **`--destructive-only` keeps destructive and persistence acts only**: a native move, copy, link or owner change that is neither no longer shows.
- **A damaged accumulator moved aside no longer piles up**: only the latest `.unreadable` copy is kept, and the notice names it.

## 1.0.6 — 2026-12-03

### Change
- **`--pkg-draft <file>` (experimental, with `--report`) writes a script that builds a `.pkg`** from what an installer wrote: one `ditto` per root, owners and modes kept, its commands as postinstall.
- **`--writes` (off by default) lists the files the watched app wrote**, as information, never a command: one line per path, its own data and a new directory once each, temp and cache files left out.
- **`--writes`: a publisher's folder counts as the app's own data** (`Application Support/Acme Soft` for `com.acmesoft.*`), and a bundle rewritten in place is one line.
- **An installer's `chmod` per extracted file is one line per new directory**; a world-writable mode keeps a line of its own, a setuid mode shows in full.
- **Long lists are capped at 25 lines**: files moved aside to a temp folder (live, then one line; the report counts them per folder) and the report's `⚠` lists (then `… and N more, marked below`).

### Security
- **`--pkg-draft`: a destructive or network command is never active in the postinstall**, even when it also sets up persistence.
- **`--pkg-draft`: per-user files are copied as the user**, not as root; a source reached through a link is refused, a path with `..` left out.
- **`--pkg-draft`: the draft and its postinstall run zsh with `-f`**, so a root `.zshenv` is not read.
- **`--pkg-draft`: a captured command on a home path is commented** in the root postinstall (`/Users/<name>/…`, `~`, `$userDir`): a link the user planted made it a root write.
- **`--pkg-draft`: a command word built at run time stays commented** (`$a`, `$(…)`, `${IFS}`, `eval`), so do `sysadminctl -deleteUser`, `cp`, `ln` or `mv` on `/dev/…`, and `tee` without `-a`.
- **`--pkg-draft`: a relative command runs from its captured folder** (kept raw) when the pkg ships it; else, with no folder captured, or one any user can create, it is commented.
- **`--pkg-draft`: a home's data folder ships only the files the installer wrote**, not the user's earlier files in it.
- **`--pkg-draft`: the pkg no longer ships the capture Mac's download quarantine**: `ditto --noqtn` keeps it on a plain copy, so the draft strips it from the stage.
- **`--pkg-draft`: a command on a path any user can write is commented** in the root postinstall (`/tmp`, `/var/tmp`, `/var/folders`, `/Users/Shared`, any world-writable folder), even if shipped.
- **`--pkg-draft`: `/users/…`, `//Users/…` and `/System/Volumes/Data/Users/…` count as home paths**; `find -exec sh -c '$0'` and `xargs sh` count as built at run time.
- **The log file is created and rotated without following a link**; a `--log` folder reached through a link is refused.
- **python3 runs with `-S`**: a `.pth` file in a user-writable `site-packages` no longer runs as root.
- **The pidfile is claimed without following a link**: one planted to a FIFO, a device or a folder in `/tmp` or `/Users/Shared` no longer hangs the start or gets written as root.
- **In-place edits are no longer hidden as noise**: `sed -i.bak`, `-Ei`, `--in-place=`, `sort -o` and `uniq IN OUT` print; `sed -i` is marked destructive.

### Fix
- **`--help` no longer says `--destructive-only` covers any actor**: it filters the chosen target, or `--all`. The eslogger-missing message says macOS 13 or later.
- **`defaults write` on a `/Library` domain is marked `⚠ system scope`.**
- **No duplicate `chmod` after a `cp`**: the mode `cp` sets on its own copy is part of the copy; a setuid mode still shows.
- **A temp file from another folder moved onto a system file is shown** (`/tmp/x.tmp` → `/etc/hosts`); it was hidden as a save.
- **A permission change inside a temp folder is hidden** (`-v` shows it); a setuid, setgid or sticky mode still shows.
- **Events Culprit could not use are counted in a notice**: a cut JSON line, an exec without arguments, a parser error, a failed write of the report records.
- **"The capture stopped by itself" also goes to the log**, and names the parser when it is the one that died.
- **Stopping**: Ctrl+C while the output is stalled (a paused pager, a full pipe) ends the run instead of hanging; a stop mid-flush keeps the deletions; an early signal removes the temp folder.
- **Report recovery**: a stop during it, or a reader that leaves, keeps the records (an empty report was printed), and a malformed record loses only itself.
- **Two captures started together on one log: one runs, the other is refused as already writing**; both could go live, or one fail on the log.
- **A relative path in a file event is left out and counted in a notice**; under `--writes` it hung the run.
- **No false `run from` note on `dscl .` or a launchctl domain** (`gui/501`): they are not relative paths.
- **The "listed individually" note counts only the lines printed one by one for that folder**, says `1 syscall deletion` in the singular, and is left out when there is none.
- **A wipe stays one line when an unrelated process starts mid-run** (mdworker, xpcproxy): only a printed command or 1 s idle ends a run of deletions.
- **File events the system dropped are reported**: a gap in eslogger's `seq_num` prints `⚠ eslogger dropped N … events` once, after the deletions before it; the report footer gives totals per type.
- **A wipe of more than 20,000 files folds again** into one `rm -rf dir/*`: a folder still holding files stays pending, up to 60,000 paths, so memory stays bounded.
- **A damaged time in an interrupted report (`inf`) no longer kills every later `--report`**; such a time is dropped, an unreadable file moved aside with a notice.
- **Every destructive command in COMMANDS IN ORDER carries its `⚠ destructive` line**, also those listed in the header summary.
- **The header reads `review, keep only what to replay, never run it whole`**: pasted without `interactivecomments`, its `;` ran `never`.
- **A line that fails to print while deletions are flushed no longer blocks every later event** and the final report.
- **Faster, bounded**: printing a line no longer starts a process; a burst of commands runs up to 4 times faster, a long `--report` 1.6; deletions are flushed from 20,000 pending.

## 1.0.5 — 2026-11-18

### Change
- **The report's command list is for review, not for pasting whole**: header `COMMANDS IN ORDER: review, keep only what to replay; never run it whole`, footer `end of commands`.
- **No built-in app labels**: `[app]` takes a bundle path or ID, an app in `/Applications` or a CLI tool, else `nothing matches "<name>"`. `--apps` takes several, comma-separated.
- **Renames that matter are shown**: a same-folder rename is hidden as a save, except onto a file the user cannot write or between two real names (`x` → `x.locked`).
- **Saves through a temp name (Firefox, Cocoa) stay hidden.**
- **`--destructive-only` keeps persistence acts and login items.**
- **Newly marked ⚠**: `: > f`, `perl`/`python` removals, `osascript` running an rm, `rsync --delete`, `LoginHook`, `crontab`, `tee` into a launch item, shell startup files, `/opt/homebrew/bin`.
- **Exit codes**: 2 when the capture stops by itself (eslogger killed or refused), 141 when stdout's reader leaves (`| head`).

### Fix
- **Ctrl-C no longer cuts a big `--report`**: the stop waits for the last report line (up to 120 s; a second Ctrl-C cuts it and keeps what was recorded).
- **`chown` with an unchanged uid or gid replays right**: `chgrp 80`, not `chown 4294967295:80`.
- **Deletions in a folder that is not emptied** print as one narrower glob (`rm -f <dir>/[0-9]*`) when it spares every file left, else as the exact list.
- **Replay fidelity**: a lone deleted file is `rm -f`, not `rm -rf`; `argv[0]` no longer hides the executable; repeats keep their order (`rm x`, `touch x`, `rm x`).
- **The `run from` note also covers a bare relative name** (`rm foo`).
- **Attribution**: a printed `rm` hides only its own deletions; an `sh -c` script with loops, `shift`, functions or zsh `$argv` prints the commands that really ran.
- **`--mdm` rewrites only the console user's `/var/folders`**; root's or another user's stays literal.
- **Stopping**: no orphan eslogger after `| head`; Ctrl-C during `--detach`'s start stops the child; a second signal keeps the exit code; a stuck eslogger is killed.
- **`--detach` and the pidfile**: inherited descriptors are closed, a reused pid counts as stale, and of two captures started together on one log only one runs.
- **Scale**: a 100k-file wipe folds in about 2 s (it was quadratic); huge argvs no longer grow the parser to gigabytes; a report line over 32 KiB is a `# NOTE`, and the report stops at 128 MiB.

### Security
- **Bidi and zero-width characters are escaped** (`\xHH`): a name holding U+202E no longer displays as another one.
- **The log is opened once without following a link**; the report's working file and `--report-file` are refused through a link or in a folder others can write (unless sticky).

## 1.0.4 — 2026-11-14

### Security
- **A shell payload prints bare only when it is plain words**, else quoted whole (`sh -c '…'`, or `$'…'` if it holds a quote): pasted, it cannot spill into the next line.
- **The report keeps an app's literal `$loggedInUser` or `~/` inert**; only what `--mdm` wrote expands. `rm -rf '/x/$loggedInUser'` no longer replays as `rm -rf /x/`.
- **No note trails a command, in any mode**: marks sit on their own `#` line above it. `--mdm` quotes `!`; its header and the TCC lines (`→`, not `->`) are inert prose.

### Fix
- A pipeline printed whole no longer carries a false "reads a pipe — will not replay" note: the pipe is in the line.
- **A copied LaunchDaemons tree is not persistence**: only `/Library/…`, `~/Library/…` and root's `Library` count. A package that `pkgutil` expanded under `/var/folders` was reported as persistence.

## 1.0.3 — 2026-11-13

### Compatibility
- **Supported: macOS 15 and later**, the last three releases. On macOS 13 or 14 Culprit starts with a warning and carries on: untested, a capture may be incomplete.
- Privacy (TCC) changes are reported from macOS 15.4, the release that introduced the event, not only from 26.

### Security
- **Python runs isolated (`-I`)**: a `json.py` or user site-packages near the caller no longer runs as root. Culprit starts as `zsh -f` and works from `/`.
- **Nothing pasted from a `#` line can run**, even in an interactive zsh: app, helper and path names in prose are neutralised; the script starts with `setopt interactivecomments`.
- The Team ID comes from one exact `TeamIdentifier=` line of 10 characters. Invalid bytes and invisible characters are escaped on the terminal and in NDJSON.

### Fix
- Under a UTF-8 locale (sudo, Jamf), a non-UTF-8 byte in an event no longer stops the parser.
- **A reused pid is no longer charged to the watched app**: a pid leaves the table when its process exits, and a full table drops its oldest entries instead of all of them.
- **Closing a terminal tab no longer prints `chown 0:0`/`chmod 0666` on `/dev/ttysNNN` as `⚠ destructive`**: login's pseudo-terminal reset is noise now (`-v` shows it).
- **bash's here-document temp file (`sh-thd-…`) is no longer reported as `⚠ destructive` `rm -rf`**: the shell deletes it itself (`-v` shows it).

### Output
- **`--help` is a reference now**: one or two lines per option, 67 lines instead of 174.

## 1.0.2 — 2026-11-12

First public release, after private development since version 0.1.0 (2026-07-25).

### What it does
- Attributes each command a third-party app runs — directly, through its privileged helper or a script interpreter — to that app, as a command line you can replay.
- Rebuilds file operations made through system calls as the command that reproduces them: deletions, moves, copies (APFS clones), links, permission changes, `xattr -d`.
- Marks what matters: `⚠ destructive`, `⚠ network`, `⚠ persistence`, `⚠ secret`, `⚠ system scope`.
- Reports privacy (TCC) grants and revokes (macOS 26+) and login items added or removed, as information.
- `--report`: a structured report on stop — marks, what survives a reboot, TCC changes, then the reproducible script in order. Reboot-safe.
- `--ndjson`: one JSON object per line for a SIEM or inventory, with `pid`/`pidver` to join network flows.
- `--mdm` writes fleet-portable paths; `--stable` sorts the report so two captures compare with `diff`.
- Jamf Pro: detected automatically, parameters `$4`–`$11`; `--detach` and `--duration` for unattended runs.

### Security
- Observation only: nothing is run, blocked or modified. Log and pidfile are 0600, written only in trusted directories, with no temp-dir fallback.
- The report quotes arguments as the live line did, so a replayed glob cannot match files planted since.
- Each release ships `culprit-vX.Y.Z.sh.sha256`; `SECURITY.md` says how to report a flaw.
