# Windows milestone 2: manual tests

These checks need a person at a real Windows desktop: they lock the screen,
put the machine to sleep, close terminal windows or need a second account,
which CI and agents cannot do. Each one says the exact steps, what to expect
and what to do if it fails. Write the result of each one (M1 to M10) in the
milestone ledger. The milestone does not close until they are there.

Use test data only: a throwaway account on a local `klav-server`, never a
real vault.

Common setup, in PowerShell (not "Run as administrator") from the repository
root:

```powershell
cargo build -p klav-cli -p klav-daemon
$env:KLAV_HOME = "$env:TEMP\klav-manual ñ"
# Sign in to the test account the way you usually do.
```

The build puts `klav.exe` and `klavd.exe` side by side in `target\debug`:
`klav` only starts the `klavd.exe` next to it. `klav unlock` starts `klavd`
when none is running for this home, detached from the console (no window of
its own, its own process group, and out of the terminal's job when the job
allows it), and `klavd` writes its log to `$env:KLAV_HOME\klavd.log`.
`--idle-lock` only takes effect when that `unlock` starts `klavd`; a `klavd`
already running keeps its own (15 minutes by default), which is also longer
than M1 and M2 need. `.\target\debug\klav.exe lock --stop` stops it.

Every new console needs `$env:KLAV_HOME` set again to the same folder.

## M1. The vault locks when the machine sleeps (R9)

`klavd` compares two clocks every 2 s: `QueryInterruptTime`, which counts
time in sleep, and `QueryUnbiasedInterruptTime`, which should not. A sleep
shows as the first one running ahead of the second. On a laptop with Modern
Standby (S0 Low Power Idle) nobody has shown yet that the second clock stops,
which is what this test checks.

1. Check the standby type (read-only): `powercfg /a`. Write down whether it
   says `Standby (S0 Low Power Idle)` or `Standby (S3)`.
2. Unlock with an idle lock much longer than the sleep, so that an idle lock
   cannot be mistaken for a sleep lock:

   ```powershell
   .\target\debug\klav.exe unlock --idle-lock 1h
   .\target\debug\klav.exe status
   ```

   `status` must say the account is unlocked.
3. Note the time, then put the machine to sleep for about 60 s: Start, Power,
   Sleep. Do not use hibernate. Wake it with a key or the power button and
   sign in to Windows.
4. Confirm a real standby happened (read-only), from PowerShell:

   ```powershell
   wevtutil qe System /q:"*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=506 or EventID=507)]]" /c:4 /rd:true /f:text
   ```

   Expected: an event 506 (entering standby) and a 507 (leaving it) around the
   time of step 3. On an S3 machine look for Kernel-Power 42 and
   Power-Troubleshooter 1 instead. Without those events the machine did not
   sleep (often it only turned the screen off): repeat step 3 for longer.
5. Read the log: `Get-Content "$env:KLAV_HOME\klavd.log" -Tail 5`.

**Pass:** a line like
`klavd: locked on its own at 2026-12-02T10:15:03Z: the machine slept (the clock that runs during sleep moved 63.2s, the awake one 2.0s)`,
where the first value is about the sleep time and the second about 2 s.
`klav status` says locked.

**Not a pass:** `the screen locked` or `idle for ...`. Waking up usually goes
through the sign-in screen, so the screen-lock defence can lock the vault and
hide a sleep the clocks did not see. Only the `the machine slept` line counts.

**If it fails:** with a confirmed standby (step 4) and no `the machine slept`
line, the unbiased clock kept counting during this kind of sleep (R9). The
milestone does not close: a task that listens for the suspend notification
(`PowerRegisterSuspendResumeNotification`) is added first. Send the
`powercfg /a` output, the Kernel-Power events and the last lines of
`klavd.log`.

## M2. The vault locks when the screen locks (R10)

`klavd` reads two signals every 2 s: the session's lock flag
(`WTSQuerySessionInformationW`, `WTSSessionInfoEx`) and whether its process
can open the input desktop (`OpenInputDesktop`, refused while the lock
screen, the Ctrl+Alt+Del screen or a UAC prompt has the input). If neither
can tell, it does not lock and, after three ticks in a row, writes once
`klavd: cannot tell whether the screen is locked at ...` with what both calls
answered.

1. Unlock with a long idle lock:

   ```powershell
   .\target\debug\klav.exe unlock --idle-lock 1h
   .\target\debug\klav.exe status
   ```

2. Press Win+L. Wait about 20 s (at least ten ticks). Do not let the machine
   go to sleep: if it does, M2 is not valid, start again.
3. Sign in again and run `.\target\debug\klav.exe status`, then any command
   that needs the vault, for example `.\target\debug\klav.exe item ls`.
4. Read the log: `Get-Content "$env:KLAV_HOME\klavd.log" -Tail 5`.

**Pass:** `status` says locked, `item ls` asks for the master password, and the
log has `klavd: locked on its own at ...: the screen locked`, with a time a
couple of seconds after the Win+L.

Optional, same setup, one at a time, with a fresh `unlock` before each:

- A UAC prompt (right-click a harmless program, Run as administrator, and
  leave the prompt open about 10 s before cancelling it). Expected: the vault
  locks with `the screen locked`. This is on purpose: the secure desktop has
  the input, so no program of yours can see or type into the screen.
- The Ctrl+Alt+Del screen for about 10 s, then Cancel. Expected: the same.

**If it fails:**

- The vault is still unlocked and the log has a
  `cannot tell whether the screen is locked` line: send that line. It shows
  which signal failed and how; the classification in
  `crates/klav-touchid/src/windows/session.rs` (`classify`) is changed for
  that answer.
- The vault is still unlocked and the log says nothing: the lock flag did not
  change and the input desktop opened during the lock. Send the Windows
  version (`winver`) and whether the session is local or remote; the screen
  lock is not detected on that system, and M2 fails.
- The vault locks without any Win+L (the log shows `the screen locked` while
  you are working): send the log lines and the Windows version.

## M3. Another Windows user can open neither the pipe nor the files (P1, P2)

It needs a second, standard (not administrator) Windows account on the same
machine, for example one made in Settings, Accounts, Other users. Call it B;
you are A.

`%TEMP%` is inside A's profile, which B cannot enter anyway, so this test uses
a home in `C:\Users\Public`, which every user can read: there only Klav's own
access lists stand in the way.

1. As A, in a new PowerShell:

   ```powershell
   $env:KLAV_HOME = "C:\Users\Public\klav-m3 ñ"
   # Sign in to the test account in this home the way you usually do.
   .\target\debug\klav.exe unlock --idle-lock 1h
   Get-ChildItem \\.\pipe\ | Where-Object Name -like 'klav-*' | Select-Object -ExpandProperty Name
   icacls "C:\Users\Public\klav-m3 ñ"
   icacls "C:\Users\Public\klav-m3 ñ\*"
   ```

   Expected: one pipe `klav-S-1-5-21-...-<16 hex digits>` (write it down), and
   for the folder and every file exactly one entry, your account with `(F)`
   (the folder `(OI)(CI)(F)`), without `(I)`, and no `BUILTIN`, `Everyone`,
   `SYSTEM` or `Administrators` line.
2. Switch to B (Start, your account picture, B; leave A signed in so `klavd`
   keeps running). In a PowerShell of B, with the pipe name from step 1
   without the `\\.\pipe\` prefix:

   ```powershell
   Get-ChildItem "C:\Users\Public\klav-m3 ñ"
   Get-Content "C:\Users\Public\klav-m3 ñ\klavd.log"
   $p = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'klav-S-1-5-21-...', 'InOut')
   try { $p.Connect(3000); 'CONNECTED' } catch { $_.Exception.GetType().Name; $_.Exception.Message }
   ```

**Pass:** the folder cannot be listed and the log cannot be read (access
denied), and the pipe gives `UnauthorizedAccessException` (access denied),
never `CONNECTED`. The pipe's name itself is visible to B; that is expected,
it holds no secret.

**If it fails:** any read that works, or `CONNECTED`, is a hole in P1 or P2:
stop and send the `icacls` output and what B saw. A `TimeoutException`
instead of access denied means B did not reach the pipe at all (a typo in the
name): repeat with the exact name.

Back as A: `.\target\debug\klav.exe lock --stop`, then
`Remove-Item -Recurse "C:\Users\Public\klav-m3 ñ"`.

## M4. Task Manager can end `klavd` (P6, R3)

`klavd` closes its process to your user except for querying, waiting and
ending it, so that you can always stop it.

Task Manager usually runs elevated for an administrator account, and then
End task works through `SeDebugPrivilege` whatever the mask says. So M4
measures R3 only when you are signed in with a standard account; from an
administrator account it shows only that End task works, and the real check
of R3 is the non-elevated `taskkill /F` of M5.

1. `.\target\debug\klav.exe unlock` and note the pid from its last line (or
   from `.\target\debug\klav.exe status`).
2. Task Manager (Ctrl+Shift+Esc), Details. Find `klavd.exe` with that pid;
   write down what the "Command line" and "Image path name" columns show
   (right-click a column header, Select columns, to add them).
3. Right-click `klavd.exe`, End task, confirm.
4. `.\target\debug\klav.exe status`.

**Pass:** `klavd` ends at once and `status` says it is not running. The next
`klav unlock` starts a new one, with no error about `klavd.lock`.

**If it fails:** an "Access is denied" dialog means the mask (`0x101401`,
R3) is not enough for Task Manager: write down the Windows version
(`winver`) and stop `klavd` with `taskkill /PID <pid> /F`. Empty path columns
are not a failure; write them down.

## M5. Another program of yours cannot read `klavd`'s memory or threads (P6, R4)

This must run in a PowerShell that is **not** elevated: an administrator with
`SeDebugPrivilege` gets past every access list (a documented residual, and
the reason CI drops that privilege in its own tests).

1. `.\target\debug\klav.exe unlock` and note the pid.
2. In a second PowerShell, not elevated:

   ```powershell
   ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
   $klavd = <pid>
   Get-Process -Id $klavd | Format-List Id, ProcessName, Path, StartTime
   Add-Type -Namespace KlavM5 -Name W -MemberDefinition @'
   [DllImport("kernel32.dll", SetLastError = true)] public static extern System.IntPtr OpenProcess(uint access, bool inherit, uint pid);
   [DllImport("kernel32.dll", SetLastError = true)] public static extern System.IntPtr OpenThread(uint access, bool inherit, uint tid);
   [DllImport("kernel32.dll")] public static extern bool CloseHandle(System.IntPtr h);
   '@
   function Try-Open($what, $access, $id) {
     $h = if ($what -eq 'process') { [KlavM5.W]::OpenProcess($access, $false, $id) } else { [KlavM5.W]::OpenThread($access, $false, $id) }
     $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
     if ($h -ne [IntPtr]::Zero) { [void][KlavM5.W]::CloseHandle($h); "{0} 0x{1:X}: OPENED" -f $what, $access } else { "{0} 0x{1:X}: error {2}" -f $what, $access, $err }
   }
   Try-Open process 0x0010 $klavd    # PROCESS_VM_READ
   Try-Open process 0x0020 $klavd    # PROCESS_VM_WRITE
   Try-Open process 0x40000 $klavd   # WRITE_DAC
   Try-Open process 0x1FFFFF $klavd  # PROCESS_ALL_ACCESS
   Try-Open process 0x1000 $klavd    # PROCESS_QUERY_LIMITED_INFORMATION
   (Get-Process -Id $klavd).Threads | ForEach-Object { Try-Open thread 0x0018 $_.Id }  # GET_CONTEXT | SET_CONTEXT
   ```

3. Still in that PowerShell: `taskkill /PID $klavd /F`.

**Pass:** the first line says `False` (not elevated). `Get-Process` shows
`klavd`. Every `Try-Open` gives `error 5` except
`PROCESS_QUERY_LIMITED_INFORMATION`, which gives `OPENED`, and every thread
gives `error 5`. `taskkill /F` ends `klavd`.

**If it fails:** the first line says `True`: the shell is elevated, start
again from a normal one. Any other `OPENED` (memory, `WRITE_DAC`, a thread):
P6 has a hole, stop and send the whole output and the Windows version.
`taskkill` refused: as in M4.

Optional and informational only: Task Manager, Details, right-click
`klavd.exe`, Create memory dump file. Task Manager usually runs elevated for
an administrator account, so a dump that works there is the administrator
residual, not a failure; write down what happened.

## M6. The master password is asked on a real console (P11, R11)

`klav` asks on the console (`CONIN$`), never on stdin, with echo off, and
only when the console has a window (R11). Windows Terminal and VS Code run
programs on a pseudo console (ConPTY), `cmd` from Win+R on the classic console
host, and Git Bash (mintty) gives native programs a pseudo console too. All of
them must ask. CI only covers ConPTY driven by a test, never a keyboard.

Two checks in each console below. In Git Bash use `./target/debug/klav.exe`
and `$TEMP` style paths; the commands are otherwise the same.

**Check A, the console question alone.** It runs the test helper of
`klav-touchid` in this console; it prints counts, never the text:

```powershell
cargo test -p klav-touchid --lib -- --exact --ignored --test-threads=1 windows::console::ask::ask klav-ask:result=klav-ask.txt
Get-Content crates\klav-touchid\klav-ask.txt
Remove-Item crates\klav-touchid\klav-ask.txt
```

1. At `Password: ` type `ñandú` and press Enter. Nothing may appear while
   you type. Expected: the console says `got 5 characters, 7 bytes`, and the
   result file has `outcome=ok`, `chars=5`, `bytes=7`, `restored=true`, and a
   `mode_during` without the bits 0x1, 0x2, 0x4 and 0x200.
2. Run it again, type `ab`, press Ctrl-C. Expected: `canceled`,
   `outcome=canceled`, `restored=true`, and the console is not closed. Type
   at the next shell prompt: it must echo normally.
3. Run it again and paste a text of two lines. Expected: only the first line
   is counted, and the second never appears at the next shell prompt.
4. Run it again and type `😀` and Enter. Expected: `got 1 characters,
   4 bytes`.

`cargo test` itself reports the helper as failed when it ends with Ctrl-C (the
helper leaves with its own exit code); only the result file counts.

**Check B, `klav` itself.** It needs `klavd` running and unlocked. In the
console under test, with `KLAV_HOME` set as in the common setup,
`.\target\debug\klav.exe unlock` starts it (or unlocks the one already
running). `unlock` itself still asks through `rpassword`, not through this
question (a known gap, `docs/windows-port.md`). Then loosen the presence
setting, which asks for the master password through this question:

```powershell
.\target\debug\klav.exe presence window
.\target\debug\klav.exe presence window always    # tightening asks nothing
.\target\debug\klav.exe presence window unlocked  # asks
```

1. The last command shows `klav: master password for ...`, what it confirms,
   and `Master password for <email>: `. Type the test account's master
   password (nothing is echoed) and Enter. Expected: the setting changes, and
   the shell prompt starts on a new line.
2. Run `presence window always`, then `presence window unlocked` again and
   press Ctrl-C at the question. Expected: `canceled: no master password was
   sent`, the setting stays `always`, and the console echoes normally again.
3. Leave it as you found it with `presence window always`.

Consoles, each one with checks A and B:

| Console | How to open it | Expected |
|---|---|---|
| Windows Terminal, PowerShell | Start, Terminal, a PowerShell tab | asks |
| Classic console host | Win+R, `conhost.exe cmd.exe`, Enter | asks |
| VS Code terminal | Terminal, New Terminal (PowerShell or cmd) | asks |
| Git Bash (mintty) | Start, Git Bash; run in the foreground, no redirection | asks |

**If a real console says "no terminal"** (check A gives `outcome=no-terminal`,
check B exits with code 9): run check A again with `klav-ask:probe` added after
`klav-ask:result=klav-ask.txt` and write down `console_window`,
`conin_open` and `question` in the ledger. `console_window=false` in a console
a person can type in means R11 is wrong for that console: stop, do not work
around it, and apply R11's plan B (replace the window check by a read time
limit) in a task of its own. If Git Bash shows no prompt at all, end the helper
from another window by its exact PID (`Get-Process -Id <pid>`, then
`Stop-Process -Id <pid>`) and write that down.

## M7. No question where nobody can type (P11, R11)

The console of a tool that runs programs for an agent (Claude Code's, for
example) is a hidden console with no window: `CONIN$` opens there, but a
question would wait for ever. `klav` must say "no terminal" at once instead.

1. From the Claude Code tool (its Bash), in the repository root:

   ```bash
   cargo test -p klav-touchid --lib -- --exact --ignored --test-threads=1 windows::console::ask::ask klav-ask:result=klav-ask.txt klav-ask:probe
   cat crates/klav-touchid/klav-ask.txt
   ```

   Expected: `console_window=false`, `conin_open=ok`, `question=no-terminal`.
2. Without `klav-ask:probe` the same command must end at once (well under
   2 s) with `outcome=no-terminal` in the result file. Never run it there
   without that check working first: if it waited, nobody could answer it.
   Use `timeout 10` in front of it the first time.
3. `klav` itself, from the same tool, with `klavd` running and unlocked:
   run `.\target\debug\klav.exe unlock` in a PowerShell window with the
   common setup, and in the tool set the same home first,
   `export KLAV_HOME='<the value of $env:KLAV_HOME>'`. Then `timeout 10
   ./target/debug/klav.exe presence window unlocked`. Expected: exit code 9
   at once, with `klav has no terminal to ask for the master password on`
   and a `Next:` line that says `--password-stdin` doesn't count as
   presence. The setting does not change.
4. Remove `crates/klav-touchid/klav-ask.txt`.

**If step 1 says `question=question_opened`** or step 2 or 3 waits until
`timeout` ends it: the tool's console has a window on this machine, so R11
does not tell it apart. Write down the probe's fields and apply R11's plan B.

## M8. Injected files go when the command ends, and stay after a kill (P5)

`klav inject --ttl` writes an owner-only file and waits; it removes the file
when the time ends, on Ctrl+C and when its console closes (Windows gives a
console program a few seconds then). A forced kill gives it no chance: the
file stays, and the next write to the same path refuses because it exists.

Setup, once, with `klavd` unlocked (`.\target\debug\klav.exe unlock`):

```powershell
"MARKER-m8" | .\target\debug\klav.exe item add api-key --title "M8 key" --secret-stdin api_key
$ref = "klav://Personal/General/M8%20key/api_key"
$out = "$env:TEMP\klav-m8 ñ"
New-Item -ItemType Directory -Force $out
```

Each case writes the file in one console (A) and looks at it from another (B)
with the same `$out`.

1. **Closing the window.** Open a new Windows Terminal window (A), run the
   common setup and the `$ref` and `$out` lines above, then:

   ```powershell
   .\target\debug\klav.exe inject -r $ref -o "$out\close.env" --ttl 10m
   ```

   It says `Wrote ... removing it in 10m`. From B:
   `icacls "$out\close.env"` shows one entry, your account `(F)`, without
   `(I)`. Close window A with its X (confirm if asked), wait 10 s, then from
   B: `Test-Path "$out\close.env"`.
   **Pass:** `False`.
2. **Ctrl+C.** In A: `.\target\debug\klav.exe inject -r $ref -o "$out\ctrlc.env" --ttl 10m`,
   then Ctrl+C. **Pass:** `Removed ...` and `Test-Path "$out\ctrlc.env"` is
   `False`.
3. **A forced kill.** In A:
   `.\target\debug\klav.exe inject -r $ref -o "$out\kill.env" --ttl 10m`.
   From B:

   ```powershell
   Get-Process klav | Format-Table Id, StartTime
   taskkill /PID <the pid of that klav> /F
   Test-Path "$out\kill.env"
   ```

   Use the pid of `klav`, never of `klavd`. Then, in any console:
   `.\target\debug\klav.exe inject -r $ref -o "$out\kill.env"`.
   **Pass:** `Test-Path` is `True` (the kill leaves the file, as documented),
   and the second `inject` refuses with
   `... kill.env already exists (use --force to replace it)` and exit code 2.

**If it fails:** in case 1 or 2 a file that stays is a P5 failure: send the
console's last lines. In case 1, write down the terminal; if the file stays
only in one terminal, that terminal ends its programs without a close event.
In case 3 a missing file means something else removed it (write down what).

Clean up: `Remove-Item -Recurse $out`, and delete the `M8 key` item.

## M9. No error report or dump of `klavd` with WER on (P6, R5)

`klavd` adds `klavd.exe` to your error-reporting exclusions (by file name, at
each start, never removed), sets `SetErrorMode` and `WerSetFlags`. Whether
that keeps WER from writing a report or a dump was never measured: WER is off
on the development laptop. `klavd` itself has no way to crash on purpose, so
this test uses the crash helper of the reference code
(`hito2-referencia\s3\src\bin\crasher.rs`) under the name `klavd.exe`: the
exclusion is by name, so it covers that copy exactly as it covers `klavd`.

1. Check WER is on (read-only):

   ```powershell
   Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting' -Name Disabled -ErrorAction SilentlyContinue
   Get-Service WerSvc
   Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps' -ErrorAction SilentlyContinue
   ```

   WER is on when `Disabled` is missing or 0. `WerSvc` starts on demand, so
   `Stopped` is fine. Write down whether `LocalDumps` exists and its
   `DumpFolder` (default `%LOCALAPPDATA%\CrashDumps`). If WER is off on this
   machine and you do not want to turn it on, write "M9 not run: WER off" in
   the ledger and stop: the residual stays as the ADR says (R5).
2. Build the helper and make two copies, one under a control name:

   ```powershell
   cd C:\Users\erquier\klav-windows\hito2-referencia
   cargo build -p s3 --bin crasher
   $w = "$env:TEMP\klav-wer"
   New-Item -ItemType Directory -Force $w
   Copy-Item target\debug\crasher.exe "$w\klav-wer-control.exe"
   Copy-Item target\debug\crasher.exe "$w\klavd.exe"
   ```

3. Make sure the exclusion is there: run `klav unlock` once from the Klav
   repository (it starts `klavd`, which adds it), then:
   `Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'`.
   Expected: a value `klavd.exe` = 1.
4. A function that lists what WER wrote in the last minutes:

   ```powershell
   function Wer-Recent {
     $since = (Get-Date).AddMinutes(-5)
     Get-ChildItem "$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue", "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive", "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportQueue", "$env:LOCALAPPDATA\CrashDumps" -ErrorAction SilentlyContinue |
       Where-Object LastWriteTime -gt $since | Select-Object FullName, LastWriteTime
     Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000, 1001; StartTime = $since } -ErrorAction SilentlyContinue |
       Format-List TimeCreated, Id, Message
   }
   ```

   Add the `DumpFolder` of step 1 to the list if it is another one.
5. **Control:** `& "$w\klav-wer-control.exe" av`, wait 30 s, `Wer-Recent`.
   Expected: a report folder or a dump that names `klav-wer-control.exe`, or
   an event 1001 for it. If nothing shows, WER is not really writing on this
   machine and the rest proves nothing: write that down and stop.
6. **As `klavd`:** run each line, wait 30 s after each, then `Wer-Recent`:

   ```powershell
   & "$w\klavd.exe" av sem wer
   & "$w\klavd.exe" abort
   & "$w\klavd.exe" oom
   ```

   `av sem wer` is an access violation with the error mode and WER flags that
   `klavd` sets; `abort` and `oom` are the fast-fail exits that skip both and
   leave only the exclusion.

**Pass:** step 5 shows a report and step 6 shows no report folder and no dump
file that names `klavd.exe` (an event 1000, "Application Error", may still
appear: write it down, it holds no memory).

**If it fails:** write down which of the three lines produced a report or a
dump, and whether `LocalDumps` exists (it is a separate mechanism, set by an
administrator, that the exclusion may not cover). Delete that report or
dump. The milestone records it as a measured residual of R5.

Clean up: `Remove-Item -Recurse $w`, and any `klav-wer-control.exe` report of
step 5. Leave the `klavd.exe` exclusion: `klavd` keeps it on purpose.

## M10. `klavd` outlives the window that started it

`klav` starts `klavd` with no console, in its own process group and, when the
terminal's job allows it, outside that job. Closing the window must not end
it. CI checks that a separate program starts `klavd` and that `klavd` keeps
none of its pipes; only a person can close a real terminal window.

1. Open a new Windows Terminal window with a PowerShell tab, run the common
   setup, then:

   ```powershell
   .\target\debug\klav.exe lock --stop
   .\target\debug\klav.exe unlock --idle-lock 1h
   ```

   Write down the pid from the `Unlocked ... (klavd, pid N)` line.
2. Close the whole window with its X (confirm if asked).
3. In another window, with the same `KLAV_HOME`:

   ```powershell
   Get-Process -Id <N>
   .\target\debug\klav.exe status
   ```

   **Pass:** the process is there, and `status` shows `klavd` running, with
   that pid, still unlocked.
4. Repeat steps 1 to 3 from each of these, starting from `lock --stop` each
   time:
   - the classic console host: Win+R, `conhost.exe cmd.exe`, Enter; there
     `set KLAV_HOME=%TEMP%\klav-manual ñ` and `target\debug\klav.exe ...`,
     and close that window;
   - the VS Code terminal, closing VS Code entirely;
   - Git Bash (mintty), with `export KLAV_HOME='<the same folder>'` and
     `./target/debug/klav.exe ...`, closing the mintty window.

**If it fails:** `klavd` is gone after closing the window. Write down which
terminal, and the last lines of `$env:KLAV_HOME\klavd.log`. Most likely that
terminal runs its programs in a job that refuses breaking away and ends the
job with the window; `klav` then started `klavd` inside it (the fallback).
Stop: starting `klavd` needs another way for that terminal (a scheduled task
or a service), in a task of its own.

## After the tests

`.\target\debug\klav.exe lock --stop`, then delete the test home:
`Remove-Item -Recurse "$env:KLAV_HOME"`.
