# Windows milestone 2: manual tests

These checks need a person at a real Windows desktop: they lock the screen,
put the machine to sleep or need a second account, which CI and agents cannot
do. Each one says the exact steps, what to expect and what to do if it fails.
Write the result of each one in the milestone ledger.

Use test data only: a throwaway account on a local `klav-server`, never a
real vault. Until milestone 2 closes, `klav` needs `KLAV_WINDOWS_PREVIEW=1`.

Common setup, in PowerShell from the repository root:

```powershell
cargo build -p klav-cli -p klav-daemon
$env:KLAV_WINDOWS_PREVIEW = "1"
$env:KLAV_HOME = "$env:TEMP\klav-manual ñ"
# Sign in to the test account the way you usually do.
```

`klav unlock` starts `klavd` when none is running for this home, and
`klavd` writes its log to `$env:KLAV_HOME\klavd.log`. `--idle-lock` only
takes effect when that `unlock` starts `klavd`; a `klavd` already running
keeps its own (15 minutes by default), which is also longer than M1 and M2
need.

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

Delete the test home afterwards:
`Remove-Item -Recurse "$env:KLAV_HOME"`.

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

**Check B, `klav` itself.** It needs `klavd` running and unlocked. Until
`klav` can start `klavd` on Windows (`spawn_daemon` still refuses there),
start it by hand in a second window with the same `KLAV_HOME` and
`KLAV_WINDOWS_PREVIEW`, and leave it running:

```powershell
$env:KLAV_WINDOWS_PREVIEW = "1"
$env:KLAV_HOME = "$env:TEMP\klav-manual ñ"
.\target\debug\klavd.exe
```

Then, back in the console under test, `.\target\debug\klav.exe unlock` and
loosen the presence setting, which asks for the master password through this
question:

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
3. `klav` itself, from the same tool, with `klavd` running (started by hand
   as in M6 check B, with the same `KLAV_HOME`) and unlocked: `timeout 10
   ./target/debug/klav.exe presence window unlocked`. Expected: exit code 9
   at once, with `klav has no terminal to ask for the master password on`
   and a `Next:` line that says `--password-stdin` doesn't count as
   presence. The setting does not change.
4. Remove `crates/klav-touchid/klav-ask.txt`.

**If step 1 says `question=question_opened`** or step 2 or 3 waits until
`timeout` ends it: the tool's console has a window on this machine, so R11
does not tell it apart. Write down the probe's fields and apply R11's plan B.
