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
