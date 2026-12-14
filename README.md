# Task Scheduler audit

One read-only PowerShell script that lists the scheduled tasks on your Windows computers (outside Windows' own `\Microsoft\` folder) and flags the ones likely to fail silently or hide a risk. It changes nothing.

## Run it

Open PowerShell **as administrator** (without elevation Windows hides some tasks), then:

```powershell
# This computer, as a table
.\Invoke-TaskSchedulerAudit.ps1 | Format-Table TaskName, RunAs, LastResult, Flags -AutoSize

# Several servers, to a CSV (needs WinRM and admin rights on each)
.\Invoke-TaskSchedulerAudit.ps1 -ComputerName SQL01, APP01 | Export-Csv tasks.csv -NoTypeInformation

# An HTML report, flagged tasks first
.\Invoke-TaskSchedulerAudit.ps1 -Html .\task-audit.html
```

If the script is blocked because it came from the internet, run `Unblock-File .\Invoke-TaskSchedulerAudit.ps1` after reading it.

Tasks under `\Microsoft\` (installed by Windows) are skipped unless you add `-IncludeMicrosoft`.

Works in Windows PowerShell 5.1 and PowerShell 7, on Windows 8 / Server 2012 and later.

## What it flags

| Flag | Why it matters |
|---|---|
| LastRunFailed | The last run returned something other than 0, 0x41301 (running) or 0x41303 (not yet run). |
| LastRunNotStarted | The last start was refused (0x800710E0) or skipped because a run was still going (0x420), so the program never ran. |
| RunsAsSystem | Runs as SYSTEM, LOCAL SERVICE or NETWORK SERVICE. Often fine, worth knowing. |
| StoresPassword | Logs on with a saved password, which breaks when the password changes. |
| OnlyWhenLoggedOn | Runs only while its user, or a member of its group, is signed in, so nothing happens overnight. |
| NoTimeLimit | No execution time limit, so with the default "do not start a new instance" rule one hung run blocks every later one. |
| SecretInArguments | The command line looks like it carries a password or key, readable by anyone who can view the task. |
| BarePwsh | Starts `pwsh` with no path, so it depends on PATH, which a per-user PowerShell install may not give the task's account. |
| UsesVBScript | Runs wscript, cscript or a `.vbs` file. Windows is phasing VBScript out. |
| ProgramNotFound | The program is a full path that doesn't exist (checked on the local computer only). |
| Disabled | The task is disabled. |

Each task also gets a **Severity** from its worst flag: **Fix** (LastRunFailed, ProgramNotFound, SecretInArguments, StoresPassword), **Check** (LastRunNotStarted, NoTimeLimit, BarePwsh, UsesVBScript) or **Note** (OnlyWhenLoggedOn, RunsAsSystem, Disabled). The HTML report lists Fix first, so a real failure isn't buried under notes.

The flags are hints, not verdicts. Read each task before you change it.

## Output

**The output and the HTML report hold each task's full command line, including any password the script flags. Mask them before you share them.**

One object per task: Computer, TaskPath, TaskName, Severity, State, RunAs, LogonType, RunLevel, Command, LastRun, LastResult (hex), NextRun, TimeLimit, Flags.

## Licence

MIT. From the makers of [ThinkTorch](https://think-torch.com), a job scheduler that alerts you when a run fails.
