<#
.SYNOPSIS
    Lists the scheduled tasks you added to one or more Windows computers and flags the ones likely to fail
    silently or hide a risk. Read-only: it changes nothing.

.DESCRIPTION
    For every task outside Windows' own \Microsoft\ folder (other vendors' tasks included), the audit reports the account it runs as, how it logs
    on, what it runs, when it last ran and what that run returned, and these flags:

      LastRunFailed      The last run returned something other than success (0), "running" (0x41301) or
                         "has not yet run" (0x41303).
      LastRunNotStarted  The last start was refused (0x800710E0) or skipped because a run was still going
                         (0x420): the task did not start, rather than its program failing.
      RunsAsSystem       Runs as SYSTEM, LOCAL SERVICE or NETWORK SERVICE.
      StoresPassword     Logs on with a saved password, which stops working when that password changes.
      OnlyWhenLoggedOn   Runs only while its user, or a member of its group, is signed in, so it does nothing
                         overnight or after sign-out.
      NoTimeLimit        Has no execution time limit, so with the default "do not start a new instance" rule a
                         hung run blocks every later one.
      SecretInArguments  Its command line looks like it carries a password or key.
      BarePwsh           Starts plain "pwsh" with no path, so it depends on PATH, which a per-user PowerShell
                         install may not give the task's account.
      UsesVBScript       Runs wscript, cscript or a .vbs file.
      ProgramNotFound    Its program is a full path that does not exist on that computer.
      Disabled           The task is disabled.

    The output holds each task's full command line, including any password it flags. Mask it before you share it.

    Each task also gets a Severity from its worst flag: Fix (LastRunFailed, ProgramNotFound, SecretInArguments,
    StoresPassword), Check (LastRunNotStarted, NoTimeLimit, BarePwsh, UsesVBScript) or Note (OnlyWhenLoggedOn,
    RunsAsSystem, Disabled). The HTML report lists Fix first.

    The flags are hints, not verdicts: a task can be meant to run as SYSTEM. Read each one before you change it.

.PARAMETER ComputerName
    Computers to audit. Defaults to this one. Remote computers are read over CIM (WinRM), as the account you run
    this as, which must be an administrator there. ProgramNotFound is only checked on the local computer.

.PARAMETER IncludeMicrosoft
    Also list the tasks under \Microsoft\, which Windows and other Microsoft products install.

.PARAMETER Html
    Also write an HTML report to this path.

.EXAMPLE
    .\Invoke-TaskSchedulerAudit.ps1 | Format-Table TaskName, RunAs, Flags -AutoSize

.EXAMPLE
    .\Invoke-TaskSchedulerAudit.ps1 -ComputerName SQL01, APP01 | Export-Csv tasks.csv -NoTypeInformation

.EXAMPLE
    .\Invoke-TaskSchedulerAudit.ps1 -Html .\task-audit.html

.NOTES
    Works in Windows PowerShell 5.1 and PowerShell 7 on Windows Server 2012 and later and Windows 8 and later
    (the ScheduledTasks module). Run it from an elevated window: without elevation Windows hides some tasks.
    MIT licence.
#>
[CmdletBinding()]
param(
    [string[]] $ComputerName = @($env:COMPUTERNAME),
    [switch] $IncludeMicrosoft,
    [string] $Html
)

Set-StrictMode -Version 2

# Last Run Result values that do not mean a failure: success, currently running, has not yet run.
$okResults = @(0, 0x41301, 0x41303)
# Results that mean the task was not started at all, so the program never ran.
$notStartedResults = @(2147946720, 0x420)   # 2147946720 = 0x800710E0; a hex literal that size reads as a negative int
$serviceAccounts = @('SYSTEM', 'NT AUTHORITY\SYSTEM', 'LOCALSYSTEM', 'S-1-5-18',
                     'LOCAL SERVICE', 'NT AUTHORITY\LOCAL SERVICE', 'LOCALSERVICE', 'S-1-5-19',
                     'NETWORK SERVICE', 'NT AUTHORITY\NETWORK SERVICE', 'NETWORKSERVICE', 'S-1-5-20')
# How much each flag needs a look. Notes describe how a task is set up and are often intended, so they never
# outrank a failure in the report or count towards "needs a look".
$flagSeverity = @{
    LastRunFailed = 'Fix'; ProgramNotFound = 'Fix'; SecretInArguments = 'Fix'; StoresPassword = 'Fix'
    LastRunNotStarted = 'Check'; NoTimeLimit = 'Check'; BarePwsh = 'Check'; UsesVBScript = 'Check'
    OnlyWhenLoggedOn = 'Note'; RunsAsSystem = 'Note'; Disabled = 'Note'
}
$severityRank = @{ Fix = 0; Check = 1; Note = 2; '' = 3 }
$secretPattern = '(?i)(-password\s|/p\s|/rp\s|pwd=|password=|apikey|api_key|-token\s|secret=)'

function Get-AuditRow {
    param($Task, $Info, [string] $Computer, [bool] $IsLocal)

    $actions = @($Task.Actions | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskExecAction' })
    $commands = @($actions | ForEach-Object { (($_.Execute, $_.Arguments) -ne $null) -join ' ' })
    $commandLine = $commands -join ' ; '
    # A task whose actions call a COM handler (common for Windows' own tasks) has no command line to show.
    if (-not $commandLine -and @($Task.Actions).Count -gt 0) { $commandLine = '(COM handler)' }

    $runAs = $Task.Principal.UserId
    if (-not $runAs) { $runAs = $Task.Principal.GroupId }
    $logonType = [string] $Task.Principal.LogonType

    $lastResult = $null
    $lastRun = $null
    $nextRun = $null
    if ($Info) {
        $lastResult = $Info.LastTaskResult
        if ($Info.LastRunTime -and $Info.LastRunTime.Year -gt 2000) { $lastRun = $Info.LastRunTime }
        if ($Info.NextRunTime -and $Info.NextRunTime.Year -gt 2000) { $nextRun = $Info.NextRunTime }
    }

    $flags = New-Object System.Collections.Generic.List[string]
    if ($null -ne $lastRun -and $null -ne $lastResult) {
        if ($notStartedResults -contains [int64]$lastResult) { $flags.Add('LastRunNotStarted') }
        elseif ($okResults -notcontains [int64]$lastResult) { $flags.Add('LastRunFailed') }
    }
    if ($runAs -and ($serviceAccounts -contains $runAs.ToUpperInvariant())) { $flags.Add('RunsAsSystem') }
    if ($logonType -eq 'Password') { $flags.Add('StoresPassword') }
    # Group principals run in a signed-in member's session, so they wait for a sign-in just as Interactive does.
    if ($logonType -eq 'Interactive' -or $logonType -eq 'Group') { $flags.Add('OnlyWhenLoggedOn') }
    $limit = [string] $Task.Settings.ExecutionTimeLimit
    if ($limit -eq 'PT0S') { $flags.Add('NoTimeLimit') }
    if ($commandLine -match $secretPattern) { $flags.Add('SecretInArguments') }
    if (@($actions | Where-Object { $_.Execute -match '^"?pwsh(\.exe)?"?$' }).Count -gt 0) { $flags.Add('BarePwsh') }
    if ($commandLine -match '(?i)(wscript|cscript|\.vbs\b)') { $flags.Add('UsesVBScript') }
    if ($IsLocal) {
        foreach ($a in $actions) {
            $exe = [Environment]::ExpandEnvironmentVariables(($a.Execute -replace '^"|"$', ''))
            if ([IO.Path]::IsPathRooted($exe) -and -not (Test-Path -LiteralPath $exe)) { $flags.Add('ProgramNotFound'); break }
        }
    }
    if ([string]$Task.State -eq 'Disabled') { $flags.Add('Disabled') }

    [pscustomobject]@{
        Computer       = $Computer
        TaskPath       = $Task.TaskPath
        TaskName       = $Task.TaskName
        State          = [string] $Task.State
        RunAs          = $runAs
        LogonType      = $logonType
        RunLevel       = [string] $Task.Principal.RunLevel
        Command        = $commandLine
        LastRun        = $lastRun
        LastResult     = if ($null -ne $lastResult) { '0x{0:X}' -f [int64]$lastResult } else { $null }
        NextRun        = $nextRun
        TimeLimit      = $limit
        Severity       = $(foreach ($level in 'Fix', 'Check', 'Note') { if ($flags | Where-Object { $flagSeverity[$_] -eq $level }) { $level; break } })
        Flags          = ($flags -join ', ')
    }
}

$rows = New-Object System.Collections.Generic.List[object]
foreach ($computer in $ComputerName) {
    $isLocal = ($computer -eq $env:COMPUTERNAME -or $computer -eq 'localhost' -or $computer -eq '.' -or
                $computer -eq [Net.Dns]::GetHostEntry('').HostName)
    $session = $null
    try {
        $cim = @{}
        if (-not $isLocal) {
            $session = New-CimSession -ComputerName $computer -ErrorAction Stop
            $cim.CimSession = $session
        }
        $tasks = @(Get-ScheduledTask @cim -ErrorAction Stop)
        if (-not $IncludeMicrosoft) { $tasks = @($tasks | Where-Object { $_.TaskPath -notlike '\Microsoft\*' }) }
        foreach ($t in $tasks) {
            $info = $null
            # Piped, not by name: a task name holding [ or ] is read as a wildcard and would not match itself.
            try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch { Write-Warning "${computer}: no run history for $($t.TaskPath)$($t.TaskName): $($_.Exception.Message)" }
            $rows.Add((Get-AuditRow -Task $t -Info $info -Computer $computer -IsLocal $isLocal))
        }
    }
    catch {
        Write-Warning "${computer}: $($_.Exception.Message)"
    }
    finally {
        if ($session) { Remove-CimSession $session }
    }
}

if ($Html) {
    $toFix = @($rows | Where-Object { $_.Severity -eq 'Fix' }).Count
    $toCheck = @($rows | Where-Object { $_.Severity -eq 'Check' }).Count
    $head = '<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}table{border-collapse:collapse;font-size:13px}' +
            'th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}th{background:#f2f2f2}' +
            'td:nth-child(3){font-weight:600}td:nth-child(7){word-break:break-all;max-width:32em}</style>'
    $pre = "<h1>Scheduled task audit</h1><p>$($rows.Count) tasks on $($ComputerName -join ', '), $toFix to fix, $toCheck to check; the rest carry notes at most. " +
           "Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm'). Read-only: nothing was changed.</p>"
    $rows | Sort-Object { $severityRank[[string]$_.Severity] }, Computer, TaskPath, TaskName |
        ConvertTo-Html -Head $head -PreContent $pre -Property Computer, TaskName, Severity, Flags, TaskPath, State, Command, RunAs, LogonType, LastRun, LastResult, NextRun |
        Out-File -FilePath $Html -Encoding utf8
    Write-Verbose "Wrote $Html"
}

$rows
