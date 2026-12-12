# Collect-Logs.ps1 - Suspicious Log Analyzer collector
# Run only on systems you own or have written permission to audit.
# Usage (PowerShell as Administrator):
#   powershell -ExecutionPolicy Bypass -File .\Collect-Logs.ps1 -Days 7
param(
    [ValidateRange(1,90)][int]$Days = 7,
    [string]$OutDir = (Join-Path $env:USERPROFILE 'Downloads')
)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning 'Reading the Security log requires PowerShell to be run as Administrator.'
    exit 1
}

$start = (Get-Date).AddDays(-$Days)
$sources = @{
    Security = 1102,4624,4625,4648,4672,4688,4698,4720,4726,4728,4732,4740
    System   = @(7045)
}

$rows = foreach ($log in $sources.Keys) {
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = $log; Id = $sources[$log]; StartTime = $start
        } -ErrorAction Stop
    } catch {
        Write-Warning "$log : $($_.Exception.Message)"
        continue
    }

    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $d = @{}
        foreach ($n in $xml.Event.EventData.Data) {
            if ($n.Name) { $d[$n.Name] = $n.'#text' }
        }
        # Event 1102 (log cleared) stores its data under UserData
        if ($e.Id -eq 1102) {
            $d['SubjectUserName'] = $xml.Event.UserData.LogFileCleared.SubjectUserName
        }

        [pscustomobject]@{
            timestamp    = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            host         = $e.MachineName
            log_source   = $log
            event_id     = $e.Id
            subject_user = if ($d.SubjectUserName) { $d.SubjectUserName } else { $d.AccountName }
            target_user  = $d.TargetUserName    # For 4728/4732 this is the group name
            member_sid   = $d.MemberSid
            source_ip    = $d.IpAddress
            logon_type   = $d.LogonType
            status       = $d.Status
            sub_status   = $d.SubStatus
            process_name = if ($d.NewProcessName) { $d.NewProcessName } else { $d.ProcessName }
            command_line = $d.CommandLine
            object_name  = if ($d.ServiceName) { $d.ServiceName } else { $d.TaskName }
            object_path  = $d.ImagePath
        }
    }
}

if (-not $rows) {
    Write-Warning 'No matching events found.'
    exit 0
}

$file = Join-Path $OutDir ("logs_{0}_{1}.csv" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
$rows | Sort-Object timestamp | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
Write-Host "Done: $(@($rows).Count) events -> $file"
