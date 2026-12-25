<#
.SYNOPSIS
  Sends new security events from this Windows PC to the CAID backend every few seconds.

.DESCRIPTION
  Run it in PowerShell as administrator, or Windows will not let it read the Security log:
    powershell -ExecutionPolicy Bypass -File collector\windows_collector.ps1

  It reads only the event types that CAID has rules for, starting from now. After a restart it
  also catches up on the last hour. It changes nothing on this PC
  except its own bookmark file. Press Ctrl+C to stop.

  Usernames, computer names and IP addresses from suspicious events can reach Groq through the AI report.
  Leave the Groq keys empty in .env to keep everything on this computer.

.PARAMETER PastMinutes
  Also send events from the last N minutes on the first run.
.PARAMETER DryRun
  Show what would be sent without sending it.
.PARAMETER Once
  Check once and stop.
#>
param(
    [string]$Url = 'http://localhost:8080',
    [int]$EverySeconds = 5,
    [int]$PastMinutes = 0,
    [switch]$DryRun,
    [switch]$Once,
    [string]$StateFile = (Join-Path $PSScriptRoot 'collector_state.json')
)

$ErrorActionPreference = 'Stop'
$BatchSize = 200
$Sources = [ordered]@{
    'Security'                                 = 1102, 4624, 4625, 4688, 4662, 4697, 4720, 4728, 4732, 4756, 4769
    'Microsoft-Windows-Sysmon/Operational'     = 1, 3, 10, 11
    'Microsoft-Windows-PowerShell/Operational' = , 4104
    'System'                                   = , 7045
}

function Get-ApiKey {
    if ($env:CAID_API_KEY) { return $env:CAID_API_KEY.Trim() }
    $envFile = Join-Path $PSScriptRoot '..\.env'
    if (Test-Path $envFile) {
        foreach ($line in Get-Content $envFile) {
            if ($line -match '^\s*CAID_API_KEY\s*=\s*(.+?)\s*$') { return $Matches[1].Trim('"', "'") }
        }
    }
    return ''
}

# Turns Windows event XML into the same flat field names used by the real recordings.
function ConvertFrom-EventXml([string]$Xml) {
    $doc = [xml]$Xml
    $system = $doc.Event.System
    $log = [ordered]@{
        EventID      = [string]$system.SelectSingleNode("*[local-name()='EventID']").InnerText
        Channel      = [string]$system.Channel
        Hostname     = [string]$system.Computer
        '@timestamp' = [string]$system.TimeCreated.SystemTime
        RecordNumber = [string]$system.EventRecordID
    }
    foreach ($field in $doc.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data'][@Name]")) {
        $log[$field.GetAttribute('Name')] = $field.InnerText
    }
    # "Log cleared" keeps its details in a different part of the record.
    foreach ($field in $doc.SelectNodes("//*[local-name()='UserData']/*/*")) {
        if (-not $log.Contains($field.LocalName)) { $log[$field.LocalName] = $field.InnerText }
    }
    $sid = [string]$system.Security.UserID
    if ($sid -and -not $log.Contains('User') -and $log.Channel -ne 'Security') {
        try { $log['User'] = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value }
        catch { $log['User'] = $sid }
    }
    return $log
}

# Background service logons happen constantly and no rule uses them.
function Test-Relevant($Log) {
    if ($Log.EventID -eq '4624' -and $Log.LogonType -in '0', '4', '5') { return $false }
    if ($Log.EventID -eq '10' -and $Log.TargetImage -notlike '*\lsass.exe') { return $false }
    # Domain controllers write these constantly; only the risky kinds have rules.
    if ($Log.EventID -eq '4769' -and $Log.TicketEncryptionType -notin '0x17', '0x18') { return $false }
    if ($Log.EventID -eq '4662' -and $Log.Properties -notmatch '1131f6a[ad]-9c07') { return $false }
    return $true
}

function Get-NewEvents([string]$LogName, [int[]]$Ids, [long]$After, [datetime]$Since) {
    $idFilter = ($Ids | ForEach-Object { "EventID=$_" }) -join ' or '
    $time = $Since.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $xpath = "*[System[($idFilter) and EventRecordID>$After and TimeCreated[@SystemTime>='$time']]]"
    try { return @(Get-WinEvent -LogName $LogName -FilterXPath $xpath -Oldest -MaxEvents $BatchSize) }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }; throw }
}

function Send-Logs($Logs, [string]$Key) {
    $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{ logs = @($Logs) } -Depth 5 -Compress))
    $headers = @{}
    if ($Key) { $headers['X-API-Key'] = $Key }
    return Invoke-RestMethod -Uri "$Url/api/ingest/batch" -Method Post -Body $body -Headers $headers `
        -ContentType 'application/json; charset=utf-8' -TimeoutSec 200
}

function Save-State($State) { $State | ConvertTo-Json | Out-File $StateFile -Encoding utf8 }

function Start-Collector {
    $key = Get-ApiKey
    $since = (Get-Date).AddMinutes(-$PastMinutes)
    $state = @{}
    if (-not $PastMinutes -and (Test-Path $StateFile)) {
        $saved = Get-Content $StateFile -Raw | ConvertFrom-Json
        foreach ($p in $saved.PSObject.Properties) { $state[$p.Name] = [long]$p.Value }
        # Catch up on what happened while the collector was stopped, but not on days of old events.
        $since = (Get-Date).AddMinutes(-60)
    }

    $active = @()
    foreach ($name in $Sources.Keys) {
        try {
            $null = Get-WinEvent -LogName $name -MaxEvents 1
            $active += $name
            Write-Host "Watching  $name" -ForegroundColor Green
        } catch {
            $why = if ($name -eq 'Security') { 'run PowerShell as administrator to include logins' } else { 'not available on this PC' }
            Write-Host "Skipping  $name ($why)" -ForegroundColor Yellow
        }
    }
    if (-not $active) { throw 'No event logs can be read.' }
    Write-Host "Sending to $Url every $EverySeconds seconds. Press Ctrl+C to stop."

    do {
        foreach ($name in $active) {
            try {
                # A cleared log starts counting again, so an old bookmark would hide everything after it.
                if ([long]$state[$name] -gt (Get-WinEvent -LogName $name -MaxEvents 1).RecordId) { $state[$name] = 0 }
                do {
                    $events = Get-NewEvents $name $Sources[$name] ([long]$state[$name]) $since
                    if (-not $events.Count) { break }
                    $logs = @($events | ForEach-Object { ConvertFrom-EventXml $_.ToXml() } | Where-Object { Test-Relevant $_ })
                    if ($logs.Count) {
                        $ids = ($logs | Group-Object { $_.EventID } | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
                        if ($DryRun) { Write-Host "$(Get-Date -Format HH:mm:ss)  would send $($logs.Count): $ids" }
                        else {
                            $result = Send-Logs $logs $key
                            Write-Host "$(Get-Date -Format HH:mm:ss)  sent $($logs.Count): $ids"
                            if ($result.incidentIds) { Write-Host "          INCIDENT $($result.incidentIds -join ', ')" -ForegroundColor Red }
                        }
                    }
                    # The bookmark moves only after a successful send, so nothing is lost if the backend is down.
                    $state[$name] = $events[-1].RecordId
                    if (-not $DryRun) { Save-State $state }
                } while ($events.Count -eq $BatchSize)
            } catch {
                if ($_.Exception.Response.StatusCode.value__ -eq 401) { throw 'The backend refused the API key. Check CAID_API_KEY in .env.' }
                Write-Host "$(Get-Date -Format HH:mm:ss)  $name not sent, will retry: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
        if (-not $Once) { Start-Sleep -Seconds $EverySeconds }
    } while (-not $Once)
}

# Loading the file with ". .\windows_collector.ps1" only defines the functions, which is how it is tested.
if ($MyInvocation.InvocationName -ne '.') { Start-Collector }
