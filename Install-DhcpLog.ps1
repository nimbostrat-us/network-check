# AI disclosure: This script was written with AI. Read it and test it on one PC before you use it at work.
#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Sets up a PC that is always on to keep the router's DHCP log.

.DESCRIPTION
Makes a private folder, a firewall rule that lets only the router in, and a scheduled task that starts with the PC.
Then point the router's log (syslog) at this PC, UDP port 514. Remove-DhcpLog.ps1 takes it all away again.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RouterAddress,   # the address the router's messages come from
    [string]$Folder = 'C:\ProgramData\NetworkCheck',
    [int]$KeepDays = 30,
    [int]$Port = 514
)
$ErrorActionPreference = 'Stop'
$name = 'Network check - DHCP log'
$program = Join-Path $env:ProgramFiles 'NetworkCheck'
$null = [Net.IPAddress]::Parse($RouterAddress)
$Folder = $Folder.TrimEnd('\')

if (Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue) { throw "Another program already listens on UDP port $Port. Nothing was changed." }
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw "The task '$name' already exists. Run Remove-DhcpLog.ps1 first." }
if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { throw "A firewall rule '$name' already exists. Run Remove-DhcpLog.ps1 first." }
$exists = Test-Path $Folder
if ($exists) {
    # Fine when it's the private folder of the network list, but not a folder that others use
    $access = (New-Object IO.DirectoryInfo($Folder)).GetAccessControl().GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    if (@($access | Where-Object { $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-19' }).Count) {
        throw "$Folder already exists, and others can open it. Choose another folder. Nothing was changed."
    }
}

# The log shows when each device is on the network, so only administrators, the system and the receiver's own account get in
if (-not $exists) { New-Item -ItemType Directory -Path $Folder | Out-Null }
icacls $Folder /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE) { throw "Could not set permissions on $Folder." }

New-Item -ItemType Directory -Path $program -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'Receive-DhcpLog.ps1') $program -Force
Unblock-File (Join-Path $program 'Receive-DhcpLog.ps1')

New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Protocol UDP -LocalPort $Port -RemoteAddress $RouterAddress `
    -Program "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Out-Null

# Runs as Local Service, an account with few rights, and starts again if it ever stops
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$program\Receive-DhcpLog.ps1`" -RouterAddress $RouterAddress -Folder `"$Folder`" -KeepDays $KeepDays -Port $Port"
Register-ScheduledTask -TaskName $name -Description 'Keeps the DHCP lines of the router log.' `
    -Action (New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments) `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) `
    -Principal (New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount) `
    -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)) | Out-Null
Start-ScheduledTask -TaskName $name
Start-Sleep -Seconds 10

if (Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue) {
    Write-Output "Done. This PC listens on UDP port $Port, only for $RouterAddress, and keeps DHCP lines for $KeepDays days in $Folder."
} else { Write-Warning "The receiver isn't running yet. Look at the task '$name' in Task Scheduler." }
