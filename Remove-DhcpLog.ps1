# AI disclosure: This script was written with AI. Read it and test it on one PC before you use it at work.
#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Takes away what Install-DhcpLog.ps1 made: the task, the firewall rule and the program folder. -DeleteLogs also deletes the saved logs.
#>
[CmdletBinding()]
param([switch]$DeleteLogs)
$ErrorActionPreference = 'Stop'
$name = 'Network check - DHCP log'
$program = Join-Path $env:ProgramFiles 'NetworkCheck'

$task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
$folder = if ($task) { [regex]::Match($task.Actions[0].Arguments, '-Folder "([^"]+)"').Groups[1].Value }
if ($task) { Stop-ScheduledTask -TaskName $name; Unregister-ScheduledTask -TaskName $name -Confirm:$false }
Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (Test-Path "$program\Receive-DhcpLog.ps1") { Remove-Item "$program\Receive-DhcpLog.ps1" }
if ((Test-Path $program) -and -not (Get-ChildItem $program -Force)) { Remove-Item $program }
if ($DeleteLogs -and $folder -and (Test-Path $folder)) {
    # Only the files this tool writes
    Get-ChildItem $folder -File | Where-Object { $_.Name -match '^dhcp-\d{4}-\d{2}-\d{2}\.log$|^received\.json$' } | Remove-Item
    if (-not (Get-ChildItem $folder -Force)) { Remove-Item $folder }
}
Write-Output "Done. The receiver is removed.$(if (-not $DeleteLogs -and $folder) { " The logs are still in $folder." })"
Write-Output "Also turn off the router's log sending, or it keeps sending to this PC."
