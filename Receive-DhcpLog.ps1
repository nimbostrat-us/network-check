# AI disclosure: This script was written with AI. Read it and test it on one PC before you use it at work.
#Requires -Version 5.1

<#
.SYNOPSIS
Listens for the router's log and keeps only the lines about DHCP.

.DESCRIPTION
Accepts messages from one address, the router. Writes the DHCP lines to one file a day (dhcp-2026-12-25.log)
and deletes its own files after KeepDays. Everything else is counted in received.json, never saved.
Install-DhcpLog.ps1 runs this all the time as a scheduled task.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RouterAddress,
    [Parameter(Mandatory)][string]$Folder,
    [int]$KeepDays = 30,
    [int]$Port = 514
)
$ErrorActionPreference = 'Stop'
$router = [Net.IPAddress]::Parse($RouterAddress)
$utf8 = New-Object Text.UTF8Encoding($false)
$count = @{ dhcp = 0; other = 0; otherSender = 0; since = (Get-Date -Format 'yyyy-MM-dd HH:mm') }
# The messages of DHCP itself. Other lines that only mention the word, such as a changed setting, don't count.
$dhcpLine = '\bDHCP(DISCOVER|OFFER|REQUEST|ACK|NAK|DECLINE|RELEASE|INFORM)\b'
$maxBytes = 50MB          # a full day of DHCP lines is far smaller, so more than this is a fault
$lastTidy = [datetime]::MinValue
$lastSave = [datetime]::MinValue

$udp = New-Object Net.Sockets.UdpClient($Port)
$udp.Client.ReceiveTimeout = 60000
try {
    while ($true) {
        $sender = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $bytes = $null
        try { $bytes = $udp.Receive([ref]$sender) }
        catch {
            $socket = $_.Exception.GetBaseException() -as [Net.Sockets.SocketException]
            # Nothing for a minute is normal. So is a note that an earlier sender is gone.
            if (-not $socket -or $socket.SocketErrorCode -notin 'TimedOut', 'ConnectionReset') { throw }
        }
        $now = Get-Date

        if ($bytes) {
            if (-not $sender.Address.Equals($router)) { $count.otherSender++ }
            else {
                $text = $utf8.GetString($bytes, 0, [math]::Min($bytes.Length, 4096)) -replace '[\x00-\x1F\x7F]+', ' '
                if ($text -cmatch $dhcpLine) {
                    $count.dhcp++
                    $file = Join-Path $Folder "dhcp-$($now.ToString('yyyy-MM-dd')).log"
                    if (-not (Test-Path $file) -or (Get-Item $file).Length -lt $maxBytes) {
                        [IO.File]::AppendAllText($file, "$($now.ToString('yyyy-MM-ddTHH:mm:ss')) $($text.Trim())`r`n", $utf8)
                    }
                } else { $count.other++ }
            }
        }

        if (($now - $lastSave).TotalMinutes -ge 1) {
            $lastSave = $now
            $count.updated = $now.ToString('yyyy-MM-dd HH:mm')
            [IO.File]::WriteAllText((Join-Path $Folder 'received.json'), ($count | ConvertTo-Json), $utf8)
        }
        if ($lastTidy.Date -ne $now.Date) {
            $lastTidy = $now
            Get-ChildItem $Folder -Filter 'dhcp-*.log' |
                Where-Object { $_.Name -match '^dhcp-(\d{4}-\d{2}-\d{2})\.log$' -and [datetime]$Matches[1] -lt $now.Date.AddDays(-$KeepDays) } |
                Remove-Item
        }
    }
} finally { $udp.Close() }
