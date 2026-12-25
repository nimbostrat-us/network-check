# AI disclosure: This script was written with AI. Read it and test it on one PC before you use it at work.
#Requires -Version 5.1

<#
.SYNOPSIS
Lists what is on your network, with names from your own list, and shows what you don't recognize first.

.DESCRIPTION
Reads three things and puts them together by hardware (MAC) address:
  ARP       from the router and access points, with SNMPv3: which address belongs to which device
  Ports     from the switches, with SNMPv3: which port a device is on
  DHCP log  from the folder that Receive-DhcpLog.ps1 fills: when a device last got an address, and the name it gave
It only reads. Devices outside the networks in the settings are counted, never listed.
In a network under "mixedNetworks" (work and private devices together), only devices from your own list are listed.

First use:
  1. Copy settings.sample.json to settings.json and fill it in. The router comes first under "devices".
  2. .\Get-NetworkDevices.ps1 -SetPassword     asks for the SNMPv3 password, tries it, and saves it encrypted for this PC
  3. .\Get-NetworkDevices.ps1                  makes the report
#>
[CmdletBinding()]
param(
    [string]$SettingsFile,
    [switch]$SetPassword
)
$ErrorActionPreference = 'Stop'
if (-not $SettingsFile) { $SettingsFile = Join-Path $PSScriptRoot 'settings.json' }
if (-not (Test-Path $SettingsFile)) { throw "Copy settings.sample.json to $SettingsFile and fill it in." }
$settings = Get-Content $SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($need in 'devices', 'snmpUser', 'networks', 'folder', 'knownDevices') {
    if (-not $settings.$need) { throw "'$need' is missing in the settings file." }
}
$passwordFile = Join-Path $settings.folder 'snmp-password.bin'

# The password file can be opened by anyone on this PC who can read the folder, and the reports are private too
$directory = New-Object IO.DirectoryInfo($settings.folder)
if (-not $directory.Exists) { throw "The folder $($settings.folder) does not exist." }
$access = if ($PSVersionTable.PSVersion.Major -ge 6) { [IO.FileSystemAclExtensions]::GetAccessControl($directory) } else { $directory.GetAccessControl() }
$open = @($access.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
    $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -in 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4'
})
if ($open.Count) { throw "Everyone who uses this PC can read $($settings.folder). Limit it to administrators first. The readme shows how." }

Add-Type -Path (Join-Path $PSScriptRoot 'Snmp3.cs')

if ($SetPassword) {
    Add-Type -AssemblyName System.Security
    while ($true) {
        $secure = Read-Host 'SNMPv3 password' -AsSecureString
        $plain = (New-Object Net.NetworkCredential('', $secure)).Password
        if ($plain.Length -lt 8) { Write-Host 'An SNMPv3 password has at least 8 characters. Type it again.' -ForegroundColor Yellow; continue }
        # Try it on the first device before saving it
        $first = @($settings.devices)[0]
        $snmp = $null
        try {
            $snmp = New-Object Snmp3($first.address, 161, $settings.snmpUser, $plain)
            $null = $snmp.Walk('1.3.6.1.2.1.1.5')
            Write-Host "$($first.name) accepts this password." -ForegroundColor Green
            break
        } catch {
            $why = $_.Exception.GetBaseException().Message
            if ($why -notlike '*refused the SNMP password*') { throw "Nothing was saved. $($first.name): $why" }
            Write-Host "$($first.name) refuses this password. Type the one that is set on the device. Ctrl+C stops." -ForegroundColor Yellow
        } finally { if ($snmp) { $snmp.Dispose() } }
    }
    $safe = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($plain), $null, 'LocalMachine')
    [IO.File]::WriteAllBytes($passwordFile, $safe)
    Write-Output 'Saved.'
    return
}

# ---------------------------------------------------------------- helpers
function Format-Mac([byte[]]$Bytes) { if ($Bytes.Length -eq 6) { ($Bytes | ForEach-Object { $_.ToString('X2') }) -join ':' } }
function ConvertTo-Mac([string]$Text) {
    $hex = ($Text -replace '[^0-9A-Fa-f]').ToUpperInvariant()
    if ($hex.Length -eq 12) { $hex -replace '(..)(?!$)', '$1:' }
}
function ConvertTo-Number([string]$Address) {
    $b = [Net.IPAddress]::Parse($Address).GetAddressBytes()
    [long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + $b[3]
}
function Get-Ranges($Networks) { foreach ($n in $Networks) {
    if ($n -notmatch '^(\d+\.\d+\.\d+\.\d+)/(\d+)$' -or [int]$Matches[2] -gt 32) { throw "'$n' is not a network such as 192.0.2.0/24." }
    $size = [long][math]::Pow(2, 32 - [int]$Matches[2]); $start = ConvertTo-Number $Matches[1]
    [pscustomobject]@{ First = $start - $start % $size; Last = $start - $start % $size + $size - 1 }
} }
$ranges = @(Get-Ranges $settings.networks)
$mixed = @(if ($settings.mixedNetworks) { Get-Ranges $settings.mixedNetworks })
function Test-In([string]$Address, $Where) {
    $n = ConvertTo-Number $Address
    @($Where | Where-Object { $n -ge $_.First -and $n -le $_.Last }).Count -gt 0
}
# Stops a spreadsheet from running a device's name as a formula
function Protect-Cell($Text) { if ("$Text" -match '^[=+\-@\t\r]') { "'$Text" } else { "$Text" } }

# ---------------------------------------------------------------- names you know
$known = @{}
$list = @(if (Test-Path $settings.knownDevices) { Import-Csv $settings.knownDevices } else { Write-Warning "$($settings.knownDevices) doesn't exist, so every device counts as unknown." })
foreach ($row in $list) {
    $mac = ConvertTo-Mac $row.MAC
    if ($mac) { $known[$mac] = $row.Name }
}

# ---------------------------------------------------------------- ask the router, switches and access points
Add-Type -AssemblyName System.Security
if (-not (Test-Path $passwordFile)) { throw 'No SNMPv3 password is saved yet. Run this with -SetPassword.' }
$password = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($passwordFile), $null, 'LocalMachine'))

$seen = @{}        # hardware address -> what we know
function Get-Entry([string]$Mac) {
    if (-not $seen.ContainsKey($Mac)) { $seen[$Mac] = @{ Addresses = @{}; ArpFrom = @{}; Port = ''; PortSize = [int]::MaxValue; HostName = ''; LastDhcp = '' } }
    $seen[$Mac]
}
$failed = @()
$own = @{}         # hardware addresses of the router, switches and access points themselves
$switchPorts = @() # one entry for each switch port that has devices
foreach ($device in $settings.devices) {
    $snmp = $null
    try {
        $snmp = New-Object Snmp3($device.address, 161, $settings.snmpUser, $password)
        $arp = 0; $ports = 0

        foreach ($row in $snmp.Walk('1.3.6.1.2.1.2.2.1.6')) {
            $mac = Format-Mac $row.Value
            if ($mac -and $mac -ne '00:00:00:00:00:00') { $own[$mac] = $device.name }
        }

        # ARP table: the index ends with the IP address, the value is the hardware address
        foreach ($row in $snmp.Walk('1.3.6.1.2.1.4.22.1.2')) {
            $mac = Format-Mac $row.Value
            if (-not $mac -or $mac -eq '00:00:00:00:00:00') { continue }
            $entry = Get-Entry $mac
            $entry.Addresses[(($row.Key -split '\.')[-4..-1] -join '.')] = $true
            $entry.ArpFrom[$device.name] = $true
            $arp++
        }

        # Switch table: the index ends with the hardware address, the value is the port
        $table = @($snmp.Walk('1.3.6.1.2.1.17.7.1.2.2.1.2'))
        if (-not $table.Count) { $table = @($snmp.Walk('1.3.6.1.2.1.17.4.3.1.2')) }
        if ($table.Count) {
            $portIndex = @{}; foreach ($row in $snmp.Walk('1.3.6.1.2.1.17.1.4.1.2')) { $portIndex[$row.Key] = "$($row.Value)" }
            $portName = @{}; foreach ($row in $snmp.Walk('1.3.6.1.2.1.31.1.1.1.1')) { $portName[$row.Key] = [Text.Encoding]::UTF8.GetString($row.Value) }
            foreach ($port in $table | Where-Object { $_.Value -gt 0 } | Group-Object Value) {
                $macs = @($port.Group | ForEach-Object { Format-Mac ([byte[]](($_.Key -split '\.')[-6..-1])) } | Sort-Object -Unique)
                $label = $portName["$($portIndex[$port.Name])"]
                if (-not $label -or $label -match '^\d') { $label = "port $(if ($label) { $label } else { $port.Name })" }
                $switchPorts += [pscustomobject]@{ Switch = $device.name; Label = $label; Macs = $macs }
                $ports += $macs.Count
            }
        }
        Write-Output "$($device.name): ARP $arp, ports $ports"
    } catch {
        $failed += $device.name
        Write-Warning "$($device.name): $($_.Exception.GetBaseException().Message)"
    } finally { if ($snmp) { $snmp.Dispose() } }
}
if ($failed.Count -eq @($settings.devices).Count) { throw 'No device answered, so no report was made.' }

# A cable to another switch, the router or an access point carries many devices.
# The port with the fewest is where a device really is, or the closest we can see.
foreach ($port in $switchPorts) {
    $behind = @($port.Macs | ForEach-Object { $own[$_] } | Where-Object { $_ -and $_ -ne $port.Switch } | Sort-Object -Unique)
    foreach ($mac in $port.Macs) {
        if ($own[$mac] -eq $port.Switch) { continue }
        $entry = Get-Entry $mac
        if ($port.Macs.Count -ge $entry.PortSize) { continue }
        $entry.PortSize = $port.Macs.Count
        $entry.Port = "$($port.Switch), $($port.Label)"
        if ($behind.Count -and -not $own[$mac]) { $entry.Port += " (through $($behind -join ', '))" }
        elseif (-not $behind.Count -and $port.Macs.Count -gt 1) { $entry.Port += " (shared by $($port.Macs.Count) devices)" }
    }
}

# ---------------------------------------------------------------- DHCP log
foreach ($file in Get-ChildItem $settings.folder -Filter 'dhcp-*.log' -ErrorAction SilentlyContinue | Sort-Object Name) {
    foreach ($line in [IO.File]::ReadLines($file.FullName)) {
        # A lease line holds DHCPACK, the address, the hardware address and often a name
        if ($line -notmatch '^(\S+) .*DHCPACK\S*\s+(?:on\s+)?(\d+\.\d+\.\d+\.\d+)\s+(?:to\s+)?((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?:\s+(?!via\b)\(?([^\s()]+))?') { continue }
        $when, $address, $mac, $hostName = $Matches[1], $Matches[2], (ConvertTo-Mac $Matches[3]), $Matches[4]
        $entry = Get-Entry $mac
        $entry.LastDhcp = $when -replace 'T', ' '
        if ($hostName) { $entry.HostName = $hostName }
        if (-not $entry.ArpFrom.Count) { $entry.Addresses = @{ $address = $true } }
    }
}

# ---------------------------------------------------------------- report
$router = @($settings.devices)[0].name
$outside = 0; $noAddress = 0; $private = 0
$rows = @(foreach ($mac in $seen.Keys) {
    $entry = $seen[$mac]
    if (-not $entry.Addresses.Count) { $noAddress++; continue }
    $listed = @($entry.Addresses.Keys | Where-Object { (Test-In $_ $ranges) -or ($known[$mac] -and (Test-In $_ $mixed)) } | Sort-Object { ConvertTo-Number $_ })
    if (-not $listed.Count) {
        if (@($entry.Addresses.Keys | Where-Object { Test-In $_ $mixed }).Count) { $private++ } else { $outside++ }
        continue
    }
    $note = @()
    if (-not $known[$mac] -and ([Convert]::ToByte($mac.Substring(0, 2), 16) -band 2)) { $note += 'Private Wi-Fi address, which can change' }
    if (-not $entry.ArpFrom.Count) { $note += 'Only in the DHCP log, not connected now' }
    elseif ($router -notin $failed -and -not $entry.ArpFrom[$router] -and -not $entry.Port) { $note += "Not in the list of $router, so it may be gone" }
    [pscustomobject][ordered]@{
        'Known'            = $(if ($known[$mac]) { 'Yes' } else { 'No' })
        'Name'             = Protect-Cell $known[$mac]
        'Name it gave'     = Protect-Cell $entry.HostName
        'Address'          = $listed -join ', '
        'Hardware address' = $mac
        'Port'             = Protect-Cell $entry.Port
        'Last DHCP'        = $entry.LastDhcp
        'ARP from'         = Protect-Cell (@($entry.ArpFrom.Keys | Sort-Object) -join ', ')
        'Note'             = $note -join '; '
    }
})
$file = Join-Path $settings.folder "Network devices $(Get-Date -Format 'yyyy-MM-dd HHmmss').csv"
$rows | Sort-Object Known, Address | Export-Csv $file -NoTypeInformation -Encoding UTF8

Write-Output "Saved: $file"
Write-Output "Listed: $($rows.Count). Not in your list: $(@($rows | Where-Object Known -eq 'No').Count)."
Write-Output "Not listed: $outside outside your networks, $noAddress without an address, $private in mixed networks and not in your list."
if ($failed) { Write-Warning "No answer from: $($failed -join ', '). The report is incomplete." }
