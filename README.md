# Network check

A list of what is on your network, with what you don't recognize at the top. It works without a Windows DHCP server: everything comes from the router, the switches and the access points.

| Source | What it adds | How |
| --- | --- | --- |
| ARP table of the router and access points | Which address belongs to which device | SNMPv3, read-only |
| Port table of the switches | Which switch port a device is on | SNMPv3, read-only |
| DHCP log of the router (optional) | When a device last got an address, and the name it gave | Syslog, UDP port 514 |
| Your own list | The names of the devices you know | A CSV file |

The report is a CSV file that opens in Excel. The scripts never change the router, a switch or an access point.

Video: [See What's on Your Network, and on Which Port](https://youtu.be/1DVZ-ZJ0pWE), or [the Short](https://youtube.com/shorts/lgEWdVz1y0c)

## What you need

- A router, switches or access points that support SNMPv3 with SHA and AES-128
- A Windows PC on the same network, where you're a local administrator. For the DHCP log, it must always be on.

Nothing else gets installed. The SNMPv3 reader is in `Snmp3.cs`, so you can read it too.

Only check networks you manage or have permission to check.

## Get ready

1. Download the files into a folder, and read them.
2. Open Windows PowerShell as administrator. Everything below runs in this window.
3. Go to the folder with the scripts, and allow scripts in this window only:

   ```
   cd C:\Scripts\network-check
   Set-ExecutionPolicy -Scope Process RemoteSigned
   Unblock-File .\*
   ```

## Make the list

1. Turn on SNMPv3 on your equipment, with a user name and a password of at least 8 characters that you use nowhere else. In UniFi Network it's in the settings, under SNMP Monitoring. Leave version 1 and 2C off, because they send everything unencrypted. The script uses the one password for both signing and encryption, as UniFi does.
2. Make a folder that only administrators can open. The reports and the saved password go there, and the script refuses a folder that everyone can read.

   ```
   New-Item -ItemType Directory C:\ProgramData\NetworkCheck
   icacls C:\ProgramData\NetworkCheck /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

3. Copy `settings.sample.json` to `settings.json`, next to the script. Fill in your equipment with the router first, and the networks to list.
4. Copy `known-devices.sample.csv` to `C:\ProgramData\NetworkCheck\known-devices.csv`, and add the devices you know. Without it, every device counts as unknown.
5. Save the password. The script tries it on the router first, and asks again if it's refused.

   ```
   .\Get-NetworkDevices.ps1 -SetPassword
   ```

6. Make the report:

   ```
   .\Get-NetworkDevices.ps1
   ```

To open the report, copy it to a folder of your own from the same window. If you open the private folder in File Explorer and choose "Continue", Windows gives your account lasting access to it.

## Keep private devices out

- `networks` are the networks to list. Devices anywhere else are only counted.
- `mixedNetworks` are networks where work and private devices are together. There, only devices from your own list are shown, and the rest are only counted.

## Add the DHCP log

Do this on the PC that is always on. Give it a fixed address, or the router's log goes to the wrong place after a change. Then run this with your router's address:

```
.\Install-DhcpLog.ps1 -RouterAddress 192.0.2.1
```

Then have the router send its log (syslog) to this PC, UDP port 514.

In UniFi Network, that's the SIEM Server setting. On our router, DHCP messages came with "Clients", "Devices" and "Gateway" ticked in the contents, and "Debug Logs" off. The router then also sends other system messages, unencrypted. The receiver counts them and drops them.

The setup uses the private folder from above, or makes it. It adds a firewall rule that lets only the router in, and a scheduled task that runs as Local Service, an account with few rights. Only DHCP messages are saved. They're deleted after 30 days, or after the number you give with `-KeepDays`.

`received.json` in the folder shows how many messages arrived. Run the report on the same PC, so that it finds the log.

## Read the report

- **Port** says "through" when the port leads to the router or an access point. The device is then behind it, not on that port itself.
- **"Shared by"** means that the port has several devices, for example a small switch, or a PC with virtual machines.
- **"May be gone"** means that only an access point still remembers the device.
- **"Private Wi-Fi address"** means that a phone or PC made up its hardware address. It can change, so the same device can come back as a new one.
- **Last DHCP** stays empty until a device asks the router for its address again. That can take hours.

## Undo it

- Run `.\Remove-DhcpLog.ps1` as administrator. It removes the task, the firewall rule and the receiver. Add `-DeleteLogs` to delete the saved DHCP logs too.
- Turn off SNMPv3 and the log sending on your equipment.
- Delete `C:\ProgramData\NetworkCheck` when you no longer need the reports. The saved password is in that folder too.

## Good to know

- The report shows who is on your network. Keep the folder private, and tell people if your rules or local law require it.
- A switch that doesn't route has no ARP table for your devices. It gives the ports instead.
- A quiet device can be missing. Tables forget a device a few minutes after it goes silent.
- A plain switch without SNMP is invisible. Its devices all show up on one port, "shared by" several.
- Only IPv4 addresses are listed.
- Syslog isn't encrypted or signed, so keep it inside your own network.

The scripts come with no warranty.

## AI disclosure

These scripts and instructions were written with AI. We tested them on Windows 11 PCs in a small UniFi network with one router, one switch and two access points. The report's DHCP part was tested only with made-up log lines in the form our router sends. Other brands are not tested. Please read each script, and check important steps in your equipment's documentation, before you use it at work.
