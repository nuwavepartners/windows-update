# Update-WindowsUpdatePolicy.ps1

This file is for Internal Use only. It is used to generate the `Windows-UpdatePolicy.json` file, which is consumed by the `Update-Windows.ps1` script.

## PARAMETERS

### `-SkipEoL <switch>`
* Controls whether operating systems that have passed their End-of-Life date should have their updates dynamically retrieved from Microsoft Update Catalog.
* By default (`$true`), the script skips End-of-Life checks on older systems and directly copies their previous known configuration from an existing `Windows-UpdatePolicy.json`. If the existing file has no updates for that OS, it is searched anyway.
* End-of-Life dates come from endoflife.date: `windows.json` for client releases and `windows-server.json` for entries whose `Caption` contains "Server". Both are published in the policy file, as `WindowsEoL` and `WindowsServerEoL`.
* Running with `-SkipEoL:$false` will force the script to search the Microsoft Update Catalog for updates for ALL operating systems, ignoring their support lifecycle.

### `-UpdateChangelog <switch>`
* When present, creates or updates the `CHANGELOG.POLICY.md` file in the current directory.
* The changelog is formatted with the current date, listing the operating systems and their corresponding updates.

## .NET Framework Cumulative Updates

Microsoft publishes .NET Framework Cumulative Updates per installed .NET 4.x version, so one OS can have several in the same month (for example 4.8 and 4.8.1 on Windows Server 2022). The script keeps the newest update for each .NET 4.x version and adds a `NetFramework` field to it:

```json
{
  "Title": "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Microsoft server operating system version 21H2 for x64 (KB5137284)",
  "NetFramework": "4.8.1",
  "KBArticleID": "KB5137284",
  "UpdateID": "...",
  "Source": "https://catalog.s.download.windowsupdate.com/..."
}
```

`Update-Windows.ps1` only applies an update with a `NetFramework` field when it matches the installed version. Updates without the field apply to every machine running that OS. Catalog entries that bundle several .NET 4.x versions into one update are left out.

A warning is logged when the OS or .NET Framework Cumulative Update search returns nothing for an OS that is still supported; this usually means the search no longer matches the Catalog's titles.

## Policy Update Usage

```powershell
[Net.ServicePointManager]::SecurityProtocol = [System.Enum]::GetValues([System.Net.SecurityProtocolType]) | Where-Object { $_ -match 'Tls' };
& ([scriptblock]::Create((New-Object System.Net.WebClient).DownloadString('https://raw.githubusercontent.com/nuwavepartners/windows-update/main/Update-WindowsUpdatePolicy.ps1')))
```
