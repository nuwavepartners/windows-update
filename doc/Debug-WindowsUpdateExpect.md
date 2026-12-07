# Debug-WindowsUpdateExpect.md Help

This document provides help for the Windows Update diagnostic PowerShell script: `Debug-WindowsUpdateExpect.ps1`.

## SYNOPSIS

Diagnoses how Windows Update is configured on a machine, and what it should be expected to do.

## DESCRIPTION

A read-only, first-pass diagnostic for a machine that has not installed updates or upgrades for long enough that IT Support is being asked what is wrong. It changes nothing on the machine, and is not an exhaustive inspection of every Windows Update setting.

Lines logged at `WARN` or `ERROR` are findings that change what Windows Update will do. They are repeated at the end of the run, followed by a plain-language "What to expect" summary.

The script inspects:

*   **Operating System**: Edition and release, LTSC/LTSB detection, end-of-servicing date (from `Windows-UpdatePolicy.json`), Extended Security Updates licensing, newer releases, uptime, pending reboot, free disk space, and metered network connections.
*   **Services**: Windows Update (`wuauserv`) and the services it depends on (`BITS`, `CryptSvc`, `TrustedInstaller`, `UsoSvc`, `DoSvc`), the Configuration Manager client, and the scheduled tasks that start automatic scans.
*   **Policy**: Group Policy, MDM, and local settings. Every value under the Windows Update policy keys is logged at `VERBOSE`; findings are raised for:
    *   `DisableWindowsUpdateAccess`, `NoWindowsUpdate`, `SetDisableUXWUAccess`
    *   WSUS (`UseWUServer` / `WUServer`), including a reachability test of the server
    *   `NoAutoUpdate` / `AUOptions`, and the MDM `AllowAutoUpdate` / `AllowUpdateService` policies
    *   Feature and quality update deferrals and pauses (policy, or paused by a user in Settings)
*   **Feature Update Eligibility**: Target release version pins (`TargetReleaseVersion`), `DisableOSUpgrade`, and the Windows compatibility appraisal results - hardware requirement failures (`RedReason`) and Microsoft safeguard holds (`GatedBlockId`).
*   **Windows Update Agent**: Uses the same COM API as `Update-WindowsNative.ps1`, so a failure here predicts a failure there. Reports registered update services, last successful scan, update history, recent failed installs, and runs a scan listing **pending** and **hidden** updates. Only updates classified as `Critical Updates`, `Security Updates`, `Updates`, or `Upgrades` count as pending; available updates in any other category (drivers, update rollups, definition updates, ...) are not normally installed automatically, and are listed at `VERBOSE` as expected.

## PARAMETERS

*   **`-PolicyUri <string>`**: Location of the `Windows-UpdatePolicy.json` file, used only for its Windows end-of-servicing dates.
    *   **Required**: False
    *   **Default**: `https://raw.githubusercontent.com/nuwavepartners/windows-update/main/Windows-UpdatePolicy.json`
*   **`-SkipOnlineScan <switch>`**: Search the local Windows Update cache instead of contacting the update service. Faster, but does not prove the machine can reach its update source, and may list stale results.
    *   **Required**: False
*   **`-StaleDays <int>`**: Number of days without a successful scan or update installation before it is reported as a finding.
    *   **Required**: False
    *   **Default**: `45`

## EXAMPLES

### Example 1: Diagnose a machine

```powershell
[Net.ServicePointManager]::SecurityProtocol = [System.Enum]::GetValues([System.Net.SecurityProtocolType]) | Where-Object { $_ -match 'Tls' };
& ([scriptblock]::Create((New-Object System.Net.WebClient).DownloadString('https://raw.githubusercontent.com/nuwavepartners/windows-update/main/Debug-WindowsUpdateExpect.ps1')))
```

### Example 2: Diagnose without contacting the update service

```powershell
.\Debug-WindowsUpdateExpect.ps1 -SkipOnlineScan
```

## NOTES

*   **Administrator Privileges**: Recommended. The script warns and continues without them, but some checks may be incomplete.
*   **PowerShell Version**: Requires PowerShell version 3.0 or higher.
*   **Read-only**: No settings, services, or updates are changed. The online scan is the same check the Settings app performs.
*   **Log File**: Output is also appended to `$env:TEMP\Debug-WindowsUpdateExpect.log`.
*   **Appraisal results**: Hardware and safeguard-hold findings come from the Microsoft Compatibility Appraiser's last run on the machine; they can be out of date, or missing if the appraiser has not run.
