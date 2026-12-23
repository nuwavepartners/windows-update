# Update-WindowsNative.md Help

This document provides help for the Windows update PowerShell script: `Update-WindowsNative.ps1`.

## SYNOPSIS

This script automates the process of querying, downloading, and installing Windows updates natively using the Windows Update Agent COM objects.

## DESCRIPTION

This script leverages the native Windows Update API (`Microsoft.Update.Session`) to search for and install updates. It performs the following actions based on the provided `-Action` parameter:

*   **Checks Prerequisites**: Verifies administrator privileges and PowerShell version.
*   **Reboot Check**: Collects the installed hotfix (CBS) and Windows Update (WUS) history, logs the last reboot time, and warns if the most recent CBS or WUS update was installed after it, as a reboot may be pending.
*   **Search**: Initiates a background scan using the Windows Update Agent (`DetectNow`).
*   **List**: Queries the Windows Update API constraints for missing updates and lists what is available.
*   **Install**: Sequences a full scan, download, and installation of all applicable updates natively, tracking reboot requirements.

## PARAMETERS

*   **`-Action <string>`**: Modifies the behavior of the native Windows Update call.
    *   **Valid Values**: `Search`, `List`, `Install`
    *   **Required**: False
    *   **Default**: `Install`
*   **`-Criteria <string>`**: The query string used to search for updates (CustomCriteria Parameter Set).
    *   **Required**: False
    *   **Default**: `IsInstalled=0 AND IsHidden=0`
*   **`-IsInstalled <switch>`**: Filters to return only installed updates (BuiltCriteria Parameter Set). If omitted, searches for uninstalled updates.
    *   **Required**: False
*   **`-IsHidden <switch>`**: Filters to return only hidden updates (BuiltCriteria Parameter Set). If omitted, searches for non-hidden updates.
    *   **Required**: False
*   **`-Categories <string[]>`**: Filters updates by specified category names, e.g., 'Security Updates' (BuiltCriteria Parameter Set). Supports tab-completion in PowerShell.
    *   **Required**: False
*   **`-IsAssigned <switch>`**: Filters updates to include only those assigned for deployment (BuiltCriteria Parameter Set).
    *   **Required**: False
*   **`-UpdateId <string[]>`**: Filters updates by their specific unique GUIDs (BuiltCriteria Parameter Set).
    *   **Required**: False
*   **`-Reboot <switch>`**: Restarts the computer at the end of the run if the installed updates require it (all Parameter Sets). Without this switch the script only logs that a reboot is needed.
    *   **Required**: False

## EXAMPLES

### Example 1: Installing Updates via Native API (Default)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [System.Enum]::GetValues([System.Net.SecurityProtocolType]) | Where-Object { $_ -match 'Tls' };
& ([scriptblock]::Create((New-Object System.Net.WebClient).DownloadString('https://raw.githubusercontent.com/nuwavepartners/windows-update/main/Update-WindowsNative.ps1')))
```

### Example 2: Finding Available Updates via Native API

```powershell
.\Update-WindowsNative.ps1 -Action List
```

## NOTES

*   **Administrator Privileges**: This script must be run in a PowerShell session with elevated (Administrator) privileges.
*   **PowerShell Version**: Requires PowerShell version 3.0 or higher.
*   **Internet Connection**: An active internet connection is necessary to download the Windows updates.
*   **`-WhatIf` / `-Confirm`**: Supported for `-Action Install` — downloading and installing is gated behind `ShouldProcess`.
