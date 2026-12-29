# Upgrade-Windows11.md Help

This document provides help for the Windows 11 upgrade PowerShell script: `Upgrade-Windows11.ps1`.

## SYNOPSIS

Upgrades a computer to Windows 11 with the Windows 11 Installation Assistant or Windows Update.

## DESCRIPTION

This script performs all steps necessary to prepare for and initiate a Windows 11 upgrade. It is designed to be run as an administrator.

The script will:
1. Check for Administrator privileges.
2. Create the log directory (`C:\Temp\UpgradeLog` unless `-UpgradeLogDir` is specified).
3. Run a hardware readiness check natively (unless `-SkipReadinessCheck` is used).
4. Check that the Windows edition is Home, Pro, Pro for Workstations or Education, including N variants (unless `-SkipSKUCheck` is used). Enterprise, LTSC, Server and all other editions are blocked.
5. Check if the system has an active Windows 10 Extended Security Updates (ESU) license, which blocks the upgrade natively (unless `-SkipESUCheck` is used).

With `-UpdateMode Assistant` (the default), it will then:

6. Download the Windows 11 Installation Assistant to `%ProgramFiles%\Upgrade-Windows11` and verify that it is signed by Microsoft.
7. Create a public desktop shortcut for a user to run the upgrade manually (`-Mode Stage`), or run the Installation Assistant immediately (`-Mode Upgrade`).

With `-UpdateMode WindowsUpdate`, it will instead:

6. Search Windows Update for a Windows 11 upgrade, using the update source configured on the computer (Windows Update or WSUS).
7. Download the upgrade (`-Mode Stage`), or download and install it (`-Mode Upgrade`).

With `-Mode Check`, only the checks are run, including whether Windows Update offers Windows 11 in `WindowsUpdate` mode. Nothing is downloaded or installed.

The script never restarts the computer; a restart is needed to finish the upgrade.

The Installation Assistant is run quietly and will copy its logs to the log directory. The script's own messages are appended to `Upgrade-Windows11.log` in the same directory.

## PARAMETERS

*   **`-UpdateMode <string>`**: How to upgrade.
    *   **Valid Values**: `Assistant` (Windows 11 Installation Assistant), `WindowsUpdate` (Windows Update Agent)
    *   **Default**: `Assistant`
*   **`-Mode <string>`**: How far to go. `-Mode Upgrade` replaces the former "upgrade now" switch.
    *   `Check`: Run the checks only. Nothing is downloaded or installed.
    *   `Stage` (default): Get the upgrade ready without starting it. `Assistant` mode downloads the installer and creates an 'Upgrade Windows' shortcut on the public desktop (`C:\Users\Public\Desktop`); `WindowsUpdate` mode downloads the upgrade.
    *   `Upgrade`: Upgrade immediately.
*   **`-SkipReadinessCheck`**: A switch parameter that, if present, skips the Windows 11 hardware readiness check (which is performed by the `Test-Win11Readiness` function).
*   **`-SkipSKUCheck`**: A switch parameter that, if present, skips the Windows edition (SKU) check.
*   **`-SkipESUCheck`**: A switch parameter that, if present, skips checking for an active ESU license.
*   **`-UpgradeLogDir`**: The directory for the script's log file and the logs copied by the Installation Assistant. It is created if it does not exist. Defaults to `C:\Temp\UpgradeLog`.

## EXAMPLES

### Example 1: Stage (Default)

```powershell
.\Upgrade-Windows11.ps1
```
**Description:** This is the default mode. The script runs the readiness check, downloads the installer, and creates a shortcut named "Upgrade Windows" on the public desktop. No upgrade is performed at this time.

### Example 2: Immediate Upgrade mode

```powershell
.\Upgrade-Windows11.ps1 -Mode Upgrade
```
**Description:** Runs the readiness check, downloads the installer, and immediately begins the Windows 11 upgrade in quiet mode.

### Example 3: Immediate Upgrade mode without Readiness Check

```powershell
.\Upgrade-Windows11.ps1 -Mode Upgrade -SkipReadinessCheck
```
**Description:** Skips the hardware readiness check, downloads the installer, and immediately begins the Windows 11 upgrade in quiet mode. This is useful for testing or on machines that are known to be compatible.

### Example 4: Upgrade through Windows Update

```powershell
.\Upgrade-Windows11.ps1 -UpdateMode WindowsUpdate -Mode Upgrade
```
**Description:** Runs the readiness check, then downloads and installs the Windows 11 upgrade offered by Windows Update. Restart the computer afterwards to finish. Use `-Mode Stage` to only download it.

### Example 5: Check only

```powershell
.\Upgrade-Windows11.ps1 -Mode Check
```
**Description:** Runs the checks and reports the result without downloading or installing anything. Add `-UpdateMode WindowsUpdate` to also check whether Windows Update offers Windows 11.

## EXIT CODES

*   **`0`**: Success.
*   **`1`**: A check or step failed, or Windows Update does not offer Windows 11. See the log for the reason.
*   **Other**: With `-Mode Upgrade`, a non-zero exit code from the Installation Assistant is passed through.

## NOTES

*   **Administrator Privileges**: This script requires elevated (Administrator) privileges to execute properly.
*   **Internet Connection**: An active internet connection is necessary to download the Windows 11 Installation Assistant.
*   **Hardware Readiness**: The script uses a native readiness function, largely based on Microsoft's `HardwareReadiness.ps1` script.
*   **Free Space**: At least 9 GB must be free, which is Microsoft's published prerequisite for the [Installation Assistant](https://www.microsoft.com/software-download/windows11). The system disk itself must be at least 64 GB.
*   **Secure Boot**: The PC must be capable of Secure Boot, but it does not have to be enabled. The log notes when it is off.
*   **Windows Update**: The computer's update policy applies, so Windows 11 may not be offered because of WSUS, a target version, a deferral, paused updates or a Microsoft compatibility hold.
