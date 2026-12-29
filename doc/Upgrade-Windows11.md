# Upgrade-Windows11.md Help

This document provides help for the Windows 11 upgrade PowerShell script: `Upgrade-Windows11.ps1`.

## SYNOPSIS

Orchestrates the download and execution of the Windows 11 Upgrade Assistant.

## DESCRIPTION

This script performs all steps necessary to prepare for and initiate a Windows 11 upgrade. It is designed to be run as an administrator.

The script will:
1. Check for Administrator privileges.
2. Create the log directory (`C:\Temp\UpgradeLog` unless `-UpgradeLogDir` is specified).
3. Run a hardware readiness check natively (unless `-SkipReadinessCheck` is used).
4. Check that the Windows edition is Home, Pro, Pro for Workstations or Education, including N variants (unless `-SkipSKUCheck` is used). Enterprise, LTSC, Server and all other editions are blocked.
5. Check if the system has an active Windows 10 Extended Security Updates (ESU) license, which blocks the upgrade natively (unless `-SkipESUCheck` is used).
6. Download the Windows 11 Installation Assistant to `%ProgramFiles%\Upgrade-Windows11` and verify that it is signed by Microsoft.
7. Either execute the upgrade immediately (if `-UpgradeNow` is specified) or create a public desktop shortcut for a user to run the upgrade manually.

The upgrade is run quietly and will copy its logs to the log directory. The script's own messages are appended to `Upgrade-Windows11.log` in the same directory.

## PARAMETERS

*   **`-UpgradeNow`**: A switch parameter that, if present, causes the script to immediately execute the Windows 11 Installation Assistant in quiet mode.
    *   If omitted, the script will instead create a 'Upgrade Windows' shortcut on the public desktop (`C:\Users\Public\Desktop`).
*   **`-SkipReadinessCheck`**: A switch parameter that, if present, skips the Windows 11 hardware readiness check (which is performed by the `Test-Win11Readiness` function).
*   **`-SkipSKUCheck`**: A switch parameter that, if present, skips the Windows edition (SKU) check.
*   **`-SkipESUCheck`**: A switch parameter that, if present, skips checking for an active ESU license.
*   **`-UpgradeLogDir`**: The directory for the script's log file and the logs copied by the Installation Assistant. It is created if it does not exist. Defaults to `C:\Temp\UpgradeLog`.

## EXAMPLES

### Example 1: Preparation Mode (Default)

```powershell
.\Upgrade-Windows11.ps1
```
**Description:** This is the default mode. The script runs the readiness check, downloads the installer, and creates a shortcut named "Upgrade Windows" on the public desktop. No upgrade is performed at this time.

### Example 2: Immediate Upgrade mode

```powershell
.\Upgrade-Windows11.ps1 -UpgradeNow
```
**Description:** Runs the readiness check, downloads the installer, and immediately begins the Windows 11 upgrade in quiet mode.

### Example 3: Immediate Upgrade mode without Readiness Check

```powershell
.\Upgrade-Windows11.ps1 -UpgradeNow -SkipReadinessCheck
```
**Description:** Skips the hardware readiness check, downloads the installer, and immediately begins the Windows 11 upgrade in quiet mode. This is useful for testing or on machines that are known to be compatible.

## EXIT CODES

*   **`0`**: Success.
*   **`1`**: A check or step failed. See the log for the reason.
*   **Other**: With `-UpgradeNow`, a non-zero exit code from the Installation Assistant is passed through.

## NOTES

*   **Administrator Privileges**: This script requires elevated (Administrator) privileges to execute properly.
*   **Internet Connection**: An active internet connection is necessary to download the Windows 11 Installation Assistant.
*   **Hardware Readiness**: The script uses a native readiness function, largely based on Microsoft's `HardwareReadiness.ps1` script.
*   **Free Space**: At least 9 GB must be free, which is Microsoft's published prerequisite for the [Installation Assistant](https://www.microsoft.com/software-download/windows11). The system disk itself must be at least 64 GB.
*   **Secure Boot**: The PC must be capable of Secure Boot, but it does not have to be enabled. The log notes when it is off.
