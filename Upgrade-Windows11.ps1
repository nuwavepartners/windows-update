<#
.SYNOPSIS
Upgrades a computer to Windows 11 with the Windows 11 Installation Assistant or Windows Update.
.DESCRIPTION
This script performs all steps necessary to prepare for and initiate a Windows 11 upgrade.
It is designed to be run as an administrator.

The script will:
1. Check for Administrator privileges.
2. Create the log directory ('C:\Temp\UpgradeLog' unless -UpgradeLogDir is specified).
3. Run a hardware readiness check (unless -SkipReadinessCheck is used).
4. Check that the Windows edition is Home, Pro, Pro for Workstations or Education (unless -SkipSKUCheck is used).
5. Check that there is no active Windows 10 Extended Security Updates (ESU) license (unless -SkipESUCheck is used).
With -UpdateMode Assistant (the default), it will then:
6. Download the Windows 11 Installation Assistant to '%ProgramFiles%\Upgrade-Windows11' and verify that it
   is signed by Microsoft.
7. Create a public desktop shortcut for a user to run the upgrade manually (-Mode Stage), or run the
   Installation Assistant immediately (-Mode Upgrade).

With -UpdateMode WindowsUpdate, it will instead:
6. Search Windows Update for a Windows 11 upgrade, using the update source configured on the computer.
7. Download the upgrade (-Mode Stage), or download and install it (-Mode Upgrade).

With -Mode Check, only the checks are run, including whether Windows Update offers Windows 11 in
WindowsUpdate mode. Nothing is downloaded or installed.

The script never restarts the computer; a restart is needed to finish the upgrade.

The Installation Assistant is run quietly and will copy its logs to the log directory. This script's own
messages are appended to 'Upgrade-Windows11.log' in the same directory.
.PARAMETER UpdateMode
How to upgrade: 'Assistant' (default) uses the Windows 11 Installation Assistant, and 'WindowsUpdate'
uses the Windows Update Agent.
.PARAMETER Mode
How far to go:
- Check: run the checks only. Nothing is downloaded or installed.
- Stage (default): get the upgrade ready without starting it. Assistant mode downloads the installer and
  creates an 'Upgrade Windows' shortcut on the public desktop; WindowsUpdate mode downloads the upgrade.
- Upgrade: upgrade immediately.
.PARAMETER SkipReadinessCheck
A switch parameter that, if present, skips the Windows 11 hardware readiness check
(which is performed by the Test-Win11Readiness function).
.PARAMETER SkipSKUCheck
A switch parameter that, if present, skips the Windows edition (SKU) check.
.PARAMETER SkipESUCheck
A switch parameter that, if present, skips the check for an active ESU license.
.PARAMETER UpgradeLogDir
The directory for this script's log file and the logs copied by the Installation Assistant.
It is created if it does not exist. Defaults to 'C:\Temp\UpgradeLog'.
.EXAMPLE
    .\Upgrade-Windows11.ps1

Description:
This is the default mode. The script runs the readiness check, downloads the installer,
and creates a shortcut named 'Upgrade Windows' on the public desktop.
No upgrade is performed at this time.
.EXAMPLE
    .\Upgrade-Windows11.ps1 -Mode Check

Description:
Runs the checks and reports the result without downloading or installing anything.
.EXAMPLE
    .\Upgrade-Windows11.ps1 -Mode Upgrade

Description:
Runs the readiness check, downloads the installer, and immediately begins the
Windows 11 upgrade in quiet mode.
.EXAMPLE
    .\Upgrade-Windows11.ps1 -Mode Upgrade -SkipReadinessCheck

Description:
Skips the hardware readiness check, downloads the installer, and immediately begins
the Windows 11 upgrade in quiet mode. This is useful for testing or on machines
that are known to be compatible.
.EXAMPLE
    .\Upgrade-Windows11.ps1 -UpdateMode WindowsUpdate -Mode Upgrade

Description:
Runs the readiness check, then downloads and installs the Windows 11 upgrade offered by Windows Update.
.NOTES
Author:         Chris Stone
Version:        2.0.0
Exit Code:      0 = success, 1 = a check or step failed, or Windows Update does not offer Windows 11.
                With -Mode Upgrade, a non-zero exit code from the Installation Assistant is passed through.
Dependencies:   This script requires the following functions to be defined in the same scope:
                - Test-Win11Readiness
                - Resolve-UrlFinalFileName
Requirements:   Must be run with Administrator privileges.
Signing:        This file previously carried an embedded Authenticode signature block. Any edit to
                the script body invalidates that signature (PowerShell's signing model covers the
                whole file), so the block was removed rather than left stale/HashMismatch. Re-sign
                before distributing under an AllSigned/RemoteSigned execution policy that requires it.
.LINK
Based on the Microsoft HardwareReadiness script.
#>

[CmdletBinding()]
param(
	[ValidateSet('Assistant', 'WindowsUpdate')]
	[string]$UpdateMode = 'Assistant',
	[ValidateSet('Check', 'Stage', 'Upgrade')]
	[string]$Mode = 'Stage',
	[switch]$SkipReadinessCheck,
	[switch]$SkipSKUCheck,
	[switch]$SkipESUCheck,
	[ValidateNotNullOrEmpty()]
	[string]$UpgradeLogDir = 'C:\Temp\UpgradeLog'
)

#region --- Helper Functions ---

function Write-Log {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Message,
		[ValidateSet('VERBOSE', 'INFO', 'WARN', 'ERROR')]
		[string]$Level = 'INFO',
		[hashtable]$ColorMap = @{
			VERBOSE = 'DarkGray'
			INFO    = 'Green'
			WARN    = 'Yellow'
			ERROR   = 'Red'
		},
		[string]$LogDir = $UpgradeLogDir,
		[string]$LogFileName = 'Upgrade-Windows11.log'
	)
	$FormattedMessage = ('{0} [{1}] {2}' -f (Get-Date -Format 's'), $Level, $Message)

	if ([Environment]::GetCommandLineArgs() -match '^-noni') {
		[Console]::WriteLine($FormattedMessage)
	} else {
		Write-Host $FormattedMessage -ForegroundColor $ColorMap[$Level]
	}

	# A logging failure is reported but must never stop the upgrade
	try {
		if (-not (Test-Path -LiteralPath $LogDir -PathType Container)) {
			New-Item -Path $LogDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
		}
		Add-Content -LiteralPath (Join-Path -Path $LogDir -ChildPath $LogFileName -ErrorAction Stop) -Value $FormattedMessage -Encoding UTF8 -ErrorAction Stop
	} catch {
		Write-Warning -Message ('Could not write to log file in {0}: {1}' -f $LogDir, $_.Exception.Message)
	}
}

function Exit-Script {
	# Reports the exit code to the caller. 'exit' is only used when running from a file, because it would
	# close a pasted or in-process session; always follow a call to this function with 'return'.
	param(
		[Parameter(Mandatory = $true)]
		[int]$Code
	)
	$global:LASTEXITCODE = $Code
	if ($PSCommandPath) { exit $Code }
}

function Resolve-UrlFinalFileName {
	<#
.SYNOPSIS
    Resolves a URL to its final destination and gets the filename from the path.
.DESCRIPTION
    Uses System.Net.HttpWebRequest to send a 'HEAD' request, which is
    more efficient as it doesn't download the file body. It follows all
    redirects and gets the filename from the ResponseUri.
.PARAMETER Url
    The URL to resolve.
.EXAMPLE
    Resolve-UrlFinalFileName -Url 'https://go.microsoft.com/fwlink/?linkid=2171764'

    # Output: Windows11InstallationAssistant.exe
.RETURNS
    [string] The filename from the final URL path.
#>
	[CmdletBinding()]
	param (
		[Parameter(Mandatory = $true, ValueFromPipeline = $true)]
		[string]$Url
	)

	$response = $null
	try {
		# Create the request
		$request = [System.Net.WebRequest]::Create($Url)
		$request.Method = 'HEAD'         # Efficient: only get headers
		$request.AllowAutoRedirect = $true # Automatically follow redirects

		Write-Verbose -Message ('Sending HEAD request to {0}' -f $Url)
		$response = $request.GetResponse()

		# The 'ResponseUri' property contains the final URL after all redirects
		$finalUri = $response.ResponseUri
		Write-Verbose -Message ('Final URL resolved to: {0}' -f $finalUri.AbsoluteUri)

		# Use .NET's Path class to reliably get the filename
		return [System.IO.Path]::GetFileName($finalUri.LocalPath)
	} catch {
		Write-Error -Message ('Failed to resolve URL ''{0}'': {1}' -f $Url, $_.Exception.Message)
	} finally {
		# Clean up the response
		if ($null -ne $response) {
			$response.Close()
		}
	}
}

function Invoke-WindowsUpdateUpgrade {
	# Finds the Windows 11 upgrade with the Windows Update Agent, then downloads (Stage) or also installs it (Upgrade).
	# Returns the script's exit code: 0 = success, 1 = failed or not offered.
	param(
		[Parameter(Mandatory = $true)]
		[ValidateSet('Check', 'Stage', 'Upgrade')]
		[string]$Mode
	)
	$ResultCodeMap = @{ 0 = 'Not Started'; 1 = 'In Progress'; 2 = 'Succeeded'; 3 = 'Succeeded with Errors'; 4 = 'Failed'; 5 = 'Aborted' }
	$Step = 'search Windows Update'
	try {
		$Session = New-Object -ComObject 'Microsoft.Update.Session' -ErrorAction Stop
		$Session.ClientApplicationID = 'Upgrade-Windows11'

		# The 'Upgrades' category also contains Windows 10 feature updates, so the title is checked too
		Write-Log -Message 'Searching Windows Update for a Windows 11 upgrade...' -Level INFO
		$SearchResult = $Session.CreateUpdateSearcher().Search("IsInstalled=0 AND IsHidden=0 AND CategoryIDs contains '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'")
		if ($SearchResult.ResultCode -notin 2, 3) {
			Write-Log -Message ('The Windows Update search did not complete: {0}.' -f $ResultCodeMap[[int]$SearchResult.ResultCode]) -Level ERROR
			return 1
		}
		$Offered = @($SearchResult.Updates | Where-Object { $_ })
		foreach ($Item in $Offered) { Write-Log -Message ('  Offered: {0}' -f $Item.Title) -Level INFO }

		# Upgrades must be installed on their own, so only the newest version is used
		$Update = $Offered | Where-Object { $_.Title -match 'Windows 11' } | Sort-Object -Property Title -Descending | Select-Object -First 1
		if ($null -eq $Update) {
			Write-Log -Message 'Windows Update is not offering Windows 11 to this PC. Possible causes are update policy (WSUS, a target version or a deferral), paused updates, or a compatibility hold by Microsoft.' -Level ERROR
			return 1
		}
		Write-Log -Message ('  [PASS] Windows Update offers: {0}' -f $Update.Title) -Level INFO

		if ($Mode -eq 'Check') {
			Write-Log -Message '  Action: Mode is Check. Nothing was downloaded or installed.' -Level INFO
			return 0
		}

		$Step = 'prepare the upgrade'
		if ($Mode -eq 'Upgrade') {
			# Checked before the download so that a blocked installation fails early
			$Installer = $Session.CreateUpdateInstaller()
			if ($Installer.IsBusy) {
				Write-Log -Message 'Windows Update is already installing something. Try again when it has finished.' -Level ERROR
				return 1
			}
			if ($Installer.RebootRequiredBeforeInstallation) {
				Write-Log -Message 'A restart is pending. Restart the PC, then run this script again.' -Level ERROR
				return 1
			}
		}
		if (-not $Update.EulaAccepted) { $Update.AcceptEula() | Out-Null }
		$Collection = New-Object -ComObject 'Microsoft.Update.UpdateColl' -ErrorAction Stop
		$Collection.Add($Update) | Out-Null

		$Step = 'download the upgrade'
		Write-Log -Message ('Downloading {0}. This can take a long time...' -f $Update.Title) -Level INFO
		$Downloader = $Session.CreateUpdateDownloader()
		$Downloader.Updates = $Collection
		$Result = $Downloader.Download()
		if ($Result.ResultCode -ne 2) {
			Write-Log -Message ('The download did not succeed: {0} (0x{1:X8}).' -f $ResultCodeMap[[int]$Result.ResultCode], [int]$Result.GetUpdateResult(0).HResult) -Level ERROR
			return 1
		}
		Write-Log -Message '  [PASS] Download complete.' -Level INFO

		if ($Mode -eq 'Stage') {
			Write-Log -Message '  Action: Mode is Stage. The upgrade is downloaded but not installed. Use -Mode Upgrade to install it.' -Level INFO
			return 0
		}

		$Step = 'install the upgrade'
		Write-Log -Message ('Installing {0}. This can take a long time...' -f $Update.Title) -Level INFO
		$Installer.Updates = $Collection
		$Result = $Installer.Install()
		if ($Result.ResultCode -ne 2) {
			Write-Log -Message ('The installation did not succeed: {0} (0x{1:X8}).' -f $ResultCodeMap[[int]$Result.ResultCode], [int]$Result.GetUpdateResult(0).HResult) -Level ERROR
			return 1
		}

		# Without Commit, Windows does not finish a feature update during the restart. It must only be called once.
		$Step = 'finalize the upgrade'
		$Installer.Commit(0) | Out-Null
		Write-Log -Message '  [PASS] The upgrade is installed and ready. Restart the PC to finish it.' -Level INFO
		return 0
	} catch {
		Write-Log -Message ('Failed to {0}. Error: {1}' -f $Step, $_.Exception.Message) -Level ERROR
		return 1
	}
}

#endregion

#=============================================================================================================================
#
# The function Test-Win11Readiness is substantially based on the HardwareReadiness.ps1 script from Microsoft
#
# Script Name:     HardwareReadiness.ps1
# Description:     This task would run a full hardware assessment test on the endpoint and provide a detailed output for the results.
#                  In case of failure, returns non zero error code along with error message.

# This script is not supported under any Microsoft standard support program or service and is distributed under the MIT license

# Copyright (C) 2021 Microsoft Corporation

# Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation
# files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy,
# modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software
# is furnished to do so, subject to the following conditions:

# The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
# WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
# COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
# ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

#=============================================================================================================================

function Test-Win11Readiness {
	[CmdletBinding()]
	param()

	$exitCode = 0

	[int]$MinOSDiskSizeGB = 64
	[int]$MinFreeSpaceGB = 9 # Published prerequisite of the Installation Assistant
	[int]$MinMemoryGB = 4
	[Uint32]$MinClockSpeedMHz = 1000
	[Uint32]$MinLogicalCores = 2
	[Uint16]$RequiredAddressWidth = 64

	$PASS_STRING = "PASS"
	$FAIL_STRING = "FAIL"
	$FAILED_TO_RUN_STRING = "FAILED TO RUN"
	$UNDETERMINED_CAPS_STRING = "UNDETERMINED"
	$UNDETERMINED_STRING = "Undetermined"
	$CAPABLE_STRING = "Capable"
	$NOT_CAPABLE_STRING = "Not capable"
	$CAPABLE_CAPS_STRING = "CAPABLE"
	$NOT_CAPABLE_CAPS_STRING = "NOT CAPABLE"
	$STORAGE_STRING = "Storage"
	$OS_DISK_SIZE_STRING = "OSDiskSize"
	$MEMORY_STRING = "Memory"
	$SYSTEM_MEMORY_STRING = "System_Memory"
	$GB_UNIT_STRING = "GB"
	$TPM_STRING = "TPM"
	$TPM_VERSION_STRING = "TPMVersion"
	$PROCESSOR_STRING = "Processor"
	$SECUREBOOT_STRING = "SecureBoot"
	$I7_7820HQ_CPU_STRING = "i7-7820hq CPU"
	$OS_VERSION = "version"
	$OS_VERSION_STRING = "OsVersion"
	$OS_SECURITY_UPDATE_STRING = "LastSecurityUpdateInstalled"
	$OS_SECURITY_InstalledOn_String = "InstalledOn"


	# 0=name of check, 1=attribute checked, 2=value, 3=PASS/FAIL/UNDETERMINED
	$logFormat = '{0}: {1}={2} :: {3}; '

	# 0=name of check, 1=attribute checked, 2=value, 3=unit of the value, 4=PASS/FAIL/UNDETERMINED
	$logFormatWithUnit = '{0}: {1}={2}{3} :: {4}; '

	# 0=exception.
	$logFormatException = '{0}; '

	# 0=name of check, 1= attribute checked and its value, 2=PASS/FAIL/UNDETERMINED
	$logFormatWithBlob = '{0}: {1} :: {2}; '

	# returnReason is a list of plain-language problems, one per failed or incomplete check.
	# return returnCode is -1 when an exception is thrown. 1 if the value does not meet requirements. 0 if successful. -2 default, script didn't run.
	$outObject = @{ returnCode = -2; returnResult = $FAILED_TO_RUN_STRING; returnReason = @(); logging = "" }

	# NOT CAPABLE(1) state takes precedence over UNDETERMINED(-1) state
	function Private:UpdateReturnCode {
		param(
			[Parameter(Mandatory = $true)]
			[ValidateRange(-2, 1)]
			[int] $ReturnCode
		)

		switch ($ReturnCode) {

			0 {
				if ($outObject.returnCode -eq -2) {
					$outObject.returnCode = $ReturnCode
				}
			}
			1 {
				$outObject.returnCode = $ReturnCode
			}
			-1 {
				if ($outObject.returnCode -ne 1) {
					$outObject.returnCode = $ReturnCode
				}
			}
		}
	}

	# Check for Os Version Pre-Requisite

	try {
		# check if os is server or windows 7
		$productType = (Get-CimInstance -ClassName Win32_OperatingSystem).ProductType
		$installedOs = (Get-CimInstance win32_operatingsystem | Select-Object Caption).Caption

		if ($productType -ne 1) {
			$outObject.returnCode = 1
			$outObject.returnReason += "$installedOs is not a workstation edition of Windows."
			$outObject.logging += $logFormatWithBlob -f 'OS ProductType', "Installed OS '$installedOs' (ProductType=$productType) is not a Workstation", $FAIL_STRING
			return $outObject
		} elseif ($installedOs -imatch "Windows 7") {
			$outObject.returnCode = 1
			$outObject.returnReason += "$installedOs cannot be upgraded directly to Windows 11."
			$outObject.logging += $logFormatWithBlob -f 'OS ProductType', "Installed OS '$installedOs' is not supported", $FAIL_STRING
			return $outObject
		}
	} catch {
		$outObject.returnCode = -1
		$outObject.returnReason += "The Windows product type could not be checked: $($_.Exception.Message)"
		$outObject.logging += $logFormatWithBlob -f 'OS ProductType', $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		return $outObject
	}

	$Source = @"
using Microsoft.Win32;
using System;
using System.Runtime.InteropServices;

    public class CpuFamilyResult
    {
        public bool IsValid { get; set; }
        public string Message { get; set; }
    }

    public class CpuFamily
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct SYSTEM_INFO
        {
            public ushort ProcessorArchitecture;
            ushort Reserved;
            public uint PageSize;
            public IntPtr MinimumApplicationAddress;
            public IntPtr MaximumApplicationAddress;
            public IntPtr ActiveProcessorMask;
            public uint NumberOfProcessors;
            public uint ProcessorType;
            public uint AllocationGranularity;
            public ushort ProcessorLevel;
            public ushort ProcessorRevision;
        }

        [DllImport("kernel32.dll")]
        internal static extern void GetNativeSystemInfo(ref SYSTEM_INFO lpSystemInfo);

        public enum ProcessorFeature : uint
        {
            ARM_SUPPORTED_INSTRUCTIONS = 34
        }

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool IsProcessorFeaturePresent(ProcessorFeature processorFeature);

        private const ushort PROCESSOR_ARCHITECTURE_X86 = 0;
        private const ushort PROCESSOR_ARCHITECTURE_ARM64 = 12;
        private const ushort PROCESSOR_ARCHITECTURE_X64 = 9;

        private const string INTEL_MANUFACTURER = "GenuineIntel";
        private const string AMD_MANUFACTURER = "AuthenticAMD";
        private const string QUALCOMM_MANUFACTURER = "Qualcomm Technologies Inc";

        public static CpuFamilyResult Validate(string manufacturer, ushort processorArchitecture)
        {
            CpuFamilyResult cpuFamilyResult = new CpuFamilyResult();

            if (string.IsNullOrWhiteSpace(manufacturer))
            {
                cpuFamilyResult.IsValid = false;
                cpuFamilyResult.Message = "Manufacturer is null or empty";
                return cpuFamilyResult;
            }

            string registryPath = "HKEY_LOCAL_MACHINE\\Hardware\\Description\\System\\CentralProcessor\\0";
            SYSTEM_INFO sysInfo = new SYSTEM_INFO();
            GetNativeSystemInfo(ref sysInfo);

            switch (processorArchitecture)
            {
                case PROCESSOR_ARCHITECTURE_ARM64:

                    if (manufacturer.Equals(QUALCOMM_MANUFACTURER, StringComparison.OrdinalIgnoreCase))
                    {
                        bool isArmv81Supported = IsProcessorFeaturePresent(ProcessorFeature.ARM_SUPPORTED_INSTRUCTIONS);

                        if (!isArmv81Supported)
                        {
                            string registryName = "CP 4030";
                            long registryValue = (long)Registry.GetValue(registryPath, registryName, -1);
                            long atomicResult = (registryValue >> 20) & 0xF;

                            if (atomicResult >= 2)
                            {
                                isArmv81Supported = true;
                            }
                        }

                        cpuFamilyResult.IsValid = isArmv81Supported;
                        cpuFamilyResult.Message = isArmv81Supported ? "" : "Processor does not implement ARM v8.1 atomic instruction";
                    }
                    else
                    {
                        cpuFamilyResult.IsValid = false;
                        cpuFamilyResult.Message = "The processor isn't currently supported for Windows 11";
                    }

                    break;

                case PROCESSOR_ARCHITECTURE_X64:
                case PROCESSOR_ARCHITECTURE_X86:

                    int cpuFamily = sysInfo.ProcessorLevel;
                    int cpuModel = (sysInfo.ProcessorRevision >> 8) & 0xFF;
                    int cpuStepping = sysInfo.ProcessorRevision & 0xFF;

                    if (manufacturer.Equals(INTEL_MANUFACTURER, StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            cpuFamilyResult.IsValid = true;
                            cpuFamilyResult.Message = "";

                            if (cpuFamily >= 6 && cpuModel <= 95 && !(cpuFamily == 6 && cpuModel == 85))
                            {
                                cpuFamilyResult.IsValid = false;
                                cpuFamilyResult.Message = "";
                            }
                            else if (cpuFamily == 6 && (cpuModel == 142 || cpuModel == 158) && cpuStepping == 9)
                            {
                                string registryName = "Platform Specific Field 1";
                                int registryValue = (int)Registry.GetValue(registryPath, registryName, -1);

                                if ((cpuModel == 142 && registryValue != 16) || (cpuModel == 158 && registryValue != 8))
                                {
                                    cpuFamilyResult.IsValid = false;
                                }
                                cpuFamilyResult.Message = "PlatformId " + registryValue;
                            }
                        }
                        catch (Exception ex)
                        {
                            cpuFamilyResult.IsValid = false;
                            cpuFamilyResult.Message = "Exception:" + ex.GetType().Name;
                        }
                    }
                    else if (manufacturer.Equals(AMD_MANUFACTURER, StringComparison.OrdinalIgnoreCase))
                    {
                        cpuFamilyResult.IsValid = true;
                        cpuFamilyResult.Message = "";

                        if (cpuFamily < 23 || (cpuFamily == 23 && (cpuModel == 1 || cpuModel == 17)))
                        {
                            cpuFamilyResult.IsValid = false;
                        }
                    }
                    else
                    {
                        cpuFamilyResult.IsValid = false;
                        cpuFamilyResult.Message = "Unsupported Manufacturer: " + manufacturer + ", Architecture: " + processorArchitecture + ", CPUFamily: " + sysInfo.ProcessorLevel + ", ProcessorRevision: " + sysInfo.ProcessorRevision;
                    }

                    break;

                default:
                    cpuFamilyResult.IsValid = false;
                    cpuFamilyResult.Message = "Unsupported CPU category. Manufacturer: " + manufacturer + ", Architecture: " + processorArchitecture + ", CPUFamily: " + sysInfo.ProcessorLevel + ", ProcessorRevision: " + sysInfo.ProcessorRevision;
                    break;
            }
            return cpuFamilyResult;
        }
    }
"@

	# Storage - OS drive
	try {
		$osDrive = Get-CimInstance -Class Win32_OperatingSystem | Select-Object -Property SystemDrive
		$osDriveSize = Get-CimInstance -Class Win32_LogicalDisk -Filter "DeviceID='$($osDrive.SystemDrive)'" | Select-Object @{Name = "SizeGB"; Expression = { $_.Size / 1GB -as [int] } }
		$freeSpaceGB = (Get-CimInstance -Class Win32_LogicalDisk -Filter "DeviceID='$($osDrive.SystemDrive)'" | Select-Object @{Name = "FreeSpaceGB"; Expression = { $_.FreeSpace / 1GB -as [int] } }).FreeSpaceGB
		if ($null -eq $osDriveSize) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "The size of the system disk could not be read."
			$outObject.logging += "Storage: Storage is null :: FAIL; "
		} elseif ($osDriveSize.SizeGB -lt $MinOSDiskSizeGB) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "The system disk is $($osDriveSize.SizeGB) GB; at least $MinOSDiskSizeGB GB is required."
			$outObject.logging += "Storage: OSDiskSize=$($osDriveSize.SizeGB)GB :: FAIL; "
		} else {
			$outObject.logging += "Storage: OSDiskSize=$($osDriveSize.SizeGB)GB :: PASS; "
			UpdateReturnCode -ReturnCode 0
		}
	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The size of the system disk could not be checked: $($_.Exception.Message)"
		$outObject.logging += "Storage: OSDiskSize=Undetermined :: UNDETERMINED; "
		$outObject.logging += "$($_.Exception.GetType().Name) $($_.Exception.Message); "
	}

	# Storage - Free Diskspace
	try {
		$osDrive = Get-CimInstance -Class Win32_OperatingSystem | Select-Object -Property SystemDrive
		$osDriveSize = Get-CimInstance -Class Win32_LogicalDisk -Filter "DeviceID='$($osDrive.SystemDrive)'" | Select-Object @{Name = "SizeGB"; Expression = { $_.Size / 1GB -as [int] } }
		$freeSpaceGB = (Get-CimInstance -Class Win32_LogicalDisk -Filter "DeviceID='$($osDrive.SystemDrive)'" | Select-Object @{Name = "FreeSpaceGB"; Expression = { $_.FreeSpace / 1GB -as [int] } }).FreeSpaceGB

		if ($null -eq $freeSpaceGB) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "The free space on the system disk could not be read."
			$outObject.logging += "FreeSpace: FreeSpace is null :: FAIL; "
		} elseif ($freeSpaceGB -lt $MinFreeSpaceGB) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "The system disk has $freeSpaceGB GB free; at least $MinFreeSpaceGB GB is required."
			$outObject.logging += "FreeSpace: FreeSpace=$($freeSpaceGB)GB, minimum is $($MinFreeSpaceGB)GB :: FAIL; "
		} else {
			$outObject.logging += "FreeSpace: FreeSpace=$($freeSpaceGB)GB :: PASS; "
			UpdateReturnCode -ReturnCode 0
		}
	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The free space on the system disk could not be checked: $($_.Exception.Message)"
		$outObject.logging += "FreeSpace: FreeSpace=Undetermined :: UNDETERMINED; "
		$outObject.logging += "$($_.Exception.GetType().Name) $($_.Exception.Message); "
	}

	# Memory (bytes)
	try {
		$memory = Get-CimInstance Win32_PhysicalMemory | Measure-Object -Property Capacity -Sum | Select-Object @{Name = "SizeGB"; Expression = { $_.Sum / 1GB -as [int] } }

		if ($null -eq $memory) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "The amount of memory could not be read."
			$outObject.logging += $logFormatWithBlob -f $MEMORY_STRING, "Memory is null", $FAIL_STRING
			$exitCode = 1
		} elseif ($memory.SizeGB -lt $MinMemoryGB) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "The PC has $($memory.SizeGB) GB of memory; at least $MinMemoryGB GB is required."
			$outObject.logging += $logFormatWithUnit -f $MEMORY_STRING, $SYSTEM_MEMORY_STRING, ($memory.SizeGB), $GB_UNIT_STRING, $FAIL_STRING
			$exitCode = 1
		} else {
			$outObject.logging += $logFormatWithUnit -f $MEMORY_STRING, $SYSTEM_MEMORY_STRING, ($memory.SizeGB), $GB_UNIT_STRING, $PASS_STRING
			UpdateReturnCode -ReturnCode 0
		}
	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The amount of memory could not be checked: $($_.Exception.Message)"
		$outObject.logging += $logFormat -f $MEMORY_STRING, $SYSTEM_MEMORY_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		$exitCode = 1
	}

	# TPM
	try {
		$tpm = Get-Tpm

		if ($null -eq $tpm) {
			UpdateReturnCode -ReturnCode 1
			$outObject.returnReason += "No TPM information was returned; TPM 2.0 is required."
			$outObject.logging += $logFormatWithBlob -f $TPM_STRING, "TPM is null", $FAIL_STRING
			$exitCode = 1
		} elseif ($tpm.TpmPresent) {
			$tpmVersion = Get-CimInstance -Class Win32_Tpm -Namespace root\CIMV2\Security\MicrosoftTpm | Select-Object -Property SpecVersion

			if ($null -eq $tpmVersion.SpecVersion) {
				UpdateReturnCode -ReturnCode 1
				$outObject.returnReason += "The TPM version could not be read; TPM 2.0 is required."
				$outObject.logging += $logFormat -f $TPM_STRING, $TPM_VERSION_STRING, "null", $FAIL_STRING
				$exitCode = 1
			} elseif (($tpmVersion.SpecVersion.Split(",")[0] -as [int]) -lt 2) {
				UpdateReturnCode -ReturnCode 1
				$outObject.returnReason += "The TPM is version $($tpmVersion.SpecVersion.Split(',')[0]); version 2.0 is required."
				$outObject.logging += $logFormat -f $TPM_STRING, $TPM_VERSION_STRING, ($tpmVersion.SpecVersion), $FAIL_STRING
				$exitCode = 1
			} else {
				$outObject.logging += $logFormat -f $TPM_STRING, $TPM_VERSION_STRING, ($tpmVersion.SpecVersion), $PASS_STRING
				UpdateReturnCode -ReturnCode 0
			}
		} else {
			if ($tpm.GetType().Name -eq "String") {
				UpdateReturnCode -ReturnCode -1
				$outObject.returnReason += "The TPM could not be checked: $tpm"
				$outObject.logging += $logFormat -f $TPM_STRING, $TPM_VERSION_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
				$outObject.logging += $logFormatException -f $tpm
			} else {
				UpdateReturnCode -ReturnCode 1
				$outObject.returnReason += "No TPM was found; TPM 2.0 is required. It may be turned off in the firmware (BIOS/UEFI) settings."
				$outObject.logging += $logFormat -f $TPM_STRING, $TPM_VERSION_STRING, ($tpm.TpmPresent), $FAIL_STRING
			}
			$exitCode = 1
		}
	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The TPM could not be checked: $($_.Exception.Message)"
		$outObject.logging += $logFormat -f $TPM_STRING, $TPM_VERSION_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		$exitCode = 1
	}

	# CPU Details
	try {
		$cpuDetails = @(Get-CimInstance -Class Win32_Processor)[0]

		if ($null -eq $cpuDetails) {
			UpdateReturnCode -ReturnCode 1
			$exitCode = 1
			$outObject.returnReason += "The processor details could not be read."
			$outObject.logging += $logFormatWithBlob -f $PROCESSOR_STRING, "CpuDetails is null", $FAIL_STRING
		} else {
			$processorCheckFailed = $false
			$CpuProblems = @()
			$CpuName = ([string]$cpuDetails.Name).Trim()

			# AddressWidth
			if ($null -eq $cpuDetails.AddressWidth -or $cpuDetails.AddressWidth -ne $RequiredAddressWidth) {
				$CpuProblems += "The processor ($CpuName) or installed Windows is not $RequiredAddressWidth-bit."
				UpdateReturnCode -ReturnCode 1
				$processorCheckFailed = $true
				$exitCode = 1
			}

			# ClockSpeed is in MHz
			if ($null -eq $cpuDetails.MaxClockSpeed -or $cpuDetails.MaxClockSpeed -le $MinClockSpeedMHz) {
				$CpuProblems += "The processor ($CpuName) runs at $($cpuDetails.MaxClockSpeed) MHz; more than $MinClockSpeedMHz MHz is required."
				UpdateReturnCode -ReturnCode 1;
				$processorCheckFailed = $true
				$exitCode = 1
			}

			# Number of Logical Cores
			if ($null -eq $cpuDetails.NumberOfLogicalProcessors -or $cpuDetails.NumberOfLogicalProcessors -lt $MinLogicalCores) {
				$CpuProblems += "The processor ($CpuName) has $($cpuDetails.NumberOfLogicalProcessors) logical core(s); at least $MinLogicalCores are required."
				UpdateReturnCode -ReturnCode 1
				$processorCheckFailed = $true
				$exitCode = 1
			}

			# CPU Family
			if (-not ([System.Management.Automation.PSTypeName]'CpuFamily').Type) {
				Add-Type -TypeDefinition $Source
			}
			$cpuFamilyResult = [CpuFamily]::Validate([String]$cpuDetails.Manufacturer, [uint16]$cpuDetails.Architecture)

			$cpuDetailsLog = "{`nAddressWidth=$($cpuDetails.AddressWidth); MaxClockSpeed=$($cpuDetails.MaxClockSpeed); NumberOfLogicalCores=$($cpuDetails.NumberOfLogicalProcessors); Manufacturer=$($cpuDetails.Manufacturer); Caption=$($cpuDetails.Caption); $($cpuFamilyResult.Message)}"

			if (!$cpuFamilyResult.IsValid) {
				$CpuProblems += "The processor model ($CpuName) is not supported by Windows 11."
				UpdateReturnCode -ReturnCode 1
				$processorCheckFailed = $true
				$exitCode = 1
			}

			if ($processorCheckFailed) {
				$outObject.returnReason += $CpuProblems
				$outObject.logging += $logFormatWithBlob -f $PROCESSOR_STRING, ($cpuDetailsLog), $FAIL_STRING
			} else {
				$outObject.logging += $logFormatWithBlob -f $PROCESSOR_STRING, ($cpuDetailsLog), $PASS_STRING
				UpdateReturnCode -ReturnCode 0
			}
		}
	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The processor could not be checked: $($_.Exception.Message)"
		$outObject.logging += $logFormat -f $PROCESSOR_STRING, $PROCESSOR_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		$exitCode = 1
	}

	# SecureBooot Capable
	try {
		$isSecureBootEnabled = Confirm-SecureBootUEFI
		$outObject.logging += $logFormatWithBlob -f $SECUREBOOT_STRING, $CAPABLE_STRING, $PASS_STRING
		UpdateReturnCode -ReturnCode 0

		# Windows 11 requires Secure Boot capability only, so a disabled state is just noted
		if ($isSecureBootEnabled) {
			$outObject.logging += "SecureBoot: Enabled; "
		} else {
			$outObject.logging += "SecureBoot: Not enabled (not required) :: WARN; "
		}

	} catch [System.PlatformNotSupportedException] {
		# PlatformNotSupportedException "Cmdlet not supported on this platform." - SecureBoot is not supported or is non-UEFI computer.
		UpdateReturnCode -ReturnCode 1
		$outObject.returnReason += "Secure Boot is not supported. The PC may be starting in legacy BIOS mode instead of UEFI."
		$outObject.logging += $logFormatWithBlob -f $SECUREBOOT_STRING, $NOT_CAPABLE_STRING, $FAIL_STRING
		$exitCode = 1
	} catch [System.UnauthorizedAccessException] {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The Secure Boot capability could not be checked: $($_.Exception.Message)"
		$outObject.logging += $logFormatWithBlob -f $SECUREBOOT_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		$exitCode = 1
	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The Secure Boot capability could not be checked: $($_.Exception.Message)"
		$outObject.logging += $logFormatWithBlob -f $SECUREBOOT_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		$exitCode = 1
	}

	# i7-7820hq CPU
	try {
		$supportedDevices = @('surface studio 2', 'precision 5520')
		$systemInfo = @(Get-CimInstance -Class Win32_ComputerSystem)[0]

		if ($null -ne $cpuDetails) {
			if ($cpuDetails.Name -match 'i7-7820hq cpu @ 2.90ghz') {
				$modelOrSKUCheckLog = $systemInfo.Model.Trim()
				if ($supportedDevices -contains $modelOrSKUCheckLog) {
					$outObject.logging += $logFormatWithBlob -f $I7_7820HQ_CPU_STRING, $modelOrSKUCheckLog, $PASS_STRING
					$outObject.returnCode = 0
					$outObject.returnReason = @()
					$exitCode = 0
				}
			}
		}
	} catch {
		if ($outObject.returnCode -ne 0) {
			UpdateReturnCode -ReturnCode -1
			$outObject.returnReason += "The PC model could not be checked: $($_.Exception.Message)"
			$outObject.logging += $logFormatWithBlob -f $I7_7820HQ_CPU_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
			$outObject.logging += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
			$exitCode = 1
		}
	}

	# Check OS Requirements
	#>Check if os version Windows 10 2004 or higher
	$osCheckLog = ""
	try {
		$targetVersion = [version]"10.0.19041" # No revision: Win32_OperatingSystem omits it, and 10.0.19041 -lt 10.0.19041.0
		$os = Get-CimInstance -Class Win32_OperatingSystem
		$version = [version]$os.Version
		if ($null -ne $os) {
			if ($version -ge $targetVersion) {
				$osCheckLog = $logFormat -f $OS_VERSION_STRING, $OS_VERSION, "$($os.Caption) - $($os.Version)", $PASS_STRING
				UpdateReturnCode -ReturnCode 0
			} else {
				$osCheckLog = $logFormat -f $OS_VERSION_STRING, $OS_VERSION, "$($os.Caption) - $($os.Version)", $FAIL_STRING
				$outObject.returnReason += "Windows version $($os.Version) is too old; Windows 10 version 2004 ($targetVersion) or later is required."
				UpdateReturnCode -ReturnCode 1
				$exitCode = 1
			}
		}

	} catch {
		UpdateReturnCode -ReturnCode -1
		$outObject.returnReason += "The Windows version could not be checked: $($_.Exception.Message)"
		$osCheckLog += $logFormatWithBlob -f $OS_VERSION_STRING, $UNDETERMINED_STRING, $UNDETERMINED_CAPS_STRING
		$osCheckLog += $logFormatException -f "$($_.Exception.GetType().Name) $($_.Exception.Message)"
		$exitCode = 1
	}
	$outObject.logging += $osCheckLog

	return $outObject

}

#=============================================================================================================================
# MAIN SCRIPT EXECUTION
#=============================================================================================================================

Write-Log -Message 'Starting Windows 11 Upgrade Orchestration...' -Level INFO

# === 1. PREREQUISITES ===
# 1a. Check for Administrative Privileges
Write-Log -Message 'Checking for Administrator privileges...' -Level INFO
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
	Write-Log -Message 'This script must be run as Administrator. Please re-launch from an elevated PowerShell prompt.' -Level ERROR
	Exit-Script -Code 1
	return
}
Write-Log -Message '  [PASS] Running as Administrator.' -Level INFO

# 1b. Ensure the log directory exists (Write-Log normally creates it, but failure here is fatal)
Write-Log -Message ('Ensuring log directory exists at {0}...' -f $UpgradeLogDir) -Level INFO
try {
	# Use the full path without a trailing backslash, since it is passed quoted to the installer
	$UpgradeLogDir = (New-Item -Path $UpgradeLogDir -ItemType Directory -Force -ErrorAction Stop).FullName.TrimEnd('\')
	if ($UpgradeLogDir -match '^[A-Za-z]:$') { $UpgradeLogDir += '\.' } # Keep a drive root absolute
	Write-Log -Message '  [PASS] Log directory is available.' -Level INFO
} catch {
	Write-Log -Message ('Failed to create log directory at {0}. Error: {1}' -f $UpgradeLogDir, $_.Exception.Message) -Level ERROR
	Exit-Script -Code 1
	return
}

# 1c. Check for readiness
if (-not $SkipReadinessCheck.IsPresent) {
	Write-Log -Message 'Running Windows 11 readiness check...' -Level INFO
	try {
		$r = Test-Win11Readiness -ErrorAction Stop
	} catch {
		Write-Log -Message ('The readiness check function (Test-Win11Readiness) failed to run. Error: {0}' -f $_.Exception.Message) -Level ERROR
		Exit-Script -Code 1
		return
	}
	Write-Log -Message ('  Details: {0}' -f ($r.logging -replace '\s*[\r\n]+\s*', ' ')) -Level INFO
	if ($r.returnCode -ne 0) {
		foreach ($Reason in $r.returnReason) {
			Write-Log -Message ('  [FAIL] {0}' -f $Reason) -Level ERROR
		}
		Write-Log -Message ('This PC did not pass the Windows 11 readiness check: {0} problem(s) found (code {1}). Nothing was installed.' -f @($r.returnReason).Count, $r.returnCode) -Level ERROR
		Exit-Script -Code 1
		return
	}
	Write-Log -Message '  [PASS] Hardware readiness check passed.' -Level INFO
} else {
	Write-Log -Message '  [SKIP] -SkipReadinessCheck was specified. Skipping hardware readiness check.' -Level WARN
}

# 1d. Check for Windows SKU
Write-Log -Message 'Checking for Windows Operating System SKU' -Level INFO
if (-not $SkipSKUCheck.IsPresent) {
	# Values are from the GetProductInfo documentation. Enterprise, LTSC and Server are deliberately excluded.
	$AllowedSKUs = @(
		98, 99, 100, 101 # Home N, Home China, Home Single Language, Home
		48, 49           # Pro, Pro N
		161, 162         # Pro for Workstations, Pro for Workstations N
		121, 122         # Education, Education N
	)
	try {
		$OS = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
	} catch {
		Write-Log -Message ('The Windows edition could not be checked. Use -SkipSKUCheck to override. Error: {0}' -f $_.Exception.Message) -Level ERROR
		Exit-Script -Code 1
		return
	}
	if ($OS.OperatingSystemSKU -notin $AllowedSKUs) {
		Write-Log -Message ('This Windows edition is not allowed: {0} (SKU {1}). Allowed editions are Home, Pro, Pro for Workstations and Education. Use -SkipSKUCheck to override.' -f $OS.Caption, $OS.OperatingSystemSKU) -Level ERROR
		Exit-Script -Code 1
		return
	}
	Write-Log -Message ('  [PASS] Operating System SKU {0} ({1}).' -f $OS.OperatingSystemSKU, $OS.Caption) -Level INFO
} else {
	Write-Log -Message '  [SKIP] -SkipSKUCheck was specified. Skipping.' -Level WARN
}

# 1e. Check for Windows ESU License
Write-Log -Message 'Checking for Windows 10 Extended Security Updates License' -Level INFO
if (-not $SkipESUCheck.IsPresent) {
	try {
		$licenseProduct = Get-CimInstance -ClassName SoftwareLicensingProduct -Property ("ID", "ApplicationId", "PartialProductKey", "LicenseIsAddon", "Description", "Name", "LicenseStatus", "VLActivationTypeEnabled") -Filter 'PartialProductKey <> null AND ApplicationId = "55c92734-d682-4d71-983e-d6ec3f16059f"' -ErrorAction Stop | Where-Object { ($_.Name -match 'ESU') -and ($_.LicenseStatus -eq 1) }
		if ($null -ne $licenseProduct) {
			Write-Log -Message ('This PC has an active Windows 10 Extended Security Updates (ESU) license, which blocks the upgrade. Use -SkipESUCheck to override. License ID: {0}' -f (@($licenseProduct).ID -join ', ')) -Level ERROR
			Exit-Script -Code 1
			return
		}
	} catch {
		Write-Log -Message ('The Windows 10 ESU license could not be checked. Use -SkipESUCheck to override. Error: {0}' -f $_.Exception.Message) -Level ERROR
		Exit-Script -Code 1
		return
	}
} else {
	Write-Log -Message '  [SKIP] -SkipESUCheck was specified. Skipping.' -Level WARN
}

# === WINDOWS UPDATE MODE ===
if ($UpdateMode -eq 'WindowsUpdate') {
	$UpgradeExitCode = Invoke-WindowsUpdateUpgrade -Mode $Mode
	Write-Log -Message 'Windows 11 Upgrade Orchestration Finished.' -Level INFO
	Exit-Script -Code $UpgradeExitCode
	return
}

# === 2. PREPARATION (ASSISTANT MODE) ===
if ($Mode -eq 'Check') {
	Write-Log -Message '  Action: Mode is Check. All checks passed. Nothing was downloaded or installed.' -Level INFO
	Write-Log -Message 'Windows 11 Upgrade Orchestration Finished.' -Level INFO
	Exit-Script -Code 0
	return
}

$downloadUrl = 'https://go.microsoft.com/fwlink/?linkid=2171764'
$installerName = $null

# 2a. Resolve final filename
Write-Log -Message ('Resolving download filename from {0}...' -f $downloadUrl) -Level INFO
try {
	$installerName = Resolve-UrlFinalFileName -Url $downloadUrl -ErrorAction Stop
	if (-not $installerName) {
		Write-Log -Message 'Could not resolve the installer filename from the URL.' -Level ERROR
		Exit-Script -Code 1
		return
	}
	# Standard users can read but not write here, so the installer cannot be replaced before it is run elevated
	$InstallerDir = Join-Path -Path $env:ProgramFiles -ChildPath 'Upgrade-Windows11'
	New-Item -Path $InstallerDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
	$localInstallerPath = Join-Path -Path $InstallerDir -ChildPath $installerName
	Write-Log -Message ('  [PASS] Resolved filename: {0}. Target path: {1}' -f $installerName, $localInstallerPath) -Level INFO
} catch {
	Write-Log -Message ('Failed to resolve the installer filename or create its folder. Error: {0}' -f $_.Exception.Message) -Level ERROR
	Exit-Script -Code 1
	return
}

# 2b. Download the file
Write-Log -Message ('Downloading {0}...' -f $installerName) -Level INFO
$webClient = $null
try {
	# Use System.Net.WebClient for PowerShell 5.x compatibility
	$webClient = New-Object System.Net.WebClient
	$webClient.DownloadFile($downloadUrl, $localInstallerPath)
	Write-Log -Message '  [PASS] Download complete.' -Level INFO
} catch {
	Write-Log -Message ('Failed to download file. Error: {0}' -f $_.Exception.Message) -Level ERROR
	Exit-Script -Code 1
	return
} finally {
	if ($webClient) { $webClient.Dispose() }
}

# 2c. Verify that the installer is signed by Microsoft
Write-Log -Message 'Verifying installer signature...' -Level INFO
$Sig = Get-AuthenticodeSignature -LiteralPath $localInstallerPath
if (($Sig.Status -ne 'Valid') -or ($Sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation')) {
	Write-Log -Message ('Authenticode signature check failed for {0} ({1}). Refusing to use it.' -f $localInstallerPath, $Sig.Status) -Level ERROR
	Remove-Item -LiteralPath $localInstallerPath -Force -ErrorAction SilentlyContinue
	Exit-Script -Code 1
	return
}
Write-Log -Message '  [PASS] Installer is signed by Microsoft.' -Level INFO

# === 3. EXECUTION / SHORTCUT CREATION ===
Write-Log -Message 'Processing execution step...' -Level INFO

# Define arguments
$arguments = ('/Install /MinimizeToTaskBar /NoRestartUI /QuietInstall /SkipEULA /copylogs "{0}"' -f $UpgradeLogDir)

Write-Log -Message ('  Installer: {0}' -f $localInstallerPath) -Level INFO
Write-Log -Message ('  Arguments: {0}' -f $arguments) -Level INFO

if ($Mode -eq 'Upgrade') {
	Write-Log -Message '  Action: Mode is Upgrade. Starting Windows 11 Installation Assistant (Quiet Mode)...' -Level INFO
	try {
		$process = Start-Process -FilePath $localInstallerPath -ArgumentList $arguments -Wait -PassThru -ErrorAction Stop

		if ($process.ExitCode -ne 0) {
			Write-Log -Message ('The installer exited with code {0}. Check logs in {1} for details.' -f $process.ExitCode, $UpgradeLogDir) -Level ERROR
			Exit-Script -Code $process.ExitCode
			return
		}
		Write-Log -Message '  [PASS] The installer exited with code 0. The upgrade may still be running, and a restart is needed to finish it.' -Level INFO
	} catch {
		Write-Log -Message ('Failed to start the installer process. Error: {0}' -f $_.Exception.Message) -Level ERROR
		Exit-Script -Code 1
		return
	}
} else {
	Write-Log -Message '  Action: Mode is Stage. Creating desktop shortcut...' -Level INFO
	$shortcutPath = Join-Path -Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) -ChildPath 'Upgrade Windows.lnk'
	try {
		# Use WScript.Shell to create the shortcut
		$shell = New-Object -ComObject WScript.Shell
		$shortcut = $shell.CreateShortcut($shortcutPath)
		$shortcut.TargetPath = $localInstallerPath
		$shortcut.Arguments = $arguments
		$shortcut.Description = 'Start the Windows 11 Upgrade'
		# Use the installer's own icon (index 0)
		$shortcut.IconLocation = ('{0},0' -f $localInstallerPath)
		$shortcut.WorkingDirectory = [System.IO.Path]::GetDirectoryName($localInstallerPath)
		$shortcut.Save()

		Write-Log -Message ('  [PASS] Successfully created shortcut at {0}.' -f $shortcutPath) -Level INFO
		Write-Log -Message 'The script has downloaded the installer and created a public desktop shortcut.' -Level INFO
		Write-Log -Message 'Run the ''Upgrade Windows'' shortcut to begin the upgrade.' -Level INFO
	} catch {
		Write-Log -Message ('Failed to create shortcut. Error: {0}' -f $_.Exception.Message) -Level ERROR
		Exit-Script -Code 1
		return
	}
}

Write-Log -Message 'Windows 11 Upgrade Orchestration Finished.' -Level INFO
Exit-Script -Code 0

