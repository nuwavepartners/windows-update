<#
.NOTES
	Author:			Chris Stone
	Date-Modified:	2026-12-23 12:00:00
	Changelog:
		2.5.0 - Logs the last reboot time. Warns when the most recent CBS or WUS update was installed after the last reboot.
		2.4.0 - Added -Reboot switch: restarts the computer when an installed update requires it. Default is to only log that a reboot is needed.
		2.3.1 - End of Life check on servers uses the policy's WindowsServerEoL data instead of the client data.
		2.3.0 - Policy updates tagged with NetFramework are only applied when they match the installed .NET Framework 4.x version.
		2.2.0 - Write-Log now emits to the pipeline (RMM-visible) and appends to $LogFile in TEMP. Removed ColorMap.
.VERSION
    2.5.0
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param (
	[Parameter(Mandatory = $false)]
	[ValidateSet('List', 'Install')]
	[string] $Action = 'Install',

	[Parameter(Mandatory = $false)]
	[string] $PolicyUri = 'https://raw.githubusercontent.com/nuwavepartners/windows-update/main/Windows-UpdatePolicy.json',

	[Parameter(Mandatory = $false)]
	[int] $SkipRecentlyUpdated = 0,

	[Parameter(Mandatory = $false)]
	[switch] $Reboot
)

$LogFile = Join-Path $env:TEMP 'Update-Windows.log'   # Appended each run. Empty string = no file.

<#
    Logging. Emits to the pipeline (Write-Output) so any RMM capture method
    sees it, and appends to $LogFile when set. Because it writes to the
    pipeline, its output becomes part of the caller's return value.
    Never call this inside a function whose return value is used.
#>
function Write-Log {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Message,
		[ValidateSet('VERBOSE', 'INFO', 'WARN', 'ERROR')]
		[string]$Level = 'INFO'
	)
	$FormattedMessage = "$(Get-Date -Format 's') [$Level] $Message"
	if ($LogFile) {
		try {
			$LogDir = Split-Path -Path $LogFile -Parent
			if (-not (Test-Path -LiteralPath $LogDir)) {
				New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
			}
			Add-Content -LiteralPath $LogFile -Value $FormattedMessage -Encoding UTF8 -ErrorAction Stop
		} catch {
			# Log file is best effort; never fail the run over it.
		}
	}
	Write-Output $FormattedMessage
}

<#
    Installed .NET Framework 4.x version, as it appears in .NET Cumulative
    Update titles ('4.8.1', '4.8', '4.7.2', ...). $null when .NET 4.5+ is not
    installed. Release values: https://learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed
#>
function Get-NetFrameworkVersion {
	$Release = $null
	try {
		$Release = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name 'Release' -ErrorAction Stop).Release
	} catch {
		return $null
	}
	if ($Release -ge 533320) { return '4.8.1' }
	if ($Release -ge 528040) { return '4.8' }
	if ($Release -ge 461808) { return '4.7.2' }
	if ($Release -ge 461308) { return '4.7.1' }
	if ($Release -ge 460798) { return '4.7' }
	if ($Release -ge 394802) { return '4.6.2' }
	if ($Release -ge 394254) { return '4.6.1' }
	if ($Release -ge 393295) { return '4.6' }
	return $null
}

# 1. Prerequisites

Write-Log -Message ('Script Started ').PadRight(80, '-') -Level 'INFO'
$RebootRequired = $false

# Check for Administrative Rights
if (!(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
	Write-Log -Message 'Script must be run as Administrator' -Level 'ERROR'
	return
}

# Check for PowerShell Version 3.0+
if ($PSVersionTable.PSVersion.Major -lt 3) {
	Write-Log -Message 'Script requires PowerShell v3.0 or Higher' -Level 'ERROR'
	return
}

# 2. Preparation (Policy)

Write-Log -Message 'Running in Policy Mode' -Level 'INFO'
$Conf = $null

Write-Log -Message 'Script Configuration' -Level 'INFO'
Write-Log -Message 'Loading configuration' -Level 'VERBOSE'
try {
	$JsonData = Invoke-WebRequest -Uri $PolicyUri -UseBasicParsing -ErrorAction Stop
	$Conf = $JsonData.Content | ConvertFrom-Json
} catch {
	Write-Log -Message ('Failed to download or parse configuration from {0}. Error: {1}' -f $PolicyUri, $_.Exception.Message) -Level 'ERROR'
	return
}

if ($null -ne $Conf._meta.Date_Modified) {
	Write-Log -Message 'Verifying configuration' -Level 'VERBOSE'
	$PatchTuesday = (1..7 | ForEach-Object { $(Get-Date -Day 7 -Hour 0 -Minute 0 -Second 0).AddDays($_) } | Where-Object { $_.DayOfWeek -like 'Tue*' })
	if (((Get-Date) -ge $PatchTuesday.AddDays(1)) -and ((Get-Date -Date $Conf._meta.Date_Modified) -lt $PatchTuesday)) {
		Write-Log -Message ('Patch policy data may be Outdated! {0}' -f $Conf._meta.Date_Modified) -Level 'WARN'
	}
}

Write-Log -Message 'Collecting current computer configuration' -Level 'INFO'
$ThisOS = Get-CimInstance -ClassName Win32_OperatingSystem
$ThisCBS = @(Get-HotFix -ErrorAction SilentlyContinue)
$ThisWUS = @()
try {
	$WUSession = New-Object -ComObject "Microsoft.Update.Session"
	$WUSearcher = $WUSession.CreateUpdateSearcher()
	$historyCount = $WUSearcher.GetTotalHistoryCount()
	if ($historyCount -gt 0) {
		$ThisWUS = @($WUSearcher.QueryHistory(0, $historyCount))
	}
} catch {
	Write-Log -Message ('Unable to query Windows Update history: {0}' -f $_.Exception.Message) -Level 'VERBOSE'
}
$MostRecentCBS = ($ThisCBS.InstalledOn | Measure-Object -Maximum).Maximum
$MostRecentWUS = ($ThisWUS.Date | Measure-Object -Maximum).Maximum
$MostRecentAny = ($MostRecentCBS, $MostRecentWUS | Where-Object { $null -ne $_ } | Measure-Object -Maximum).Maximum
Write-Log -Message ('OS: {0} {1} <{2}>' -f $ThisOS.Caption, $ThisOS.Version, $ThisOS.ProductType) -Level 'VERBOSE'
Write-Log -Message ('CBS: {0} Installed, Most recent {1}' -f $ThisCBS.Count, $MostRecentCBS) -Level 'VERBOSE'
Write-Log -Message ('WUS: {0} updates installed, Most recent {1}' -f $ThisWUS.Count, $MostRecentWUS) -Level 'VERBOSE'
$ThisNetFx = Get-NetFrameworkVersion
Write-Log -Message ('.NET Framework: {0}' -f $(if ($null -ne $ThisNetFx) { $ThisNetFx } else { 'Not detected (older than 4.6)' })) -Level 'VERBOSE'
$LastBoot = $ThisOS.LastBootUpTime
Write-Log -Message ('Last reboot: {0}' -f $(if ($null -ne $LastBoot) { $LastBoot } else { 'Unknown' })) -Level 'VERBOSE'

# An update installed after the last reboot may not be fully applied yet.
# CBS dates are local with no time of day; WUS history dates are UTC, so convert before comparing to the (local) boot time.
$MostRecentWUSLocal = if ($null -ne $MostRecentWUS) { [datetime]::SpecifyKind([datetime]$MostRecentWUS, [DateTimeKind]::Utc).ToLocalTime() } else { $null }
foreach ($Src in @(@{ Name = 'CBS'; Date = $MostRecentCBS }, @{ Name = 'WUS'; Date = $MostRecentWUSLocal })) {
	if (($null -ne $LastBoot) -and ($null -ne $Src.Date) -and ($LastBoot -lt [datetime]$Src.Date)) {
		Write-Log -Message ('Last reboot ({0}) is before the most recent {1} update install ({2}); a reboot may be pending' -f $LastBoot, $Src.Name, $Src.Date) -Level 'WARN'
	}
}

# Servers have their own lifecycle data; a build shared with a client release (e.g. 10.0.14393) has different dates
$EoLData = if ($ThisOS.ProductType -eq 1) { $Conf.WindowsEoL } else { $Conf.WindowsServerEoL }
if ($EoLData) {
	$EoLData | Where-Object { $ThisOS.Version -match $_.latest } | ForEach-Object {
		if ($_.eol -lt (Get-Date)) {
			Write-Log -Message 'This Operating System is End of Life and may be insecure.' -Level 'WARN'
		} else {
			Write-Log -Message ('Operating System Supported until {0}' -f $_.eol) -Level 'VERBOSE'
		}
	}
}

if ($SkipRecentlyUpdated -gt 0) {
	if ($null -ne $MostRecentAny) {
		$DaysSinceLastUpdate = ((Get-Date) - [datetime]$MostRecentAny).TotalDays
		if ($DaysSinceLastUpdate -lt $SkipRecentlyUpdated) {
			Write-Log -Message ('Skipped: Most recently installed update (CBS/WUS) was {0:N1} days ago (Threshold: {1} days)' -f $DaysSinceLastUpdate, $SkipRecentlyUpdated) -Level 'INFO'
			return
		} else {
			Write-Log -Message ('Continuing: Most recently installed update (CBS/WUS) was {0:N1} days ago (Threshold: {1} days)' -f $DaysSinceLastUpdate, $SkipRecentlyUpdated) -Level 'VERBOSE'
		}
	} else {
		Write-Log -Message ('Continuing: No CBS or WUS update history found, unable to evaluate SkipRecentlyUpdated threshold of {0} days' -f $SkipRecentlyUpdated) -Level 'VERBOSE'
	}
}

# 3. Execution (Policy)

:lCollection foreach ($UpdateCollection in $Conf.WindowsUpdate) {

	# Check each qualifier from the config
	foreach ($Qualifier in $UpdateCollection.OS.PSObject.Properties.Name) {
		if ($ThisOS.$Qualifier -inotmatch $UpdateCollection.OS.$Qualifier) {
			continue lCollection
		}
	}

	if ($UpdateCollection.Updates.Count -lt 1) {
		Write-Log -Message ('No update policy available for {0}, your version of Windows may be unsupported' -f $UpdateCollection.OS.Caption) -Level 'WARN'
		continue lCollection
	}

	Write-Log -Message ('Found Update Policy for {0}' -f $UpdateCollection.OS.Caption) -Level 'INFO'

	foreach ($Update in $UpdateCollection.Updates) {
		# .NET Cumulative Updates are specific to the installed .NET 4.x version; skip the ones for other versions
		if (($null -ne $Update.NetFramework) -and ($Update.NetFramework -ne $ThisNetFx)) {
			Write-Log -Message ('Skipping {0} - for .NET Framework {1}, not the installed version' -f $Update.Title, $Update.NetFramework) -Level 'VERBOSE'
			continue
		}

		Write-Log -Message ('Searching for {0}' -f $Update.Title) -Level 'INFO'
		$KBId = if ($Update.KBArticleID -notmatch '^KB') { "KB$($Update.KBArticleID)" } else { $Update.KBArticleID }
		if ((($null -ne $ThisCBS.HotFixID) -and ($ThisCBS.HotFixID -contains $KBId)) -or (($null -ne $ThisWUS.Title) -and ($ThisWUS.Title -match $KBId))) {
			Write-Log -Message 'Found' -Level 'VERBOSE'
		} else {
			Write-Log -Message 'Not Installed' -Level 'VERBOSE'

			if (($Action -eq 'Install') -and $PSCmdlet.ShouldProcess($Update.KBArticleID, 'Download and install update')) {
				$Source = $Update.Source
				if ($null -eq $Source) {
					Write-Log -Message 'Source not found - Possibly Unsupported' -Level 'WARN'
					continue
				}

				# Download
				$f = Join-Path $env:TEMP ([System.IO.Path]::GetRandomFileName())
				try {
					Write-Log -Message 'Downloading' -Level 'VERBOSE'
					Invoke-WebRequest -Uri $Source -OutFile $f -UseBasicParsing -ErrorAction Stop
				} catch {
					Write-Log -Message ('Failed to download update {0} from {1}. Error: {2}' -f $Update.KBArticleID, $Source, $_.Exception.Message) -Level 'ERROR'
					Remove-Item -Path $f -Force -ErrorAction SilentlyContinue
					continue # Skip this update
				}

				# Verify the package is genuinely signed by Microsoft before installing it
				$Sig = Get-AuthenticodeSignature -FilePath $f
				if (($Sig.Status -ne 'Valid') -or ($Sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation')) {
					Write-Log -Message ('Authenticode signature check failed for {0} ({1}). Refusing to install.' -f $Update.KBArticleID, $Sig.Status) -Level 'ERROR'
					Remove-Item -Path $f -Force -ErrorAction SilentlyContinue
					continue # Skip this update
				}

				# Install
				$r = $null
				try {
					Write-Log -Message 'Installing' -Level 'VERBOSE'
					$r = Start-Process -FilePath 'C:\Windows\System32\wusa.exe' -ArgumentList "`"$f`"", '/quiet', '/norestart' -Wait -PassThru -ErrorAction Stop
				} catch {
					Write-Log -Message ('Failed to start installer (wusa.exe) for {0}. Error: {1}' -f $Update.KBArticleID, $_.Exception.Message) -Level 'ERROR'
					Remove-Item -Path $f -ErrorAction SilentlyContinue
					continue # Skip this update
				}

				try {
					switch -Exact ($r.ExitCode) {
						0x0 { Write-Log -Message 'Installed successfully' -Level 'VERBOSE'; break }
						0x00240006	{ Write-Log -Message 'Update already installed' -Level 'VERBOSE'; break }
						0x00240005	{ Write-Log -Message 'Installed, Pending reboot' -Level 'VERBOSE'; $RebootRequired = $true; break }
						0x0BC2 { Write-Log -Message 'Installed, Pending reboot' -Level 'VERBOSE'; $RebootRequired = $true; break }
						default {
							Write-Log -Message ('Installation returned {0} (0x{1:X8})' -f $r.ExitCode, $r.ExitCode) -Level 'ERROR'
							continue # Don't throw, just log and continue to the next update
						}
					}
				} finally {
					Remove-Item -Path $f -ErrorAction SilentlyContinue
				}
			}
		}
	}
	break;
}

if ($RebootRequired) { Write-Log -Message 'Reboot Needed!' -Level 'WARN' }
Write-Log -Message ('Script Finished ').PadRight(80, '-') -Level 'INFO'

if ($RebootRequired -and $Reboot) {
	Write-Log -Message 'Restarting computer (-Reboot specified)' -Level 'WARN'
	try {
		Restart-Computer -Force -ErrorAction Stop
	} catch {
		Write-Log -Message ('Failed to restart computer. Error: {0}' -f $_.Exception.Message) -Level 'ERROR'
	}
}
