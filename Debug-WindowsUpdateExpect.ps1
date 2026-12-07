<#
.SYNOPSIS
    Diagnoses how Windows Update is configured on this machine and what it should be expected to do.

.DESCRIPTION
    A read-only, first-pass diagnostic for a machine that has not installed updates/upgrades for long
    enough that IT Support is being asked what is wrong. It changes nothing on the machine.

    The script inspects, in order:
    1. Operating System: edition, release, LTSC detection, servicing end date, ESU, uptime, disk space.
    2. Services: Windows Update and the services it depends on (disabled services break the COM API).
    3. Policy: Group Policy, MDM, and local settings that redirect, defer, pause, pin, or disable updates.
    4. Feature update eligibility: target release pins and compatibility/safeguard holds.
    5. Windows Update Agent: the same COM API used by Update-WindowsNative.ps1 - registered services,
       history, recent failures, and a live scan that lists pending and hidden updates.
    6. Expectations: a plain-language summary of what this machine should be expected to do.

    Lines logged at WARN or ERROR are findings that change what Windows Update will do; they are
    repeated in the summary at the end of the run.

.PARAMETER PolicyUri
    Location of the Windows-UpdatePolicy.json file, used only for its Windows end-of-servicing dates.

.PARAMETER SkipOnlineScan
    Search the local Windows Update cache instead of contacting the update service. Faster, but does
    not prove the machine can reach its update source and may list stale results.

.PARAMETER StaleDays
    Number of days without a successful scan or update installation before it is reported as a finding.
    The default is 45.

.EXAMPLE
    .\Debug-WindowsUpdateExpect.ps1
    Runs every check, including a live scan against the configured update service.

.EXAMPLE
    .\Debug-WindowsUpdateExpect.ps1 -SkipOnlineScan
    Runs every check, but searches only the local Windows Update cache.

.NOTES
    Author: Chris Stone
    Version: 1.0.0

    Changelog:
    1.0.0 - Initial release.
#>
[CmdletBinding()]
param (
	[Parameter(Mandatory = $false)]
	[string] $PolicyUri = 'https://raw.githubusercontent.com/nuwavepartners/windows-update/main/Windows-UpdatePolicy.json',

	[Parameter(Mandatory = $false)]
	[switch] $SkipOnlineScan,

	[Parameter(Mandatory = $false)]
	[int] $StaleDays = 45
)

$LogFile = Join-Path $env:TEMP 'Debug-WindowsUpdateExpect.log'   # Appended each run. Empty string = no file.

#region Helper Functions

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
    Logs a WARN/ERROR finding and remembers it for the summary. $Findings and $Expectations are lists
    created by the main script; they are only ever mutated (never assigned) here, so this works the
    same whether the script runs from a file or from a downloaded scriptblock.
#>
function Add-Finding {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Message,
		[ValidateSet('WARN', 'ERROR')]
		[string]$Level = 'WARN',
		# What the user should expect as a result of this finding (shown in the summary).
		[string]$Expect
	)
	$Findings.Add(('[{0}] {1}' -f $Level, $Message.TrimEnd(':')))
	if ($Expect -and (-not $Expectations.Contains($Expect))) { $Expectations.Add($Expect) }
	Write-Log -Message $Message -Level $Level
}

function Get-RegValue {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Path,
		[Parameter(Mandatory = $true)]
		[string]$Name
	)
	try {
		$Key = Get-Item -LiteralPath $Path -ErrorAction Stop
		return $Key.GetValue($Name, $null)
	} catch {
		return $null
	}
}

# Returns every value under a registry key as an ordered Name -> display string table; $null if the key is missing.
function Get-RegValueTable {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Path
	)
	try {
		$Key = Get-Item -LiteralPath $Path -ErrorAction Stop
	} catch {
		return $null
	}
	$Table = [ordered]@{}
	foreach ($Name in ($Key.GetValueNames() | Sort-Object)) {
		$Value = $Key.GetValue($Name, $null)
		if ($Value -is [byte[]]) {
			$Value = '<binary, {0} bytes>' -f $Value.Length
		} elseif ($Value -is [array]) {
			$Value = $Value -join '; '
		}
		$DisplayName = if ($Name -eq '') { '(Default)' } else { $Name }
		$Table[$DisplayName] = [string]$Value
	}
	return $Table
}

function Get-WuaErrorMessage {
	param(
		[Parameter(Mandatory = $true)]
		[Exception]$Exception
	)

	$WuaMapping = @{
		'0x80240001' = 'WU_E_NO_SERVICE'
		'0x80240004' = 'WU_E_NOT_INITIALIZED'
		'0x80240009' = 'WU_E_OPERATIONINPROGRESS'
		'0x8024001E' = 'WU_E_SERVICE_STOP'
		'0x8024001F' = 'WU_E_NO_CONNECTION'
		'0x80240021' = 'WU_E_TIME_OUT'
		'0x80240025' = 'WU_E_USER_ACCESS_DISABLED'
		'0x8024002B' = 'WU_E_LEGACYSERVER'
		'0x8024002E' = 'WU_E_WU_DISABLED'
		'0x8024002F' = 'WU_E_NETWORK_COST_EXCEEDS_POLICY'
		'0x80240030' = 'WU_E_ENDPOINT_DISCONNECTED'
		'0x80240032' = 'WU_E_INVALID_CRITERIA'
		'0x80240041' = 'WU_E_SYSPREP_IN_PROGRESS'
		'0x80240042' = 'WU_E_UNKNOWN_SERVICE'
		'0x80240438' = 'WU_E_PT_ENDPOINT_UNREACHABLE'
		'0x80244017' = 'WU_E_PT_HTTP_STATUS_DENIED'
		'0x80244018' = 'WU_E_PT_HTTP_STATUS_FORBIDDEN'
		'0x80244019' = 'WU_E_PT_HTTP_STATUS_NOT_FOUND'
		'0x8024401C' = 'WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT'
		'0x80244022' = 'WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL'
		'0x8024402B' = 'WU_E_PT_HTTP_STATUS_NOT_MAPPED'
		'0x8024402C' = 'WU_E_PT_WINHTTP_NAME_NOT_RESOLVED'
		'0x8024402F' = 'WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS'
		'0x8024500B' = 'WU_E_REDIRECTOR_ID_SMALLER'
		'0x8024500C' = 'WU_E_REDIRECTOR_CONNECT_POLICY'
		'0x80246008' = 'WU_E_DM_FAILTOCONNECTTOBITS'
		'0x80070005' = 'E_ACCESSDENIED'
		'0x80070422' = 'ERROR_SERVICE_DISABLED'
		'0x80072EE2' = 'ERROR_INTERNET_TIMEOUT'
		'0x80072EE7' = 'ERROR_INTERNET_NAME_NOT_RESOLVED'
		'0x80072EFD' = 'ERROR_INTERNET_CANNOT_CONNECT'
		'0x80072F8F' = 'ERROR_INTERNET_SECURE_FAILURE'
	}

	# What the error usually means for someone diagnosing a machine that is not updating.
	$WuaHint = @{
		'0x80070422' = 'The Windows Update service (wuauserv) or a service it depends on is disabled.'
		'0x8024002E' = 'Windows Update access is disabled by policy (DisableWindowsUpdateAccess), or the machine is restricted to a managed (WSUS) server.'
		'0x8024500C' = 'Policy forbids connecting to Windows Update on the internet (DoNotConnectToWindowsUpdateInternetLocations / DisableWindowsUpdateAccess).'
		'0x80240025' = 'Policy prevents this user from using Windows Update.'
		'0x8024402C' = 'The update server name could not be resolved - check DNS, proxy, and the configured WSUS server.'
		'0x80072EE7' = 'The update server name could not be resolved - check DNS, proxy, and the configured WSUS server.'
		'0x80072EE2' = 'The update server did not answer - check firewall, proxy, and the configured WSUS server.'
		'0x80072EFD' = 'Could not connect to the update server - check firewall, proxy, and the configured WSUS server.'
		'0x8024401C' = 'The update server timed out - commonly an overloaded or unhealthy WSUS server.'
		'0x80244022' = 'The update server is unavailable (HTTP 503) - commonly a stopped WSUS application pool.'
		'0x80244017' = 'The proxy or update server denied the request (HTTP 401).'
		'0x80244018' = 'The proxy or update server refused the request (HTTP 403).'
		'0x80072F8F' = 'TLS failure talking to the update server - check the system clock, TLS settings, and SSL inspection.'
		'0x8024002F' = 'The network connection is metered and policy does not allow updating over it.'
		'0x80240438' = 'The update endpoint could not be reached - check firewall, proxy, and the configured WSUS server.'
	}

	$HResult = $null
	if ($Exception.InnerException -and $Exception.InnerException.HResult -ne 0) {
		$HResult = $Exception.InnerException.HResult
	} elseif ($Exception.HResult -ne 0) {
		$HResult = $Exception.HResult
	}

	if ($null -ne $HResult) {
		$HResultHex = '0x{0:X8}' -f [int]$HResult
		$MappedMessage = $WuaMapping[$HResultHex]
		$Hint = $WuaHint[$HResultHex]

		$Result = if ($MappedMessage) {
			'{0} ({1}) - {2}' -f $MappedMessage, $HResultHex, $Exception.Message.Trim()
		} else {
			'Code {0} - {1}' -f $HResultHex, $Exception.Message.Trim()
		}
		if ($Hint) { $Result = '{0} Hint: {1}' -f $Result, $Hint }
		return $Result
	}

	return $Exception.Message
}

#endregion
##################################### MAIN SCRIPT ##############################

Write-Log -Message ('Script Started ').PadRight(80, '-') -Level 'INFO'
$Findings = New-Object 'System.Collections.Generic.List[string]'
$Expectations = New-Object 'System.Collections.Generic.List[string]'
$Now = Get-Date

# Check for PowerShell Version 3.0+
if ($PSVersionTable.PSVersion.Major -lt 3) {
	Write-Log -Message 'Script requires PowerShell v3.0 or Higher' -Level 'ERROR'
	return
}

# Administrative Rights are preferred, not required; nothing here changes the machine.
if (!(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
	Write-Log -Message 'Not running as Administrator; some checks may be incomplete.' -Level 'WARN'
}

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
	Write-Log -Message 'Running in 32-bit PowerShell on a 64-bit OS; some registry values may be redirected and read incorrectly.' -Level 'WARN'
}

# 1. Operating System ----------------------------------------------------------

Write-Log -Message 'Operating System' -Level 'INFO'

$ThisOS = Get-CimInstance -ClassName Win32_OperatingSystem
$ThisCS = Get-CimInstance -ClassName Win32_ComputerSystem
$NtCurrentVersion = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$EditionId = Get-RegValue -Path $NtCurrentVersion -Name 'EditionID'
$DisplayVersion = Get-RegValue -Path $NtCurrentVersion -Name 'DisplayVersion'
if (-not $DisplayVersion) { $DisplayVersion = Get-RegValue -Path $NtCurrentVersion -Name 'ReleaseId' }
$Ubr = Get-RegValue -Path $NtCurrentVersion -Name 'UBR'
$IsClient = ($ThisOS.ProductType -eq 1)
$IsWin10Plus = ([version]$ThisOS.Version -ge [version]'10.0')
$IsLtsc = ($EditionId -match '^(IoT)?EnterpriseS(N|Eval|NEval)?$') -or ($ThisOS.Caption -match 'LTSC|LTSB')

Write-Log -Message ('OS: {0} {1}.{2} <{3}>' -f $ThisOS.Caption, $ThisOS.Version, $Ubr, $ThisOS.ProductType) -Level 'INFO'
Write-Log -Message ('Release: {0}, Edition: {1}, SKU: {2}, Architecture: {3}' -f $DisplayVersion, $EditionId, $ThisOS.OperatingSystemSKU, $ThisOS.OSArchitecture) -Level 'INFO'
Write-Log -Message ('Computer: {0}, Domain joined: {1} ({2})' -f $env:COMPUTERNAME, $ThisCS.PartOfDomain, $ThisCS.Domain) -Level 'VERBOSE'
Write-Log -Message ('Installed: {0:s}, Last boot: {1:s}' -f $ThisOS.InstallDate, $ThisOS.LastBootUpTime) -Level 'VERBOSE'

if ($IsLtsc) {
	Add-Finding -Message 'This is a Long-Term Servicing (LTSC/LTSB) edition of Windows.' -Level 'WARN' -Expect 'LTSC/LTSB edition: Windows Update will never offer feature updates (new Windows versions). Only monthly quality updates are offered; moving to a newer release requires an in-place upgrade from media.'
}

# Servicing end date, from the same policy file used by Update-Windows.ps1
$EolData = $null
try {
	$JsonData = Invoke-WebRequest -Uri $PolicyUri -UseBasicParsing -ErrorAction Stop
	$EolData = @(($JsonData.Content | ConvertFrom-Json).WindowsEoL | Where-Object { $null -ne $_ })
} catch {
	Write-Log -Message ('Unable to load end-of-servicing data from {0}. Error: {1}' -f $PolicyUri, $_.Exception.Message) -Level 'VERBOSE'
}

$EsuLicensed = $false
if ($IsClient -and $IsWin10Plus) {
	try {
		$EsuLicense = Get-CimInstance -ClassName SoftwareLicensingProduct -Property ('ID', 'Name', 'LicenseStatus') -Filter 'PartialProductKey <> null AND ApplicationId = "55c92734-d682-4d71-983e-d6ec3f16059f"' -ErrorAction Stop |
			Where-Object { ($_.Name -match 'ESU') -and ($_.LicenseStatus -eq 1) }
		if ($null -ne $EsuLicense) {
			$EsuLicensed = $true
			foreach ($License in @($EsuLicense)) {
				Write-Log -Message ('Extended Security Updates license active: {0}' -f $License.Name) -Level 'INFO'
			}
		}
	} catch {
		Write-Log -Message ('Unable to query Extended Security Updates licensing: {0}' -f $_.Exception.Message) -Level 'VERBOSE'
	}
}

if ($EolData -and $IsClient) {
	$Candidates = @($EolData | Where-Object { $_.latest -eq $ThisOS.Version })
	if ($IsLtsc) {
		$Candidates = @($Candidates | Where-Object { $_.lts -eq $true })
		$IotMatch = @($Candidates | Where-Object { ($_.cycle -match 'iot') -eq ($EditionId -match '^IoT') })
		if ($IotMatch.Count -gt 0) { $Candidates = $IotMatch }
	} else {
		$Candidates = @($Candidates | Where-Object { $_.lts -ne $true -and $_.cycle -notmatch 'iot' })
		# Enterprise/Education releases are serviced longer than Home/Pro ("-e" vs "-w" cycles)
		$Suffix = if ($EditionId -match 'Enterprise|Education|ServerRdsh') { '-e$' } else { '-w$' }
		$SuffixMatch = @($Candidates | Where-Object { $_.cycle -match $Suffix })
		if ($SuffixMatch.Count -gt 0) { $Candidates = $SuffixMatch }
	}

	if ($Candidates.Count -gt 0) {
		$Cycle = $Candidates[0]
		$EolDate = [datetime]$Cycle.eol
		if ($EolDate -lt $Now) {
			$EsuEnd = $null
			if ($Cycle.extendedSupport) { try { $EsuEnd = [datetime]$Cycle.extendedSupport } catch {} }
			if ($EsuLicensed -and $EsuEnd -and ($EsuEnd -gt $Now)) {
				Write-Log -Message ('Windows {0} reached end of servicing on {1:yyyy-MM-dd}, but is covered by Extended Security Updates until {2:yyyy-MM-dd}.' -f $Cycle.releaseLabel, $EolDate, $EsuEnd) -Level 'INFO'
				$Expectations.Add(('Covered by Extended Security Updates until {0:yyyy-MM-dd}: security updates only, no feature updates.' -f $EsuEnd))
			} else {
				Add-Finding -Message ('Windows {0} reached end of servicing on {1:yyyy-MM-dd}.' -f $Cycle.releaseLabel, $EolDate) -Level 'WARN' -Expect ('This Windows release is past end of servicing ({0:yyyy-MM-dd}): Microsoft publishes no further quality updates for it, so "no updates available" is the EXPECTED scan result. It will stay unpatched until it is upgraded to a newer release.' -f $EolDate)
			}
		} else {
			Write-Log -Message ('Windows {0} is serviced until {1:yyyy-MM-dd}' -f $Cycle.releaseLabel, $EolDate) -Level 'INFO'
		}
	} else {
		Write-Log -Message ('No end-of-servicing data found for {0} {1}' -f $ThisOS.Version, $EditionId) -Level 'VERBOSE'
	}

	if (-not $IsLtsc) {
		$Family = if ([version]$ThisOS.Version -ge [version]'10.0.22000') { '^11-' } else { '^10-' }
		$Newer = @($EolData | Where-Object {
				($_.cycle -match $Family) -and ($_.lts -ne $true) -and ($_.cycle -notmatch 'iot') -and
				([version]$_.latest -gt [version]$ThisOS.Version) -and ([datetime]$_.releaseDate -le $Now)
			} | Sort-Object { [version]$_.latest } | ForEach-Object { ($_.releaseLabel -replace '\s*\([EW]\)$', '') } | Select-Object -Unique)
		if ($Newer.Count -gt 0) {
			Write-Log -Message ('Newer releases of this Windows version exist: {0}' -f ($Newer -join ', ')) -Level 'INFO'
		}
	}
}

# Uptime and pending reboot
$UptimeDays = ($Now - $ThisOS.LastBootUpTime).TotalDays
if ($UptimeDays -gt 30) {
	Add-Finding -Message ('Machine has not restarted in {0:N0} days.' -f $UptimeDays) -Level 'WARN' -Expect 'Long uptime: installed updates are not finished until the machine restarts, and a pending restart blocks further installs.'
} else {
	Write-Log -Message ('Uptime: {0:N1} days' -f $UptimeDays) -Level 'VERBOSE'
}

$RebootReasons = @()
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $RebootReasons += 'Windows Update' }
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $RebootReasons += 'Component Based Servicing' }
if ($RebootReasons.Count -gt 0) {
	Add-Finding -Message ('A reboot is pending ({0}).' -f ($RebootReasons -join ', ')) -Level 'WARN' -Expect 'A reboot is pending: restart the machine before expecting any further updates to install.'
}

# Free space
try {
	$SystemDisk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive) -ErrorAction Stop
	$FreeGB = $SystemDisk.FreeSpace / 1GB
	if ($FreeGB -lt 20) {
		Add-Finding -Message ('Only {0:N1} GB free on {1}.' -f $FreeGB, $env:SystemDrive) -Level 'WARN' -Expect 'Low disk space: cumulative updates may fail to install, and a feature update needs roughly 20 GB or more free.'
	} else {
		Write-Log -Message ('Free space on {0}: {1:N1} GB' -f $env:SystemDrive, $FreeGB) -Level 'VERBOSE'
	}
} catch {
	Write-Log -Message ('Unable to query free disk space: {0}' -f $_.Exception.Message) -Level 'VERBOSE'
}

# Metered connection (WinRT; Windows 8+ with Windows PowerShell)
try {
	$null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
	$ConnectionProfile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
	if ($null -eq $ConnectionProfile) {
		Write-Log -Message 'Windows reports no active internet connection profile.' -Level 'WARN'
	} else {
		$CostType = [string]$ConnectionProfile.GetConnectionCost().NetworkCostType
		if ($CostType -in @('Fixed', 'Variable')) {
			Add-Finding -Message ('The active network connection ({0}) is metered.' -f $ConnectionProfile.ProfileName) -Level 'WARN' -Expect 'Metered connection: Windows Update will not automatically download most updates while on this network.'
		} else {
			Write-Log -Message ('Network connection: {0} (Cost: {1})' -f $ConnectionProfile.ProfileName, $CostType) -Level 'VERBOSE'
		}
	}
} catch {
	Write-Log -Message 'Unable to determine whether the network connection is metered.' -Level 'VERBOSE'
}

# 2. Services ------------------------------------------------------------------

Write-Log -Message 'Services' -Level 'INFO'

$ServiceChecks = @(
	@{ Name = 'wuauserv'; Level = 'ERROR'; Expect = 'The Windows Update service is disabled: nothing can scan or install, and Update-Windows.ps1 / Update-WindowsNative.ps1 will fail (0x80070422) until it is re-enabled.' },
	@{ Name = 'BITS'; Level = 'ERROR'; Expect = 'Background Intelligent Transfer Service is disabled: update downloads will fail.' },
	@{ Name = 'CryptSvc'; Level = 'ERROR'; Expect = 'Cryptographic Services is disabled: updates cannot be verified or installed.' },
	@{ Name = 'TrustedInstaller'; Level = 'ERROR'; Expect = 'Windows Modules Installer is disabled: updates can be downloaded but will fail to install.' },
	@{ Name = 'UsoSvc'; Level = 'WARN'; Expect = 'Update Orchestrator Service is disabled: Windows will not scan, download, or install on its own, and the Settings > Windows Update page shows stale data. Updates only install when a script or RMM drives the Windows Update Agent directly (e.g. Update-WindowsNative.ps1).' },
	@{ Name = 'DoSvc'; Level = 'WARN'; Expect = 'Delivery Optimization is disabled: update downloads may fail or fall back to slower methods on Windows 10/11.' },
	@{ Name = 'WaaSMedicSvc'; Level = $null },
	@{ Name = 'CcmExec'; Level = $null }
)

foreach ($Check in $ServiceChecks) {
	$Service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Check.Name) -ErrorAction SilentlyContinue
	if ($null -eq $Service) {
		if ($Check.Name -ne 'CcmExec') { Write-Log -Message ('Service {0}: not present' -f $Check.Name) -Level 'VERBOSE' }
		continue
	}
	if (($Service.StartMode -eq 'Disabled') -and $Check.Level) {
		Add-Finding -Message ('Service {0} ({1}) is Disabled.' -f $Service.Name, $Service.DisplayName) -Level $Check.Level -Expect $Check.Expect
	} else {
		Write-Log -Message ('Service {0} ({1}): {2}, {3}' -f $Service.Name, $Service.DisplayName, $Service.StartMode, $Service.State) -Level 'VERBOSE'
	}
	if ($Check.Name -eq 'CcmExec') {
		Add-Finding -Message 'Configuration Manager (SCCM/MECM) client is installed.' -Level 'WARN' -Expect 'Configuration Manager client present: software updates are normally deployed by Configuration Manager on its own schedule, not by Windows Update directly.'
	}
}

# Scheduled tasks that trigger automatic scans
if (Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue) {
	foreach ($TaskPath in @('\Microsoft\Windows\UpdateOrchestrator\', '\Microsoft\Windows\WindowsUpdate\')) {
		foreach ($Task in @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue)) {
			if (($Task.TaskName -in @('Schedule Scan', 'Scheduled Start')) -and ($Task.State -eq 'Disabled')) {
				Add-Finding -Message ('Scheduled task {0}{1} is Disabled.' -f $TaskPath, $Task.TaskName) -Level 'WARN' -Expect 'The scheduled task that starts automatic update scans is disabled: Windows will not check for updates on its own.'
			} else {
				Write-Log -Message ('Task {0}{1}: {2}' -f $TaskPath, $Task.TaskName, $Task.State) -Level 'VERBOSE'
			}
		}
	}
}

# 3. Policy --------------------------------------------------------------------

Write-Log -Message 'Policy' -Level 'INFO'

$WuPolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$AuPolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$MdmPolicyPath = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'
$UxSettingsPath = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'

# Raw values first, so the log holds the facts even where this script draws no conclusion
$PolicyDumps = [ordered]@{
	'Group Policy (WindowsUpdate)'    = $WuPolicyPath
	'Group Policy (WindowsUpdate\AU)' = $AuPolicyPath
	'MDM Policy (Update)'             = $MdmPolicyPath
	'Effective Update Policy State'   = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\PolicyState'
}
foreach ($Label in $PolicyDumps.Keys) {
	$Table = Get-RegValueTable -Path $PolicyDumps[$Label]
	if (($null -eq $Table) -or ($Table.Count -eq 0)) {
		Write-Log -Message ('{0}: not configured' -f $Label) -Level 'VERBOSE'
		continue
	}
	Write-Log -Message ('{0}:' -f $Label) -Level 'VERBOSE'
	foreach ($Name in $Table.Keys) {
		if ($Name -match '_(ProviderSet|WinningProvider)$') { continue }
		Write-Log -Message ('  - {0} = {1}' -f $Name, $Table[$Name]) -Level 'VERBOSE'
	}
}

# --- Access to Windows Update ---
$DisableAccessSources = @()
if ((Get-RegValue -Path $WuPolicyPath -Name 'DisableWindowsUpdateAccess') -eq 1) { $DisableAccessSources += $WuPolicyPath }
foreach ($LegacyPath in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate')) {
	if ((Get-RegValue -Path $LegacyPath -Name 'DisableWindowsUpdateAccess') -eq 1) { $DisableAccessSources += $LegacyPath }
}
if ($DisableAccessSources.Count -gt 0) {
	Add-Finding -Message ('DisableWindowsUpdateAccess is set ({0}).' -f ($DisableAccessSources -join ', ')) -Level 'ERROR' -Expect 'DisableWindowsUpdateAccess is set: users cannot check for updates, and scans against Windows Update through the COM API (Update-WindowsNative.ps1) are commonly refused with WU_E_WU_DISABLED (0x8024002E). See the scan result below.'
}
if ((Get-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoWindowsUpdate') -eq 1) {
	Add-Finding -Message 'NoWindowsUpdate is set for the current user (HKCU Explorer policy).' -Level 'WARN' -Expect 'NoWindowsUpdate is set: this user is blocked from Windows Update features.'
}
if ((Get-RegValue -Path $WuPolicyPath -Name 'SetDisableUXWUAccess') -eq 1) {
	Add-Finding -Message 'SetDisableUXWUAccess is set: users cannot scan, download, or install from Settings.' -Level 'WARN' -Expect 'Users cannot "Check for updates" themselves; updating depends entirely on automatic updating or on a script/RMM.'
}
$PageVisibility = Get-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'SettingsPageVisibility'
if ($PageVisibility -match 'windowsupdate') {
	Write-Log -Message ('The Windows Update page is hidden in Settings (SettingsPageVisibility = {0}); see Set-WindowsUpdateUx.ps1.' -f $PageVisibility) -Level 'INFO'
} elseif ($PageVisibility -match '^showonly:') {
	Write-Log -Message ('Settings pages are restricted to an allow-list that excludes Windows Update (SettingsPageVisibility = {0}).' -f $PageVisibility) -Level 'INFO'
}

# --- Update source (WSUS / Windows Update) ---
$UseWUServer = Get-RegValue -Path $AuPolicyPath -Name 'UseWUServer'
$WUServer = Get-RegValue -Path $WuPolicyPath -Name 'WUServer'
if ($UseWUServer -eq 1) {
	if ([string]::IsNullOrWhiteSpace($WUServer)) {
		Add-Finding -Message 'UseWUServer is set, but no WUServer address is configured.' -Level 'ERROR' -Expect 'The machine is told to use an intranet update server (WSUS) but none is defined: scans will fail.'
	} else {
		Add-Finding -Message ('Updates are sourced from an intranet update server (WSUS): {0}' -f $WUServer) -Level 'WARN' -Expect ('Updates come from WSUS ({0}): only updates an administrator has approved there are offered - including feature updates. An unapproved, unsynchronised, or retired WSUS server means nothing is offered.' -f $WUServer)

		# Policy-driven scan source can send some update classes back to Windows Update
		$SourceMap = @{ 0 = 'Windows Update'; 1 = 'WSUS' }
		foreach ($Class in @('Feature', 'Quality', 'Driver', 'Other')) {
			$Source = Get-RegValue -Path $WuPolicyPath -Name ('SetPolicyDrivenUpdateSourceFor{0}Updates' -f $Class)
			if ($null -ne $Source) {
				Write-Log -Message ('  - {0} updates are sourced from: {1}' -f $Class, $SourceMap[[int]$Source]) -Level 'INFO'
			}
		}
		if ((Get-RegValue -Path $WuPolicyPath -Name 'DoNotConnectToWindowsUpdateInternetLocations') -eq 1) {
			Write-Log -Message '  - DoNotConnectToWindowsUpdateInternetLocations is set: the machine may never contact Windows Update on the internet.' -Level 'INFO'
		}

		# Is the server even reachable?
		try {
			$WsusUri = [uri]$WUServer
			$TcpClient = New-Object System.Net.Sockets.TcpClient
			try {
				$Connect = $TcpClient.BeginConnect($WsusUri.Host, $WsusUri.Port, $null, $null)
				if ($Connect.AsyncWaitHandle.WaitOne(5000) -and $TcpClient.Connected) {
					$TcpClient.EndConnect($Connect)
					Write-Log -Message ('  - WSUS server {0}:{1} is reachable.' -f $WsusUri.Host, $WsusUri.Port) -Level 'INFO'
				} else {
					Add-Finding -Message ('WSUS server {0}:{1} is NOT reachable.' -f $WsusUri.Host, $WsusUri.Port) -Level 'ERROR' -Expect 'The configured WSUS server cannot be reached from this machine: no updates will be found until it is reachable or the policy is removed.'
				}
			} finally {
				$TcpClient.Close()
			}
		} catch {
			Add-Finding -Message ('Unable to test the WSUS server address "{0}": {1}' -f $WUServer, $_.Exception.Message) -Level 'WARN'
		}
	}
} elseif (-not [string]::IsNullOrWhiteSpace($WUServer)) {
	Write-Log -Message ('A WSUS server is defined ({0}) but UseWUServer is not enabled; it is not in use.' -f $WUServer) -Level 'INFO'
}
if ((Get-RegValue -Path $MdmPolicyPath -Name 'AllowUpdateService') -eq 0) {
	Add-Finding -Message 'MDM policy AllowUpdateService = 0.' -Level 'ERROR' -Expect 'MDM policy blocks the device from using Microsoft Update, WSUS, and the Microsoft Store: no updates are expected.'
}

# --- Automatic updating ---
$AuOptionMap = @{
	2 = 'Notify before download'
	3 = 'Download automatically, notify before install'
	4 = 'Download automatically, install on schedule'
	5 = 'Local administrator chooses'
	7 = 'Notify for install and notify for restart'
}
$NoAutoUpdate = Get-RegValue -Path $AuPolicyPath -Name 'NoAutoUpdate'
$AuOptions = Get-RegValue -Path $AuPolicyPath -Name 'AUOptions'
if ($NoAutoUpdate -eq 1) {
	Add-Finding -Message 'Automatic Updates are disabled by policy (NoAutoUpdate = 1).' -Level 'WARN' -Expect 'Automatic Updates are disabled by policy: Windows will not scan, download, or install on its own. Updates only install when a person, script, or RMM starts them (e.g. Update-Windows.ps1 / Update-WindowsNative.ps1) - confirm that job exists and is running.'
} elseif ($null -ne $AuOptions) {
	$AuText = $AuOptionMap[[int]$AuOptions]
	if (-not $AuText) { $AuText = 'Unknown' }
	if ([int]$AuOptions -in @(2, 3, 7)) {
		Add-Finding -Message ('Automatic Updates policy: AUOptions = {0} ({1}).' -f $AuOptions, $AuText) -Level 'WARN' -Expect ('Automatic Updates are set to "{0}": updates wait for someone to act on a notification before they install.' -f $AuText)
	} else {
		Write-Log -Message ('Automatic Updates policy: AUOptions = {0} ({1})' -f $AuOptions, $AuText) -Level 'INFO'
	}
} else {
	Write-Log -Message 'Automatic Updates: no policy configured (Windows default behavior).' -Level 'INFO'
}
if ((Get-RegValue -Path $MdmPolicyPath -Name 'AllowAutoUpdate') -eq 5) {
	Add-Finding -Message 'MDM policy AllowAutoUpdate = 5 (automatic updates turned off).' -Level 'WARN' -Expect 'Automatic Updates are turned off by MDM policy: Windows will not update on its own.'
}

# --- Deferrals and pauses ---
foreach ($Kind in @('Feature', 'Quality')) {
	# Group Policy needs the enabling value; MDM only has the period
	$DeferDays = $null
	if ((Get-RegValue -Path $WuPolicyPath -Name ('Defer{0}Updates' -f $Kind)) -eq 1) {
		$DeferDays = Get-RegValue -Path $WuPolicyPath -Name ('Defer{0}UpdatesPeriodInDays' -f $Kind)
	}
	if ($null -eq $DeferDays) { $DeferDays = Get-RegValue -Path $MdmPolicyPath -Name ('Defer{0}UpdatesPeriodInDays' -f $Kind) }
	if ([int]$DeferDays -gt 0) {
		Add-Finding -Message ('{0} updates are deferred by {1} days.' -f $Kind, $DeferDays) -Level 'WARN' -Expect ('{0} updates are deferred by policy: each one is only offered {1} days after Microsoft releases it.' -f $Kind, $DeferDays)
	}

	$PauseStart = Get-RegValue -Path $WuPolicyPath -Name ('Pause{0}UpdatesStartTime' -f $Kind)
	if ([string]::IsNullOrWhiteSpace($PauseStart)) { $PauseStart = Get-RegValue -Path $MdmPolicyPath -Name ('Pause{0}UpdatesStartTime' -f $Kind) }
	$PauseFlag = Get-RegValue -Path $MdmPolicyPath -Name ('Pause{0}Updates' -f $Kind)
	$PauseEnd = Get-RegValue -Path $UxSettingsPath -Name ('Pause{0}UpdatesEndTime' -f $Kind)
	$PauseEndDate = $null
	if (-not [string]::IsNullOrWhiteSpace($PauseEnd)) { try { $PauseEndDate = [datetime]$PauseEnd } catch {} }

	if ((-not [string]::IsNullOrWhiteSpace($PauseStart)) -or ($PauseFlag -eq 1)) {
		Add-Finding -Message ('{0} updates are paused by policy (start: {1}).' -f $Kind, $PauseStart) -Level 'WARN' -Expect ('{0} updates are paused by policy: none are offered until the pause is lifted or expires (35 days maximum per pause).' -f $Kind)
	} elseif ($PauseEndDate -and ($PauseEndDate -gt $Now)) {
		Add-Finding -Message ('{0} updates are paused in Settings until {1:s}.' -f $Kind, $PauseEndDate) -Level 'WARN' -Expect ('Updates were paused from the Settings app until {0:yyyy-MM-dd}: nothing is offered until then or until someone selects "Resume updates".' -f $PauseEndDate)
	}
}

foreach ($Path in @($WuPolicyPath, $MdmPolicyPath)) {
	if ((Get-RegValue -Path $Path -Name 'ExcludeWUDriversInQualityUpdate') -eq 1) {
		Write-Log -Message 'Driver updates from Windows Update are excluded by policy.' -Level 'INFO'
		break
	}
}

# 4. Feature Update Eligibility ------------------------------------------------

if ($IsClient -and $IsWin10Plus) {
	Write-Log -Message 'Feature Update Eligibility' -Level 'INFO'

	# --- Target release pin ---
	$TargetVersion = $null
	$TargetProduct = $null
	$TargetSource = $null
	if ((Get-RegValue -Path $WuPolicyPath -Name 'TargetReleaseVersion') -eq 1) {
		$TargetVersion = Get-RegValue -Path $WuPolicyPath -Name 'TargetReleaseVersionInfo'
		$TargetProduct = Get-RegValue -Path $WuPolicyPath -Name 'ProductVersion'
		$TargetSource = 'Group Policy'
	}
	if ([string]::IsNullOrWhiteSpace($TargetVersion)) {
		$TargetVersion = Get-RegValue -Path $MdmPolicyPath -Name 'TargetReleaseVersion'
		$TargetProduct = Get-RegValue -Path $MdmPolicyPath -Name 'ProductVersion'
		$TargetSource = 'MDM'
		if ($TargetVersion -match '^0*$') { $TargetVersion = $null }   # placeholder, not a pin
	}
	if (-not [string]::IsNullOrWhiteSpace($TargetVersion)) {
		if ($TargetVersion -eq $DisplayVersion) {
			Add-Finding -Message ('Feature updates are pinned to {0} {1} by {2}, which is the release already installed.' -f $TargetProduct, $TargetVersion, $TargetSource) -Level 'WARN' -Expect ('A target release version policy pins this machine to {0} {1} - the release it already runs. Windows Update will NOT offer any newer release until that policy is changed or removed.' -f $TargetProduct, $TargetVersion)
		} else {
			Add-Finding -Message ('Feature updates are pinned to {0} {1} by {2} (installed: {3}).' -f $TargetProduct, $TargetVersion, $TargetSource, $DisplayVersion) -Level 'WARN' -Expect ('A target release version policy selects {0} {1}: Windows Update is told to move this machine to that release (if the device qualifies for it) and to offer nothing newer.' -f $TargetProduct, $TargetVersion)
		}
	} else {
		Write-Log -Message 'No target release version is pinned.' -Level 'VERBOSE'
	}

	if ((Get-RegValue -Path $WuPolicyPath -Name 'DisableOSUpgrade') -eq 1) {
		Add-Finding -Message 'DisableOSUpgrade is set.' -Level 'WARN' -Expect 'DisableOSUpgrade policy is set: operating system upgrades through Windows Update are blocked.'
	}

	# --- Compatibility appraisal: hardware blocks and safeguard holds, per target release ---
	$IndicatorPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators'
	$Indicators = @(Get-ChildItem -LiteralPath $IndicatorPath -ErrorAction SilentlyContinue)
	if ($Indicators.Count -eq 0) {
		Write-Log -Message 'No upgrade compatibility appraisal results found; the Compatibility Appraiser may not have run on this machine.' -Level 'VERBOSE'
	}
	$IsWin11 = ([version]$ThisOS.Version -ge [version]'10.0.22000')
	$RedTargets = @{}     # RedReason -> target names
	$GatedTargets = @{}   # GatedBlockId -> target names
	foreach ($Indicator in $Indicators) {
		# Target names are a release (21H2) with a codename prefix for Windows 11 (NI23H2, GE24H2)
		$Target = $Indicator.PSChildName
		$RedReason = [string]$Indicator.GetValue('RedReason', '')
		$GatedBlockId = [string]$Indicator.GetValue('GatedBlockId', '')
		$UpgEx = [string]$Indicator.GetValue('UpgEx', '')
		if (-not ($RedReason -or $GatedBlockId -or $UpgEx)) { continue }

		Write-Log -Message ('Appraisal for target {0}: UpgEx={1}, RedReason={2}, GatedBlockId={3}' -f $Target, $UpgEx, $RedReason, $GatedBlockId) -Level 'VERBOSE'

		# Results for releases this machine is already at or beyond are leftovers
		if (($Target -match '^([A-Z]{2})?(\d{2}H\d)$') -and ($IsWin11 -or (-not $Matches[1])) -and ($Matches[2] -le $DisplayVersion)) { continue }

		if ($RedReason -and ($RedReason -ne 'None')) { $RedTargets[$RedReason] = @($RedTargets[$RedReason]) + $Target | Where-Object { $_ } }
		if ($GatedBlockId -and ($GatedBlockId -ne 'None')) { $GatedTargets[$GatedBlockId] = @($GatedTargets[$GatedBlockId]) + $Target | Where-Object { $_ } }
	}
	foreach ($Reason in $RedTargets.Keys) {
		$TargetList = @($RedTargets[$Reason]) -join ', '
		Add-Finding -Message ('This device does not meet the requirements for target release(s) {0} (RedReason: {1}).' -f $TargetList, $Reason) -Level 'WARN' -Expect ('Windows has assessed this device as not meeting the requirements ({1}) for target release(s) {0}: Windows Update should not be expected to offer those releases.' -f $TargetList, $Reason)
	}
	foreach ($BlockId in $GatedTargets.Keys) {
		$TargetList = @($GatedTargets[$BlockId]) -join ', '
		Add-Finding -Message ('A Microsoft safeguard hold (ID: {1}) applies to target release(s) {0}.' -f $TargetList, $BlockId) -Level 'WARN' -Expect ('A Microsoft safeguard hold (ID {1}) blocks target release(s) {0}: Windows Update will not offer them until Microsoft lifts the hold or the incompatible driver/app is updated. Look the ID up on the Windows release health dashboard.' -f $TargetList, $BlockId)
	}
}

# 5. Windows Update Agent ------------------------------------------------------

Write-Log -Message 'Windows Update Agent' -Level 'INFO'

# WinHTTP proxy (the transport used by the Windows Update service)
try {
	$ProxyLines = @(& "$env:SystemRoot\System32\netsh.exe" winhttp show proxy 2>$null | ForEach-Object { $_.Trim() } | Where-Object { $_ })
	if ($ProxyLines.Count -gt 1) { Write-Log -Message ('WinHTTP proxy: {0}' -f (($ProxyLines | Select-Object -Skip 1) -join ' ')) -Level 'VERBOSE' }
} catch {}

# --- Registered update services ---
try {
	$ServiceManager = New-Object -ComObject 'Microsoft.Update.ServiceManager' -ErrorAction Stop
	foreach ($UpdateService in $ServiceManager.Services) {
		Write-Log -Message ('Update service: {0} (Default: {1}, Managed: {2}, ID: {3})' -f $UpdateService.Name, $UpdateService.IsDefaultAUService, $UpdateService.IsManaged, $UpdateService.ServiceID) -Level 'VERBOSE'
	}
} catch {
	Add-Finding -Message ('Unable to query registered update services. Error: {0}' -f (Get-WuaErrorMessage -Exception $_.Exception)) -Level 'ERROR'
}

# --- Automatic Updates agent state ---
try {
	$AutoUpdate = New-Object -ComObject 'Microsoft.Update.AutoUpdate' -ErrorAction Stop
	if (-not $AutoUpdate.ServiceEnabled) {
		Add-Finding -Message 'The Automatic Updates agent reports that it is not enabled (ServiceEnabled = False).' -Level 'ERROR' -Expect 'The Windows Update agent is not functional: no scanning or installing is possible until its services are restored.'
	}
	$NotificationMap = @{ 0 = 'Not configured'; 1 = 'Disabled'; 2 = 'Notify before download'; 3 = 'Notify before install'; 4 = 'Scheduled install' }
	Write-Log -Message ('Automatic Updates agent setting: {0}' -f $NotificationMap[[int]$AutoUpdate.Settings.NotificationLevel]) -Level 'VERBOSE'

	# Dates are UTC; a date before 2000 means "never"
	$LastSearch = $AutoUpdate.Results.LastSearchSuccessDate
	$LastInstall = $AutoUpdate.Results.LastInstallationSuccessDate
	if (($LastSearch -is [datetime]) -and ($LastSearch.Year -gt 2000)) {
		$SearchAge = ([datetime]::UtcNow - $LastSearch).TotalDays
		if ($SearchAge -gt $StaleDays) {
			Add-Finding -Message ('Last successful automatic scan was {0:N0} days ago ({1:s}Z).' -f $SearchAge, $LastSearch) -Level 'WARN' -Expect 'Windows has not completed an automatic scan for updates in a long time: automatic updating is not working (or is switched off) on this machine.'
		} else {
			Write-Log -Message ('Last successful automatic scan: {0:s}Z' -f $LastSearch) -Level 'INFO'
		}
	} else {
		Write-Log -Message 'Last successful automatic scan: not recorded' -Level 'VERBOSE'
	}
	if (($LastInstall -is [datetime]) -and ($LastInstall.Year -gt 2000)) {
		Write-Log -Message ('Last successful automatic installation: {0:s}Z' -f $LastInstall) -Level 'VERBOSE'
	}
} catch {
	Add-Finding -Message ('Unable to query the Automatic Updates agent. Error: {0}' -f (Get-WuaErrorMessage -Exception $_.Exception)) -Level 'ERROR'
}

try {
	$SystemInfo = New-Object -ComObject 'Microsoft.Update.SystemInfo' -ErrorAction Stop
	if ($SystemInfo.RebootRequired -and ($RebootReasons.Count -eq 0)) {
		Add-Finding -Message 'The Windows Update Agent reports that a reboot is required.' -Level 'WARN' -Expect 'A reboot is pending: restart the machine before expecting any further updates to install.'
	}
} catch {}

# --- History, then a live scan: the same session/searcher calls used by Update-WindowsNative.ps1 ---
$MSUpdateSession = $null
$MSUpdateSearcher = $null
try {
	$MSUpdateSession = New-Object -ComObject 'Microsoft.Update.Session' -ErrorAction Stop
	$MSUpdateSession.ClientApplicationID = 'Debug-WindowsUpdateExpect'
	$MSUpdateSearcher = $MSUpdateSession.CreateUpdateSearcher()
} catch {
	Add-Finding -Message ('Unable to create a Windows Update session (COM). Error: {0}' -f (Get-WuaErrorMessage -Exception $_.Exception)) -Level 'ERROR' -Expect 'The Windows Update COM API cannot be used on this machine: Update-Windows.ps1 and Update-WindowsNative.ps1 will fail here until that is fixed.'
}

if ($MSUpdateSearcher) {
	# History
	$ThisCBS = @(Get-HotFix -ErrorAction SilentlyContinue)
	$MostRecentCBS = ($ThisCBS.InstalledOn | Measure-Object -Maximum).Maximum
	$ThisWUS = @()
	try {
		$HistoryCount = $MSUpdateSearcher.GetTotalHistoryCount()
		if ($HistoryCount -gt 0) {
			$ThisWUS = @($MSUpdateSearcher.QueryHistory(0, [Math]::Min($HistoryCount, 1000)) | Where-Object { ($_.Date -is [datetime]) -and ($_.Date.Year -gt 2000) })
		}
	} catch {
		Write-Log -Message ('Unable to query Windows Update history: {0}' -f (Get-WuaErrorMessage -Exception $_.Exception)) -Level 'WARN'
	}

	# Antimalware definitions install daily and would hide a machine that is otherwise stalled
	$DefinitionPattern = 'KB2267602|Security Intelligence Update|Definition Update|Antimalware Platform'
	$Installed = @($ThisWUS | Where-Object { ($_.Operation -eq 1) -and ($_.ResultCode -in @(2, 3)) -and ($_.Title -notmatch $DefinitionPattern) })
	$MostRecentWUS = ($Installed.Date | Measure-Object -Maximum).Maximum
	$MostRecentAny = ($MostRecentCBS, $MostRecentWUS | Where-Object { $null -ne $_ } | Measure-Object -Maximum).Maximum
	Write-Log -Message ('CBS: {0} Installed, Most recent {1}' -f $ThisCBS.Count, $MostRecentCBS) -Level 'VERBOSE'
	Write-Log -Message ('WUS: {0} history entries, Most recent successful install (excluding antimalware definitions) {1}' -f $ThisWUS.Count, $MostRecentWUS) -Level 'VERBOSE'

	if ($null -eq $MostRecentAny) {
		Add-Finding -Message 'No record of any update ever being installed.' -Level 'WARN'
	} else {
		$InstallAge = ($Now - [datetime]$MostRecentAny).TotalDays
		if ($InstallAge -gt $StaleDays) {
			Add-Finding -Message ('Most recent update was installed {0:N0} days ago ({1:yyyy-MM-dd}).' -f $InstallAge, $MostRecentAny) -Level 'WARN'
		} else {
			Write-Log -Message ('Most recent update was installed {0:N0} days ago ({1:yyyy-MM-dd}).' -f $InstallAge, $MostRecentAny) -Level 'INFO'
		}
	}

	# Recent failures that were not followed by a successful attempt at the same update
	$Succeeded = @{}
	foreach ($Entry in ($ThisWUS | Where-Object { $_.ResultCode -in @(2, 3) })) {
		if ((-not $Succeeded.ContainsKey([string]$Entry.Title)) -or ($Entry.Date -gt $Succeeded[[string]$Entry.Title])) { $Succeeded[[string]$Entry.Title] = $Entry.Date }
	}
	$Failures = @($ThisWUS | Where-Object {
			($_.ResultCode -in @(4, 5)) -and ($_.Date -gt [datetime]::UtcNow.AddDays(-90)) -and
			(-not ($Succeeded.ContainsKey([string]$_.Title) -and ($Succeeded[[string]$_.Title] -gt $_.Date)))
		})
	if ($Failures.Count -gt 0) {
		Add-Finding -Message ('{0} failed (and not since successful) update operation(s) in the last 90 days:' -f $Failures.Count) -Level 'WARN' -Expect 'Updates are being attempted but are failing: investigate the error codes listed under "failed update operation(s)" - this is a repair job, not a configuration problem.'
		$Failures | Group-Object -Property Title, HResult | Sort-Object -Property Count -Descending | Select-Object -First 10 | ForEach-Object {
			$Last = $_.Group | Sort-Object -Property Date -Descending | Select-Object -First 1
			Write-Log -Message ('  - {0}x 0x{1:X8} {2} (last: {3:yyyy-MM-dd})' -f $_.Count, $Last.HResult, $Last.Title, $Last.Date) -Level 'WARN'
		}
	} else {
		Write-Log -Message 'No failed update operations recorded in the last 90 days.' -Level 'VERBOSE'
	}

	# Scan
	$SearchResult = $null
	try {
		$MSUpdateSearcher.Online = (-not $SkipOnlineScan.IsPresent)
		if ($SkipOnlineScan.IsPresent) {
			Write-Log -Message 'Searching the local update cache (offline); results may be stale...' -Level 'INFO'
		} else {
			Write-Log -Message 'Scanning for updates against the configured update service; this can take several minutes...' -Level 'INFO'
		}
		# No IsHidden term: returns hidden and non-hidden updates in one scan
		$SearchResult = $MSUpdateSearcher.Search('IsInstalled=0')
		$Updates = $SearchResult.Updates

		$Pending = @()
		$Hidden = @()
		for ($i = 0; $i -lt $Updates.Count; $i++) {
			$Update = $Updates.Item($i)
			$Category = 'Unknown Category'
			try {
				$Classification = $Update.Categories | Where-Object { $_.Type -eq 'UpdateClassification' } | Select-Object -First 1
				if ($null -ne $Classification -and -not [string]::IsNullOrWhiteSpace($Classification.Name)) { $Category = $Classification.Name }
			} catch {}
			$Entry = New-Object PSObject -Property @{ Title = $Update.Title; Category = $Category; IsDownloaded = $Update.IsDownloaded }
			if ($Update.IsHidden) { $Hidden += $Entry } else { $Pending += $Entry }
		}

		# Only these classifications are routinely installed by automation (RMM). Anything else left
		# uninstalled (drivers, definition updates, update rollups, feature packs, ...) is normal.
		$ExpectedCategories = @('Critical Updates', 'Security Updates', 'Updates', 'Upgrades')
		$Optional = @($Pending | Where-Object { $_.Category -notin $ExpectedCategories })
		$Pending = @($Pending | Where-Object { $_.Category -in $ExpectedCategories })

		Write-Log -Message ('Scan succeeded: {0} update(s) pending, {1} optional, {2} hidden.' -f $Pending.Count, $Optional.Count, $Hidden.Count) -Level 'INFO'
		foreach ($Entry in $Pending) {
			Write-Log -Message ('  - {0} (Category: {1}, Downloaded: {2})' -f $Entry.Title, $Entry.Category, $Entry.IsDownloaded) -Level 'INFO'
		}
		if ($Optional.Count -gt 0) {
			Write-Log -Message ('{0} available update(s) are in categories that are not normally installed automatically; this is expected:' -f $Optional.Count) -Level 'VERBOSE'
			foreach ($Entry in $Optional) {
				Write-Log -Message ('  - {0} (Category: {1})' -f $Entry.Title, $Entry.Category) -Level 'VERBOSE'
			}
		}
		if ($Hidden.Count -gt 0) {
			Add-Finding -Message ('{0} update(s) are hidden:' -f $Hidden.Count) -Level 'WARN' -Expect 'Hidden updates are never installed automatically, and are skipped by Update-WindowsNative.ps1 with its default criteria, until someone un-hides them.'
			foreach ($Entry in $Hidden) {
				Write-Log -Message ('  - {0} (Category: {1})' -f $Entry.Title, $Entry.Category) -Level 'WARN'
			}
		}

		$FeatureOffers = @($Pending | Where-Object { $_.Category -eq 'Upgrades' })
		if ($FeatureOffers.Count -gt 0) {
			$Expectations.Add(('A feature update IS being offered to this machine ({0}); it is waiting to be downloaded/installed rather than being blocked.' -f (($FeatureOffers | ForEach-Object { $_.Title }) -join '; ')))
		}
		if ($Pending.Count -gt 0) {
			$Expectations.Add(('{0} update(s) are available and waiting to install. If they have been waiting a long time, whatever is supposed to install them (automatic updating, or a scheduled script/RMM job) is not doing so.' -f $Pending.Count))
		} elseif ($Hidden.Count -eq 0) {
			$Expectations.Add('The update service has nothing further to offer this machine in its current configuration that would normally be installed; it is as up to date as its update source and policies allow.')
		}
		if ($Optional.Count -gt 0) {
			$Expectations.Add(('{0} other available update(s) are outside the categories normally installed automatically (Critical Updates, Security Updates, Updates, Upgrades); leaving them uninstalled is normal.' -f $Optional.Count))
		}
	} catch {
		Add-Finding -Message ('Update scan failed. Error: {0}' -f (Get-WuaErrorMessage -Exception $_.Exception)) -Level 'ERROR' -Expect 'A scan for updates fails on this machine, so nothing can be offered or installed - by Windows itself or by Update-WindowsNative.ps1 - until the scan error is resolved.'
	} finally {
		if ($SearchResult) { [System.Runtime.InteropServices.Marshal]::ReleaseComObject($SearchResult) | Out-Null }
	}
}

if ($MSUpdateSearcher) { [System.Runtime.InteropServices.Marshal]::ReleaseComObject($MSUpdateSearcher) | Out-Null }
if ($MSUpdateSession) { [System.Runtime.InteropServices.Marshal]::ReleaseComObject($MSUpdateSession) | Out-Null }

# 6. Expectations --------------------------------------------------------------

Write-Log -Message ('Summary ').PadRight(80, '-') -Level 'INFO'
if ($Findings.Count -eq 0) {
	Write-Log -Message 'No findings: nothing was detected that would stop or redirect Windows Update.' -Level 'INFO'
} else {
	Write-Log -Message ('{0} finding(s):' -f $Findings.Count) -Level 'INFO'
	foreach ($Finding in $Findings) {
		Write-Log -Message ('  {0}' -f $Finding) -Level 'INFO'
	}
}

Write-Log -Message 'What to expect from Windows Update on this machine:' -Level 'INFO'
if ($Expectations.Count -eq 0) {
	Write-Log -Message '  - Windows Update should be scanning and installing updates automatically from Microsoft.' -Level 'INFO'
} else {
	foreach ($Expectation in $Expectations) {
		Write-Log -Message ('  - {0}' -f $Expectation) -Level 'INFO'
	}
}

Write-Log -Message ('Script Finished ').PadRight(80, '-') -Level 'INFO'
