<#
.NOTES
	Author:			Chris Stone <chris.stone@nuwavepartners.com>
	Date-Modified:	2026-12-14 12:00:00
	Changelog:
		2026-12-14 - Server releases use the Windows Server End of Life data (published in the policy as WindowsServerEoL). An End of Life OS with no updates in the existing policy is searched instead of copied.
		2026-12-14 - Fixed .NET Framework Cumulative Update search (never matched); now emits one update per .NET 4.x version, tagged with NetFramework. Warn when an expected search returns nothing.
		2026-12-07 - Write-Log now emits to the pipeline (RMM-visible) and appends to $LogFile in TEMP. Removed ColorMap.
#>
#Requires -Version 7

[CmdletBinding()]
param (
	[switch]$SkipEoL = $true,
	[switch]$UpdateChangelog
)

$LogFile = Join-Path $env:TEMP 'Update-WindowsUpdatePolicy.log'   # Appended each run. Empty string = no file.

################################## FUNCTIONS ###################################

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

function Get-WUCSearch {
	param (
		[string]	$Query,
		[int]		$Limit = 1,
		[string]	$Select,
		[Uri]		$Uri = 'https://www.catalog.update.microsoft.com/Search.aspx'
	)
	try {
		# Accept-Language pins the Catalog to English titles; the title parsing below depends on it
		$SearchResults = @((Invoke-WebRequest -Uri $Uri -Method Post -Body ('q={0}' -f $Query) -Headers @{ 'Accept-Language' = 'en-US' } -ErrorAction Stop).Links | Where-Object id -Like '*_link' | Select-Object -First $Limit)
	} catch {
		Write-Log -Message ("Catalog search failed for query '{0}': {1}" -f $Query, $_.Exception.Message) -Level 'WARN' | Out-Host
		return $null
	}

	if (!$SearchResults.Count) { return $null }

	$Candidates = @($SearchResults | ForEach-Object {
			$Title = ($_.outerHTML -replace '<.+>', '').Trim()
			$KBMatch = [Regex]::Match($Title, 'KB\d+')
			@{
				UpdateID    = $_.id -replace '_link', ''
				Title       = $Title
				KBArticleID = if ($KBMatch.Success) { $KBMatch.Value } else { $null }
			}
		})

	# Narrow the candidates before resolving download URLs (one Catalog request each)
	if ($Select -eq 'NetFrameworkCU') {
		$Candidates = @(Select-NetFrameworkCU -Candidates $Candidates)
	}

	if (!$Candidates.Count) { return $null }

	return $Candidates | ForEach-Object {
		$_.Source = Get-WUCDownload $_.UpdateID
		$_
	} | Sort-Object -Property { $_.KBArticleID } -Descending
}

<#
    .NET Framework Cumulative Updates are published per installed .NET 4.x
    version (e.g. "3.5 and 4.8" and "3.5 and 4.8.1" are separate packages), plus
    a bundle entry covering several versions at once. Keeps the newest
    single-version update for each 4.x version and tags it with NetFramework so
    Update-Windows.ps1 can pick the one matching the machine. Bundles are
    dropped: they hold one file per version and only the first would be used.
#>
function Select-NetFrameworkCU {
	param (
		[hashtable[]]	$Candidates
	)
	$Parsed = foreach ($Candidate in $Candidates) {
		$TitleMatch = [Regex]::Match($Candidate.Title, '^(\d{4}-\d{2}) Cumulative Update for \.NET Framework (.+?) for ')
		if (-not $TitleMatch.Success) { continue }
		$NetVersions = @($TitleMatch.Groups[2].Value -split ',| and ' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^4\.' })
		if ($NetVersions.Count -ne 1) { continue }
		$Candidate.NetFramework = $NetVersions[0]
		[pscustomobject]@{
			Update       = $Candidate
			NetFramework = $NetVersions[0]
			Release      = $TitleMatch.Groups[1].Value
			KBNumber     = [int]($Candidate.KBArticleID -replace '\D', '')
		}
	}
	return $Parsed | Group-Object -Property NetFramework | ForEach-Object {
		($_.Group | Sort-Object -Property Release, KBNumber -Descending | Select-Object -First 1).Update
	}
}

function Get-WUCDownload {
	param (
		[string]	$updateId,
		[Uri]		$Uri = 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx'
	)
	try {
		$DownloadResults = Invoke-WebRequest -Uri $Uri -Method "POST" -Body ('updateIDs=[{"updateID":"#"}]' -replace '#', $updateId) -ErrorAction Stop
	} catch {
		Write-Log -Message ("Catalog download lookup failed for update '{0}': {1}" -f $updateId, $_.Exception.Message) -Level 'WARN' | Out-Host
		return $null
	}
	$Url = (($DownloadResults.Content -split '\r?\n').Trim() -match '^downloadInformation\[0\].files\[0\].url' -split ' ')[-1].Replace("'", "").Replace(";", "")
	if ($Url -notmatch '^https?://') {
		Write-Log -Message ("Catalog download URL extraction failed for update '{0}' - the Catalog page format may have changed." -f $updateId) -Level 'WARN' | Out-Host
		return $null
	}
	return $Url
}

################################## THE SCRIPT ##################################

Write-Log -Message ('Script Started ').PadRight(80, '-') -Level 'INFO'

$PolicyPath = Join-Path -Path $PSScriptRoot -ChildPath 'Windows-UpdatePolicy.json'
$MappingPath = Join-Path -Path $PSScriptRoot -ChildPath 'Windows-Mapping.json'

# Load existing policy file if it exists
$ExistingPolicy = $null
if (Test-Path -Path $PolicyPath) {
	Write-Log -Message "Loading existing policy file" -Level 'INFO'
	$ExistingPolicy = Get-Content -Path $PolicyPath | ConvertFrom-Json
}

# Load OS Mapping Data from external JSON file
Write-Log -Message 'Loading Windows Mapping' -Level 'INFO'
$OSs = Get-Content -Path $MappingPath | ConvertFrom-Json

# EoL Information
Write-Log -Message 'Loading Windows End of Life' -Level 'INFO'
$EoLURI = 'https://endoflife.date/api/windows.json'
$EoL = Invoke-RestMethod -Uri $EoLURI -ErrorAction Stop
# Server releases have their own lifecycle; client and server can share a build (e.g. 10.0.14393) with different dates
$ServerEoLURI = 'https://endoflife.date/api/windows-server.json'
$ServerEoL = Invoke-RestMethod -Uri $ServerEoLURI -ErrorAction Stop

# Define Update Search Specifications using embedded JSON
$WUSpec = @'
[
    {
        "VersionSpec": "<=10.0.14393",
        "QueryString": "'\"Servicing Stack Update for {0} for x64-based Systems\" -Dynamic'"
    },
    {
        "VersionSpec": ">=10.0.0",
        "QueryString": "'\"Cumulative Update for {0} for x64-based Systems\" -Dynamic'",
        "WarnIfEmpty": true
    },
    {
        "VersionSpec": "<10.0.0",
        "QueryString": "'\"Security Monthly Quality Rollup for {0} for x64-based Systems\" -Dynamic'"
    },
    {
        "VersionSpec": "*",
        "QueryString": "'\"Microsoft .NET Framework\" 4.8 for \"{0}\"'"
    },
    {
        "VersionSpec": "*",
        "QueryString": "'\"Cumulative Update for .NET Framework\" \"for {0} for x64\"'",
        "Limit": 25,
        "Select": "NetFrameworkCU",
        "WarnIfEmpty": true
    },
    {
        "VersionSpec": "<=6.3.9600",
        "QueryString": "'{0} \"KB3191564\"'"
    },
    {
        "VersionSpec": "==6.2.9200",
        "QueryString": "'{0} \"KB3191565\"'"
    }
]
'@ | ConvertFrom-Json

$WUs = @()

# Single loop to process all operating systems
foreach ($OS in $OSs) {

	# Check End of Life status before searching for updates
	# endoflife.date can return non-date 'eol' values (e.g. $false for rolling releases); skip those rather than crash the cast
	$OSEoL = if ($OS.Caption -match 'Server') { $ServerEoL } else { $EoL }
	$EoLInfo = $OSEoL | Where-Object { $_.latest -eq $OS.Version } | ForEach-Object {
		$EoLDate = [datetime]::MinValue
		if ([datetime]::TryParse([string]$_.eol, [ref]$EoLDate)) {
			[pscustomobject]@{ EoLDate = $EoLDate }
		}
	} | Sort-Object -Property EoLDate -Descending | Select-Object -First 1
	$IsEoL = ($null -ne $EoLInfo) -and ($EoLInfo.EoLDate -lt (Get-Date).AddDays(-30))
	$ExistingOSUpdates = @()
	if ($SkipEoL -and $IsEoL -and $null -ne $ExistingPolicy) {
		# Caption is compared too: client and server releases can share a Version
		$ExistingOSUpdates = @(($ExistingPolicy.WindowsUpdate | Where-Object { $_.OS.Version -eq $OS.Version -and $_.OS.Caption -eq $OS.Caption }).Updates | Where-Object { $null -ne $_ })
	}
	if ($SkipEoL -and $IsEoL -and $ExistingOSUpdates.Count) {
		Write-Log -Message ("{0} past End of Life ({1}). Copying from existing policy." -f $OS.WUName, $EoLInfo.EoLDate.ToString('yyyy-MM-dd')) -Level 'WARN'

		$WUs += @{
			OS      = @{
				Caption = $OS.Caption;
				Version = $OS.Version
			}
			Updates = $ExistingOSUpdates
		}
		continue
	}
	if ($SkipEoL -and $IsEoL) {
		# Nothing to copy (new mapping entry, or an earlier search came back empty), so search once
		Write-Log -Message ("{0} past End of Life ({1}), but the existing policy has no updates for it. Searching." -f $OS.WUName, $EoLInfo.EoLDate.ToString('yyyy-MM-dd')) -Level 'WARN'
	}

	Write-Log -Message ("Finding updates for {0}" -f $OS.WUName) -Level 'INFO'

	[System.Collections.Generic.List[Hashtable]]$SearchUpdates = @()
	$OSVersion = [version]$OS.Version

	# Find applicable updates based on version specification
	foreach ($Spec in $WUSpec) {
		$VersionCheck = switch -Regex ($Spec.VersionSpec) {
			'^\*' { $true }
			'^>=([0-9.]+)' { $OSVersion -ge [version]$Matches[1] }
			'^>([0-9.]+)' { $OSVersion -gt [version]$Matches[1] }
			'^<=([0-9.]+)' { $OSVersion -le [version]$Matches[1] }
			'^<([0-9.]+)' { $OSVersion -lt [version]$Matches[1] }
			'^==([0-9.]+)' { $OSVersion -eq [version]$Matches[1] }
			default { $false }
		}

		if ($VersionCheck) {
			$Query = $Spec.QueryString -f $OS.WUName
			$SearchParams = @{ Query = $Query }
			if ($null -ne $Spec.Limit) { $SearchParams.Limit = $Spec.Limit }
			if ($null -ne $Spec.Select) { $SearchParams.Select = $Spec.Select }
			$Found = @(Get-WUCSearch @SearchParams | Where-Object { $null -ne $_ })
			if ($Found.Count) {
				$SearchUpdates.AddRange([Hashtable[]]$Found)
			} elseif ($Spec.WarnIfEmpty -and -not $IsEoL) {
				# A supported OS should always have these; an empty result usually means the query no longer matches Catalog titles
				Write-Log -Message ("No results for {0} with query {1}" -f $OS.WUName, $Query) -Level 'WARN'
			}
		}
	}

	$SearchUpdates.RemoveAll({ $args[0] -eq $null }) | Out-Null
	$WUs += @{
		OS      = @{
			Caption = $OS.Caption;
			Version = $OS.Version
		}
		Updates = $SearchUpdates.ToArray()
	}
}

# Generate the final policy file
$Out = @{
	_meta         = @{
		Date_Modified = (((Get-Date).ToUniversalTime() | Get-Date -f 's') + 'Z')
	};
	WindowsUpdate    = $WUs;
	WindowsEoL       = $EoL;
	WindowsServerEoL = $ServerEoL
}

$Out | ConvertTo-Json -Depth 9 -AsArray | Set-Content -Path $PolicyPath -Encoding utf8

# Update Changelog if requested
if ($UpdateChangelog) {
	Write-Log -Message 'Generating Changelog' -Level 'INFO'
	$ChangelogPath = Join-Path -Path $PSScriptRoot -ChildPath 'CHANGELOG.POLICY.md'
	$Today = Get-Date -Format 'yyyy-MM-dd'

	$ExistingWUs = if ($ExistingPolicy -is [array]) { $ExistingPolicy[0].WindowsUpdate } else { $ExistingPolicy.WindowsUpdate }

	$HasChanges = $false
	$ChangeLogBuffer = New-Object System.Text.StringBuilder

	foreach ($Item in $WUs) {
		$ExistingIDs = @()
		if ($null -ne $ExistingWUs) {
			$ExistingOS = $ExistingWUs | Where-Object { $_.OS.Version -eq $Item.OS.Version }
			if ($null -ne $ExistingOS) {
				$ExistingIDs = @($ExistingOS.Updates | ForEach-Object { $_.UpdateID })
			}
		}
		
		# Only include updates whose UpdateID is not in the existing policy's updates for this OS
		$NewUpdates = $Item.Updates | Where-Object { $_.UpdateID -notin $ExistingIDs }

		if ($NewUpdates.Count -gt 0) {
			$HasChanges = $true
			$null = $ChangeLogBuffer.AppendLine("### $($Item.OS.Caption)")
			$null = $ChangeLogBuffer.AppendLine()
			foreach ($Update in $NewUpdates) {
				$null = $ChangeLogBuffer.AppendLine("* $($Update.Title)")
			}
			$null = $ChangeLogBuffer.AppendLine()
		}
	}

	if ($HasChanges) {
		$NewEntry = New-Object System.Text.StringBuilder
		$null = $NewEntry.AppendLine()
		$null = $NewEntry.AppendLine("## $Today")
		$null = $NewEntry.AppendLine()
		$null = $NewEntry.Append($ChangeLogBuffer.ToString())

		if (Test-Path -Path $ChangelogPath) {
			$ExistingContent = Get-Content -Path $ChangelogPath -Raw
			# Remove the header if it exists so we can easily prepend
			$ExistingContent = $ExistingContent -replace '(?s)^# Changelog\r?\n?', ''
			$NewContent = "# Changelog`n" + $NewEntry.ToString() + $ExistingContent
			Set-Content -Path $ChangelogPath -Value $NewContent -NoNewline
		} else {
			$NewContent = "# Changelog`n" + $NewEntry.ToString()
			Set-Content -Path $ChangelogPath -Value $NewContent -NoNewline
		}
		Write-Log -Message 'Changelog updated successfully with new changes.' -Level 'INFO'
	} else {
		Write-Log -Message 'No new updates found compared to the existing policy file; skipping Changelog generation' -Level 'INFO'
	}
}

Write-Log -Message ('Script Finished ').PadRight(80, '-') -Level 'INFO'
