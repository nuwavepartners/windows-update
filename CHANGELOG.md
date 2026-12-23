# Changelog

Changes to the scripts in this repository. Weekly changes to the generated update policy are tracked separately in [CHANGELOG.POLICY.md](CHANGELOG.POLICY.md).

The supported way to run these scripts is directly from GitHub, as shown in the [README](README.md). Anything that affects cached or locally saved copies of a script is called out under **Compatibility**.

## 2026-12-23

### Added

* `Update-Windows.ps1` 2.5.0, `Update-WindowsNative.ps1` 2.3.0: Logs the last reboot time with the current computer configuration. Logs a warning when the most recent CBS or WUS update was installed after the last reboot, as a reboot may be pending. `Update-WindowsNative.ps1` now collects the CBS and WUS update history at the start of each run to make this check.
* `Update-Windows.ps1` 2.6.0: Windows Update Agent errors are logged with their name where known, as `Update-WindowsNative.ps1` already does. A failed install now logs, for example, `Installation returned -2145124329: WU_E_NOT_APPLICABLE (0x80240017)`.

## 2026-12-22

### Added

* `Update-Windows.ps1` 2.4.0, `Update-WindowsNative.ps1` 2.2.0: New `-Reboot` switch. When present, the script restarts the computer at the end of the run if the updates it installed require a reboot. Without it the behavior is unchanged: the script logs `Reboot Needed!` and does not restart.

## 2026-12-14

### Fixed

* `Update-WindowsUpdatePolicy.ps1`: .NET Framework Cumulative Updates are included in the policy again. The Catalog search for them had matched nothing since 2024-02, so the policy carried no .NET security updates.
* `Update-WindowsUpdatePolicy.ps1`: Catalog searches now request English results, which the title parsing relies on.
* `Update-WindowsUpdatePolicy.ps1`: Windows Server releases are checked against the Windows Server End of Life dates. They were checked against the client release with the same build number, so Windows Server 2016 was treated as End of Life from 2026-10-13 (actual: 2027-01-12), and Windows Server 2022 and 23H2 were never treated as End of Life.
* `Update-WindowsUpdatePolicy.ps1`: An End of Life OS that has no updates in the existing policy is searched instead of being copied forward empty.
* `Update-WindowsUpdatePolicy.ps1`: Copying an End of Life OS from the existing policy no longer mixes in the updates of another OS with the same build number.
* `Update-Windows.ps1` 2.3.1: The End of Life warning on servers uses the Windows Server dates.
* `Windows-Mapping.json`: Windows 10 Version 2004 was listed as "20H1", a name the Catalog does not use, so the policy had no updates for it.

### Added

* `Update-WindowsUpdatePolicy.ps1`: Where Microsoft publishes a separate .NET Framework Cumulative Update per installed .NET 4.x version (for example 4.8 and 4.8.1 on Windows Server 2022), the policy now lists each of them, tagged with a `NetFramework` field.
* `Update-WindowsUpdatePolicy.ps1`: Logs a warning when the OS or .NET Framework Cumulative Update search returns nothing for a supported OS.
* `Update-Windows.ps1` 2.3.0: Detects the installed .NET Framework 4.x version and only applies the policy updates tagged for that version.
* `Update-WindowsUpdatePolicy.ps1`: The policy file has a new `WindowsServerEoL` section with the Windows Server End of Life dates.
* `Windows-Mapping.json`: Windows 11, version 26H2 (10.0.26300).

### Compatibility

* Copies of `Update-Windows.ps1` older than 2.3.0 ignore the new `NetFramework` field and will attempt every .NET Framework Cumulative Update listed for the OS. The ones for other .NET versions are expected to be rejected by `wusa.exe` as not applicable and logged as errors. Run the script from GitHub, or refresh the saved copy, to avoid this.
* Copies of `Update-Windows.ps1` older than 2.3.1 keep using the client End of Life dates on servers, so they can log a wrong End of Life warning (for example on Windows Server 2016). The warning is informational; updates are still applied.

## 2026-12-07

### Added

* `Debug-WindowsUpdateExpect.ps1`: New read-only diagnostic that reports how Windows Update is configured on a machine and what it should be expected to do.

### Changed

* All scripts: `Write-Log` now writes to the output stream, so RMM tools capture it, and appends to a log file in `%TEMP%` named after the script. Console colors were removed.

## 2026-11-20

### Added

* `Update-WindowsNative.ps1`: `-Category` parameter alias.
* README: Example for listing updates natively.

## 2026-09-21

### Fixed

* `Update-Windows.ps1`: `-SkipRecentlyUpdated` now considers Windows Update history as well as installed hotfixes, and logs its decision on every path.
