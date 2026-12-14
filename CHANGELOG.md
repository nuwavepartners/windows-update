# Changelog

Changes to the scripts in this repository. Weekly changes to the generated update policy are tracked separately in [CHANGELOG.POLICY.md](CHANGELOG.POLICY.md).

The supported way to run these scripts is directly from GitHub, as shown in the [README](README.md). Anything that affects cached or locally saved copies of a script is called out under **Compatibility**.

## 2026-12-14

### Fixed

* `Update-WindowsUpdatePolicy.ps1`: .NET Framework Cumulative Updates are included in the policy again. The Catalog search for them had matched nothing since 2024-02, so the policy carried no .NET security updates.
* `Update-WindowsUpdatePolicy.ps1`: Catalog searches now request English results, which the title parsing relies on.

### Added

* `Update-WindowsUpdatePolicy.ps1`: Where Microsoft publishes a separate .NET Framework Cumulative Update per installed .NET 4.x version (for example 4.8 and 4.8.1 on Windows Server 2022), the policy now lists each of them, tagged with a `NetFramework` field.
* `Update-WindowsUpdatePolicy.ps1`: Logs a warning when the OS or .NET Framework Cumulative Update search returns nothing for a supported OS.
* `Update-Windows.ps1` 2.3.0: Detects the installed .NET Framework 4.x version and only applies the policy updates tagged for that version.

### Compatibility

* Copies of `Update-Windows.ps1` older than 2.3.0 ignore the new `NetFramework` field and will attempt every .NET Framework Cumulative Update listed for the OS. The ones for other .NET versions are expected to be rejected by `wusa.exe` as not applicable and logged as errors. Run the script from GitHub, or refresh the saved copy, to avoid this.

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
