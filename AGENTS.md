# AGENTS.md

Guidance for AI agents and other contributors working in this repository.

## Git

### Signing

Every commit pushed to GitHub must be GPG-signed, including merge commits.

* Commit and merge with `-S`.
* Before pushing, check that nothing unsigned is going out. Every line must start with `G`:

  ```sh
  git log --format='%G? %h %s' '@{upstream}..HEAD'
  ```

* If the signing key is not available on the machine, commit unsigned, do not push, and say so. Re-sign later with `git rebase --force-rebase -S <base>`, before the branch is merged.

### Branches and merges

* Update `main` from GitHub before branching. A workflow commits the update policy to `main` every week, so a local `main` is often behind.
* Do the work on a branch named `feat/<topic>` or `fix/<topic>`, not on `main`.
* Commit messages follow Conventional Commits with the script as the scope, for example `fix(Update-Windows): ...`. Mark a breaking change with `!` and a `BREAKING CHANGE:` footer.
* Merge into `main` with a merge commit and the default message: `git merge --no-ff -S <branch>`. Do not squash or fast-forward.
* Do not push or force-push unless asked.

### With each change

* Bump `Version:` in the script's `.NOTES`, semantic versioning.
* Update `doc/<Script>.md` and add an entry to `CHANGELOG.md` under the current date.
* Do not edit `Windows-UpdatePolicy.json` or `CHANGELOG.POLICY.md` by hand. The weekly workflow generates them.

## Write-Log

Each script is run on its own, directly from GitHub, so each one defines its own `Write-Log`. There is no shared module.

* Log through `Write-Log -Message ... -Level VERBOSE|INFO|WARN|ERROR`. Do not call `Write-Host` or `Write-Output` for messages.
* The standard `Write-Log` writes to the output stream, so RMM tools capture it, and appends to `$LogFile` in `%TEMP%`. Because it writes to the output stream, do not call it inside a function whose return value is used; the log lines become part of the return value.
* `Upgrade-Windows11.ps1` is the exception. Its `Write-Log` writes to the console and to `Upgrade-Windows11.log` in `-UpgradeLogDir`, so its functions can log and still return a value.
* When adding a script, copy the standard `Write-Log` from `Update-Windows.ps1` unchanged.
