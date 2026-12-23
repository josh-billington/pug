# install scanners

use this guide to install pug, its native scanners, and ZAP. the commands assume `pug` is on `PATH`. from this checkout, run `make build` and use `./bin/pug`.

automatic installation requires macOS or Linux with glibc, on amd64 or arm64. on Windows, install the scanners on `PATH`, then use the check-only command below.

## use the installer

the [install command](../README.md#install) downloads pug, checks its SHA-256 digest, and runs `pug setup --skill`. to change what it does, set these variables on the `sh` side of the pipe:

| variable | behavior |
| --- | --- |
| `PUG_VERSION` | installs a release tag, such as `v0.1.0`, instead of the latest release. |
| `PUG_INSTALL_DIR` | installs `pug` in another directory. the default is `~/.local/bin`. |
| `PUG_NO_SETUP` | when set to any value, installs only `pug`. |

to update pug, run the installer again.

## install missing scanners

1. run setup as the account that runs scans.

	```sh
	pug setup
	```

	setup checks gitleaks, actionlint, opengrep, and trivy, the tools for the default repository checks. it installs missing tools at the same time under `~/.local/share/pug` and reuses working installations. it also downloads trivy's vulnerability database, so the first scan does not wait for it. with git, it fetches the `opengrep` rule pack at a pinned commit. a pack that is already installed is kept. pug finds its own tools without shell profile changes.

	to add the application scanners, nuclei and schemathesis, run `pug setup --all`.

	to add the pug skill for your agents, run `pug setup --skill`. see [install the agent skill](#install-the-agent-skill).

	trufflehog backs only the opt-in `secrets-history` check, so it installs only with `pug setup --tools trufflehog`. naabu, used by `pug net`, installs only with `pug setup --tools naabu`.

2. confirm that setup prints `Selected scanners are ready.`

	if setup reports a failure, use [retry a failed installation](#retry-a-failed-installation). setup exits with code `3` when a selected tool is missing or fails, or when `--with-zap` cannot get the image.

	if the vulnerability database, the rules, or the skill is not in place, setup still exits with code `0`. it lists them after `Not ready:`, with the reason above.

3. run the scan command printed after `Next:`.

	for scan examples, see [run scans and compare reports](scanning.md).

if you need a different installation directory, set `PUG_HOME` to an absolute path before setup. use the same value for later pug commands. see [tool paths and versions](commands.md#tool-paths-and-versions).

to install what one scan needs and then run it, pass `--setup` to the scan:

```sh
pug scan --setup -o pug-report.json
```

## install the agent skill

`pug setup --skill` writes the skill built into this version of pug. it writes only for agents whose directory exists in your home directory:

| agent | detected by | skill path |
| --- | --- | --- |
| claude code | `~/.claude` | `~/.claude/skills/pug/SKILL.md` |
| codex and cursor | `~/.agents`, `~/.codex`, or `~/.cursor` | `~/.agents/skills/pug/SKILL.md` |

if a different `SKILL.md` is there, setup saves it as `SKILL.md.previous` and replaces it. later upgrades use `SKILL.md.previous-2` and so on, so no backup is overwritten. if setup cannot save a backup, it leaves the skill unchanged. if the skill directory is a symlink, setup leaves it unchanged.

## check tools without installing

to check installed tools without downloading or installing anything, run:

```sh
pug setup --check
```

setup runs version commands and checks whether the Docker daemon responds. it exits with code `3` if a selected scanner is missing or fails. missing Docker or git does not block native scanner setup.

to select fewer scanners, pass their names with `--tools`:

```sh
pug setup --tools gitleaks,actionlint
```

for scripts, use JSON output:

```sh
pug setup --check --format json
```

check `ready` and the statuses in `tools`. the rules and the skill are in `resources`. progress goes to stderr. see [setup results](commands.md#setup-results) for the fields and status values.

## prepare ZAP

1. install Docker through your operating system.
2. start the Docker daemon.
3. pull pug's pinned ZAP image if it is missing.

	```sh
	pug setup --with-zap
	```

	setup reports `ZAP: ready` when the image is available. this checks image availability, not a live ZAP scan. setup also checks the selected native scanners.

if you choose another image, pass its full digest reference with `--zap-image` to both `pug setup` and `pug app`. see [run ZAP](scanning.md#run-zap) for the scan procedure.

## retry a failed installation

if a download fails, check your network and proxy settings, then rerun setup. setup reuses tools that already work.

if a checksum does not match, check the pinned release asset before retrying. pug stops before it runs the downloaded binary.

if an installed tool's version command fails, repair or remove that installation. then rerun setup. tools on `PATH` take precedence over pug's installations.

if setup is interrupted, rerun it. uv can leave an unfinished Python environment or cache that a later run must complete.

if `opengrep-rules` fails, install git or check access to GitHub, then rerun setup. until then, scans use only the starter rules.

if `trivy-db` fails, check access to trivy's database registry, then rerun setup. `pug setup --check` checks that trivy runs. it does not check the vulnerability database. see [tool installation](security.md#tool-installation) for download verification and dependency limits.
