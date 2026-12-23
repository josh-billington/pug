# pug

pug is a CLI tool for your agents, it makes 9 security scanning tools available to your agents and provides structured output as JSON

pug wraps by default: 

- opengrep
- gitleaks
- trivy
- actionlint

and optionally: 

- schemathesis
- nuclei
- zap
- trufflehog
- naabu 

## install

on macOS or Linux with glibc, on amd64 or arm64:

```sh
curl -fsSL https://github.com/josh-billington/pug/releases/latest/download/install.sh | sh
```

that one command:

- installs `pug` into `~/.local/bin` after it checks the SHA-256 digest
- installs any missing repository scanners under `~/.local/share/pug`: gitleaks, actionlint, opengrep, and trivy
- downloads trivy's vulnerability database, about 2 GB on disk
- fetches the opengrep project's rules with git. scans use its security rules by default
- adds the pug skill for claude code, codex, and cursor, where it finds them

the opengrep rules use LGPL-2.1 with the Commons Clause, which restricts selling them. review the license before you use them in a product. to scan without them, pass `--rules starter`.

the installer does not use sudo, edit your shell profile, or start a scan. if `~/.local/bin` is not on your `PATH`, it prints the line to add. native scanners run with your account's permissions.

then scan a repository:

```sh
pug scan -o pug-report.json
```

if you have go 1.25 or newer, you can install with go instead:

```sh
go install github.com/josh-billington/pug/cmd/pug@latest
pug setup --skill
```

for installer options and other tools, see [install scanners](docs/setup.md).

## use pug with your agent

start a new agent session after the install. the skill is [skills/pug/SKILL.md](skills/pug/SKILL.md). the other folders under `skills/` are claude code actions. to use them, start claude with `--plugin-dir` set to a pug checkout.

ask the agent for one action:

- `doctor` lists scanners. it does not install tools or run a scan
- `scan` runs the default repository checks. the directory is optional and defaults to `.`
- `image` scans one container image pinned as `name@sha256:` plus 64 lowercase hex digits
- `diff before.json after.json` compares two saved reports

in claude code, enter `/pug` and the action. with the plugin, use `/pug:doctor`, `/pug:scan`, `/pug:image`, or `/pug:diff`. in codex, select `pug` from `/skills` or enter `$pug` and the action. in cursor agent chat, enter `/pug` and the action.

the skill does not launch active application or network scans (wip). for other rule packs, see [use a rule pack](docs/scanning.md#use-a-rule-pack).

## other stuff your agents can do with pug

- [install scanners](docs/setup.md), including check-only setup and ZAP
- [run scans and compare reports](docs/scanning.md) for repositories, images, and applications, including upstream rule packs
- [run an offline command in the sandbox](docs/sandbox.md)
- [run pug on a VPS](docs/vps.md) through SSH
- [build and test pug](docs/testing.md) before changing the code

## license

mit license. see [LICENSE](LICENSE).
