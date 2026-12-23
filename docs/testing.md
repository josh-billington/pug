# build and test pug

run these commands from the repository root. you need go 1.25 or newer and `make`. integration tests also use installed scanners. see [install scanners](setup.md) to prepare them.

## check the code and build

1. run formatting checks, vet, and race tests. CI also runs shellcheck on `install.sh`.

	```sh
	make check
	```

	the command exits with code `0` when the checks pass.

2. build the local binary.

	```sh
	make build
	```

	the build creates `bin/pug`.

## link every comment

every comment in a go file needs an `http://` or `https://` link. one link covers a block of adjacent comment lines. delete a comment that has no link. only `//go:` directives are exempt.

a test enforces this, so `go test ./...`, `make check`, and CI all fail on a comment without a link. to run it alone:

```sh
go test ./internal/commentlint
```

it reports the file and line of each comment without a link. it skips `vendor`, `testdata`, and directories that start with a dot.

## run scanner integration tests

run the installed scanners against temporary test fixtures:

```sh
make integration
```

the tests use deliberately vulnerable files and local HTTP servers. a test skips a scanner that is not installed. a passing run with skips does not verify those scanners.

trivy can download large vulnerability databases and rule bundles. if you already have a current database and checks cache, skip updates with:

```sh
TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_CHECK_UPDATE=true make integration
```

without a checks cache, trivy uses its embedded checks. disabling updates can reduce coverage as rules and vulnerability data age.

## include Docker tests

for sandbox tests, set `PUG_TEST_SANDBOX_IMAGE` to a locally installed image pinned by digest. the image must contain `/bin/sh`, `cp`, `cat`, `id`, `touch`, and `mkdir`.

for the ZAP test, set `PUG_TEST_ZAP_IMAGE` to a locally installed ZAP image pinned by digest. the test starts a temporary HTTP fixture and uses `host.docker.internal` to reach it through Docker Desktop.

after you set the image variables, run `make integration`. each Docker test skips if its image variable is unset. see the [verification record](verification.md) for the image digests and the commands used in completed runs.

## publish a release

`make release VERSION=v0.1.0` builds the four platform binaries, `checksums.txt`, and a copy of the installer in `dist/`. to test the installer against that build without publishing:

```sh
PUG_DOWNLOAD_URL="file://$PWD/dist" PUG_INSTALL_DIR="$(mktemp -d)" PUG_NO_SETUP=1 sh install.sh
```

to publish, push a tag that starts with `v`. the [release workflow](../.github/workflows/release.yml) runs `make check`, builds the files, and creates the GitHub release. the install command in the README needs at least one published release.
