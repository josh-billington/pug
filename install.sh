#!/bin/sh
set -eu

fail() {
	echo "pug install: $1" >&2
	exit 1
}

main() {
	repo="https://github.com/josh-billington/pug"
	dir="${PUG_INSTALL_DIR:-$HOME/.local/bin}"
	if [ -n "${PUG_VERSION:-}" ]; then
		base="$repo/releases/download/$PUG_VERSION"
	else
		base="$repo/releases/latest/download"
	fi
	base="${PUG_DOWNLOAD_URL:-$base}"

	case "$(uname -s)" in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	*) fail "this installer supports macOS and Linux" ;;
	esac
	case "$(uname -m)" in
	arm64 | aarch64) arch=arm64 ;;
	x86_64 | amd64) arch=amd64 ;;
	*) fail "this installer supports amd64 and arm64" ;;
	esac
	asset="pug_${os}_${arch}"

	command -v curl >/dev/null 2>&1 || fail "curl is required"
	echo "Downloading pug for $os/$arch..."
	sums="$(curl -fsSL "$base/checksums.txt")" || fail "could not download $base/checksums.txt"
	want="$(printf '%s\n' "$sums" | awk -v name="$asset" '$2 == name { print $1 }')"
	[ -n "$want" ] || fail "the release has no checksum for $asset"

	mkdir -p "$dir"
	partial="$dir/.pug-download"
	curl -fsSL "$base/$asset" -o "$partial" || fail "could not download $base/$asset"
	if command -v sha256sum >/dev/null 2>&1; then
		got="$(sha256sum "$partial" | awk '{ print $1 }')"
	else
		got="$(shasum -a 256 "$partial" | awk '{ print $1 }')"
	fi
	[ "$want" = "$got" ] || fail "checksum mismatch; pug was not installed. the rejected download is $partial"

	chmod 755 "$partial"
	mv "$partial" "$dir/pug"
	echo "Installed $("$dir/pug" --version) in $dir"

	status=0
	if [ -z "${PUG_NO_SETUP:-}" ]; then
		"$dir/pug" setup --skill || status=$?
	fi

	found="$(command -v pug || true)"
	case ":$PATH:" in
	*":$dir:"*)
		if [ -n "$found" ] && [ "$found" != "$dir/pug" ]; then
			printf '\nNote: %s comes first on your PATH, so it runs instead of %s.\n' "$found" "$dir/pug"
		fi
		;;
	*) printf '\nAdd pug to your PATH:\n  %s\n' "export PATH=\"$dir:\$PATH\"" ;;
	esac
	exit "$status"
}

main
