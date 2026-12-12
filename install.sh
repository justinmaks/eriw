#!/bin/sh
# Installs eriw from GitHub releases.
#
#   curl -fsSL https://raw.githubusercontent.com/justinmaks/eriw/main/install.sh | sh
#
# Settings, all optional:
#   ERIW_VERSION      release to install, such as v0.1.0 (default: latest)
#   ERIW_INSTALL_DIR  where to put the binary (default: /usr/local/bin if
#                     writable, otherwise ~/.local/bin)
#
# The download is checked against the release's SHA-256 checksums. The script
# never calls sudo.
set -eu

REPO=justinmaks/eriw

fail() {
	echo "eriw install: $*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

fetch() { # url file
	if have curl; then
		curl -fsSL --proto '=https' --retry 3 -o "$2" "$1"
	elif have wget; then
		wget -q -O "$2" "$1"
	else
		fail "curl or wget is required"
	fi
}

sha256() {
	if have sha256sum; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif have shasum; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		fail "sha256sum or shasum is required to verify the download"
	fi
}

# Everything runs from main, called on the last line, so a download that is cut
# short does nothing.
main() {
	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail "$(uname -s) is not supported; eriw runs on Linux and macOS" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail "$(uname -m) is not supported; releases cover amd64 and arm64" ;;
	esac

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' INT TERM

	version=${ERIW_VERSION:-}
	if [ -z "$version" ]; then
		fetch "https://api.github.com/repos/$REPO/releases/latest" "$tmp/latest" ||
			fail "cannot find the latest release; set ERIW_VERSION to choose one"
		version=$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$tmp/latest" | head -n 1)
	fi
	case $version in
	v[0-9]*) ;;
	[0-9]*) version=v$version ;;
	*) fail "\"$version\" is not a release version" ;;
	esac

	file=eriw_${version#v}_${os}_${arch}.tar.gz
	base=https://github.com/$REPO/releases/download/$version
	echo "Downloading eriw $version for $os/$arch"
	fetch "$base/$file" "$tmp/$file" || fail "cannot download $base/$file"
	fetch "$base/checksums.txt" "$tmp/checksums.txt" || fail "cannot download the checksums"

	want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/checksums.txt")
	[ -n "$want" ] || fail "$file is not listed in checksums.txt"
	got=$(sha256 "$tmp/$file")
	[ "$want" = "$got" ] || fail "checksum mismatch for $file: expected $want, got $got"

	tar -xzf "$tmp/$file" -C "$tmp" eriw

	dir=${ERIW_INSTALL_DIR:-}
	if [ -z "$dir" ]; then
		dir=/usr/local/bin
		[ -d "$dir" ] && [ -w "$dir" ] || dir=$HOME/.local/bin
	fi
	mkdir -p "$dir" || fail "cannot create $dir"
	[ -w "$dir" ] || fail "cannot write to $dir; set ERIW_INSTALL_DIR"
	# Replace by rename, so a running eriw is not overwritten in place.
	cp "$tmp/eriw" "$dir/.eriw.new" && chmod 755 "$dir/.eriw.new" && mv -f "$dir/.eriw.new" "$dir/eriw"

	echo "Installed $dir/eriw"
	case ":$PATH:" in
	*":$dir:"*) echo "Run: eriw" ;;
	*) echo "$dir is not on your PATH. Run: $dir/eriw" ;;
	esac
	echo "To see every process and container: sudo $dir/eriw"
}

main "$@"
