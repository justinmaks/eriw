#!/bin/sh
# Tests install.sh against a pretend release. curl is replaced by a stub, so
# nothing is downloaded.
set -eu
cd "$(dirname "$0")/.."
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir "$t/bin" "$t/release" "$t/home"

cat >"$t/bin/curl" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do
	case $1 in -o) out=$2; shift ;; https://*) url=$1 ;; esac
	shift
done
echo "$url" >>"$T/urls"
case $url in
*/releases/latest) echo '{ "tag_name": "v1.2.3" }' >"$out" ;;
*) cp "$T/release/${url##*/}" "$out" 2>/dev/null || exit 22 ;;
esac
STUB
chmod +x "$t/bin/curl"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac
file=eriw_1.2.3_${os}_$arch.tar.gz
printf '#!/bin/sh\necho works\n' >"$t/eriw"
chmod +x "$t/eriw"
tar -czf "$t/release/$file" -C "$t" eriw
sums() { (cd "$t/release" && if command -v sha256sum >/dev/null; then sha256sum "$file"; else shasum -a 256 "$file"; fi >checksums.txt); }
sums

run() { T=$t HOME=$t/home PATH="$t/bin:$PATH" ERIW_INSTALL_DIR="$t/to" ERIW_VERSION="${v:-}" sh install.sh >"$t/log" 2>&1; }
check() { # description, then the condition's exit status
	if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; cat "$t/log"; exit 1; fi
}
rejects() { # description, text
	rm -rf "$t/to"
	if run; then check "$1" 1; fi
	grep -q "$2" "$t/log" && [ ! -e "$t/to/eriw" ]; check "$1" $?
}

run; check "installs the latest release" $?
[ "$("$t/to/eriw")" = works ]; check "the binary runs" $?
run; check "installs over an existing copy" $?
v=1.2.3; run && grep -q download/v1.2.3/ "$t/urls"; check "accepts a version without v" $?
v='../evil'; rejects "refuses a malformed version" "not a release version"
v=v9.9.9; rejects "reports a missing release" "cannot download"
v=
echo tampered >>"$t/release/$file"; rejects "refuses a download that does not match its checksum" "checksum mismatch"
: >"$t/release/checksums.txt"; rejects "refuses a download without a checksum" "not listed"
