#!/bin/sh
# Runs the fault-injection tests in a disposable container that has its own
# network and PID namespaces. Needs Docker. Nothing on the host is changed.
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 go test -c -tags e2e -o "$out/e2e" ./test/e2e
docker run --rm --privileged -v "$out/e2e:/e2e:ro" alpine:3 /e2e -test.v "$@"
