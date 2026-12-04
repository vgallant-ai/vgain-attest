#!/bin/bash
# Build the browser verifier: vgain-attest's checks as WebAssembly, and the
# page that runs them.
#   web/build.sh [out dir]          (default: web/dist)
# Builds the committed source (git archive HEAD), so the output depends only
# on the commit and the Go version go.mod names. The release workflow
# (.github/workflows/pages.yml) runs this and publishes the output to GitHub
# Pages; run it yourself and compare build.json's wasm_sha256.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(dirname "$HERE")
OUT=$(realpath -m "${1:-$HERE/dist}")
GOV=go$(sed -n 's/^go //p' "$REPO/go.mod")
[ "$(go env GOVERSION)" = "$GOV" ] || { echo "need $GOV, as go.mod says"; exit 1; }
COMMIT=$(git -C "$REPO" rev-parse HEAD)

W=$(mktemp -d); trap 'chmod -R u+w "$W"; rm -rf "$W"' EXIT
git -C "$REPO" archive HEAD | tar -x -C "$W"
cd "$W"
# Modules as go.sum pins them; then upstream's js build fix for in-toto-golang
# (web/_patch/in-toto-golang/README.md), as an overlay on the vendored copy.
go mod vendor
P=vendor/github.com/in-toto/in-toto-golang/in_toto
grep -q '^# github.com/in-toto/in-toto-golang v0.11.0$' vendor/modules.txt || { echo "in-toto-golang is no longer v0.11.0: check whether web/_patch is still needed"; exit 1; }
printf '{"Replace":{"%s":"%s","%s":"%s"}}\n' \
  "$P/util_unix.go" "$W/web/_patch/in-toto-golang/util_unix.go" \
  "$P/util_other.go" "$W/web/_patch/in-toto-golang/util_other.go" > "$W/overlay.json"

rm -rf "$OUT"; mkdir -p "$OUT"
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -mod=vendor -overlay "$W/overlay.json" -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid= -X main.version=$COMMIT" -o "$W/vgain-attest.wasm" ./cmd/vgain-attest-web
gzip -9 -n -c "$W/vgain-attest.wasm" > "$OUT/vgain-attest.wasm.gz"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$OUT/"
cp -R web/site/. "$OUT/"

sum() { sha256sum "$1" | cut -d' ' -f1; }
cat > "$OUT/build.json" <<EOF
{
  "repository": "https://github.com/vgallant-ai/vgain-attest",
  "commit": "$COMMIT",
  "go": "$GOV",
  "wasm_sha256": "$(sum "$W/vgain-attest.wasm")",
  "wasm_gz_sha256": "$(sum "$OUT/vgain-attest.wasm.gz")",
  "wasm_exec_js_sha256": "$(sum "$OUT/wasm_exec.js")"
}
EOF
cat "$OUT/build.json"
