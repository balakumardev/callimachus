#!/usr/bin/env bash
# Build all three entry points from the same revision, then sign and verify the shipped bytes.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
: "${CALLIMACHUS_RELEASE_DIR:?Set an output directory outside the checkout}"
out="$CALLIMACHUS_RELEASE_DIR"
mkdir -p "$out"
if [ "${1:-build}" = build ]; then
  node custom/prepare-release.mjs
  pnpm --filter callimachus tauri build --bundles app --config "$root/custom/tauri.fork.conf.json"
  (cd apps/desktop/src-tauri && cargo build --release --locked -p callimachus-standalone)
  ditto "$root/apps/desktop/src-tauri/target/release/bundle/macos/Callimachus.app" "$out/Callimachus.app"
  for bin in cal callimachus-mcp; do
    cp "apps/desktop/src-tauri/target/release/$bin" "$out/$bin-aarch64-apple-darwin"
  done
  "$out/cal-aarch64-apple-darwin" --version
  VERSION="$(node -p "require('./apps/desktop/package.json').version")" BUILT_FROM="$(git rev-parse HEAD)" OUT="$out" python3 - <<'PY'
import json, os, pathlib
(pathlib.Path(os.environ['OUT']) / 'build-state.json').write_text(json.dumps({
 'version': os.environ['VERSION'], 'source': os.environ['BUILT_FROM']}) + '\n')
PY
  exit 0
fi
[ "$1" = package ] || { echo "Usage: build-macos.sh build|package" >&2; exit 2; }
: "${CALLIMACHUS_SIGNING_IDENTITY:?Set the dedicated fork code-signing identity}"
version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$out/build-state.json")"
tag="fork-v${version}"
app="$out/Callimachus.app"
# The dedicated identity verifies fork provenance; self-signed updates can still re-prompt Keychain.
codesign --force --deep --timestamp=none --sign "$CALLIMACHUS_SIGNING_IDENTITY" "$app"
codesign --verify --deep --strict "$app"
for bin in cal callimachus-mcp; do
  codesign --force --timestamp=none --sign "$CALLIMACHUS_SIGNING_IDENTITY" "$out/$bin-aarch64-apple-darwin"
  codesign --verify --strict "$out/$bin-aarch64-apple-darwin"
done
tar -czf "$out/Callimachus.app.tar.gz" -C "$(dirname "$app")" Callimachus.app
pnpm --filter callimachus tauri signer sign --app-version "$version" "$out/Callimachus.app.tar.gz"
# Verify a round trip before publishing, rather than trusting only the build directory.
roundtrip="$(mktemp -d "${TMPDIR%/}/callimachus-roundtrip.XXXXXX")"
trap 'rm -rf "$roundtrip"' EXIT
tar -xzf "$out/Callimachus.app.tar.gz" -C "$roundtrip"
codesign --verify --deep --strict "$roundtrip/Callimachus.app"
VERSION="$version" TAG="$tag" OUT="$out" python3 - <<'PY'
import datetime, hashlib, json, os, pathlib
out = pathlib.Path(os.environ['OUT'])
names = ['Callimachus.app.tar.gz', 'cal-aarch64-apple-darwin', 'callimachus-mcp-aarch64-apple-darwin']
hashes = {name: hashlib.sha256((out / name).read_bytes()).hexdigest() for name in names}
(out / 'SHA256SUMS').write_text(''.join(f'{digest}  {name}\n' for name, digest in hashes.items()))
manifest = {'version': os.environ['VERSION'], 'notes': 'Maintained fork: DeepSeek reasoning budget and safe structured extraction.',
 'pub_date': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'platforms': {'darwin-aarch64': {
 'signature': (out / 'Callimachus.app.tar.gz.sig').read_text().strip(),
 'url': f"https://github.com/balakumardev/callimachus/releases/download/{os.environ['TAG']}/Callimachus.app.tar.gz"}}}
(out / 'latest.json').write_text(json.dumps(manifest, indent=2) + '\n')
(out / 'build-info.json').write_text(json.dumps({'version': os.environ['VERSION'], 'source': json.loads((out / 'build-state.json').read_text())['source'],
 'codesigned': True, 'notarized': False, 'sha256': hashes}, indent=2) + '\n')
PY
