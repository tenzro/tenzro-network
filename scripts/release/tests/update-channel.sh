#!/bin/bash
# Tests of scripts/release/update-channel.py against `tenzro update` itself: a release of stand-in archives is
# written to a channel, signed with keys made for the run by the first tenzro given (`tenzro release ml-dsa`
# and `tenzro release slh-dsa`: a release document takes both signatures, a timestamp ML-DSA-65 alone), and
# read by the tenzro binaries given. Every binary must accept the channel; the first is the tree's own and is also tested on the build
# kinds; any further one (a released tenzro) must still find its CPU update in it.
#   scripts/release/tests/update-channel.sh <tenzro> [<released tenzro> ...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
PUB="$HERE/../update-channel.py"
[ $# -ge 1 ] || { echo "usage: update-channel.sh <tenzro> [<released tenzro> ...]"; exit 2; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
pass=0 failn=0
ok() { pass=$((pass+1)); echo "PASS  $1"; }
no() { failn=$((failn+1)); echo "FAIL  $1"; [ -n "${2:-}" ] && echo "$2" | sed 's/^/        /' | head -20; }
case "$(uname -m)" in x86_64) A=x86_64 ;; aarch64) A=aarch64 ;; *) echo "SKIP: $(uname -m)"; exit 0 ;; esac
NATIVE="$A-linux"

# keys of the run: a release holder's ML-DSA-65 and SLH-DSA keys, the timestamp role's ML-DSA-65 key, and the
# trusted keys file of the clients
TZ=$1
ml_key() { # ml_key NAME: makes NAME.key, prints its public key as a trusted keys file lists it
    "$TZ" release ml-dsa keygen --out "$W/$1.key" | grep -oE '[0-9a-f]{3904}' | head -1
}
slh_key() { # slh_key NAME: the same for an SLH-DSA key
    "$TZ" release slh-dsa keygen --out "$W/$1.key" | grep -oE '[0-9a-f]{96}' | head -1
}
T_ML=$(ml_key targets-ml-dsa); T_SLH=$(slh_key targets-slh-dsa); TS_ML=$(ml_key timestamp)
printf '{"targets_ml_dsa":["%s"],"targets_slh_dsa":["%s"],"timestamp_ml_dsa":["%s"]}\n' "$T_ML" "$T_SLH" "$TS_ML" > "$W/trusted.json"
sign() { # sign DOC HOLDER [FILE]: the holder's ML-DSA-65 and SLH-DSA signatures on the document (CHANNEL/DOC.json)
    "$TZ" release ml-dsa sign --key "$W/$2-ml-dsa.key" --doc "$1" "${3:-$W/channel/$1.json}" >/dev/null &&
        "$TZ" release slh-dsa sign --key "$W/$2-slh-dsa.key" --doc "$1" "${3:-$W/channel/$1.json}" >/dev/null
}
stamp() { # stamp VERSION: a new timestamp for the channel's targets.json, signed by the timestamp key
    python3 -I "$PUB" timestamp --channel "$W/channel" --version "$1" >/dev/null &&
        "$TZ" release ml-dsa sign --key "$W/timestamp.key" --doc timestamp "$W/channel/timestamp.json" >/dev/null
}

# the release: stand-in binaries that answer like tenzro and tenzro-node, packed as the release builds pack them
stand_in() { # stand_in FILE LABEL
    printf '#!/bin/sh\ncase "$1" in\n  --version) echo "tenzro 0.2.2" ;;\n  hardware) echo "build: %s"; echo "gpus: 0"; echo "startup: ok" ;;\nesac\n' "$2" > "$1"
    chmod +x "$1"
}
mkdir -p "$W/dist"
pack() { # pack OS KIND
    n="tenzro-node-$1-$A-$2"; d="$W/stage/$n"; rm -rf "$W/stage"; mkdir -p "$d/bin"
    sfx=""; [ "$1" = windows ] && sfx=.exe
    stand_in "$d/bin/tenzro$sfx" "$2"; stand_in "$d/bin/tenzro-node$sfx" "$2"
    [ "$2" = cuda ] && { mkdir -p "$d/lib"; echo "new onnx" > "$d/lib/libonnxruntime.so.1.22.0"
        ln -s libonnxruntime.so.1.22.0 "$d/lib/libonnxruntime.so.1"; }
    [ "$1" = windows ] && echo "a dll" > "$d/bin/onnxruntime.dll"
    mkdir -p "$d/share/console/src"; echo "new console" > "$d/share/console/index.html"; echo "app" > "$d/share/console/src/app.js"
    if [ "$1" = windows ]; then
        python3 -I -c 'import sys, zipfile, os
z = zipfile.ZipFile(sys.argv[1], "w")
for root, _, files in os.walk(sys.argv[2]):
    for f in files:
        p = os.path.join(root, f); z.write(p, os.path.relpath(p, sys.argv[3]))' "$W/dist/$n.zip" "$d" "$W/stage"
    else
        tar -czf "$W/dist/$n.tar.gz" -C "$W/stage" "$n"
    fi
}
pack linux cpu; pack linux cuda; pack linux vulkan; pack windows cpu; pack macos metal
cp "$W/dist/tenzro-node-linux-$A-cpu.tar.gz" "$W/dist/tenzro-node-linux-$A-cpu-debug.tar.gz"
(cd "$W/dist" && sha256sum ./*.tar.gz ./*.zip | sed 's# \./# #' > SHA256SUMS)

# publish
out=$(python3 -I "$PUB" targets --dist "$W/dist" --channel "$W/channel" --release 0.2.2 --version 4 --class C0 \
    --description "Stand-in release" 2>&1) && rc=0 || rc=$?
listed=$(echo "$out" | grep -c -E '^[a-z0-9_-]+ +tenzro(-node)? +[0-9a-f]{64}$')
[ "$rc" = 0 ] && [ "$listed" = 10 ] && ok "five archives give ten files (the debug archive is left out)" || no "targets: rc=$rc, $listed files" "$out"
for p in "$NATIVE" "$NATIVE-cuda" "$NATIVE-vulkan" "$A-windows" "$A-macos"; do
    [ -d "$W/channel/0.2.2/$p" ] || no "no folder for platform $p"
done
[ -f "$W/channel/0.2.2/$A-windows/tenzro-node.exe" ] && ok "a Windows binary keeps its .exe name in the channel" || no "Windows binary path"
grep -q '"signatures":\[\]' "$W/channel/targets.json" && ok "the channel tool writes targets.json unsigned" || no "targets.json is not unsigned"
if python3 -I "$PUB" timestamp --channel "$W/channel" --version 11 >/dev/null 2>&1 || [ -e "$W/channel/timestamp.json" ]; then
    no "a timestamp was made for an unsigned targets document"
else ok "no timestamp is made for a targets document without its signatures"; fi
sign targets targets || no "signing targets.json"
[ -f "$W/channel/libraries.json" ] && sign libraries targets \
    && ok "the CUDA and Windows libraries are in a libraries document" || no "no libraries document"
stamp 11
[ -f "$W/channel/targets.json" ] && [ -f "$W/channel/timestamp.json" ] \
    && ok "signed: targets.json and timestamp.json" || no "signing"

# a release is written once
if python3 -I "$PUB" targets --dist "$W/dist" --channel "$W/channel" --release 0.2.2 --version 5 --class C0 --description x >/dev/null 2>&1; then
    no "a release folder was written twice"; else ok "a release folder is written once"; fi
# an archive that does not match SHA256SUMS is refused
cp -r "$W/dist" "$W/dist3"; printf x >> "$W/dist3/tenzro-node-linux-$A-vulkan.tar.gz"
if python3 -I "$PUB" targets --dist "$W/dist3" --channel "$W/channel3" --release 0.2.2 --version 4 --class C0 --description x >/dev/null 2>&1; then
    no "an archive that does not match SHA256SUMS was published"; else ok "an archive that does not match SHA256SUMS is refused"; fi

# an archive whose lib/ holds what an update cannot carry is refused, not trimmed
bad_lib() { # bad_lib LABEL: the CUDA archive rebuilt with one more entry made by the commands that follow on stdin
    rm -rf "$W/badstage"; mkdir -p "$W/badstage" "$W/bad-$1"; tar -xzf "$W/dist/tenzro-node-linux-$A-cuda.tar.gz" -C "$W/badstage"
    (cd "$W/badstage/tenzro-node-linux-$A-cuda" && sh)
    cp "$W/dist/"*.tar.gz "$W/dist/"*.zip "$W/bad-$1/"
    tar -czf "$W/bad-$1/tenzro-node-linux-$A-cuda.tar.gz" -C "$W/badstage" "tenzro-node-linux-$A-cuda"
    (cd "$W/bad-$1" && sha256sum ./*.tar.gz ./*.zip | sed 's# \./# #' > SHA256SUMS)
    if python3 -I "$PUB" targets --dist "$W/bad-$1" --channel "$W/channel-$1" --release 0.2.2 --version 4 --class C0 --description x >"$W/bad-$1.out" 2>&1; then
        no "an archive with $1 in lib/ was published"
    else grep -q "REFUSING" "$W/bad-$1.out" && ok "an archive with $1 in lib/ is refused" || no "$1: no refusal" "$(cat "$W/bad-$1.out")"; fi
}
echo 'ln lib/libonnxruntime.so.1.22.0 lib/libonnxruntime-copy.so' | bad_lib "a hard link"
echo 'mkdir lib/sub && echo x > lib/sub/libx.so' | bad_lib "a subfolder"

# the clients: an install at 0.2.1 of each kind, updated from the channel
install_at() { # install_at DIR FOLDER: a versioned install whose current release folder is FOLDER
    mkdir -p "$1/versions/$2/bin"
    printf '#!/bin/sh\necho "tenzro 0.2.1"\n' > "$1/versions/$2/bin/tenzro"
    printf '#!/bin/sh\necho old\n' > "$1/versions/$2/bin/tenzro-node"
    chmod +x "$1/versions/$2/bin/"*
    echo 0.2.1 > "$1/versions/$2/RELEASE"
    case "$2" in *-cuda-*) mkdir -p "$1/versions/$2/lib"; echo "old onnx" > "$1/versions/$2/lib/libonnxruntime.so.1.20.0" ;; esac
    mkdir -p "$1/versions/$2/share/console/src"; echo "old console" > "$1/versions/$2/share/console/index.html"
    echo "old" > "$1/versions/$2/share/console/src/old.js"
    ln -s "versions/$2" "$1/current"
}
client() { # client TENZRO LABEL FOLDER [platform]: check then apply; output in OUT, status RC
    d="$W/c-$2"; install_at "$d/inst" "$3"
    args=(--channel "$W/channel" --trusted-keys "$W/trusted.json" --data-dir "$d/data" --install-dir "$d/inst")
    [ -n "${4:-}" ] && args+=(--platform "$4")
    OUT=$("$1" update check "${args[@]}" 2>&1; echo "---"; "$1" update apply "${args[@]}" 2>&1); RC=$?
    NODE=$(cat "$d/inst/current/bin/tenzro-node" 2>/dev/null | sed -n 's/.*echo "build: \([a-z]*\)".*/\1/p')
    BUILD=$(cat "$d/inst/current/BUILD" 2>/dev/null)
}
NEW=$1; shift
client "$NEW" new-cpu "tenzro-node-linux-$A-cpu-0123456789ab"
echo "$OUT" | grep -q "C0 update available: 0.2.2" && [ "$NODE" = cpu ] && [ "$BUILD" = cpu ] \
    && ok "this tree's tenzro takes the CPU build into a CPU install" || no "new client, cpu (node=$NODE build=$BUILD)" "$OUT"
CON="$W/c-new-cpu/inst/current/share/console"
[ "$(cat "$CON/index.html" 2>/dev/null)" = "new console" ] && [ "$(ls "$CON/src" 2>/dev/null | tr '\n' ' ')" = "app.js " ] \
    && ok "the update replaces the console whole: the new release's files, none of the old" \
    || no "console after the update: $(ls -R "$CON" 2>&1 | tr '\n' ' ')"
client "$NEW" new-cuda "tenzro-node-linux-$A-cuda-0123456789ab"
LIBS=$(ls "$W/c-new-cuda/inst/current/lib" 2>/dev/null | tr '\n' ' ')
[ "$NODE" = cuda ] && [ "$BUILD" = cuda ] && [ "$LIBS" = "libonnxruntime.so.1 libonnxruntime.so.1.22.0 " ] \
    && [ "$(cat "$W/c-new-cuda/inst/current/lib/libonnxruntime.so.1")" = "new onnx" ] \
    && ok "this tree's tenzro takes the CUDA build and its new libraries into a CUDA install" \
    || no "new client, cuda (node=$NODE build=$BUILD lib=$LIBS)" "$OUT"
client "$NEW" new-vulkan "tenzro-node-linux-$A-vulkan-0123456789ab"
[ "$NODE" = vulkan ] && ok "this tree's tenzro takes the Vulkan build into a Vulkan install" || no "new client, vulkan (node=$NODE)" "$OUT"
client "$NEW" new-edge "tenzro-node-linux-$A-edge-0123456789ab"
echo "$OUT" | grep -q "no edge build" && [ "$(cat "$W/c-new-edge/inst/current/bin/tenzro-node")" = "$(printf '#!/bin/sh\necho old')" ] \
    && ok "an edge install is refused, unchanged, by a release without an edge build" || no "new client, edge" "$OUT"
for old in "$@"; do
    # What a released tenzro does to a CUDA install: it knows no build kinds, so it takes the CPU build and
    # keeps the old lib/. Stated here as it is, for the release note (docs/UPDATE-MANIFEST.md).
    client "$old" "old-cuda-$pass" "tenzro-node-linux-$A-cuda-0123456789ab" "$NATIVE"
    OLDLIB=$(cat "$W/c-old-cuda-$((pass))/inst/current/lib/libonnxruntime.so.1.20.0" 2>/dev/null)
    [ "$NODE" = cpu ] && [ "$OLDLIB" = "old onnx" ] \
        && ok "a released tenzro ($old) puts the CPU build into a CUDA install and keeps its old lib/" \
        || no "released client on a CUDA install (node=$NODE lib=$OLDLIB)" "$OUT"
    client "$old" "old-$pass" "0.2.1" "$NATIVE"
    echo "$OUT" | grep -q "C0 update available: 0.2.2" && [ "$NODE" = cpu ] \
        && ok "a released tenzro ($old) still takes its update from the channel" || no "released client $old (node=$NODE)" "$OUT"
done

# two key holders: a trusted keys file that asks for two release signatures of each scheme takes the channel
# only once the second holder has added theirs; the timestamp is made again, since it pins targets.json
S_ML=$(ml_key second-ml-dsa); S_SLH=$(slh_key second-slh-dsa)
printf '{"targets_ml_dsa":["%s","%s"],"targets_ml_dsa_threshold":2,"targets_slh_dsa":["%s","%s"],"targets_slh_dsa_threshold":2,"timestamp_ml_dsa":["%s"]}\n' \
    "$T_ML" "$S_ML" "$T_SLH" "$S_SLH" "$TS_ML" > "$W/trusted-2of2.json"
two() { # two LABEL: check and apply by this tree's tenzro with the two-signature keys file
    d="$W/c-$1"; install_at "$d/inst" "tenzro-node-linux-$A-cpu-0123456789ab"
    args=(--channel "$W/channel" --trusted-keys "$W/trusted-2of2.json" --data-dir "$d/data" --install-dir "$d/inst")
    OUT=$("$NEW" update check "${args[@]}" 2>&1; echo "---"; "$NEW" update apply "${args[@]}" 2>&1)
    NODE=$(cat "$d/inst/current/bin/tenzro-node" 2>/dev/null | sed -n 's/.*echo "build: \([a-z]*\)".*/\1/p')
}
two one-signature
echo "$OUT" | grep -q "1 valid ML-DSA-65 signature(s) by distinct keys this machine trusts, and its trusted keys file asks for 2" && [ -z "$NODE" ] \
    && ok "a keys file asking for two release signatures refuses a channel that carries one" \
    || no "2-of-2, one signature" "$OUT"
sign targets second; sign libraries second
sign targets second 2>/dev/null \
    && no "a key signed the same document twice" || ok "a second signature by the same key is refused"
stamp 12
two two-signatures
echo "$OUT" | grep -q "C0 update available: 0.2.2" && [ "$NODE" = cpu ] \
    && ok "the same keys file takes the channel once the second holder has signed" \
    || no "2-of-2, two signatures" "$OUT"

# a change of trusted keys: a machine holding the one-holder file follows 2.root.json, signed by that holder's
# keys and by the keys it brings in, and keeps it; one signed by the incoming keys alone is refused
sed 's/^{/{"version":2,/' "$W/trusted-2of2.json" > "$W/next-keys.json"
rotate() { # rotate LABEL: check by this tree's tenzro, starting from a copy of the one-holder file
    d="$W/c-$1"; install_at "$d/inst" "tenzro-node-linux-$A-cpu-0123456789ab"; cp "$W/trusted.json" "$d/keys.json"
    OUT=$("$NEW" update check --channel "$W/channel" --trusted-keys "$d/keys.json" --data-dir "$d/data" \
        --install-dir "$d/inst" 2>&1)
}
python3 -I "$PUB" root --channel "$W/channel" --keys "$W/next-keys.json" >/dev/null
sign root second "$W/channel/2.root.json"
rotate root-one-signature
echo "$OUT" | grep -q "change of trusted keys 2.root.json" \
    && ! grep -q targets_ml_dsa_threshold "$W/c-root-one-signature/keys.json" \
    && ok "a change of trusted keys the current release keys did not sign is refused and not kept" \
    || no "root, incoming keys only" "$OUT"
sign root targets "$W/channel/2.root.json"
rotate root-both
echo "$OUT" | grep -q "C0 update available: 0.2.2" && grep -q '"targets_ml_dsa_threshold":2' "$W/c-root-both/keys.json" \
    && ok "a change of trusted keys signed by the current keys and the incoming ones is followed and kept" \
    || no "root, both" "$OUT"
echo "$pass passed, $failn failed"
exit "$failn"
