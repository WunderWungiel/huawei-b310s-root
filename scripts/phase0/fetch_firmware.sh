#!/usr/bin/env bash
# Phase 0: fetch stock B310s-22 image + Balong tooling into gitignored firmware/.
# All outputs stay under firmware/; nothing here flashes or touches the router.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$ROOT/firmware"
TOOLING="$FW/tooling"

mkdir -p "$TOOLING"

clone_at() {
    local url="$1" commit="$2" dir="$3"
    if [[ ! -d "$dir/.git" ]]; then
        git clone "$url" "$dir"
    fi
    git -C "$dir" checkout --detach "$commit"
}

clone_at https://github.com/Huawei-LTE-routers-mods/huawei_balong_modfw_kitchen.git \
    65635281685a80d65f2f3b951a87d0b1a98bc8e4 "$TOOLING/huawei_balong_modfw_kitchen"
clone_at https://github.com/forth32/balongflash.git \
    bf43faa4b5f60205a7950b8ecee5fe81a3226239 "$TOOLING/balongflash"
clone_at https://github.com/forth32/qhuaweiflash.git \
    54ec963fd3f4b101feb625df3634cf81c6e07ca7 "$TOOLING/qhuaweiflash"
clone_at https://github.com/Huawei-LTE-routers-mods/README.git \
    58fe0c6e9d55354528e45f8b7e869badff0826a4 "$TOOLING/README"

ZIP="$FW/Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip"
if [[ ! -f "$ZIP" ]]; then
    curl -L --fail --max-time 300 -o "$ZIP" \
        'https://androiddatahost.com/wp-content/uploads/Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip'
fi
echo "a6d8e6f30b2358955f25d43b13071cf8628c5d0236065222fa71b16ff63169f2  $ZIP" | sha256sum -c -

mkdir -p "$FW/stock_extracted" "$FW/unpacked"
unzip -o -q "$ZIP" -d "$FW/stock_extracted"
BIN="$(find "$FW/stock_extracted" -name 'B310s-22_UPDATE_21.333.01.00.00.BIN' -print -quit)"
echo "e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299  $BIN" | sha256sum -c -

make -C "$TOOLING/balongflash"
"$TOOLING/balongflash/balong_flash" -m "$BIN" > "$FW/balongflash-map.txt"
(cd "$FW/unpacked" && "$TOOLING/balongflash/balong_flash" -e "$BIN")

for pair in "System:system" "APP:app" "WEBUI:webui"; do
    name="${pair%%:*}"
    dir="${pair#*:}"
    src="$(ls "$FW/unpacked"/*-"$name".bin)"
    rm -rf "$FW/unpacked/$dir"
    mkdir -p "$FW/unpacked/$dir"
    (cd "$FW/unpacked/$dir" && cpio -idm --no-absolute-filenames < "$src")
done

echo "Done. Unpacked firmware tree: $FW/unpacked"
