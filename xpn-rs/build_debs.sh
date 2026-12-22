#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VERSION=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["packages"][0]["version"])')
REVISION="${DEB_REVISION:-1}"
ARCHES="${DEB_ARCHES:-amd64}"
mkdir -p "$ROOT/dist"

for arch in $ARCHES; do
    case "$arch" in
        amd64)
            cargo deb --locked --deb-revision "$REVISION" \
                --output "$ROOT/dist/xpn_${VERSION}-${REVISION}_amd64.deb"
            ;;
        arm64)
            cargo deb --locked --target aarch64-unknown-linux-gnu --deb-revision "$REVISION" \
                --output "$ROOT/dist/xpn_${VERSION}-${REVISION}_arm64.deb"
            ;;
        *)
            echo "不支持的 DEB_ARCHES 项: $arch" >&2
            exit 2
            ;;
    esac
done

for arch in $ARCHES; do
    dpkg-deb -f "$ROOT/dist/xpn_${VERSION}-${REVISION}_${arch}.deb" Package Version Architecture
done
