#!/bin/sh
# Build every PocketHunter deliverable into build/ (no C compiler needed).
#   VERSION=0.4.0-beta.1 scripts/build.sh
set -e
cd "$(dirname "$0")/.."
VERSION="${VERSION:-dev}"
export CGO_ENABLED=0
B=build
PD=$B/PocketHunter-PenDrive-$VERSION
AW=$B/PocketHunter-Analyzer-Windows-$VERSION
AL=$B/PocketHunter-Analyzer-Linux-$VERSION
rm -rf "$B"
mkdir -p "$PD/Cases" "$AW" "$AL"
touch "$PD/Cases/.keep"
LD="-s -w -X github.com/kritarth1107/pockethunter/collect.Version=$VERSION"
# Release builds enforce licences with the vendor public key.
if [ "${ENFORCE_LICENSE:-0}" = 1 ]; then
  [ -s license/public.key ] || { echo "license/public.key missing" >&2; exit 1; }
  LD="$LD -X github.com/kritarth1107/pockethunter/license.PublicKey=$(tr -d '\n' < license/public.key)"
  echo "licence enforcement: ON"
fi
build() { GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "$LD" -o "$3" "./cmd/$4"; echo "built $3"; }

# Pen drive: collectors for Windows and Linux
build windows amd64 "$PD/Collect.exe"              collect
build windows 386   "$PD/Collect-32bit.exe"        collect
build linux   amd64 "$PD/collect-linux"            collect
build linux   arm64 "$PD/collect-linux-arm64"      collect
cp packaging/collect-linux.sh packaging/collect-android.sh packaging/Collect-Android.cmd "$PD/"
cp packaging/PenDrive-README.txt "$PD/README.txt"

# Analyzer for the investigator's PC
build windows amd64 "$AW/PocketHunter-Analyzer.exe"  analyze
cp packaging/Analyzer-README.txt "$AW/README.txt"
build linux   amd64 "$AL/pockethunter-analyzer"      analyze
build linux   arm64 "$AL/pockethunter-analyzer-arm64" analyze
cp packaging/Analyzer-README.txt "$AL/README.txt"

chmod +x "$PD"/collect-linux* "$PD/collect-linux.sh" "$PD/collect-android.sh" "$AL"/pockethunter-analyzer*
cd "$B"
zip -qr "PocketHunter-PenDrive-$VERSION.zip" "PocketHunter-PenDrive-$VERSION"
zip -qr "PocketHunter-Analyzer-Windows-$VERSION.zip" "PocketHunter-Analyzer-Windows-$VERSION"
tar -czf "PocketHunter-Analyzer-Linux-$VERSION.tar.gz" "PocketHunter-Analyzer-Linux-$VERSION"
sha256sum ./*.zip ./*.tar.gz | sed 's# \./# #' > SHA256SUMS.txt
cat SHA256SUMS.txt
