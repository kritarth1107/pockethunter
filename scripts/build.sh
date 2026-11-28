#!/bin/sh
# Build both PocketHunter packages into build/ (no C compiler needed).
set -e
cd "$(dirname "$0")/.."
export CGO_ENABLED=0
B=build
PD=$B/PocketHunter-PenDrive
AN=$B/PocketHunter-Analyzer
rm -rf "$B"
mkdir -p "$PD/Cases" "$AN"
F="-trimpath"
L="-s -w"
GOOS=windows GOARCH=amd64 go build $F -ldflags "$L" -o "$PD/Collect.exe" ./cmd/collect
GOOS=windows GOARCH=386   go build $F -ldflags "$L" -o "$PD/Collect-32bit.exe" ./cmd/collect
GOOS=linux   GOARCH=amd64 go build $F -ldflags "$L" -o "$PD/collect-linux" ./cmd/collect
GOOS=linux   GOARCH=arm64 go build $F -ldflags "$L" -o "$PD/collect-linux-arm64" ./cmd/collect
cp packaging/collect-linux.sh "$PD/"
cp packaging/PenDrive-README.txt "$PD/README.txt"
GOOS=windows GOARCH=amd64 go build $F -ldflags "$L" -o "$AN/PocketHunter-Analyzer.exe" ./cmd/analyze
GOOS=linux   GOARCH=amd64 go build $F -ldflags "$L" -o "$AN/pockethunter-analyzer" ./cmd/analyze
cp packaging/Analyzer-README.txt "$AN/README.txt"
chmod +x "$PD"/collect-linux* "$AN/pockethunter-analyzer"
(cd "$B" && zip -qr PocketHunter-PenDrive.zip PocketHunter-PenDrive && zip -qr PocketHunter-Analyzer.zip PocketHunter-Analyzer)
ls -la "$B"
