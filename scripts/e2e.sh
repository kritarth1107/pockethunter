#!/usr/bin/env bash
# End-to-end tests on simulated PCs, phone and collector device.
#   scripts/e2e.sh [WORKDIR]
# 1. pen-drive mode: live Windows (C), Ubuntu (L), Android phone, and an
#    offline Windows disk as boot mode sees it (W);
# 2. device mode: licence-enforcing build, device licence, simulated device
#    (challenge, progress screen, signed seal), plus the refusal cases.
set -euo pipefail
cd "$(dirname "$0")/.."
T="${1:-$(mktemp -d)}"
rm -rf "$T" && mkdir -p "$T"
fail() { echo "FAIL: $*"; exit 1; }

echo "== 1. pen-drive mode"
go run ./testdata/mkfixture "$T/disk" >/dev/null
go build -o "$T/stick/collect" ./cmd/collect
PH_FAKE_LIVE="$T/disk/live" "$T/stick/collect" -root "$T/disk/C" -batch >/dev/null
PH_FAKE_LIVE="$T/disk/live-linux" "$T/stick/collect" -root "$T/disk/L" -batch >/dev/null
go build -o "$T/adb" ./testdata/fakeadb
FAKEADB_ROOT="$T/disk/phone" PH_ADB="$T/adb" "$T/stick/collect" -android -batch >/dev/null
PH_BOOT=1 "$T/stick/collect" -root "$T/disk/W" -batch >/dev/null
go run ./cmd/analyze -from "$T/stick/Cases" -store "$T/store" -batch -noopen >/dev/null
n=$(ls "$T"/store/*/analysis/report.pdf | wc -l)
[ "$n" -eq 4 ] || fail "expected 4 PDF reports (Windows, Ubuntu, phone, offline Windows), got $n"
if command -v tesseract >/dev/null; then
  grep -l '"Module": "Photo text (OCR)"' "$T"/store/*/analysis/findings.json | wc -l | grep -qx 3 \
    || fail "OCR did not find the seed phrase in the photo / scanned PDF / phone screenshot"
  echo "OCR test passed"
else
  echo "OCR test SKIPPED (tesseract not installed)"
fi
grep -q 'com.wallet.crypto.trustapp' "$T"/store/Alice-s-Pixel*/analysis/findings.json || fail "phone wallet apps not found"
echo "Android test passed"
W=$(ls "$T"/store/BOB-LAPTOP*/analysis/findings.json)
for want in 'Program run (BAM' 'Program known to Windows (Amcache)' 'Search typed in Windows Explorer' 'Wi-Fi network saved' \
            'Ledger' 'Windows FAILED logon' 'Security.evtx' 'Starts with Windows (Run key)' 'Electrum'; do
  grep -q "$want" "$W" || fail "offline Windows: '$want' not found"
done
grep -q '"OSName": "Windows 11 Pro"' "$T"/stick/Cases/BOB-LAPTOP*/case.json || fail "offline Windows identity not read"
echo "Offline Windows (boot mode data) test passed"
out="$(go run ./cmd/analyze -store "$T/store" -address TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE -noai -noopen)"
echo "$out" | grep -q "in 3 collection(s)" || { echo "$out"; fail "address report: expected 3 collections"; }
ls "$T"/store/address-reports/*.pdf >/dev/null
echo "Address report test passed"

echo "== 2. device mode (licence enforced, simulated device)"
D="$T/dev"
mkdir -p "$D/keys" "$D/stick"
go run ./cmd/phlicense keygen -dir "$D/keys" >/dev/null
LD="-X github.com/kritarth1107/pockethunter/license.PublicKey=$(cat "$D/keys/public.key")"
go build -ldflags "$LD" -o "$D/stick/collect" ./cmd/collect
go build -ldflags "$LD" -o "$D/analyze" ./cmd/analyze
go build -o "$D/fakedevice" ./testdata/fakedevice
DPUB=$("$D/fakedevice" -key "$D/dev.pem" -pub)
OTHER=$("$D/fakedevice" -key "$D/other.pem" -pub)
go run ./cmd/phlicense issue -key "$D/keys/private.key" -licensee "Test Unit" -devices "$DPUB" -out "$D/good.lic" >/dev/null
go run ./cmd/phlicense issue -key "$D/keys/private.key" -licensee "Test Unit" -devices "$OTHER" -out "$D/other.lic" >/dev/null
"$D/fakedevice" -key "$D/dev.pem" -port "$D/port" -log "$D/screen.log" &
FAKE=$!
trap 'kill $FAKE 2>/dev/null || true' EXIT
for _ in $(seq 50); do [ -s "$D/port" ] && break; sleep 0.1; done
export PH_DEVICE_PORT="$(cat "$D/port")"
cp "$D/good.lic" "$D/stick/pockethunter.lic"
PH_BOOT=1 "$D/stick/collect" -root "$T/disk/W" -batch -out "$D/ev/Cases" > "$D/collect.log" 2>&1 || { cat "$D/collect.log"; fail "device collection"; }
grep -q "signed by device" "$D/collect.log" || fail "collection not signed"
ls "$D"/ev/Cases/*/DEVICE-SEAL.json >/dev/null
grep -q "^SEAL " "$D/screen.log" && grep -q "^DONE " "$D/screen.log" || fail "device screen/seal commands missing"
"$D/analyze" -from "$D/ev/Cases" -store "$D/store" -batch -noopen -license "$D/good.lic" >/dev/null
grep -q "VALID — signed by device" "$D"/store/*/analysis/findings.json || fail "analyzer did not verify the device signature"
echo "Signed collection test passed"
cp "$D/other.lic" "$D/stick/pockethunter.lic"
set +e
"$D/stick/collect" -root "$T/disk/W" -batch -out "$D/ev2" > "$D/c2.log" 2>&1; rc=$?
set -e
[ $rc -eq 3 ] && grep -q "not issued for device" "$D/c2.log" || fail "licence for another device was accepted"
cp "$D/good.lic" "$D/stick/pockethunter.lic"
set +e
PH_DEVICE_PORT=/dev/null-none "$D/stick/collect" -root "$T/disk/W" -batch -out "$D/ev2" > "$D/c3.log" 2>&1; rc=$?
set -e
[ $rc -eq 3 ] && grep -q "device is not connected" "$D/c3.log" || fail "collection ran without the device"
"$D/analyze" -from "$T/stick/Cases" -store "$D/store-unsigned" -batch -noopen -license "$D/good.lic" > "$D/a2.log" 2>&1
grep -q "Not importing" "$D/a2.log" || fail "unsigned collections were imported with a device licence"
S=$(ls -d "$D"/store/*/ | head -1)
chmod u+w "$S/SEAL.sha256" && echo "0000  added" >> "$S/SEAL.sha256"
"$D/analyze" -store "$D/store" -redo -batch -noopen -license "$D/good.lic" >/dev/null
grep -q "INVALID: the collection seal was changed" "$S/analysis/findings.json" || fail "edited seal not detected"
echo "Refusal tests passed (other device, no device, unsigned import, edited seal)"
echo "ALL END-TO-END TESTS PASSED"
