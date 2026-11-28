#!/usr/bin/env bash
# End-to-end test of boot mode in a virtual PC with UEFI Secure Boot ON
# (OVMF firmware with Microsoft's keys enrolled).
#
#  - the PocketHunter device is a single-LUN USB disk (vendor "PocketHn")
#    with the system partition and the evidence partition, and its control
#    port is a serial port served by testdata/fakedevice;
#  - the PC has an NVMe disk with an offline Windows install (on ext4, as
#    the fixture tree), an NTFS data partition and a BitLocker partition.
#
# Checks: Secure Boot was on, the boot chain started phboot, the PC's disk
# was not modified, and the analyzer finds the evidence with a valid
# device signature.
#
# MODE=stick tests the boot stick instead: an ordinary USB stick (no device,
# no control port) with a pen-drive licence for ANY drive.
#
# usage: [MODE=stick] boot/test-qemu.sh FETCHDIR WORKDIR
set -euo pipefail
FETCH="$(cd "${1:?usage: test-qemu.sh FETCHDIR WORKDIR}" && pwd)"
W="${2:?}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf "$W" && mkdir -p "$W/stick" "$W/keys"
W="$(cd "$W" && pwd)"
cd "$REPO"
PATH="$FETCH/root/usr/bin:$FETCH/root/usr/sbin:$PATH:/usr/sbin:/sbin"
export MTOOLS_SKIP_CHECK=1 MTOOLSRC=/dev/null

OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.ms.fd}
for f in "$OVMF_CODE" "$OVMF_VARS"; do [ -r "$f" ] || { echo "missing $f (install ovmf)"; exit 1; }; done

echo "== keys, licence, programs"
go run ./cmd/phlicense keygen -dir "$W/keys" >/dev/null
PUB=$(cat "$W/keys/public.key")
LD="-s -w -X github.com/kritarth1107/pockethunter/license.PublicKey=$PUB"
go build -o "$W/fakedevice" ./testdata/fakedevice
MODE="${MODE:-device}"
if [ "$MODE" = stick ]; then
  go run ./cmd/phlicense issue -key "$W/keys/private.key" -licensee "Boot Test Unit" -drives ANY -out "$W/stick/pockethunter.lic" >/dev/null
  CTL=""
else
  DPUB=$("$W/fakedevice" -key "$W/device.pem" -keysrc efuse -pub)
  go run ./cmd/phlicense issue -key "$W/keys/private.key" -licensee "Boot Test Unit" -devices "$DPUB" -out "$W/stick/pockethunter.lic" >/dev/null
  CTL="ph.ctl=/dev/ttyS1"
fi
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$LD" -o "$W/phboot" ./cmd/phboot
go build -ldflags "$LD" -o "$W/analyze" ./cmd/analyze

echo "== device system image"
go run ./cmd/phimage -fetch "$FETCH" -init "$W/phboot" -stick "$W/stick" -disk "$W/device.img" -size 256 -disk-size 512 \
  -cmdline "console=ttyS0 loglevel=4 $CTL"
dev_before=$(dd if="$W/device.img" bs=1M count=257 status=none | sha256sum | cut -d' ' -f1)

echo "== suspect PC disk"
go run ./testdata/mkfixture "$W/fixture" >/dev/null
mkfs.ext4 -q -F -L WINDOWS -d "$W/fixture/W" "$W/p1.img" 160M
truncate -s 64M "$W/p2.img"
mkntfs -F -q -Q -L DATA "$W/p2.img" >/dev/null
printf 'old backup: legal winner thank year wave sausage worth useful legal winner thank yellow\n' > "$W/seed-on-ntfs.txt"
ntfscp -f "$W/p2.img" "$W/seed-on-ntfs.txt" /seed-backup.txt >/dev/null
truncate -s 32M "$W/p3.img"
printf '\xeb\x58\x90-FVE-FS-' | dd of="$W/p3.img" conv=notrunc status=none
truncate -s 300M "$W/target.img"
printf 'label: dos\nstart=2048, size=327680, type=83\nstart=329728, size=131072, type=7\nstart=460800, size=65536, type=7\n' | sfdisk -q "$W/target.img"
dd if="$W/p1.img" of="$W/target.img" bs=512 seek=2048 conv=notrunc status=none
dd if="$W/p2.img" of="$W/target.img" bs=512 seek=329728 conv=notrunc status=none
dd if="$W/p3.img" of="$W/target.img" bs=512 seek=460800 conv=notrunc status=none
before=$(sha256sum "$W/target.img" | cut -d' ' -f1)

echo "== boot the virtual PC (Secure Boot on)"
cp "$OVMF_VARS" "$W/vars.fd"
FAKE=""
if [ "$MODE" = stick ]; then
  USB=(-drive if=none,id=ph,file="$W/device.img",format=raw -device usb-storage,bus=xhci.0,drive=ph,bootindex=0)
  SER=()
else
  "$W/fakedevice" -key "$W/device.pem" -socket "$W/ph.sock" -log "$W/device.log" &
  FAKE=$!
  USB=(-drive if=none,id=ph,file="$W/device.img",format=raw -device usb-bot,id=phbot,bus=xhci.0
       -device scsi-hd,bus=phbot.0,scsi-id=0,lun=0,drive=ph,vendor=PocketHn,product="PH Collector",bootindex=0)
  SER=(-serial unix:"$W/ph.sock",server=on,wait=off)
fi
ACCEL=tcg; [ -w /dev/kvm ] && ACCEL=kvm
timeout 300 qemu-system-x86_64 -machine q35,smm=on,accel=$ACCEL -m 2048 -smp 2 -display none -no-reboot \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,file="$OVMF_CODE",readonly=on \
  -drive if=pflash,format=raw,unit=1,file="$W/vars.fd" \
  -device qemu-xhci,id=xhci \
  "${USB[@]}" \
  -drive if=none,id=t,file="$W/target.img",format=raw -device nvme,drive=t,serial=SUSPECT0001 \
  -serial file:"$W/console.log" "${SER[@]}" || true
[ -n "$FAKE" ] && kill $FAKE 2>/dev/null || true

echo "== results"
grep -a -E "POCKET HUNTER|Secure Boot|Drivers|Device|Licensed|Disk|nvme|Collecting|files|signed|COMPLETE|!!!" "$W/console.log" | tr -d '\r' | head -40
fail() { echo "FAIL: $*"; exit 1; }
grep -aq "Secure Boot: on" "$W/console.log" || fail "Secure Boot was not on"
grep -aq "COLLECTION COMPLETE" "$W/console.log" || fail "boot collection did not complete"
grep -aq "BitLocker-encrypted volume" "$W/console.log" || fail "BitLocker volume not reported"
[ "$(sha256sum "$W/target.img" | cut -d' ' -f1)" = "$before" ] || fail "the PC's disk was modified"
echo "PC disk unchanged (SHA-256 $before)"
[ "$(dd if="$W/device.img" bs=1M count=257 status=none | sha256sum | cut -d' ' -f1)" = "$dev_before" ] \
  || fail "the device's system partition was modified"
mkdir -p "$W/ev"
mcopy -s -i "$W/device.img@@257M" ::/Cases "$W/ev/"
ls "$W/ev/Cases"
"$W/analyze" -from "$W/ev/Cases" -store "$W/store" -batch -noopen -license "$W/stick/pockethunter.lic" | grep -E "Import|Collection|findings"
f=$(ls "$W"/store/*/analysis/findings.json | head -1)
if [ "$MODE" = stick ]; then
  grep -q 'not signed (collected with a pen drive' "$f" || fail "boot stick collection should be unsigned"
else
  grep -q 'VALID — signed by device' "$f" || fail "device signature not valid"
fi
grep -q 'BOB-LAPTOP' "$f" || fail "computer name not read from the offline registry"
grep -q 'seed-backup.txt' "$f" || fail "file on the NTFS partition not found"
grep -q 'Wi-Fi network saved' "$f" || fail "offline Wi-Fi profile not parsed"
grep -q 'Ledger' "$f" || fail "hardware wallet trace not found"
echo "BOOT MODE TEST PASSED ($MODE)"
