#!/usr/bin/env bash
# PocketHunter device provisioning helper (ESP32-P4).
#
#   !!! WARNING !!!  The burn-* and lockdown commands write eFuses. eFuses are ONE-TIME
#   PROGRAMMABLE: they can never be cleared. A wrong key, purpose or block bricks the chip or
#   makes it permanently unusable as a PocketHunter device. Read tools/PROVISIONING.md first and
#   rehearse every step with `espefuse.py --virt` (see `dry-run`).
#
# Usage: tools/provision.sh <command> [args]     (run from firmware/, ESP-IDF environment loaded)
#
#   keygen-secureboot           create secrets/secure_boot_signing_key.pem (RSA-3072, SBv2)
#   sign                        sign $BUILD/bootloader/bootloader.bin and $BUILD/pockethunter.bin
#   keygen-device               create secrets/device_ecdsa_p256.pem (one per device!)
#   device-id <pem>             print the public key (65-byte hex) and device ID of a device key
#   burn-ecdsa <pem> [BLOCK]    burn the device key with purpose ECDSA_KEY (default BLOCK_KEY2)
#   lockdown                    hard-disable JTAG and the USB-OTG / forced ROM download paths
#   flash-release               flash the signed release images (first boot enables SB + FE)
#   dry-run                     run the burn sequence against a virtual eFuse file
#
# Environment: PORT (default /dev/ttyACM0 = the USB-Serial/JTAG Type-C), CHIP (esp32p4).
# Destructive commands refuse to run unless PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT=yes is set;
# espefuse.py additionally asks you to type BURN.
set -euo pipefail

CHIP=${CHIP:-esp32p4}
PORT=${PORT:-/dev/ttyACM0}
HERE="$(cd "$(dirname "$0")" && pwd)"
FW="$(cd "$HERE/.." && pwd)"
SECRETS=${SECRETS:-$HERE/secrets}
BUILD=${BUILD:-$FW/build-release}
SB_KEY="$SECRETS/secure_boot_signing_key.pem"

die() { echo "error: $*" >&2; exit 1; }

require_consent() {
    if [ "${PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT:-}" != "yes" ]; then
        cat >&2 <<'EOF'
Refusing to burn eFuses.
This step is IRREVERSIBLE. Set PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT=yes to continue,
after rehearsing it with `tools/provision.sh dry-run`.
EOF
        exit 2
    fi
}

espefuse() { espefuse.py --chip "$CHIP" -p "$PORT" "$@"; }

cmd=${1:-}
shift || true

case "$cmd" in
keygen-secureboot)
    mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
    [ -e "$SB_KEY" ] && die "$SB_KEY exists - never replace a signing key that is already burned into devices"
    espsecure.py generate_signing_key --version 2 --scheme rsa3072 "$SB_KEY"
    chmod 600 "$SB_KEY"
    echo "Created $SB_KEY. Back it up offline (HSM / encrypted media). Losing it = no more updates."
    ;;

sign)
    [ -f "$SB_KEY" ] || die "missing $SB_KEY"
    for img in "$BUILD/bootloader/bootloader.bin" "$BUILD/pockethunter.bin"; do
        [ -f "$img" ] || die "missing $img (build with sdkconfig.defaults.release first)"
        espsecure.py sign_data --version 2 --keyfile "$SB_KEY" --output "${img%.bin}-signed.bin" "$img"
        espsecure.py verify_signature --version 2 --keyfile "$SB_KEY" "${img%.bin}-signed.bin"
    done
    ;;

keygen-device)
    mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
    out="$SECRETS/device_ecdsa_p256.pem"
    [ -e "$out" ] && die "$out exists - burn it and shred it before creating the next one"
    (umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$out")
    "$0" device-id "$out"
    echo "Register pub/ID with the licence server, burn it with burn-ecdsa, then: shred -u $out"
    ;;

device-id)
    pem=${1:?pem file}
    # SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed point 04||X||Y
    spki() { openssl ec -in "$pem" -pubout -outform DER 2>/dev/null | tail -c 65; }
    pub=$(spki | od -An -tx1 -v | tr -d ' \n')
    [ "${pub:0:2}" = "04" ] && [ ${#pub} -eq 130 ] || die "not a P-256 key"
    id=$(spki | sha256sum | cut -c1-16 | tr 'a-f' 'A-F')
    echo "pub=$pub"
    echo "id=$id"
    ;;

burn-ecdsa)
    require_consent
    pem=${1:?pem file}
    block=${2:-BLOCK_KEY2}
    # espefuse converts the PEM private key to the little-endian layout the ECDSA peripheral
    # expects and read-protects the block (software can never read it back).
    # ECDSA_KEY == ECDSA_KEY_P256 on ESP32-P4.
    espefuse burn_key "$block" "$pem" ECDSA_KEY
    ;;

flash-release)
    # Plain-text signed images; the bootloader encrypts flash in place on first boot.
    bl="$BUILD/bootloader/bootloader-signed.bin"; app="$BUILD/pockethunter-signed.bin"
    [ -f "$bl" ] && [ -f "$app" ] || die "run 'sign' first"
    off_pt=$(awk '/partition-table.bin/{print $1}' "$BUILD/flash_args")
    off_app=$(awk '/pockethunter.bin/{print $1}' "$BUILD/flash_args")   # ota_0
    off_ota=$(awk '/ota_data_initial.bin/{print $1}' "$BUILD/flash_args")
    [ -n "$off_pt" ] && [ -n "$off_app" ] && [ -n "$off_ota" ] || die "cannot read offsets from $BUILD/flash_args"
    # ESP32-P4: second-stage bootloader at 0x2000
    esptool.py --chip "$CHIP" -p "$PORT" --before default_reset --after no_reset write_flash \
        0x2000 "$bl" \
        "$off_pt" "$BUILD/partition_table/partition-table.bin" \
        "$off_ota" "$BUILD/ota_data_initial.bin" \
        "$off_app" "$app"
    echo "Now reset the board ONCE and leave it powered until the app prints 'ready'"
    echo "(first boot: secure boot digest + flash-encryption key are generated and burned)."
    ;;

lockdown)
    require_consent
    # Run BEFORE flash-release: after the first secure boot the ROM only offers Secure
    # Download Mode, in which espefuse.py can no longer burn anything.
    # JTAG: pad JTAG and USB-JTAG off for good (the release bootloader also disables JTAG).
    espefuse burn_efuse DIS_PAD_JTAG 1 DIS_USB_JTAG 1
    # ROM download over the High-Speed OTG port and "force download" off. UART/USB-Serial-JTAG
    # download stays available until the first boot switches it to Secure Download Mode
    # (CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE). For no ROM download at all, build with
    # CONFIG_SECURE_DISABLE_ROM_DL_MODE=y instead (then the bootloader burns DIS_DOWNLOAD_MODE).
    espefuse burn_efuse DIS_USB_OTG_DOWNLOAD_MODE 1 DIS_FORCE_DOWNLOAD 1
    ;;

dry-run)
    vfile=$(mktemp --suffix=.json)
    key=$(mktemp --suffix=.pem)
    openssl ecparam -name prime256v1 -genkey -noout -out "$key"
    v() { espefuse.py --chip "$CHIP" --virt --path-efuse-file "$vfile" --do-not-confirm "$@"; }
    v burn_key BLOCK_KEY2 "$key" ECDSA_KEY
    v burn_efuse DIS_PAD_JTAG 1 DIS_USB_JTAG 1
    v burn_efuse DIS_USB_OTG_DOWNLOAD_MODE 1 DIS_FORCE_DOWNLOAD 1
    v summary | grep -E 'KEY_PURPOSE_2 |DIS_PAD_JTAG|DIS_USB_JTAG|DIS_USB_OTG_DOWNLOAD_MODE|DIS_FORCE_DOWNLOAD'
    rm -f "$vfile" "$key"
    ;;

*)
    sed -n '2,22p' "$0"
    exit 1
    ;;
esac
