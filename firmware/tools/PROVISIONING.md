# Provisioning a PocketHunter device (ESP32-P4)

> **WARNING: eFuses are one-time programmable.** Every `espefuse.py burn_*` command below,
> and the first boot of a release (secure) build, writes eFuses that can **never** be cleared.
> A wrong block, key or purpose can brick the chip or leave it permanently unusable. Rehearse
> the whole sequence with `tools/provision.sh dry-run` (virtual eFuses) and on a sacrificial
> board first. Nothing in this repository burns eFuses unless you run these commands yourself,
> with one exception: a production device (eFuse key present) burns the counter wipe-guard
> marker into BLOCK3 on its first boot (see "Counter wipe guard" below).

All commands run from `firmware/` with the ESP-IDF v5.5 environment loaded
(`. $IDF_PATH/export.sh`). `PORT` is the **USB-Serial/JTAG** Type-C (the "programming"
port, chip pins GPIO24/25), not the High-Speed OTG port.

## 0. Check the chip revision

```sh
esptool.py --chip esp32p4 -p $PORT chip_id      # prints "Chip is ESP32-P4 (revision v3.x)"
```

* **v3.0 or later:** everything below applies. Build with the default `sdkconfig.defaults`.
* **v1.x:** ESP-IDF v5.5 does not support the ECDSA peripheral on v1.x silicon
  (`ecdsa_ll_is_supported()` requires v3.0), so there is no `keysrc=efuse` on such a board.
  Build with `sdkconfig.defaults.p4rev1`; the device runs with a development key only.

## 1. Build the release image

```sh
idf.py -B build-release -D SDKCONFIG=build-release/sdkconfig \
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.release" build
```

`sdkconfig.defaults.release` enables Secure Boot v2 (RSA-3072), flash encryption in
**release** mode (XTS-AES-128, key generated on the chip), Secure Download Mode and NVS
encryption (flash-encryption based scheme, keys in the `nvs_keys` partition). The build does
**not** sign the images, so the signing key never has to be on the build machine.

## 2. Secure Boot v2 signing key (once per product)

```sh
tools/provision.sh keygen-secureboot      # tools/secrets/secure_boot_signing_key.pem
tools/provision.sh sign                    # *-signed.bin next to the unsigned images
```

Keep the key offline (HSM or encrypted media) with a backup. On first boot the release
bootloader computes the SHA-256 digest of this public key, burns it into a key block with
purpose `SECURE_BOOT_DIGEST0` and sets `SECURE_BOOT_EN`. From then on only images signed with
this key boot. Losing the key means no further firmware for these devices.

(Alternative "host-side" provisioning: `espsecure.py digest_sbv2_public_key` +
`espefuse.py burn_key_digest BLOCK_KEY1 secure_boot_signing_key.pem SECURE_BOOT_DIGEST0`
+ `burn_efuse SECURE_BOOT_EN 1` before flashing. The on-device way above is simpler.)

## 3. Device key: ECDSA P-256 in an eFuse key block (once per device)

On an offline provisioning machine:

```sh
tools/provision.sh keygen-device                       # secrets/device_ecdsa_p256.pem, prints pub= and id=
#  -> register pub (65-byte hex) / id with the licence system
PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT=yes \
tools/provision.sh burn-ecdsa tools/secrets/device_ecdsa_p256.pem BLOCK_KEY2
shred -u tools/secrets/device_ecdsa_p256.pem
```

`burn-ecdsa` runs `espefuse.py burn_key BLOCK_KEY2 key.pem ECDSA_KEY` (on the P4
`ECDSA_KEY` = `ECDSA_KEY_P256`). espefuse converts the PEM private key into the little-endian
layout the peripheral expects and **read-protects** the block: software can never read it
back, only the ECDSA peripheral can use it. Pick a block that is still free
(`espefuse.py summary`); flash encryption (XTS-AES-128) and the secure-boot digest each take
one more block on first boot.

How the firmware uses it (ESP-IDF v5.5.6): `esp_efuse_find_purpose(ECDSA_KEY)` finds the
block, `esp_ecdsa_set_pk_context()` (with `load_pubkey = true`) sets up an mbedTLS key whose
private part is only a reference to the block and fills in the public key using the
peripheral's *export public key* mode (`esp_ecdsa_load_pubkey`). `mbedtls_pk_sign()` is
routed to the peripheral (`CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN`, linker `--wrap`). At boot the
firmware signs a test message and verifies it with the exported public key; `INFO` then
reports `keysrc=efuse`. The device ID is the first 8 bytes of SHA-256 of that public key -
`tools/provision.sh device-id key.pem` computes the same value on the host.

Note: the key exists in RAM on the provisioning PC before it is burned. On v3.x silicon the
P4 Key Manager could generate the key inside the chip instead; that is not implemented.

## 4. Lock-down eFuses (before the first secure boot)

```sh
PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT=yes tools/provision.sh lockdown
```

Burns `DIS_PAD_JTAG`, `DIS_USB_JTAG` (JTAG off for good), `DIS_USB_OTG_DOWNLOAD_MODE` (no ROM
download over the High-Speed port) and `DIS_FORCE_DOWNLOAD`. This must happen **before** step 5:
after the first secure boot the ROM only offers Secure Download Mode, in which espefuse can no
longer burn anything. The release bootloader additionally turns JTAG off and enables Secure
Download Mode itself. If no field re-flashing over USB/UART is ever wanted, set
`CONFIG_SECURE_DISABLE_ROM_DL_MODE=y` instead of `CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y`
in the release overlay (the bootloader then burns `DIS_DOWNLOAD_MODE`).

## 5. Flash and first boot

```sh
tools/provision.sh flash-release
```

Then reset once and leave the board powered until the log (USB-Serial/JTAG console) shows
`ready:`. During this first boot the bootloader:

1. burns the Secure Boot v2 key digest and enables secure boot,
2. generates the flash-encryption key on chip (read-protected), encrypts bootloader,
   partition table and app in place, and burns `SPI_BOOT_CRYPT_CNT` (release mode: also
   disables manual encryption/decryption in download mode),
3. enables Secure Download Mode.

The app then creates the NVS encryption keys in `nvs_keys`, the counter (0) in NVS, and burns
the counter wipe-guard marker (below).

After this, firmware can only be replaced by a signed image written by the running
application (the two OTA slots are reserved for a future signed-update command; the PH1
protocol has none yet). Plain `esptool.py write_flash` no longer produces bootable firmware.

## Counter wipe guard

The counter lives in (encrypted) NVS. If NVS were erased, the counter would restart at 0 and
old UNLOCK tokens would become valid again. On a device with an eFuse key, the firmware burns
`PHC1` into the first 4 bytes of eFuse BLOCK3 (USER_DATA, only if that block is blank) right
after creating the counter. If the counter is later missing while the marker is present,
the device refuses to count or sign (`ERR counter`, screen shows "Counter error").
Disable with `CONFIG_PH_COUNTER_WIPE_GUARD=n` if BLOCK3 is needed for something else.

Limitation: flash encryption does not protect against *rollback*. Someone who desolders the
external SPI flash, saves the encrypted NVS sectors and writes them back later restores an old
counter value. The P4 has no internal flash or hardware monotonic counter large enough for a
32-bit value; analyzers should treat repeated or decreasing counters of one device as suspect.

## Preparing the card and writing the system partition

The device exposes the SD card as one disk: MBR, gap, partition 1 `PH-SYSTEM` (FAT32,
sectors 2048 .. sys-1) and partition 2 `PH-EVIDENCE` (exFAT, sys .. end), where `sys` is
reported by `INFO` (default 8390656 = 2048 + 4 GiB). Sectors [0, sys) refuse writes unless a
vendor-signed UNLOCK token for the device's current counter was accepted.

```sh
# blank card: MBR + partition 1 in one go (one token), then format partition 2
sudo tools/write_system_image.py --prepare system.fat32                  # prints PH1|unlock|<ID>|<counter>
sudo tools/write_system_image.py --prepare system.fat32 --token <128 hex>
sudo mkfs.exfat -L PH-EVIDENCE /dev/sdX2                                 # the tool prints the exact node

# later: replace only the system partition
sudo tools/write_system_image.py system.fat32 --token <128 hex>
# factory station holding the vendor key (phlicense private.key format):
sudo tools/write_system_image.py system.fat32 --vendor-key ~/.config/pockethunter/private.key
```

`system.fat32` is the raw FAT32 **partition** image (`phimage -fs`), not a whole-disk image;
the tool checks for a FAT32 boot sector and that it fits partition 1. It finds the disk at
`/dev/disk/by-id/usb-PocketHn_PH_Collector_<ID>-0:0`, checks vendor/model/size in sysfs,
refuses if any partition of it is mounted, and without `--prepare` refuses unless the MBR
already has the expected layout. `--prepare` writes the MBR (p1: 0x0C, active, start 2048,
size sys-2048; p2: 0x07, start sys, to the end of the card), zeroes the gap, wipes stale
signatures at the start of partition 2 and a backup GPT at the end of the card, and refuses to
overwrite an existing partition table without `--force` (evidence could be on it). The image
is read back and compared by SHA-256, then `LOCK` is sent. The token is spent (the counter
increments) even if a later step fails. Partition 2 is formatted afterwards with any exFAT
tool, label `PH-EVIDENCE` (`mkfs.exfat -L PH-EVIDENCE /dev/sdX2` on Linux).

Factory alternative: build with `CONFIG_PH_FACTORY_MODE=y` (protected sectors always writable),
partition and write the card with any tool, then flash the normal firmware. Never ship
factory-mode firmware.

## Development boards

Without an eFuse key the firmware generates a P-256 key on first boot (RNG with the SAR-ADC
entropy source enabled), stores it in NVS and reports `keysrc=dev`. Nothing is burned. Erasing
flash (`idf.py erase-flash`) gives the board a new identity and resets its counter.
