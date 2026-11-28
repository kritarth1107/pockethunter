# PocketHunter device firmware (ESP32-P4)

Firmware for the PocketHunter collector device: a USB stick-like gadget built on a
**DFRobot FireBeetle 2 ESP32-P4 (DFR1172)** with a microSD card (e.g. 128 GB) in the TF slot
and a 0.96" SSD1306 128x64 I2C OLED. It implements `docs/DEVICE-PROTOCOL.md` (PH1).

Status: **compiles, host unit tests pass, not yet run on hardware** (see "Unverified" below).

## What it does

On the ESP32-P4's **USB 2.0 High-Speed OTG** port the device enumerates as one composite device:

| Interface | Function |
|---|---|
| 0+1, CDC-ACM | Control port, PH1 line protocol (`HELLO`, `INFO`, `CHALLENGE`, `SEAL`, `SHOW`, `DONE`, `UNLOCK`, `LOCK`) |
| 2, MSC (one LUN) | `PocketHn` / `PH Collector`: the **whole SD card as one disk**, laid out like an ordinary bootable stick (below) |

Disk layout (docs/DEVICE-PROTOCOL.md "Disk layout"), `sys = 2048 + CONFIG_PH_SYS_SIZE_MB * 2048`
(default 4 GiB -> sys = 8390656):

| Sectors | Contents | Writes |
|---|---|---|
| 0 | MBR: p1 type 0x0C (FAT32 LBA, active), p2 type 0x07 (exFAT) | refused while locked |
| 1 .. 2047 | gap | refused while locked |
| 2048 .. sys-1 | partition 1 `PH-SYSTEM` (FAT32): EFI mini-system, START-HERE, licence | refused while locked |
| sys .. end | partition 2 `PH-EVIDENCE` (exFAT): `Cases/` | allowed |

The medium is reported writable (no WP bit in MODE SENSE), so hosts mount the evidence partition
read-write. Any write touching a protected sector fails with sense DATA PROTECT / WRITE
PROTECTED (07/27/00) unless `UNLOCK` was accepted or the build is in factory mode. Reads are
always allowed. One LUN because UEFI firmware (EDK2/OVMF) did not boot from a two-LUN device.

USB strings: manufacturer `PocketHunter`, product `PocketHunter Collector`, serial = device ID.
INQUIRY revision = firmware major.minor (`1.0`).

* **Signing:** ECDSA P-256 over SHA-256(message), DER. Production key in an eFuse key block used
  by the ECDSA peripheral (`keysrc=efuse`); development boards get a software key in NVS
  (`keysrc=dev`).
* **Counter:** 32-bit, NVS, incremented (and committed) before each `SEAL` signature and before
  the protected sectors are opened by `UNLOCK`. Never wraps.
* **UNLOCK:** Ed25519 (RFC 8032) check of `PH1|unlock|<ID>|<counter>` against the vendor public
  key compiled in (`CONFIG_PH_VENDOR_PUBKEY_B64`, default = `license/public.key`), using vendored
  Monocypher 4.0.3. The protected sectors stay writable until `LOCK`, USB unplug/bus loss, or holding
  the BOOT button for 2 s.
* **SD card:** SDMMC slot 0, 4-bit, 40 MHz. No card-detect pin on this board, so the card is
  probed: absent/unusable card -> the disk answers NOT READY / MEDIUM NOT PRESENT (02/3A/00),
  `INFO` reports `disk=0`; the card is re-probed every second (with a power cycle via the
  board's card power switch) and polled with CMD13 when idle. Insertion and removal raise UNIT
  ATTENTION 06/28/00 so hosts re-read the size. A card smaller than sys + 64 MiB is refused
  (`SD card too small`).
* **OLED:** esp_lcd SSD1306 driver, built-in 5x7 font (21 x 8 characters), screen states from
  the spec: boot (`PocketHunter` / ID / `Ready` or `No SD card`), `Connected` + hint,
  progress bar + 3x21 text, big `DONE` + text. A missing OLED is not an error.
* **LED** (IO3) on while a host has configured the device.

### Source layout

| File | Purpose |
|---|---|
| `main/ph_proto.[ch]` | PH1 parser / state machine, pure C, all side effects via callbacks |
| `main/ph_util.[ch]` | hex, base64, field validators, device-ID formatting (pure C) |
| `main/ph_unlock.[ch]` | Ed25519 token check (pure C + Monocypher) |
| `main/ph_screen.[ch]`, `ph_font.[ch]` | screen layouts into a 1-bpp framebuffer (pure C) |
| `main/ph_keys.c` | eFuse / dev key, public key export, signing, self-test |
| `main/ph_counter.c` | NVS counter, wipe guard |
| `main/ph_guard.[ch]` | protected-range write guard (LBA ranges, SCSI CDB decoding), pure C |
| `main/ph_storage.c` | SDMMC, single-disk I/O, write guard, sense data, card monitor |
| `main/ph_display.c` | I2C + esp_lcd SSD1306, display task |
| `main/ph_usb.c`, `main/usb/tusb_config.h` | descriptors, TinyUSB MSC/CDC callbacks, UTMI PHY |
| `main/main.c` | start-up and glue |
| `components/monocypher/` | Monocypher 4.0.3, unmodified, with licence |
| `test/` | host unit tests (`make -C test`) |
| `tools/` | provisioning (`PROVISIONING.md`, `provision.sh`), `write_system_image.py` |

## Versions used

* ESP-IDF **v5.5.6** (Docker image `espressif/idf:v5.5.6`), GCC 14.2.0 (esp-14.2.0_20260121),
  mbedTLS 3.6.7, esptool/espefuse 4.12.0.
* `espressif/tinyusb` **0.21.0~6** (component manager, pinned in `dependencies.lock`). The
  plain TinyUSB component is used instead of `espressif/esp_tinyusb`: esp_tinyusb compiles its
  own MSC storage layer (its own `tud_msc_*` callbacks) whenever MSC is enabled, which would
  clash with our per-sector write guard and custom sense handling. With
  plain TinyUSB this firmware provides `tusb_config.h`, all descriptors and callbacks, brings up
  the UTMI PHY with `usb_new_phy()` and runs `tud_task()` on rhport 1 (= OTG 2.0 HS on the P4).
* Monocypher 4.0.3 (tarball SHA-512 verified against monocypher.org, see
  `components/monocypher/README.PocketHunter.md`).

## Board pin map (FireBeetle 2 ESP32-P4, DFR1172)

Sources: [S1] DFRobot wiki https://wiki.dfrobot.com/dfr1172/ (pin table);
[S2] schematic `DFR1172_firebeetle-esp32-p4r32-development-board_schematics_V1.0.pdf`
(dated 2025-04-10) linked from the wiki; [S3] DFRobot TF-card example
https://wiki.dfrobot.com/dfr1172/docs/22904 (`SDCard(slot=0, width=4, sck=43, cmd=44,
data=(39,40,41,42), freq=40000000)`); [S4] ESP-IDF v5.5.6 `soc/esp32p4/include/soc/sdmmc_pins.h`.

| Function | GPIO / resource | Verified by |
|---|---|---|
| TF CLK / CMD | GPIO43 / GPIO44 | S1, S2 (SD1_CLK/SD1_CMD), S3, S4 (= SDMMC slot 0 IO_MUX) |
| TF D0..D3 | GPIO39, 40, 41, 42 | S1, S2, S3, S4 |
| SDMMC slot | slot 0 (IO_MUX pins, fixed) | S3, S4 |
| TF card power | GPIO45 = `SD1_PWRN`, gate of AO3401 P-MOSFET switching ESP_3V3 to card VDD, 51k pull-down -> card on by default, drive low = on | S2 (page "SD"); S1 lists IO45 as "EN" |
| TF IO voltage | VDDPST_5 (IO bank GPIO39..48) and the 51k SD pull-ups are fed by **on-chip LDO_VO4** ("VO4 = 3.3V" note) -> `sd_pwr_ctrl_new_on_chip_ldo(ldo_chan_id = 4)` | S2 (page 1 + "SD") |
| Card detect | none (connector SWITCH pin not wired to a GPIO as far as the schematic shows) | S2 |
| High-Speed OTG Type-C | connector U8: USB0_P/N -> chip pins 49/50 (dedicated USB 2.0 HS PHY DP/DM); VBUS straight to VCC_5V | S2 (page "USB"); S1 calls it "Type-C high-speed USB OTG 2.0" |
| Programming Type-C | connector U5: USB1_P/N -> GPIO25/24 = USB-Serial/JTAG (log console, flashing); VBUS via 1.5 A PTC | S2; eFuse `USB_PHY_SEL` doc (GPIO24/25 <-> USB-Serial/JTAG) |
| I2C SDA / SCL (OLED) | GPIO7 / GPIO8, 2.2k pull-ups to 3V3 on board, also routed to the CSI/DSI connectors | S1, S2 (ESP_SDA/ESP_SCL, R18/R19) |
| User LED | GPIO3 -> 2.2k -> green LED2, active high | S1 ("IO3/LED"), S2 (page "Peripheral") |
| BOOT button | GPIO35 to GND, active low, strapping pin (pull-up at reset) | S1 ("IO35/BOOT"), S2 |
| Flash | W25Q128JV, 16 MB | S2 |
| Not available | GPIO14..19, 54, 6 (ESP32-C6 co-processor SDIO), GPIO9/12 (PDM mic), GPIO37/38 (UART0) | S1, S2 |

All of these are Kconfig defaults (`idf.py menuconfig` -> PocketHunter).

**Not verified (needs the physical board):** which of the two Type-C sockets is silk-screened
"HIGH-SPEED USB OTG" (the schematic only names U5/U8); the ESP32-P4 chip revision fitted
(DFRobot does not state it; a forum user reported v1.0 on early boards - this decides whether
the eFuse ECDSA key can be used, see below); whether LDO_VO4 is already at 3.3 V before the
driver takes it.

## OLED wiring

| OLED pin | FireBeetle 2 ESP32-P4 |
|---|---|
| VCC | 3V3 |
| GND | GND |
| SDA | IO7 |
| SCL | IO8 |

I2C address 0x3C (Kconfig; some modules use 0x3D). Board pull-ups are 2.2k, so the module's own
pull-ups may stay. Set `CONFIG_PH_OLED_ROTATE_180` if the enclosure mounts it upside down.

## Build

```sh
cd pockethunter
docker run --rm -v "$PWD":/project -w /project/firmware espressif/idf:v5.5.6 \
    idf.py set-target esp32p4 build
```

Result (v5.5.6): `build/pockethunter.bin` 0x73c40 bytes (474,176 bytes, 85 % of the 3 MB slot free),
bootloader 0x5b80 bytes; no warnings with `-Wall -Wextra -Werror` on our code.

Variants (separate build directories):

```sh
# ESP32-P4 silicon v1.x (default build targets v3.x and will not boot on v1.x)
idf.py -B build-rev1 -D SDKCONFIG=build-rev1/sdkconfig \
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.p4rev1" build
# release: Secure Boot v2 + flash encryption (release) + NVS encryption, unsigned output
idf.py -B build-release -D SDKCONFIG=build-release/sdkconfig \
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.release" build
```

Note: on the build host used here, GCC inside the container occasionally crashed with
"internal compiler error: Segmentation fault" at full parallelism (32 jobs); `ninja -C build -j 8`
avoided it. This is a host issue, not a source problem.

Host unit tests (protocol, protected-range guard, validators, Ed25519 incl. RFC 8032 and
OpenSSL-generated vectors, screen layout):

```sh
make -C firmware/test          # 529 checks
make -C firmware/test asan     # same under AddressSanitizer + UBSan
```

## Flash (development board)

1. Connect the **programming** Type-C (USB-Serial/JTAG) and run
   `idf.py -p /dev/ttyACM0 flash monitor`. Logs appear on this port.
2. Connect the **High-Speed OTG** Type-C to the PC. Either port powers the board.
3. Without an eFuse key the device creates a dev key on first boot (`keysrc=dev`).
4. Prepare the card through the device (one UNLOCK token):
   ```sh
   sudo tools/write_system_image.py --prepare system.fat32 --token <hex>   # MBR + partition 1
   sudo mkfs.exfat -L PH-EVIDENCE /dev/sdX2                                 # partition 2
   ```
   `system.fat32` is a raw FAT32 partition image (`phimage -fs`). Without a token the tool
   prints the message the vendor key has to sign. Alternatively use a `CONFIG_PH_FACTORY_MODE=y`
   build and any partitioning tool. Booting is UEFI only (no BIOS boot code in the MBR).

Production provisioning (Secure Boot, flash encryption, eFuse ECDSA key, JTAG/download
lock-down): **`tools/PROVISIONING.md`** - these steps burn irreversible eFuses.

## Protocol implementation notes

Decisions where `docs/DEVICE-PROTOCOL.md` leaves room (the PC side should match these):

* Replies end with a single `\n` (no `\r`).
* Line limit: up to 300 bytes **excluding** `\n` and any `\r` are accepted; longer lines are
  discarded up to the next `\n` and answered with one `ERR toolong`.
* Empty lines (only `\n` / `\r\n`) are ignored and get **no** reply, so a host can send `\n` to
  flush a partial line before `HELLO`. Every non-empty line gets exactly one reply.
* Bytes outside printable ASCII (except TAB, treated as space) make the line `ERR syntax`.
* Commands are case-sensitive; arguments are separated by single spaces; trailing spaces are
  ignored.
* Error reasons: `unknown`, `toolong`, `syntax` (wrong argument count / characters),
  `nonce`, `seal`, `time`, `label`, `pct`, `token`, `sign`, `counter`, `internal`.
* `nonce` and `seal` must be exactly 64 **lower-case** hex characters (they are signed verbatim);
  `time` must be canonical decimal (no sign, no leading zero, at most 19 digits); `label` 1-64 of
  `[A-Za-z0-9._-]`. `pct` is `-` or 0..100 (leading zeros tolerated, display only).
  The UNLOCK token is 128 hex characters, either case.
* `pub` and `sig` are lower-case hex; the device ID is upper-case.
* `SEAL`: validation errors do not touch the counter; the counter is incremented and committed
  before signing, so if signing fails afterwards (`ERR sign`) that value is consumed.
* `UNLOCK` replies with the counter **after** the increment. The increment is committed
  before the protected sectors are opened; if it cannot be stored the device stays locked (`ERR counter`), so a
  token can never be replayed after a power cycle.
* `DONE` without text is accepted. `SHOW` text is word-wrapped to 3 x 21 characters.
* `INFO` reports `disk=<card sectors>` (0 without a card) and `sys=<protected sectors>`, which is
  the firmware's configured value even when no card is present; `sysrw=1` in factory mode.
* Writes are checked per sector range: WRITE(10) at its first data chunk (before anything
  reaches the card; because the protected range starts at sector 0, a command touching it always
  starts inside it); WRITE(6/12/16), WRITE AND VERIFY, WRITE SAME are checked by CDB and refused
  with DATA PROTECT if they touch the range, otherwise reported unsupported (ILLEGAL REQUEST
  20/00); UNMAP, FORMAT UNIT, COMPARE AND WRITE are refused while locked. Hosts use WRITE(10)
  for disks under 2 TiB.

## Security notes

* **Device key.** Use `keysrc=efuse` devices only for real casework. The eFuse ECDSA path works
  only on **ESP32-P4 v3.0+** silicon with ESP-IDF v5.5 (`ecdsa_ll_is_supported()`); on v1.x
  boards the firmware can only run with a dev key. If an eFuse key is present but unusable the
  firmware falls back to the dev key and says so in the log (analyzers reject `keysrc=dev`).
* **NVS encryption must be enabled together with flash encryption** (`CONFIG_NVS_ENCRYPTION`,
  as in `sdkconfig.defaults.release`). Without it the counter and a dev key are plain text in
  the external SPI flash and can be edited.
* **Counter rollback.** Flash encryption does not stop a physical attacker from restoring an
  old copy of the encrypted NVS sectors (external flash, no hardware monotonic counter). The
  eFuse wipe-guard marker catches an *erased* counter, not a rolled-back one. Analyzers should
  flag repeated or decreasing counters per device.
* **ECDSA nonces.** Software signing uses RFC 6979 deterministic `k`
  (`CONFIG_MBEDTLS_ECDSA_DETERMINISTIC`); the peripheral uses its deterministic mode on v3.x.
* **Factory mode** (`CONFIG_PH_FACTORY_MODE`) makes the MBR and partition 1 writable without a
  token - never ship it.
* The guard protects the *device*; a host can still mount partition 1 read-write, but every
  write to it fails (the OS reports I/O errors). Our programs never write to partition 1.
* **Release image:** Secure Boot v2 (RSA-3072), flash encryption release mode, Secure Download
  Mode, JTAG disabled. Keep the signing key and the vendor Ed25519 key offline.
* **USB IDs:** default VID/PID 0x1209/0x0001 is the pid.codes test ID. Get a real PID before
  shipping (hosts find the device by product string, not VID/PID).
* The UNLOCK check uses Monocypher's `crypto_ed25519_check` (rejects non-canonical S).

## Unverified until hardware arrives

* Enumeration at High Speed on the UTMI PHY, Windows/macOS/Linux driver binding (IAD + CDC +
  MSC), `/dev/serial/by-id/...-if00` and `/dev/disk/by-id/usb-PocketHn_PH_Collector_<ID>-0:0` names.
* How Windows/macOS react when they write to partition 1 and get DATA PROTECT (expected: an
  I/O error for that write; partition 2 unaffected).
* UEFI boot from partition 1 on real PCs (the single-LUN layout is what booted in the OVMF test).
* SD bring-up: LDO_VO4 at 3.3 V, GPIO45 power switch polarity, 4-bit 40 MHz with the board's
  51k pull-ups, re-probing after hot removal, throughput (MSC is synchronous, 32 KiB chunks).
* OLED orientation/contrast and the 0x3C address of the module used.
* eFuse ECDSA signing and public-key export on real v3.x silicon, chip revision of the boards.
* `tools/provision.sh` steps against a real chip (only `dry-run` on virtual eFuses was run).

## Licences

Firmware code: AGPL-3.0-or-later (same as the repository). Third-party:
Monocypher 4.0.3 - BSD-2-Clause / CC0-1.0 (`components/monocypher/LICENCE.md`);
5x7 font glyphs from Adafruit-GFX-Library - BSD (`third_party_licenses/Adafruit-GFX-LICENSE.txt`);
TinyUSB - MIT and ESP-IDF - Apache-2.0 (fetched at build time, licences in their sources).
