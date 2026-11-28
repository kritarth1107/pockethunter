# PocketHunter device: USB interface and control protocol (version PH1)

The PocketHunter collector device is a USB 2.0 High-Speed composite device.
It needs no driver on Windows 10+, Linux or macOS.

| Interface | Class | Purpose |
|---|---|---|
| Mass storage (one LUN) | MSC (SCSI, bulk-only) | One disk with an MBR and two partitions, like an ordinary bootable USB stick (see *Disk layout*). |
| Control | CDC-ACM (virtual serial port) | Line-based text protocol below: identity, challenge, progress screen, signing. |

### Disk layout

| Sectors (512 B) | Contents | Writes |
|---|---|---|
| 0 | MBR: partition 1 type `0x0C` (FAT32 LBA, active), partition 2 type `0x07` (exFAT) | **refused** (protected) |
| 1 – 2047 | gap | **refused** (protected) |
| 2048 – 2048+S−1 | **Partition 1, `PH-SYSTEM`** (FAT32, S sectors, default 4 GiB): the bootable PocketHunter mini-system (EFI), the START-HERE collectors and the licence | **refused** (protected) |
| 2048+S – end | **Partition 2, `PH-EVIDENCE`** (exFAT): collections in `Cases/` | allowed |

The firmware refuses every write that touches a protected sector (sense key DATA PROTECT, ASC 0x27 WRITE
PROTECTED), unless `UNLOCK` was accepted (or a factory build). The whole disk is reported as writable, so
operating systems mount the evidence partition read-write; our programs never write to partition 1.

*Why one LUN:* in testing, UEFI firmware (EDK2/OVMF, the base of most PC firmware) would not boot from a
two-LUN USB device, while the same image on a single-LUN device booted with Secure Boot on.

## USB identity

| Field | Value |
|---|---|
| Manufacturer string | `PocketHunter` |
| Product string | `PocketHunter Collector` |
| Serial number string | the device ID (below) |
| SCSI INQUIRY vendor (8 chars) | `PocketHn` |
| SCSI INQUIRY product | `PH Collector` |
| SCSI INQUIRY revision | firmware major.minor, e.g. `1.0` |

Hosts find the control port by its product string (Linux: `/dev/serial/by-id/usb-PocketHunter_PocketHunter_Collector_<ID>-if00`;
Windows: a `USBSER` COM port; macOS: `/dev/cu.usbmodem*`) and confirm it with `HELLO`.

## Keys and identity

* **Device key:** an ECDSA P-256 key that never leaves the chip. On a production ESP32-P4 it sits in an
  eFuse key block used only by the ECDSA peripheral (software cannot read it). Development boards without a
  burned key use a software key kept in NVS and report `keysrc=dev`; release analyzers reject `dev` devices.
* **Public key (`pub`):** 65-byte uncompressed point (`04 || X || Y`), hex in the protocol.
* **Device ID:** the first 8 bytes of `SHA-256(pub)`, as 16 upper-case hex characters, e.g. `3F9A0C11D2E4B758`.
* **Counter:** a 32-bit value in protected flash. It only ever increases, by one on each `SEAL` and each
  successful `UNLOCK`. It shows the order of collections and makes every signature unique.
* **Vendor key:** the PocketHunter licence key (Ed25519). Its public key is compiled into the firmware and is
  used only to check `UNLOCK` tokens.

## Signed messages

The device signs `SHA-256(message)` with ECDSA P-256 and returns the signature DER-encoded (ASN.1
`SEQUENCE { r INTEGER, s INTEGER }`), in hex. Messages are ASCII, fields separated by `|`:

| Purpose | Message |
|---|---|
| Challenge (prove the device is present) | `PH1\|challenge\|<DEVICEID>\|<nonce>` |
| Seal (sign a finished collection) | `PH1\|seal\|<DEVICEID>\|<counter>\|<seal>\|<time>\|<label>` |
| Unlock token (signed by the **vendor** Ed25519 key, checked by the device) | `PH1\|unlock\|<DEVICEID>\|<counter>` |

* `nonce`: 64 lower-case hex characters (32 random bytes chosen by the host).
* `counter`: decimal, the value **after** the increment for `SEAL`; the **current** value for an unlock token.
* `seal`: lower-case hex SHA-256 of the collection's `SEAL.sha256` file.
* `time`: the host's clock, Unix seconds, decimal (the device has no clock).
* `label`: 1–64 characters from `[A-Za-z0-9._-]` (the PC tag).

## Commands

The host sends one line (ASCII, ends with `\n`, `\r` ignored, at most 300 bytes). The device always answers with
exactly one line starting `OK` or `ERR <reason>`. Unknown commands return `ERR unknown`.

| Command | Reply | Notes |
|---|---|---|
| `HELLO` | `OK POCKETHUNTER <fw-version> <DEVICEID>` | `fw-version` like `1.0.0` |
| `INFO` | `OK id=<DEVICEID> pub=<130 hex> counter=<n> keysrc=<efuse\|dev> disk=<sectors> sys=<sectors> sysrw=<0\|1> fw=<ver>` | `disk`: whole card; `sys`: protected sectors from 0 (MBR + gap + partition 1); 512-byte sectors |
| `CHALLENGE <nonce>` | `OK sig=<hex DER>` | signs the challenge message |
| `SEAL <seal> <time> <label>` | `OK counter=<n> sig=<hex DER>` | increments the counter first, then signs |
| `SHOW <pct> <text>` | `OK` | screen: progress bar at `pct` (0–100, or `-` for none) and `text` (rest of the line, shown up to 3 lines × 21 characters) |
| `DONE <text>` | `OK` | screen: large **DONE**, then `text` (e.g. `Remove device`) |
| `UNLOCK <hex Ed25519 signature>` | `OK counter=<n>` | if the token is valid for the current counter: the protected sectors become writable until `LOCK` or unplug, then the counter increments (a token works once) |
| `LOCK` | `OK` | protected sectors read-only again |

## Screen states (firmware)

| State | Screen |
|---|---|
| Power on | `PocketHunter` / device ID / `Ready` |
| Host connected, no `SHOW` yet | `Connected` / `Start the PC from this device, or open START-HERE` |
| After `SHOW` | progress bar + text |
| After `DONE` | `DONE` / text |

## What the signatures prove

* **Challenge:** a genuine, registered device was attached when the collector started. The collector refuses to run without it.
* **Seal:** this exact collection (its manifest of SHA-256 hashes and `case.json`) was finished while that
  device was attached, as collection number `counter`. The analyzer checks it against the device public key in
  the vendor-signed licence.
* They do **not** prove that the suspect PC itself was honest. The seized PC is untrusted by definition.
