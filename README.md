<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/pockethunter-stacked-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo/pockethunter-stacked-light.png">
    <img alt="PocketHunter" src="assets/logo/pockethunter-stacked-light.png" width="560">
  </picture>
</p>

<p align="center">
  <b>Cryptocurrency forensics for Windows, Linux and Android</b><br>
  Plug in the PocketHunter device, collect crypto evidence from a seized PC without installing anything, analyse it later on the investigator's PC.
</p>

<p align="center">
  <a href="https://pockethunter.kritarthagrawal.com">pockethunter.kritarthagrawal.com</a>
  — product site (built from <code>website/</code>)
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-D6A531"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20Android-17171B">
  <img alt="Go" src="https://img.shields.io/badge/built%20with-Go-F2C44D">
  <img alt="Status" src="https://img.shields.io/badge/status-beta-E23B4E">
  <a href="https://github.com/kritarth1107/pockethunter/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/kritarth1107/pockethunter?include_prereleases&color=F2C44D&label=release"></a>
  <a href="https://github.com/kritarth1107/pockethunter/actions/workflows/release.yml"><img alt="Release workflow" src="https://github.com/kritarth1107/pockethunter/actions/workflows/release.yml/badge.svg"></a>
</p>

---

## What it does

PocketHunter has three parts:

| | **Collector device** | **Collector** (runs on the suspect PC) | **Analyzer** (investigator's PC) |
|---|---|---|---|
| What | a USB device (ESP32-P4, 128 GB card, small screen, built-in signing key) | PocketHunter's collection program, started from the device | single program |
| Installs anything | — | no | no |
| Analyses | no | no — it only searches and copies | yes |
| Output | evidence drive + a **signature** over every collection | a sealed collection folder per PC | HTML dashboard, Excel and court-ready PDF report per PC |

The collector asks no questions. It records the PC's identity, copies crypto-related evidence with a SHA-256 hash per file, and seals the collection; the device then **signs the seal** with a key that never leaves its chip. The analyzer imports collections, checks the device signature and every hash, adds optional case details (FIR number, officer, notes) and produces the reports. Without the device, a pen drive still works (unsigned collections, pen-drive licences).

### Two ways to collect, same device

```mermaid
flowchart LR
  D[PocketHunter device] -->|boot the PC from it| B[Boot mode<br/>PC's Windows never starts<br/>disks mounted read-only]
  D -->|double-click START-HERE| L[Live mode<br/>running, unlocked PC<br/>+ memory-only data]
  B --> E[(Evidence partition<br/>Cases/…)]
  L --> E
  E -->|device signs each collection| A[Analyzer on the officer's PC]
```

| | **Boot mode** (PC off, or may be restarted) | **Live mode** (PC running) |
|---|---|---|
| Officer's step | plug in, start the PC, pick the device in the boot menu — same on every PC | double-click `START-HERE.exe` (Linux: one command) |
| Secure Boot | stays on (Microsoft-signed shim → Canonical-signed GRUB and kernel) | n/a |
| Suspect disks | marked read-only in the kernel, mounted read-only, journals not replayed | read through the running OS |
| Registry and event logs | copied as files, parsed by the analyzer | read live |
| Running programs, network connections, clipboard, Wi-Fi passwords | — (exist only while the PC runs) | yes |
| BitLocker / LUKS disks | reported, not readable without the key | readable if unlocked |
| Macs | no (Apple blocks external boot) | planned |

See [docs/BOOT.md](docs/BOOT.md) for how boot mode works and its limits, [docs/DEVICE-PROTOCOL.md](docs/DEVICE-PROTOCOL.md) for the device interface and [firmware/README.md](firmware/README.md) for the hardware.

## What it finds

- **Seed phrases** — BIP-39 (checksum-validated, 12–24 words) and Electrum seeds, including numbered and line-broken layouts.
- **Photos and scans (OCR)** — text in photos, screenshots and scanned PDFs is read with Tesseract; typical OCR misreads of seed words are repaired, and unclear words are resolved by the BIP-39 checksum.
- **Addresses** — Bitcoin (legacy, SegWit, Taproot), Ethereum/EVM (EIP-55), TRON, Litecoin, Dogecoin, Dash, Zcash, XRP, Monero, Cosmos-family, Cardano and more — each validated with its own checksum.
- **Keys and wallets** — WIF and hex private keys, xprv/xpub, Ethereum keystores, MetaMask-style encrypted vaults, `wallet.dat`, Electrum, Exodus, Ledger Live, Trezor Suite and ~40 desktop wallets and wallet CLIs.
- **Browser wallets** — 380+ verified Chrome, 27 Edge and 51 Firefox wallet-extension IDs (MetaMask, Phantom, Solflare, TronLink, Trust, OKX, Keplr, Rabby, …), including well-known IDs that were later removed from the store.
- **Browser activity** — history, downloads, saved logins, cookies, bookmarks, form entries, open tabs, the site-icon cache (survives history deletion), typed text, web notifications and exchange-site storage, across 30+ Chromium and Firefox-family browsers including Tor Browser.
- **Whole-disk content search** — every readable text, log and database file outside the OS is searched; files holding a valid address, key or seed are copied.
- **Hardware wallets** — Ledger, Trezor and KeepKey USB traces from the registry, `setupapi.dev.log`, event logs and the Linux kernel journal.
- **Communication and remote access** — Telegram, Discord, Signal, WhatsApp, Viber, Thunderbird; AnyDesk, TeamViewer, RustDesk, UltraViewer, RDP, SSH, FileZilla, PuTTY, WinSCP; VPN/Tor configs; saved and nearby Wi-Fi.
- **Android phones** — over USB/ADB without root: phone identity, accounts, installed apps with install dates (crypto wallets/exchanges flagged), app usage, notifications, SMS where allowed, saved Wi-Fi, logs, and photos/screenshots/downloads from shared storage (OCR included).
- **Address assistant** — give it an address and get a PDF: coin and checksum check, **OFAC sanctions list** check (offline, bundled), every device and file where it was seen, secrets found next to it, and the wallets, sites and accounts on those devices. A chat mode answers questions about the evidence with a **local AI model** (Ollama) — nothing leaves the PC.
- **Offline Windows (boot mode)** — registry hives (with transaction logs replayed) and `.evtx` logs read with Velocidex's parsers: installed software, USB/hardware-wallet history, Explorer searches, typed paths, Run keys, UserAssist, RDP servers, accounts, logons, service installs, PowerShell, Wi-Fi profiles and connection history, plus **Amcache** (programs Windows inventoried) and **BAM** (programs run, with times). The PC's name, Windows version, time zone and real hardware serial (from the firmware tables) are read without starting Windows.
- **System evidence** — installed software, program-run history, scheduled tasks, autostarts, miners, Defender exclusions, logons, download origins (Zone.Identifier / xdg origin), PC identity (name, maker, model, serial, MachineGuid / machine-id, disks, MACs, GPUs, encryption).

## Download

Get the latest build from [**Releases**](https://github.com/kritarth1107/pockethunter/releases):

| File | Use |
|---|---|
| `PocketHunter-Device-System-<version>.img.gz` | System partition for the collector device (boot system + START-HERE collectors) |
| `PocketHunter-BootStick-<version>.img.gz` | The boot system for an ordinary USB stick (≥ 2 GB) — try boot mode without the device |
| `PocketHunter-Firmware-ESP32P4-<version>.zip` | Device firmware |
| `PocketHunter-PenDrive-<version>.zip` | Collectors for Windows (64/32-bit) and Linux (x86-64/ARM64) + launcher — unzip to a pen drive |
| `PocketHunter-Analyzer-Windows-<version>.zip` | Analyzer for a Windows investigator PC |
| `PocketHunter-Analyzer-Linux-<version>.tar.gz` | Analyzer for a Linux investigator PC |
| `PocketHunter-Boot-Components-<version>.txt` | Exact Ubuntu packages (signed shim, GRUB, kernel) in the boot system |
| `SHA256SUMS.txt` | Checksums — verify with `sha256sum -c SHA256SUMS.txt --ignore-missing` |

## Quick start

### With the collector device

The officer's sheet is [`packaging/Device-README.txt`](packaging/Device-README.txt). In short: **boot mode** — plug the device in, start the PC, choose the device in the boot menu (F12 / F9 / Esc …), wait for **DONE** on the device screen; **live mode** — on a running PC open the `PH-SYSTEM` drive and double-click `START-HERE.exe`. Preparing a device (flashing, keys, system image, licence) is in [`firmware/tools/PROVISIONING.md`](firmware/tools/PROVISIONING.md).

### Boot mode on an ordinary USB stick

Write `PocketHunter-BootStick-<version>.img.gz` to a USB stick of 2 GB or more (for example with [balenaEtcher](https://etcher.balena.io) or `gunzip -c … | sudo dd of=/dev/sdX bs=4M conv=fsync`), copy your `pockethunter.lic` to its `PH-SYSTEM` partition, and boot a PC from it. Collections land in `Cases/` on the `PH-EVIDENCE` partition (grow it to fill the stick with any partition tool). They are not device-signed.

### With a pen drive (live mode only)

#### 1. Prepare the pen drive

Format the drive as **exFAT**, then unzip the pen-drive package to its root:

```
Collect.exe           Windows (64-bit)
Collect-32bit.exe     Windows (32-bit)
collect-linux.sh      Linux launcher
collect-linux         Linux (x86-64)
collect-linux-arm64   Linux (ARM64)
Cases/                collections are written here
```

#### 2. Collect on the suspect PC

- **Windows:** double-click `Collect.exe` and accept the administrator prompt.
- **Ubuntu / Linux:** open a terminal and run `sh /media/<user>/<DRIVE>/collect-linux.sh` (it asks for `sudo`). If the drive is mounted without execute permission, the launcher runs the collector from memory — nothing is written to the PC.

Remove the drive only when the green **COLLECTION COMPLETE** message appears. See [`packaging/PenDrive-README.txt`](packaging/PenDrive-README.txt) for the officer's sheet.

#### Android phones

Unzip Google's [SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools) to the pen drive (folder `platform-tools` next to `Collect.exe`), turn on USB debugging on the unlocked phone, connect it to any PC, run `Collect-Android.cmd` (Windows) or `sh collect-android.sh` (Linux) and tap **Allow** on the phone.

### Analyse on the investigator's PC

Run `PocketHunter-Analyzer.exe` (Windows) or `./pockethunter-analyzer` (Linux) with the drive plugged in. Collections are imported into `Documents/PocketHunter/Cases`, verified, analysed and opened in the browser. Each collection gets `report.html`, `report.xlsx` and a court-ready **`report.pdf`** (case and PC details, findings, chain of custody with hashes, custody-transfer log, examiner declaration). Install [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) on the investigator PC to read photos. See [`packaging/Analyzer-README.txt`](packaging/Analyzer-README.txt).

### Address assistant

```sh
pockethunter-analyzer -address TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE   # PDF report for one address
pockethunter-analyzer -chat                                           # interactive assistant
```

Uses every analysed collection in the evidence store. With [Ollama](https://ollama.com) installed, a local model writes the summary and answers free questions, grounded only in the evidence facts (seed phrases and keys are never sent to it). The OFAC list is refreshed with `scripts/update-ofac.sh`.

### Licences

Release downloads check a signed licence file, `pockethunter.lic`, valid for 36 months:

- **Device licence:** lists the collector devices' public keys. The collector (live and boot mode) runs only when a listed device answers a fresh challenge, and the analyzer imports only collections that device signed. Copying the device's files to another stick gives nothing usable: it cannot sign.
- **Pen-drive licence** (older kits): issued for a pen drive's volume serial.
- **Analyzer:** a valid licence is needed to import new collections; existing ones always open.

Builds from source without `ENFORCE_LICENSE=1` do not check licences. Vendors: see [docs/LICENSING.md](docs/LICENSING.md).

## Build from source

Requires Go (see `go.mod`). No C compiler is needed.

```sh
git clone https://github.com/kritarth1107/pockethunter
cd pockethunter
VERSION=dev ./scripts/build.sh   # builds every package into build/
go test ./...             # unit tests
```

End-to-end tests — simulated Windows (live and offline), Ubuntu and Android, and a simulated collector device with a licence-enforcing build (signing, refusals):

```sh
scripts/e2e.sh /tmp/ph-e2e
```

Boot system (needs `qemu-system-x86`, `ovmf`, `ntfs-3g`, `gpgv`, `ubuntu-keyring`):

```sh
boot/fetch-ubuntu.sh /tmp/ph-fetch                         # signed shim, GRUB, kernel — every file verified
BOOT_FETCH=/tmp/ph-fetch VERSION=dev ./scripts/build.sh     # also builds the device and boot-stick images
boot/test-qemu.sh /tmp/ph-fetch /tmp/ph-qemu                # boots a virtual PC with Secure Boot on
MODE=stick boot/test-qemu.sh /tmp/ph-fetch /tmp/ph-qemu2    # same with a plain boot stick
```

Firmware (ESP-IDF in Docker): see [firmware/README.md](firmware/README.md).

## Releases and versioning

Every push or merged pull request to `main` runs the [release workflow](.github/workflows/release.yml): format check, vet, unit tests and the end-to-end tests; the boot system booted in a virtual PC with Secure Boot on (with the device and as a plain stick); the firmware build and its host tests; then a build of every package and a GitHub release.

Versions follow [Semantic Versioning 2.0.0](https://semver.org) and are worked out automatically from [Conventional Commit](https://www.conventionalcommits.org) messages by [`scripts/next-version.sh`](scripts/next-version.sh):

| Commit message | Effect on the next version |
|---|---|
| `fix: …`, `docs: …`, `chore: …`, anything else | patch — `0.4.0` → `0.4.1` |
| `feat: …` | minor — `0.4.0` → `0.5.0` |
| `feat!: …` or a `BREAKING CHANGE:` footer | major — `1.2.0` → `2.0.0` (minor while the version is `0.x`) |

- Each push publishes a **beta pre-release**: `v0.4.0-beta.1`, `v0.4.0-beta.2`, … The beta number restarts when the target version changes.
- A **stable release** (`v0.4.0`) is published from *Actions → Release → Run workflow → stable*.
- Add `[skip release]` to a commit message to push without releasing.
- The version is built into the programs and shown in the collector, the analyzer and every report.

## Repository layout

```
cmd/collect     collector program (live mode: device START-HERE or pen drive)
cmd/phboot      boot-mode collector: first program of the boot system
cmd/phimage     builds the device system partition and boot-stick images
cmd/analyze     analyzer program (investigator's PC)
device/         device control port (PH1 protocol), challenge, signed seals
hive/           offline registry hive reader (Velocidex regparser) and a test-hive writer
winlog/         offline .evtx reader (Velocidex evtx)
boot/           fetch-ubuntu.sh (verified signed boot chain), test-qemu.sh
firmware/       ESP32-P4 device firmware (ESP-IDF, TinyUSB), provisioning tools
collect/        collection: Windows/Linux artifacts, live data, PC identity, full-disk search
analyze/        parsers, report builder (HTML + Excel)
detect/         seed phrase, address and key detection
targets/        wallet, browser and app locations; generated wallet-ID tables
data/           verified wallet research (sources for targets/wallets_gen.go)
license/        signed licence format, checks and the vendor public key
cmd/phlicense   vendor tool: key generation, licence issuing and checking
docs/           boot mode, device protocol, vendor licensing guide
testdata/fakeadb  simulated Android phone for tests
testdata/fakedevice  simulated collector device (pty or socket)
testdata/thirdparty  sample Windows hive and event logs (Apache-2.0, see NOTICE)
packaging/      Linux launcher and the officer instruction sheets
scripts/        build.sh (all packages), e2e.sh (end-to-end tests), next-version.sh (automatic SemVer)
.github/        release workflow
assets/logo/    logo (PNG + SVG) and its generator
testdata/       simulated test PCs and the wallet-table generator
```

Regenerate the wallet tables after editing `data/wallets.json`:

```sh
python3 testdata/genwallets.py data/wallets.json targets/wallets_gen.go && gofmt -w targets/wallets_gen.go
```

## Evidence handling

- Every copied file is hashed (SHA-256) into `manifest.csv`; `SEAL.sha256` seals the manifest and case file. The analyzer re-verifies all hashes and reports any change.
- With the device, `DEVICE-SEAL.json` holds the device's ECDSA P-256 signature over the seal, its collection counter and ID. The analyzer verifies it and prints the result in the report and the chain of custody.
- Boot mode sets every internal disk read-only in the kernel (`BLKROSET`) before mounting it read-only without journal replay (`ro,noload` for ext4, `norecovery` for XFS); the virtual-PC test checks that the suspect disk's SHA-256 is unchanged. Starting any boot medium with Secure Boot can update UEFI variables (for example shim's SBAT level) — see [docs/BOOT.md](docs/BOOT.md).
- Databases are only ever opened from temporary copies; evidence files are never modified.
- Running any program leaves ordinary OS traces (for example a Prefetch entry on Windows). Record the collection time in the seizure memo.

## Limits

- Prototype: tested on simulated Windows and Ubuntu disks, in virtual PCs with Secure Boot and on a real Ubuntu PC; not yet validated on a real Windows PC.
- The device firmware compiles and its logic is unit-tested, but it has not run on the board yet. Its hardware key needs ESP32-P4 chip revision 3.0 or later (see [firmware/README.md](firmware/README.md)).
- Boot mode: amd64 PCs with UEFI. Some Secured-core PCs need "Allow Microsoft 3rd-party UEFI CA" turned on in the BIOS; Macs and BIOS-password-locked boot menus cannot be booted.
- Encrypted wallets, keystores and chat databases are found and copied, not decrypted.
- OCR needs Tesseract installed on the investigator PC; handwriting is read less reliably than print.
- macOS is not supported yet.
- Android: app-private data (inside wallet or chat apps) needs root and is not collected; the Android collector is tested against a simulated phone in CI — validate on your handsets before field use.
- The address assistant works offline: balances and transactions are not looked up.

## Lawful use

PocketHunter is intended for law-enforcement agencies, forensic examiners and owners examining their own devices, **under proper legal authority**. Collecting data from a computer you are not authorised to examine may be illegal. You are responsible for complying with the law and with your organisation's evidence-handling procedures.

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Third-party components

Velocidex [regparser](https://github.com/Velocidex/regparser) and [evtx](https://github.com/Velocidex/evtx) (Apache-2.0); Ubuntu's signed shim, GRUB and kernel (downloaded and verified at build time, unmodified); in the firmware: [TinyUSB](https://github.com/hathach/tinyusb) (MIT), [Monocypher](https://monocypher.org) (BSD-2-Clause / CC0), ESP-IDF (Apache-2.0). Test samples in `testdata/thirdparty` come from Velocidex and omerbenamram/evtx (Apache-2.0).

## License

Copyright © 2026 Kritarth Agrawal.

PocketHunter is free software: you can redistribute it and/or modify it under the terms of the **GNU Affero General Public License v3.0** as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY. See [LICENSE](LICENSE).

If you modify PocketHunter and distribute it, or offer it to users over a network, you must make your modified source code available under the same license.
