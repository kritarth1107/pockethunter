# Boot mode: how it works

In boot mode the suspect PC is started from the PocketHunter device (or a boot stick). The PC's own Windows or
Linux never runs. A small signed Linux system reads the PC's disks **read-only**, collects the evidence onto the
device's evidence partition and switches the PC off. The officer's step is the same on every PC: plug in, switch
on, pick the device in the boot menu, wait for **DONE**.

## The chain, step by step

```mermaid
sequenceDiagram
  participant F as PC firmware (UEFI)
  participant S as shim (Microsoft-signed)
  participant G as GRUB (Canonical-signed)
  participant K as Linux kernel (Canonical-signed)
  participant P as phboot (PocketHunter)
  participant D as Device
  F->>S: Secure Boot checks Microsoft's signature
  S->>G: checks Canonical's signature
  G->>K: checks the kernel signature (via shim)
  K->>P: starts /init from the initrd; loads only signed drivers
  P->>D: finds the device (USB disk "PocketHn PH Collector") and its control port
  P->>D: CHALLENGE, licence check (device licence)
  P->>P: every internal disk set read-only (BLKROSET), mounted read-only
  P->>D: copies evidence to PH-EVIDENCE, progress on the device screen
  P->>D: SEAL: the device signs each collection
  P->>F: power off
```

| Part | Where it comes from |
|---|---|
| `EFI/BOOT/BOOTX64.EFI` | `shim-signed` 15.8 from Ubuntu 24.04 (`shimx64.efi.signed.latest`, signed with the Microsoft UEFI CA 2011) |
| `EFI/BOOT/grubx64.efi` | `grub-efi-amd64-signed` (`gcdx64.efi.signed`), Canonical-signed |
| `boot/vmlinuz` | `linux-image-<ver>-generic` (HWE series), Canonical-signed |
| `boot/initrd.gz` | built by `phimage`: `phboot` (our Go program, static) + about 30 signed kernel modules from `linux-modules-<ver>-generic` (decompressed; the signature covers the uncompressed file) |

`boot/fetch-ubuntu.sh` downloads these from the Ubuntu archive and verifies each one: `InRelease` with `gpgv`
against the Ubuntu archive keyring, `Packages.gz` against `InRelease`, every `.deb` against `Packages`. The exact
versions and hashes ship with each release (`PocketHunter-Boot-Components-<version>.txt`). Nothing from these
packages is modified, so Secure Boot stays on. Ubuntu documents that the initrd is not signature-checked, which
is what lets our program run inside the signed chain; under Secure Boot the kernel still refuses unsigned
drivers.

## Read-only handling of the suspect PC

1. Every disk that is not the PocketHunter device, and each of its partitions, is marked read-only in the
   kernel with `BLKROSET` before anything mounts it. Writes are then refused by the block layer itself.
2. File systems are recognised by their on-disk signatures and mounted with `MS_RDONLY`, without replaying
   journals: `ext4` with `noload`, `xfs` with `norecovery`, `btrfs` with `rescue=nologreplay`; NTFS through the
   kernel's `ntfs3` driver read-only (Windows Fast Startup / hibernation leaves NTFS "dirty"; read-only mounting is
   still safe).
3. The PC's EFI system partition is recognised and skipped.
4. The test suite boots a virtual PC with Secure Boot on and checks that the suspect disk's SHA-256 is identical
   before and after the collection, and that the device's system partition is unchanged.

**UEFI variables.** Like any Secure Boot Linux medium, shim may update UEFI variables on the PC (for example its
SBAT revocation level). These live in the firmware's NVRAM, not on the disks. Note it in the seizure memo with
the boot time. PocketHunter does not ship shim's fallback loader, so no boot entries are created.

## What is collected

Everything the live collector copies from disks: wallets, browser data and extensions, documents, photos,
messaging and remote-access data, Prefetch, jump lists, scheduled tasks, Linux home folders and logs, and the
whole-disk content search. In addition, because Windows is not running, it copies the files behind what live mode
reads through Windows commands:

- **Registry hives** (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`, every `NTUSER.DAT` and `UsrClass.dat`, `Amcache.hve`) with
  their `.LOG1`/`.LOG2` transaction logs. The analyzer replays the logs on a temporary copy.
- **Event logs**: Security, System, Application, PowerShell, RDP (LocalSessionManager and RemoteConnectionManager), Defender, BITS,
  Kernel-PnP, WLAN-AutoConfig, TaskScheduler, Partition, Ntfs.
- **Wi-Fi profiles**, **SRUM** (`SRUDB.dat`) and BitLocker recovery-key text files that users saved.

The analyzer turns these into the same tables as live mode, and adds Amcache (programs Windows inventoried),
BAM (programs run, with last-run time) and Wi-Fi connection history. The PC's identity comes from its registry
(computer name, Windows edition and build, install date, owner, MachineGuid, time zone, last shutdown) and from the
firmware tables (maker, model, **serial number**, BIOS, board serial, system UUID).

**Times.** Windows keeps the PC's hardware clock in local time, while the boot system reads it as UTC. When the
registry gives the PC's time zone, the collection time is corrected and labelled; reports show times in the
suspect PC's time zone.

## What boot mode cannot do

| Limit | Why | What to do |
|---|---|---|
| Running programs, network connections, DNS cache, clipboard, open wallets | they exist only while the PC runs | use live mode (START-HERE) before switching the PC off |
| BitLocker / LUKS / FileVault disks | encrypted at rest; TPM unlocking needs the PC's own OS | live mode on the unlocked PC; boot mode reports the encrypted volume |
| Saved Wi-Fi passwords | encrypted with the PC's system key (DPAPI) | live mode |
| Macs | Apple blocks booting external media by default (T2 / Apple silicon) | live mode (planned) |
| Secured-core PCs | the Microsoft 3rd-party UEFI CA (which signs shim) is off by default | turn on "Allow Microsoft 3rd-party UEFI CA" in the BIOS, or live mode |
| Firmware that only trusts the 2023 Microsoft CA | the shim used is signed with the 2011 CA | expected to be rare in 2026; Ubuntu's dual-signed shim is the planned fallback |
| BIOS-password-locked boot menu | cannot choose the device | live mode, or remove the disk and attach it to a lab PC |
| LVM, Storage Spaces, Apple APFS/HFS+ | not read in this version | reported in the notes |
| ARM laptops (Windows on Snapdragon) | the image is amd64 only | live mode |

## Building and testing

```sh
boot/fetch-ubuntu.sh /tmp/ph-fetch
CGO_ENABLED=0 go build -o /tmp/phboot ./cmd/phboot
go run ./cmd/phimage -fetch /tmp/ph-fetch -init /tmp/phboot -stick <START-HERE files + licence> \
    -fs system.img -disk bootstick.img -disk-size 1536
boot/test-qemu.sh /tmp/ph-fetch /tmp/ph-qemu            # device: signed collection
MODE=stick boot/test-qemu.sh /tmp/ph-fetch /tmp/ph-qemu2 # plain stick
```

The virtual PC (QEMU, OVMF with Microsoft's keys, Secure Boot on) has an NVMe disk with an offline Windows install, an NTFS
data partition and a BitLocker partition. The device is a single-LUN USB disk with vendor `PocketHn`; its control port is
a serial port answered by `testdata/fakedevice`.

**Why a single LUN:** OVMF (EDK2, the code base of most PC firmware) would not boot from a two-LUN USB device in our tests,
even with both LUNs bootable, while the same image on a single-LUN device booted. The device therefore presents one disk
with two partitions, and its firmware refuses writes to the system partition's sectors.
