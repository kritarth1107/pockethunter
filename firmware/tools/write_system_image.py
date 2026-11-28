#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare a PocketHunter card and write the system partition through the device.

The device exposes its SD card as ONE disk (docs/DEVICE-PROTOCOL.md, "Disk layout"):

    sector 0                 MBR  (p1: 0x0C FAT32 LBA, active; p2: 0x07 exFAT)
    sectors 1 .. 2047        gap
    sectors 2048 .. sys-1    partition 1 PH-SYSTEM (FAT32)        <- write-protected
    sectors sys .. end       partition 2 PH-EVIDENCE (exFAT)      <- read-write

Writes to sectors [0, sys) are refused by the firmware unless a vendor-signed UNLOCK token
was accepted. This tool sends UNLOCK, writes, verifies, and sends LOCK.

  --prepare        blank card: write the MBR (and clear the gap), then tells you to format
                   partition 2 as exFAT, label PH-EVIDENCE.
  IMAGE            raw FAT32 *partition* image (`phimage -fs`), written to sector 2048.

Both can be done in one run (one token). Linux only, needs root. Requires pyserial;
`cryptography` only for --vendor-key.

  sudo tools/write_system_image.py --prepare system.fat32
  #   -> prints  PH1|unlock|<DEVICEID>|<counter>  (have the vendor key sign it) and exits 3
  sudo tools/write_system_image.py --prepare system.fat32 --token <128 hex>
  # factory station holding the vendor key (`phlicense keygen` private.key):
  sudo tools/write_system_image.py system.fat32 --vendor-key ~/.config/pockethunter/private.key

Every accepted UNLOCK increments the device counter, so a token works once.
"""
import argparse
import glob
import hashlib
import os
import re
import secrets
import stat
import struct
import sys
import time

SECTOR = 512
P1_START = 2048
CHUNK = 4 * 1024 * 1024
CDC_GLOB = "/dev/serial/by-id/usb-PocketHunter_PocketHunter_Collector_*-if00"
BLKRRPART = 0x125F
BLKFLSBUF = 0x1261


# --------------------------------------------------------------------------------------------
# MBR


def _chs(lba):
    """CHS triple for an MBR entry (255 heads, 63 sectors; saturates at 1023/254/63)."""
    c, rem = divmod(lba, 255 * 63)
    if c > 1023:
        return bytes([0xFE, 0xFF, 0xFF])
    h, s = divmod(rem, 63)
    s += 1
    return bytes([h, ((c >> 2) & 0xC0) | s, c & 0xFF])


def _entry(boot, ptype, start, count):
    return (bytes([0x80 if boot else 0x00]) + _chs(start) + bytes([ptype]) + _chs(start + count - 1)
            + struct.pack("<II", start, count))


def build_mbr(disk_sectors, sys_sectors, disk_signature=None):
    """MBR for the PocketHunter layout. disk/sys in 512-byte sectors (from INFO)."""
    if sys_sectors <= P1_START or disk_sectors <= sys_sectors:
        raise ValueError("layout does not fit on this card")
    if disk_sectors > 0xFFFFFFFF:
        raise ValueError("card larger than 2 TiB cannot use an MBR")
    sig = disk_signature if disk_signature is not None else secrets.token_bytes(4)
    mbr = bytearray(SECTOR)
    mbr[440:444] = sig
    mbr[446:462] = _entry(True, 0x0C, P1_START, sys_sectors - P1_START)
    mbr[462:478] = _entry(False, 0x07, sys_sectors, disk_sectors - sys_sectors)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def parse_mbr(sector0):
    """List of (boot, type, start, count) for the 4 primary entries, or None if no MBR."""
    if len(sector0) < SECTOR or sector0[510:512] != b"\x55\xaa":
        return None
    out = []
    for i in range(4):
        e = sector0[446 + 16 * i: 462 + 16 * i]
        start, count = struct.unpack("<II", e[8:16])
        out.append((e[0], e[4], start, count))
    return out


def layout_matches(parts, disk_sectors, sys_sectors):
    if not parts:
        return False
    p1, p2 = parts[0], parts[1]
    return (p1[1] == 0x0C and p1[2] == P1_START and p1[3] == sys_sectors - P1_START
            and p2[1] == 0x07 and p2[2] == sys_sectors and p2[2] + p2[3] <= disk_sectors)


# --------------------------------------------------------------------------------------------
# device


class Device:
    def __init__(self, port):
        import serial  # pyserial
        self.ser = serial.Serial(port, 115200, timeout=10)
        self.ser.reset_input_buffer()
        self.ser.write(b"\n")  # terminate any partial line (empty lines get no reply)

    def cmd(self, line):
        self.ser.write(line.encode("ascii") + b"\n")
        reply = self.ser.readline().decode("ascii", "replace").rstrip("\r\n")
        if not reply:
            raise RuntimeError(f"no reply to {line.split()[0]}")
        return reply

    def ok(self, line):
        reply = self.cmd(line)
        if not reply.startswith("OK"):
            raise RuntimeError(f"{line.split()[0]} failed: {reply}")
        return reply


def find_port(arg):
    if arg:
        return arg
    ports = glob.glob(CDC_GLOB)
    if len(ports) != 1:
        sys.exit(f"found {len(ports)} PocketHunter control ports; use --port")
    return ports[0]


def parse_kv(reply):
    return dict(m.groups() for m in re.finditer(r"(\w+)=(\S+)", reply))


def load_token(args, message):
    if args.token:
        tok = args.token.strip()
    elif args.token_file:
        with open(args.token_file) as f:
            tok = f.read().strip()
    elif args.vendor_key:
        import base64
        import binascii
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with open(args.vendor_key, "rb") as f:
            raw = f.read()
        seed = None
        if len(raw) == 32:
            seed = raw  # raw 32-byte seed
        else:
            try:  # `phlicense keygen` private.key: base64 of the 32-byte seed
                decoded = base64.b64decode(raw.strip(), validate=True)
                seed = decoded if len(decoded) == 32 else None
            except (binascii.Error, ValueError):
                seed = None
        if seed is not None:
            key = Ed25519PrivateKey.from_private_bytes(seed)
        else:
            key = serialization.load_pem_private_key(raw, password=None)
        tok = key.sign(message.encode("ascii")).hex()
    else:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{128}", tok):
        sys.exit("token must be 128 hex characters (64-byte Ed25519 signature)")
    return tok


def find_disk(dev_id, timeout=15):
    path = f"/dev/disk/by-id/usb-PocketHn_PH_Collector_{dev_id}-0:0"
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return os.path.realpath(path)
        time.sleep(0.5)
    sys.exit(f"PocketHunter disk not found ({path})")


def sysfs(blk, name):
    with open(f"/sys/block/{blk}/{name}") as f:
        return f.read().strip()


def mounted_parts(node):
    with open("/proc/mounts") as f:
        return [line.split()[0] for line in f if line.split()[0].startswith(node)]


def part_node(node, n):
    return f"{node}p{n}" if node[-1].isdigit() else f"{node}{n}"


def pwrite_all(fd, data, offset):
    view = memoryview(data)
    while view:
        n = os.pwrite(fd, view, offset)
        view = view[n:]
        offset += n


# --------------------------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?", help="raw FAT32 partition image for partition 1 (phimage -fs)")
    ap.add_argument("--prepare", action="store_true", help="write the MBR of a blank card")
    ap.add_argument("--force", action="store_true", help="--prepare even if the card is already partitioned")
    ap.add_argument("--port", help="control port (default: autodetect via /dev/serial/by-id)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--token", help="UNLOCK token, 128 hex chars")
    g.add_argument("--token-file", help="file containing the token")
    g.add_argument("--vendor-key",
                   help="vendor Ed25519 private key: phlicense private.key (base64 seed), raw 32-byte seed or PEM")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = ap.parse_args()

    if not args.prepare and not args.image:
        ap.error("give an IMAGE, --prepare, or both")
    if not sys.platform.startswith("linux"):
        sys.exit("this tool supports Linux only")

    dev = Device(find_port(args.port))
    hello = dev.ok("HELLO").split()
    if len(hello) != 4 or hello[1] != "POCKETHUNTER":
        sys.exit(f"unexpected HELLO reply: {' '.join(hello)}")
    dev_id = hello[3]
    info = parse_kv(dev.ok("INFO"))
    counter, disk, sysn = int(info["counter"]), int(info["disk"]), int(info["sys"])
    print(f"device {dev_id}  fw {info.get('fw')}  keysrc {info.get('keysrc')}  counter {counter}  "
          f"disk {disk} sectors  protected [0, {sysn})")
    if disk == 0:
        sys.exit("device reports no SD card")
    p1_bytes = (sysn - P1_START) * SECTOR

    img_size = 0
    if args.image:
        img_size = os.path.getsize(args.image)
        if img_size == 0 or img_size % SECTOR:
            sys.exit("image size must be a non-zero multiple of 512 bytes")
        if img_size > p1_bytes:
            sys.exit(f"image ({img_size} bytes) is larger than partition 1 ({p1_bytes} bytes)")
        with open(args.image, "rb") as f:
            boot = f.read(SECTOR)
        if boot[510:512] != b"\x55\xaa" or boot[82:90] != b"FAT32   ":
            sys.exit("image is not a FAT32 partition image (did you pass a whole-disk image? use phimage -fs)")

    node = find_disk(dev_id)
    blk = os.path.basename(node)
    if not stat.S_ISBLK(os.stat(node).st_mode):
        sys.exit(f"{node} is not a block device")
    vendor, model = sysfs(blk, "device/vendor"), sysfs(blk, "device/model")
    if vendor != "PocketHn" or not model.startswith("PH Collector"):
        sys.exit(f"{node} is '{vendor} {model}', not a PocketHunter disk")
    if int(sysfs(blk, "size")) != disk:
        sys.exit(f"{node} size does not match INFO disk={disk}")
    busy = mounted_parts(node)
    if busy:
        sys.exit(f"unmount first: {' '.join(busy)}")

    with open(node, "rb") as f:
        parts = parse_mbr(f.read(SECTOR))
    if args.prepare:
        if parts and any(p[1] for p in parts) and not args.force:
            sys.exit("card already has partitions (evidence may be on it); use --force to overwrite the MBR")
    elif not layout_matches(parts, disk, sysn):
        sys.exit("card does not have the PocketHunter partition layout; run with --prepare first")

    message = f"PH1|unlock|{dev_id}|{counter}"
    token = load_token(args, message)
    if token is None:
        print("No token given. Have the vendor key sign this exact message (Ed25519), then rerun with --token:")
        print(message)
        sys.exit(3)

    what = " and ".join(w for w in ("write the MBR" if args.prepare else "",
                                    "overwrite partition 1" if args.image else "") if w)
    if not args.yes:
        answer = input(f"{what} of device {dev_id} ({node})? Type the device ID to confirm: ")
        if answer.strip().upper() != dev_id:
            sys.exit("aborted")

    reply = dev.cmd(f"UNLOCK {token}")
    if not reply.startswith("OK"):
        sys.exit(f"UNLOCK refused: {reply}")
    print(f"protected sectors unlocked ({reply})")

    import fcntl
    try:
        fd = os.open(node, os.O_RDWR)
        try:
            if args.prepare:
                pwrite_all(fd, build_mbr(disk, sysn) + bytes((P1_START - 1) * SECTOR), 0)
                # stale file-system / backup-GPT signatures (unprotected area)
                pwrite_all(fd, bytes(64 * SECTOR), sysn * SECTOR)
                pwrite_all(fd, bytes(34 * SECTOR), (disk - 34) * SECTOR)
                os.fsync(fd)
                print("MBR written: p1 0x0C active 2048+%d, p2 0x07 %d+%d" % (sysn - P1_START, sysn, disk - sysn))

            if args.image:
                want = hashlib.sha256()
                done = 0
                with open(args.image, "rb") as src:
                    while True:
                        buf = src.read(CHUNK)
                        if not buf:
                            break
                        want.update(buf)
                        pwrite_all(fd, buf, P1_START * SECTOR + done)
                        done += len(buf)
                        print(f"\rwrite {done * 100 // img_size:3d}%", end="", flush=True)
                os.fsync(fd)
                fcntl.ioctl(fd, BLKFLSBUF, 0)  # drop cached pages so verification reads the card
                print()
                got = hashlib.sha256()
                done = 0
                while done < img_size:
                    buf = os.pread(fd, min(CHUNK, img_size - done), P1_START * SECTOR + done)
                    if not buf:
                        raise RuntimeError("short read during verification")
                    got.update(buf)
                    done += len(buf)
                    print(f"\rverify {done * 100 // img_size:3d}%", end="", flush=True)
                print()
                if got.digest() != want.digest():
                    raise RuntimeError("verification FAILED: read-back differs from the image")
                print(f"partition 1 verified, sha256 {want.hexdigest()}")
        finally:
            os.close(fd)
    finally:
        print(f"LOCK: {dev.cmd('LOCK')}")

    if args.prepare:
        try:
            fd = os.open(node, os.O_RDONLY)
            fcntl.ioctl(fd, BLKRRPART)
            os.close(fd)
        except OSError as e:
            print(f"(could not re-read the partition table: {e}; re-plug the device)")
        print("\nNext: format partition 2 as exFAT with label PH-EVIDENCE, e.g.")
        print(f"  sudo mkfs.exfat -L PH-EVIDENCE {part_node(node, 2)}")
        print("(Windows: format the second partition as exFAT, label PH-EVIDENCE.)")


if __name__ == "__main__":
    main()
