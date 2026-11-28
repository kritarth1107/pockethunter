#!/usr/bin/env bash
# Downloads the signed boot chain for the PocketHunter boot system from the
# Ubuntu 24.04 LTS archive and unpacks it:
#   shim-signed            Microsoft-signed first-stage loader (Secure Boot)
#   grub-efi-amd64-signed  Canonical-signed GRUB
#   linux-image-*          Canonical-signed kernel (HWE series)
#   linux-modules-*        Canonical-signed kernel modules
#   mtools, dosfstools     tools to build the FAT system image (build host only)
#
# Every file is verified: InRelease is checked with gpgv against the Ubuntu
# archive keyring, Packages.gz against InRelease, each .deb against Packages.
#
# usage: boot/fetch-ubuntu.sh OUTDIR
set -euo pipefail

OUT="${1:?usage: fetch-ubuntu.sh OUTDIR}"
MIRROR="${UBUNTU_MIRROR:-http://archive.ubuntu.com/ubuntu}"
KEYRING="${UBUNTU_KEYRING:-/usr/share/keyrings/ubuntu-archive-keyring.gpg}"
KERNEL_META="${KERNEL_META:-linux-image-generic-hwe-24.04}"
POCKETS=(noble-updates noble)

[ -r "$KEYRING" ] || { echo "Ubuntu archive keyring not found at $KEYRING (install ubuntu-keyring)"; exit 1; }
for t in curl gpgv dpkg-deb sha256sum zcat awk; do command -v "$t" >/dev/null || { echo "missing tool: $t"; exit 1; }; done

mkdir -p "$OUT/debs" "$OUT/index" "$OUT/root"
cd "$OUT"

for p in "${POCKETS[@]}"; do
  curl -sSfL -o "index/InRelease-$p" "$MIRROR/dists/$p/InRelease"
  gpgv --keyring "$KEYRING" "index/InRelease-$p" 2>"index/gpgv-$p.log" \
    || { cat "index/gpgv-$p.log"; echo "BAD SIGNATURE on $p InRelease"; exit 1; }
  want=$(awk '/^SHA256:/{s=1;next} /^[A-Za-z]/{s=0} s && $3=="main/binary-amd64/Packages.gz"{print $1}' "index/InRelease-$p")
  curl -sSfL -o "index/Packages-$p.gz" "$MIRROR/dists/$p/main/binary-amd64/Packages.gz"
  got=$(sha256sum "index/Packages-$p.gz" | cut -d' ' -f1)
  [ "$want" = "$got" ] || { echo "Packages.gz checksum mismatch for $p"; exit 1; }
done

# field PACKAGE FIELD: value from the first pocket that has the package
field() {
  for p in "${POCKETS[@]}"; do
    v=$(zcat "index/Packages-$p.gz" | awk -v P="$1" -v F="$2" 'BEGIN{RS="";FS="\n"} $1=="Package: "P {for(i=1;i<=NF;i++) if(index($i,F": ")==1){print substr($i,length(F)+3); exit}}')
    if [ -n "$v" ]; then echo "$v"; return; fi
  done
}

fetch() {
  local name="$1" file sum deb
  file=$(field "$name" Filename); sum=$(field "$name" SHA256)
  [ -n "$file" ] || { echo "package $name not found"; exit 1; }
  deb="debs/$(basename "$file")"
  if [ ! -f "$deb" ] || [ "$(sha256sum "$deb" | cut -d' ' -f1)" != "$sum" ]; then
    curl -sSfL -o "$deb" "$MIRROR/$file"
  fi
  [ "$(sha256sum "$deb" | cut -d' ' -f1)" = "$sum" ] || { echo "checksum mismatch for $deb"; exit 1; }
  dpkg-deb -x "$deb" root
  echo "$name $(field "$name" Version) sha256:$sum" >> versions.txt
}

: > versions.txt
# the kernel metapackage names the current signed kernel
img=$(field "$KERNEL_META" Depends | tr ',' '\n' | sed 's/ //g; s/(.*//' | grep -E '^linux-image-[0-9]' | head -1)
[ -n "$img" ] || { echo "cannot resolve kernel from $KERNEL_META"; exit 1; }
kver=${img#linux-image-}
for p in shim-signed grub-efi-amd64-signed "$img" "linux-modules-$kver" mtools dosfstools; do
  fetch "$p"
done
echo "$kver" > KVER
echo "fetched and verified:"; cat versions.txt
