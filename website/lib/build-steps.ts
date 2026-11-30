export type BuildStep = {
  id: string;
  title: string;
  body: string;
  command?: string;
  warn?: string;
};

export const DEV_STEPS: BuildStep[] = [
  {
    id: "rev",
    title: "Check the ESP32-P4 revision",
    body: "Connect the programming Type-C (USB-Serial/JTAG, GPIO24/GPIO25), not the High-Speed OTG port. The eFuse ECDSA path exists only on revision v3.0 or later. A v1.x chip needs the p4rev1 defaults and can only use a development key.",
    command: `esptool.py --chip esp32p4 -p $PORT chip_id`,
  },
  {
    id: "build",
    title: "Build the firmware",
    body: "The documented image is espressif/idf:v5.5.6. Run this from the repository root. The firmware README records that build producing build/pockethunter.bin of 474,176 bytes, with the bootloader at 0x5b80 bytes.",
    command: `docker run --rm -v "$PWD":/project -w /project/firmware espressif/idf:v5.5.6 \\
    idf.py set-target esp32p4 build`,
  },
  {
    id: "rev1",
    title: "v1.x boards use a different defaults file",
    body: "The default build targets v3.x silicon and will not boot on v1.x. There is no keysrc=efuse on v1.x with ESP-IDF v5.5.",
    command: `idf.py -B build-rev1 -D SDKCONFIG=build-rev1/sdkconfig \\
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.p4rev1" build`,
  },
  {
    id: "test",
    title: "Run the host unit tests",
    body: "Protocol, protected-range guard, validators, Ed25519 (including RFC 8032 vectors) and screen layout are tested on the host. The firmware README records 529 checks. These tests do not replace running the firmware on the board.",
    command: `make -C firmware/test
make -C firmware/test asan`,
  },
  {
    id: "oled",
    title: "Wire the OLED",
    body: "The status display is a 0.96 inch SSD1306, 128×64, on I2C. Board pull-ups on IO7 and IO8 are 2.2 kΩ, so a module's own pull-ups may stay. Address defaults to 0x3C; some modules use 0x3D. A missing OLED is not a firmware error. Set CONFIG_PH_OLED_ROTATE_180 if a mount places the module upside down. The repository does not specify a cable or enclosure.",
    command: `# OLED pin    FireBeetle 2 ESP32-P4
# VCC         3V3
# GND         GND
# SDA         IO7
# SCL         IO8`,
  },
  {
    id: "flash",
    title: "Flash a development board",
    body: "Use the programming Type-C for the console and the flash. Then plug the High-Speed OTG Type-C into the PC you want the device to enumerate on. Either port powers the board. Without an eFuse key the firmware creates a dev key on first boot and reports keysrc=dev. Erasing flash gives that board a new identity and resets its counter.",
    command: `idf.py -p /dev/ttyACM0 flash monitor`,
  },
  {
    id: "card",
    title: "Lay out the microSD card",
    body: "The card is one disk. Partition 1 (PH-SYSTEM, FAT32) starts at sector 2048. With the default 4096 MiB system size the protected range is 8,390,656 sectors. Partition 2 (PH-EVIDENCE, exFAT) is the rest. A card smaller than that protected range plus 64 MiB is refused. The firmware README gives 128 GB as an example size. system.fat32 is a raw FAT32 partition image from phimage -fs, not a whole-disk image. Booting is UEFI only.",
    command: `sudo tools/write_system_image.py --prepare system.fat32
sudo tools/write_system_image.py --prepare system.fat32 --token <128 hex>
sudo mkfs.exfat -L PH-EVIDENCE /dev/sdX2`,
    warn: "The UNLOCK token is spent (the counter increments) even if a later step fails. --prepare refuses to overwrite an existing partition table without --force, because evidence could be on it.",
  },
  {
    id: "lic",
    title: "Put a device licence on PH-SYSTEM",
    body: "Read the device identity from the vendor PC (this also checks that the device holds the private key), issue a licence, and copy pockethunter.lic onto partition 1. The docs' default validity is 36 months. Prototype boards with keysrc=dev are accepted only with -allow-dev-keys, which the licensing guide says never to use for field kits.",
    command: `go run ./cmd/phlicense device-info
go run ./cmd/phlicense issue -key ~/.config/pockethunter/private.key \\
  -licensee "Agency name" -agency "Unit" -months 36 \\
  -devices <130 hex public keys> -out pockethunter.lic`,
  },
];

export const PROD_STEPS: BuildStep[] = [
  {
    id: "p-warn",
    title: "Treat eFuses as one-time programmable",
    body: "Every espefuse.py burn command in the provisioning guide, and the first boot of a release build, writes eFuses that cannot be cleared. A wrong block, key or purpose can brick the chip. The guide says to rehearse with tools/provision.sh dry-run on virtual eFuses, and on a sacrificial board, before a real chip. Nothing in the repository burns eFuses unless you run those commands, except one case: a production device burns the counter wipe-guard marker PHC1 into BLOCK3 on first boot if that block is blank.",
    warn: "Irreversible. Do not run the burn commands against a chip you are not provisioning on purpose.",
  },
  {
    id: "p-rev",
    title: "Require revision v3.0 or later",
    body: "ESP-IDF v5.5 does not support the ECDSA peripheral on v1.x silicon, so a v1.x board cannot be a keysrc=efuse device. Build production images from the default sdkconfig.defaults, which targets v3.x.",
    command: `esptool.py --chip esp32p4 -p $PORT chip_id`,
  },
  {
    id: "p-build",
    title: "Build the release image",
    body: "The release overlay enables Secure Boot v2 (RSA-3072), flash encryption in release mode (XTS-AES-128, key generated on the chip), Secure Download Mode and NVS encryption. The build does not sign the images, so the signing key does not have to be on the build machine.",
    command: `idf.py -B build-release -D SDKCONFIG=build-release/sdkconfig \\
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.release" build`,
  },
  {
    id: "p-sb",
    title: "Create the Secure Boot v2 signing key",
    body: "Once per product. On first boot the release bootloader stores the SHA-256 digest of this public key and sets SECURE_BOOT_EN. After that, only images signed with this key boot. Losing the key means no further firmware for those devices. Keep it offline.",
    command: `tools/provision.sh keygen-secureboot
tools/provision.sh sign`,
    warn: "Keep tools/secrets/secure_boot_signing_key.pem offline, with a backup.",
  },
  {
    id: "p-key",
    title: "Burn the per-device ECDSA P-256 key",
    body: "espefuse converts the PEM private key into the little-endian layout the peripheral expects and read-protects the block. Software can never read it back; only the ECDSA peripheral can use it. Register the 65-byte public key and the device ID with the licence system, then shred the PEM. The device ID is the first 8 bytes of SHA-256 of that public key.",
    command: `tools/provision.sh keygen-device
PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT=yes \\
  tools/provision.sh burn-ecdsa tools/secrets/device_ecdsa_p256.pem BLOCK_KEY2
shred -u tools/secrets/device_ecdsa_p256.pem`,
    warn: "Once per device. Pick a block that is still free. Flash encryption and the secure-boot digest each take another block on first boot.",
  },
  {
    id: "p-lock",
    title: "Lock down JTAG and download mode",
    body: "This burns DIS_PAD_JTAG, DIS_USB_JTAG, DIS_USB_OTG_DOWNLOAD_MODE and DIS_FORCE_DOWNLOAD. It has to happen before the first secure boot. After that first boot the ROM only offers Secure Download Mode, and espefuse can no longer burn fuses.",
    command: `PH_I_UNDERSTAND_EFUSES_ARE_PERMANENT=yes tools/provision.sh lockdown`,
    warn: "Irreversible, and it must be done before flash-release's first boot.",
  },
  {
    id: "p-flash",
    title: "Flash and leave the first boot running",
    body: "Reset once and leave the board powered until the USB-Serial/JTAG log shows ready:. On that boot the bootloader burns the secure-boot digest, generates the flash-encryption key on chip, encrypts the bootloader, partition table and app, and enables Secure Download Mode. The app then creates NVS keys, the counter at 0, and the PHC1 wipe-guard marker. Plain esptool write_flash no longer produces bootable firmware afterwards.",
    command: `tools/provision.sh flash-release`,
  },
  {
    id: "p-card",
    title: "Write the system partition with an UNLOCK token",
    body: "Sectors from 0 up to sys (default 8,390,656) refuse writes until a vendor-signed UNLOCK token for the current counter is accepted. The tool finds the disk at /dev/disk/by-id/usb-PocketHn_PH_Collector_<ID>-0:0, checks vendor, model and size, and refuses if a partition is mounted. It reads the image back and compares SHA-256, then sends LOCK.",
    command: `sudo tools/write_system_image.py --prepare system.fat32 --token <128 hex>
sudo mkfs.exfat -L PH-EVIDENCE /dev/sdX2`,
    warn: "Never ship a CONFIG_PH_FACTORY_MODE=y build. Factory mode leaves the MBR and partition 1 writable without a token.",
  },
];
