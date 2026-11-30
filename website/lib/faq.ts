export type Faq = { q: string; a: string };

/** Answers are limited to statements in this repository. */
export const FAQS: Faq[] = [
  {
    q: "What is PocketHunter?",
    a: "PocketHunter is cryptocurrency forensics software for Windows, Linux and Android. It has three parts: a USB collector device, a collector program that searches and copies evidence without installing anything, and an analyzer that checks the collection and writes reports on the investigator's PC.",
  },
  {
    q: "Does the collector install anything on the suspect PC?",
    a: "No. The collector installs nothing and asks no questions. Every output file is written to the collection folder on the device or pen drive. Running any program still leaves ordinary operating-system traces, such as a Windows Prefetch entry. The project says to record the collection time in the seizure memo.",
  },
  {
    q: "What is the difference between boot mode and live mode?",
    a: "Boot mode starts the PC from the device (or a boot stick) so the PC's own Windows or Linux never runs. Disks are marked read-only in the kernel and mounted read-only, and Secure Boot stays on. Live mode runs on an already unlocked PC: double-click START-HERE.exe, or run the Linux launcher. Live mode can also see things that exist only while the PC is running, such as running programs, network connections, the clipboard and Wi-Fi passwords. Both modes can use the same device.",
  },
  {
    q: "What does the device signature prove?",
    a: "The challenge proves a registered device was attached when the collector started. The seal proves that exact collection — its manifest of SHA-256 hashes and case file — was finished while that device was attached, as collection number equal to the device counter. The analyzer checks the signature against the device public key in the vendor-signed licence. The signatures do not prove that the suspect PC itself was honest.",
  },
  {
    q: "Can the signing key be copied off the device?",
    a: "On a production ESP32-P4 the ECDSA P-256 key sits in an eFuse key block used only by the ECDSA peripheral. Software cannot read it back. Copying the device's files to another stick does not produce a usable device: the copy cannot sign. Development boards without a burned key keep a software key in NVS and report keysrc=dev. Release analyzers reject dev devices.",
  },
  {
    q: "Has the firmware been run on the board?",
    a: "The firmware README says it compiles, the host unit tests pass, and it has not been run on the hardware yet. Several bring-up details are listed there as unverified, including High-Speed USB enumeration, the SD card power switch on a real board, OLED address and orientation, and eFuse signing on real v3.x silicon. The eFuse ECDSA path needs ESP32-P4 revision v3.0 or later.",
  },
  {
    q: "Which computers can boot from the device?",
    a: "Boot mode targets amd64 PCs with UEFI. Secure Boot stays on: a Microsoft-signed shim loads Canonical-signed GRUB and a Canonical-signed kernel. Some Secured-core PCs need “Allow Microsoft 3rd-party UEFI CA” turned on. Macs cannot be booted this way. A BIOS-password-locked boot menu cannot choose the device. ARM Windows laptops are outside the image, which is amd64 only. An ordinary USB stick of 2 GB or more can also boot the system, but those collections are not device-signed.",
  },
  {
    q: "Can it read BitLocker, LUKS or FileVault disks?",
    a: "In boot mode, encrypted volumes are reported and are not readable without the key. TPM unlocking needs the PC's own operating system. In live mode they are readable if they are already unlocked. FileVault is named alongside BitLocker and LUKS as something boot mode cannot read.",
  },
  {
    q: "What about phones and Macs?",
    a: "Android collection is over USB with ADB, without root and without installing anything on the phone. App-private data inside wallet or chat apps is not collected. The Android collector is tested against a simulated phone in CI. macOS is not supported yet. Live mode on Macs is described as planned, and Apple blocks external boot by default.",
  },
  {
    q: "Does analysis send evidence to the internet?",
    a: "The address assistant works offline. Balances and transactions are not looked up. The OFAC sanctions list is a bundled offline file. If Ollama is installed on the investigator's PC, a local model writes the summary and answers free-text questions. The project says nothing is sent to the internet, and seed phrases and keys are never given to the model. Without Ollama, address reports still work.",
  },
  {
    q: "What licence does a release build check?",
    a: "Release downloads check a signed licence file, pockethunter.lic, valid for 36 months by default. A device licence lists collector public keys: the collector runs only when a listed device answers a fresh challenge, and the analyzer imports only collections that device signed. Older pen-drive licences are issued for a volume serial. The analyzer needs a valid licence to import new collections; existing collections always open. Builds from source without ENFORCE_LICENSE=1 do not check licences.",
  },
  {
    q: "Why does the device show one disk instead of two?",
    a: "The microSD card is one SCSI LUN: an MBR, a protected PH-SYSTEM partition, and a writable PH-EVIDENCE partition. The protocol doc says UEFI firmware (EDK2/OVMF) would not boot from a two-LUN USB device in testing, while the same image on a single LUN booted with Secure Boot on. Writes to the system partition are refused with SCSI DATA PROTECT unless an UNLOCK token was accepted.",
  },
  {
    q: "What USB IDs does the firmware use?",
    a: "The Kconfig default is VID 0x1209 and PID 0x0001, which the firmware describes as the pid.codes test ID. Hosts are expected to find the device by its product string, not by VID/PID. The firmware README says to get a real PID before shipping.",
  },
  {
    q: "Are encrypted wallets decrypted?",
    a: "No. Encrypted wallets, keystores and chat databases are found and copied, not decrypted. OCR of photos needs Tesseract on the investigator's PC, and handwriting is read less reliably than print. The address assistant does not look up balances.",
  },
  {
    q: "What traces does collection leave, and how do I report a vulnerability?",
    a: "The collector is not supposed to write to the suspect PC beyond ordinary OS traces. Databases are opened only from temporary copies. Report security problems privately to admin@kritarthagrawal.com with the subject “PocketHunter security”, not in a public GitHub issue. The policy asks for up to 90 days before public disclosure. Do not attach real case evidence.",
  },
];
