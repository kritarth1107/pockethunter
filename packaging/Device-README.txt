POCKETHUNTER COLLECTOR DEVICE
=============================

The device holds two drives:
  PH-SYSTEM    (read-only)  the PocketHunter boot system, START-HERE programs, licence
  PH-EVIDENCE  (writable)   collections are saved in the Cases folder

A. SUSPECT PC THAT IS SWITCHED OFF (or may be restarted)  -- boot mode
  1. Plug the device straight into a USB port of the PC (not a hub).
  2. Switch the PC on and press its boot-menu key, then choose the
     PocketHunter / USB entry:
        Dell F12 · HP F9 (or Esc, then F9) · Lenovo F12 (or Novo button)
        Acer F12 · Asus F8 or Esc · MSI F11 · Samsung F2/Esc · Toshiba F12
  3. Watch the device screen: Reading disks ... Copying NN% ... DONE.
  4. When it shows DONE, remove the device. The PC switches itself off.
  Nothing is written to the PC's disks; they are opened read-only.
  BitLocker-encrypted disks cannot be read in boot mode: use B instead
  while the PC is still running and unlocked.

B. SUSPECT PC THAT IS RUNNING (do not restart: open wallets, clipboard,
   network connections and BitLocker-unlocked disks are only readable now)
  Windows: open the PH-SYSTEM drive and double-click START-HERE.exe
           (START-HERE-32bit.exe on old 32-bit Windows). Allow the admin prompt.
  Linux:   run  sudo sh /media/<user>/PH-SYSTEM/collect-linux.sh
  Watch the device screen; remove the device when it shows DONE.

C. ANDROID PHONE: connect the phone to the officer's PC and run
   Collect-Android.cmd (Windows) or collect-android.sh (Linux).

AT THE OFFICE: plug the device into the officer's PC and open the
PocketHunter Analyzer. It imports every collection, checks the device's
signature and every file's SHA-256 hash, and makes the reports.
