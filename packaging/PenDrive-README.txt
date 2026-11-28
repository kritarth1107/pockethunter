POCKET HUNTER — PEN DRIVE (collection only) — (beta)
Windows and Ubuntu/Linux
====================================================================

Copy everything in this folder to the root of the pen drive:
  Collect.exe, Collect-32bit.exe        Windows
  collect-linux.sh, collect-linux,
  collect-linux-arm64                   Ubuntu / Linux
  Collect-Android.cmd, collect-android.sh   Android phones (needs ADB, below)
  Cases\                                collections are saved here
Format the pen drive as exFAT (works on Windows and Ubuntu, no 4 GB limit).

LICENCE
Put the licence file  pockethunter.lic  from your supplier in the root of
the pen drive, next to Collect.exe. Each licence is issued for specific pen
drives (by their volume serial) and is valid for 36 months. Without a valid
licence the collector shows "LICENCE PROBLEM" and the pen drive serial —
send that serial to your supplier. Re-formatting the drive changes its
serial, so do not re-format a licensed drive.

The pen drive only COLLECTS. It does no analysis, installs nothing and asks
no questions.

ON A WINDOWS PC
1. Double-click Collect.exe (Collect-32bit.exe on old 32-bit Windows).
2. Click "Yes" when Windows asks for administrator permission.

ON AN UBUNTU / LINUX PC
1. Open a terminal (Ctrl+Alt+T).
2. Type  sh  and a space, drag collect-linux.sh from the pen drive into the
   terminal window, press Enter. Example:
       sh /media/user/PENDRIVE/collect-linux.sh
3. Type the PC's password when sudo asks (needed to read all users and the
   system logs). Without it, collection continues with less evidence.
   If the pen drive does not allow running programs, the launcher runs the
   collector from memory — nothing is written to the PC.

ON AN ANDROID PHONE (spec: mobile phones)
1. One time: download Google's free "SDK Platform-Tools"
   (https://developer.android.com/tools/releases/platform-tools) and unzip
   it to the pen drive, so the folder  platform-tools  is next to Collect.exe.
2. On the phone: unlock it, open Settings > About phone and tap "Build
   number" 7 times, then Settings > Developer options > USB debugging ON.
3. Plug the pen drive into any Windows or Ubuntu PC and connect the phone
   to that PC with its USB cable.
4. Windows: double-click Collect-Android.cmd.
   Ubuntu:  sh /media/user/PENDRIVE/collect-android.sh
5. Tap "Allow" on the phone's "Allow USB debugging?" prompt.
Collected (no root, nothing installed on the phone): phone identity (model,
serial, Android ID, version, encryption), accounts, installed apps with
install dates, app usage times, notifications, saved Wi-Fi, logs, SMS where
Android allows it, and photos/screenshots/downloads/documents from shared
storage (each file hashed). App-private data (e.g. inside wallet apps) is
not reachable without root; note that in your memo.

ON ALL
Watch the screen:
     Step 1 of 4  Saving system details and live data
     Step 2 of 4  Finding crypto evidence      (files checked / to copy)
     Step 3 of 4  Copying to the pen drive     (progress bar, %, time left,
                                                file being copied now)
     Step 4 of 4  Sealing the collection
If some files are locked by an open browser or wallet (Windows), close that
program and press R + Enter to retry, or just Enter to skip.

Remove the pen drive ONLY when the green message appears:
     COLLECTION COMPLETE — you can now remove the pen drive
(On Ubuntu, also click the eject icon next to the pen drive.)

WHAT IS SEARCHED
  - Whole-disk search (all drives): every readable text, database and
    log file outside the operating system is checked for wallet
    addresses, private keys and seed phrases; files that contain them are
    copied. Documents and photos in data folders, wallet-named files,
    miner configs, Recycle Bin/Trash are copied. Program/installer files
    (.exe .msi .apk .deb .AppImage) are listed with the website they were
    downloaded from.
  - Wallets: desktop wallets, wallet CLIs (Solana, Sui, Aptos, NEAR,
    Lightning, Cosmos), browser wallet extensions in Chrome, Edge, Brave,
    Opera, Vivaldi, Yandex, Firefox, Tor Browser and 20+ other browsers.
  - Browser history incl. hidden traces: open tabs, site-icon cache (lasts
    after history is deleted), typed text, web notifications, crypto-site
    storage, saved logins, downloads.
  - Messaging/e-mail: Telegram, Discord, Signal, WhatsApp, Viber, Element,
    Thunderbird, Outlook files.
  - Remote access: AnyDesk, TeamViewer, RustDesk, UltraViewer, RDP, SSH,
    FileZilla, WinSCP, PuTTY. VPN/Tor configs. Saved and nearby Wi-Fi.
  - Password managers (Bitwarden, KeePass/KeePassXC, pass, GnuPG),
    VeraCrypt, cloud accounts (OneDrive, Dropbox), developer credentials.
  - Windows extras: jump lists, Start menu, scheduled tasks, Defender logs
    and exclusions, logon/RDP/PowerShell events, Explorer searches, Run
    commands, Microsoft account, full registry hives, full event logs,
    SRUM and Amcache databases (for other forensic tools).
    Use  Collect.exe -nodeep  to skip the large full copies.

WHAT IS SAVED
Each collection goes to  Cases/<COMPUTERNAME>_<SERIAL>_<date-time>/
  system.json    PC identity: computer name, maker, model, serial number,
                 graphics cards, antivirus, BitLocker/LUKS, Secure Boot, TPM,
                 system ID (Windows MachineGuid / Linux machine-id), OS and
                 version, install date, last boot, logged-on user, CPU, RAM,
                 disks, network adapters (MAC/IP), user accounts, time zone
  live/          clipboard, running programs, network connections, DNS cache,
                 installed software/packages, scheduled tasks/services,
                 event logs / system journal, USB device history
  artifacts/     copied wallet, browser and user files (original paths)
  manifest.csv   every file with its SHA-256 hash
  SEAL.sha256    seal that shows if anything changed later

A PC that cannot be unlocked: remove its disk, connect it to another PC and
run the collector on that disk:
   Windows:  Collect.exe -root E:\
   Ubuntu:   sh collect-linux.sh -root /media/user/DISK
(Live data such as running programs is then not available.)

Note: running any program leaves normal system traces (for example a
Prefetch entry on Windows). Record the collection time in your memo.
