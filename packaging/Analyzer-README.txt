POCKET HUNTER ANALYZER — for the officer's PC — version 0.5 (beta)
Windows and Ubuntu/Linux
=====================================================================

Keep the analyzer on the officer's PC (not on the pen drive). No
installation is needed.
  Windows:  PocketHunter-Analyzer.exe   (double-click)
  Ubuntu:   pockethunter-analyzer       (in a terminal: ./pockethunter-analyzer)

It reads collections from both Windows and Ubuntu PCs.

LICENCE
Put the licence file  pockethunter.lic  next to the analyzer program (or in
Documents/PocketHunter). A valid licence is needed to import new
collections; existing collections can always be opened, even after expiry.

READING TEXT IN PHOTOS (OCR) - recommended
To find seed phrases in photos, screenshots and scanned PDFs, install the
free Tesseract OCR engine once on the investigator PC:
  Windows:  install "Tesseract OCR" (UB Mannheim build), default folder
            C:\Program Files\Tesseract-OCR - the analyzer finds it there.
  Ubuntu:   sudo apt install tesseract-ocr
Or put it in an "ocr" folder next to the analyzer, or use -tesseract PATH.
Without it, the report says how many pictures were not read.

1. Plug in the Pocket Hunter pen drive.
2. Start the analyzer. It will:
   - find the pen drive and import every new collection into
       Documents/PocketHunter/Cases     (in your home folder)
     (the pen drive itself is not changed)
   - show each collection's computer: name, maker/model, serial, date
   - ask for Case / FIR number, officer and notes — all OPTIONAL,
     press Enter to skip
   - check every file's SHA-256 hash against the seal from collection
   - analyse and open the report in the browser

3. Reports
   Documents/PocketHunter/Cases/index.html  all collections, grouped by
                                            computer
   .../<collection>/analysis/report.html    results page
   .../<collection>/analysis/report.xlsx    Excel report
   .../<collection>/analysis/report.pdf     court-ready PDF: case and PC
                                            details, findings, chain of
                                            custody with hashes, custody
                                            transfer log, examiner declaration
   .../<collection>/analysis/REPORT.sha256  hashes of the report files
   Sections: Key Findings, Wallets & Extensions, Crypto Websites, Browser
   Activity, Hardware Wallets, Accounts & Apps, Remote Access/VPN/Networks,
   Email, Software & Execution, Network, Files of Interest, All Software.
   Red rows in "Key Findings" (seed phrases, private keys, encrypted
   wallet vaults) can give control of funds — act on them first.

Add or change case details later:   -edit
Import from a specific folder:      -from <folder>
Keep evidence somewhere else:       -store <folder>
Analyse everything again:           -redo
Licence file elsewhere:             -license FILE
OCR program elsewhere / off:        -tesseract PATH   /   -noocr

LIMITS OF THIS VERSION
- Encrypted wallets are found and copied, not cracked.
- Chat databases (Telegram, Signal, WhatsApp) are copied but not decrypted;
  open them with a dedicated forensic chat tool.
- Full registry hives, event logs and SRUM are copied for other forensic
  tools; this analyzer reads the key parts only.
- macOS is not supported yet.
- Prototype: tested on simulated Windows/Ubuntu disks and one real Ubuntu
  PC; not yet on a real Windows PC.
