POCKET HUNTER ANALYZER — for the officer's PC — (beta)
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

ADDRESS ASSISTANT (spec: chatbot -> address report in PDF)
  PocketHunter-Analyzer.exe -address 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
      makes a PDF for one address: coin and checksum check, OFAC sanctions
      list check (offline list bundled), every PC/phone and file where it
      was seen, secrets and addresses found next to it, and the wallets,
      crypto sites and accounts on those devices.
  PocketHunter-Analyzer.exe -chat
      interactive assistant: type an address for its report, or ask a
      question about the evidence ("which PCs have MetaMask?").
  Free-text questions and the written summary use a LOCAL AI model through
  Ollama (https://ollama.com) installed on the investigator PC — nothing is
  sent to the internet; seed phrases and keys are never given to the model.
  Without Ollama, address reports still work. Options: -ai MODEL, -noai.
  Reports are saved in Documents/PocketHunter/Cases/address-reports.
  Balances and transactions are not looked up (offline).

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
