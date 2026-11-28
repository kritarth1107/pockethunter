// Package targets lists where crypto evidence lives on Windows. It is shared
// by the collector (what to copy) and the analyzer (how to label it).
package targets

import "strings"

// Wallet is a desktop wallet data location relative to a user profile.
// Base: "Roaming" (AppData\Roaming), "Local" (AppData\Local), "Home" (profile root).
type Wallet struct {
	Name, Base, Path string
}

var Wallets = []Wallet{
	{"Bitcoin Core", "Roaming", "Bitcoin"},
	{"Litecoin Core", "Roaming", "Litecoin"},
	{"Dogecoin Core", "Roaming", "Dogecoin"},
	{"Dash Core", "Roaming", "DashCore"},
	{"Zcash", "Roaming", "Zcash"},
	{"Electrum", "Roaming", "Electrum"},
	{"Electrum-LTC", "Roaming", "Electrum-LTC"},
	{"Electron Cash (BCH)", "Roaming", "ElectronCash"},
	{"Exodus", "Roaming", "Exodus"},
	{"Atomic Wallet", "Roaming", "atomic"},
	{"Ledger Live", "Roaming", "Ledger Live"},
	{"Trezor Suite", "Roaming", "@trezor"},
	{"Guarda", "Roaming", "Guarda"},
	{"Jaxx Liberty", "Roaming", "com.liberty.jaxx"},
	{"Ethereum keystore (Geth/Mist)", "Roaming", "Ethereum"},
	{"Wasabi Wallet", "Roaming", "WalletWasabi"},
	{"Sparrow Wallet", "Roaming", "Sparrow"},
	{"Armory", "Roaming", "Armory"},
	{"MultiBit HD", "Roaming", "MultiBitHD"},
	{"Bisq", "Roaming", "Bisq"},
	{"Daedalus (Cardano)", "Roaming", "Daedalus Mainnet"},
	{"Binance desktop", "Roaming", "Binance"},
	{"Coinomi", "Local", "Coinomi"},
	{"Monero GUI wallets", "Home", `Documents\Monero`},
	{"Solana CLI keypair", "Home", `.config\solana`},
	{"Bitcoin/other CLI (home)", "Home", ".bitcoin"},
	{"Ethereum (home)", "Home", ".ethereum"},
	{"Foundry keystores", "Home", `.foundry\keystores`},
}

// SkipDirs are large blockchain/cache folders never worth copying.
var SkipDirs = map[string]bool{
	"blocks": true, "chainstate": true, "indexes": true, "lmdb": true, "chain": true,
	"cache": true, "code cache": true, "gpucache": true, "service worker": true,
	"crashpad": true, "node_modules": true, ".git": true, "dawncache": true,
	"grshadercache": true, "shadercache": true, "blob_storage": true,
	"extensions": true, "vendor": true, ".dart_tool": true, ".pub-cache": true, "bower_components": true, ".next": true,
	".nuxt": true, "__pycache__": true, ".venv": true, "venv": true, ".tox": true, ".mypy_cache": true, ".nuget": true,
}

// Chromium browsers: path relative to AppData\Local ("Local") or Roaming.
// Single=true means the folder itself is the profile (Opera).
type Browser struct {
	Name, Base, Path string
	Single           bool
}

var Chromium = []Browser{
	{"Chrome", "Local", `Google\Chrome\User Data`, false},
	{"Chrome Beta", "Local", `Google\Chrome Beta\User Data`, false},
	{"Edge", "Local", `Microsoft\Edge\User Data`, false},
	{"Brave", "Local", `BraveSoftware\Brave-Browser\User Data`, false},
	{"Vivaldi", "Local", `Vivaldi\User Data`, false},
	{"Yandex", "Local", `Yandex\YandexBrowser\User Data`, false},
	{"Chromium", "Local", `Chromium\User Data`, false},
	{"CentBrowser", "Local", `CentBrowser\User Data`, false},
	{"Opera", "Roaming", `Opera Software\Opera Stable`, true},
	{"Opera GX", "Roaming", `Opera Software\Opera GX Stable`, true},
	{"Opera Crypto", "Roaming", `Opera Software\Opera Crypto Stable`, true},
}

// ChromiumFiles are copied from every profile.
var ChromiumFiles = []string{
	"History", "History-journal", "Bookmarks", "Login Data", "Login Data-journal",
	"Login Data For Account", "Web Data", "Web Data-journal", "Cookies", "Cookies-journal",
	`Network\Cookies`, `Network\Cookies-journal`, "Preferences", "Secure Preferences",
	"Shortcuts", "Top Sites",
}

// ChromiumDirs are copied whole from every profile.
var ChromiumDirs = []string{"Local Extension Settings", "Sync Extension Settings", `Local Storage\leveldb`}

var FirefoxFiles = []string{
	"places.sqlite", "places.sqlite-wal", "cookies.sqlite", "cookies.sqlite-wal",
	"formhistory.sqlite", "formhistory.sqlite-wal", "extensions.json", "prefs.js",
	"logins.json", "key4.db", "webappsstore.sqlite",
}

// WalletExtensions maps Chrome Web Store IDs to wallet names. Extensions are
// also recognised by name (see detect.MatchKeyword), so this list does not
// need to be complete.
var WalletExtensions = map[string]string{
	"nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask",
	"bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom",
	"hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase Wallet",
	"egjidjbpglichdcondbcbdnbeeppgdph": "Trust Wallet",
	"fhbohimaelbohpjbbldcngcnapndodjp": "Binance Wallet",
	"ibnejdfjmmkpcnlpebklmnkoeoihofec": "TronLink",
	"mcohilncbfahbmgdjkbpemcciiolgcge": "OKX Wallet",
	"dmkamcknogkgcdfhhbddcghachkejeap": "Keplr",
	"acmacodkjbdgmoleebolmdjonilkdbch": "Rabby",
	"fnjhmkhhmkbjkkabndcnnogagogbneec": "Ronin",
}

// FirefoxWalletExtensions maps Firefox add-on IDs to wallet names.
var FirefoxWalletExtensions = map[string]string{
	"webextension@metamask.io": "MetaMask",
}

// HardwareWalletUSB maps USB vendor/product IDs (as in Windows device paths).
var HardwareWalletUSB = map[string]string{
	"VID_2C97":          "Ledger",
	"VID_534C":          "Trezor One",
	"VID_1209&PID_53C1": "Trezor Model T / Safe",
	"VID_1209&PID_53C0": "Trezor (bootloader)",
	"VID_2B24":          "KeepKey",
}

// DocExts are user-file types copied for content analysis (Annexure-I + extras).
var DocExts = set("txt md rtf py js ts html htm css c cpp h java sh bat ps1 php json yaml yml toml xml ini env cfg conf " +
	"csv tsv log rep tex svg xmp cache eml msg db sqlite sqlite3 parquet feather xls xlsx xlsm doc docx ppt pptx pdf " +
	"odt ods odp zip rar 7z tar gz tgz bin dmp pem asc kdbx wallet dat key lnk")

// ImageExts are copied (subject to an image budget) for OCR/metadata later.
var ImageExts = set("png jpg jpeg gif bmp webp heic tif tiff")

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, e := range strings.Fields(s) {
		m["."+e] = true
	}
	return m
}

// StrongName reports whether a file name alone is strong evidence (wallet
// files, keystores, password databases, explicit seed/key names).
func StrongName(name string) bool {
	r := InterestingName(name)
	return r != "" && !strings.HasPrefix(r, "environment file") && !weakReason[r]
}

var weakReason = map[string]bool{}

func init() {
	for _, k := range []string{"seed", "recovery", "wallet", "bitcoin", "ethereum", "crypto", "binance", "coinbase", "wazirx",
		"coindcx", "phrase", "ledger", "usdt", "tether", "phantom"} {
		weakReason["name contains '"+k+"'"] = true
	}
}

// InterestingName reports whether a file name alone suggests crypto evidence.
func InterestingName(name string) string {
	l := strings.ToLower(name)
	switch {
	case l == "wallet.dat", l == "default_wallet", l == "seed.seco", l == "passphrase.json":
		return "wallet file"
	case researchKeyFile(l):
		return "wallet/key file name"
	case strings.HasPrefix(l, "utc--"):
		return "Ethereum keystore file"
	case strings.HasSuffix(l, ".wallet"), strings.HasSuffix(l, ".seco"):
		return "wallet file"
	case strings.HasSuffix(l, ".kdbx"):
		return "KeePass password database"
	case l == ".env" || strings.HasPrefix(l, ".env."):
		return "environment file (may hold private keys/API keys)"
	}
	for _, k := range []string{"mnemonic", "private_key", "privatekey", "private key", "privkey", "keystore",
		"metamask", "trustwallet", "trezor", "exodus", "seedphrase", "seed phrase", "seed_phrase", "recovery phrase", "recovery_phrase"} {
		if strings.Contains(l, k) {
			return "name contains '" + k + "'"
		}
	}
	// Ordinary words count only outside program source code, where they
	// are common (seed.ts database seeders, crypto libraries, ledger code).
	if codeExts[extOf(l)] {
		return ""
	}
	for _, k := range []string{"seed", "recovery", "wallet", "bitcoin", "ethereum", "crypto", "binance", "coinbase", "wazirx",
		"coindcx", "phrase", "ledger", "usdt", "tether", "phantom"} {
		if strings.Contains(l, k) {
			return "name contains '" + k + "'"
		}
	}
	return ""
}

var codeExts = set("js mjs cjs jsx ts tsx map py pyc go java class c cc cpp h hpp rs php rb cs kt swift dart vue svelte " +
	"scss less so o a dll lib d snap lock sum mod jar whl pyi proto")

func extOf(l string) string {
	if i := strings.LastIndexByte(l, '.'); i >= 0 {
		return l[i:]
	}
	return ""
}
