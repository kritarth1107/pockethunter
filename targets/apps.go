package targets

import "strings"

// App is a non-browser program whose data is evidence (messaging, mail,
// remote access, VPN, password managers, mining, cloud, developer
// credentials, extra wallets). Paths may contain * globs.
//
// Windows path prefixes: %ROAMING% %LOCAL% %HOME% (per user) and
// %PROGRAMDATA% %PF% %PF86% %ROOT% (once per PC).
// Linux paths: ~/… (per user) or /… (once per PC).
type App struct {
	Name     string
	Category string // see Category* below
	Win      []string
	Lin      []string
	Skip     []string // folder names not copied (media caches)
	MaxBytes int64    // copy budget for this app per user (0 = default 300 MB)
}

const (
	CatMessaging  = "messaging"
	CatMail       = "mail"
	CatRemote     = "remote"
	CatVPN        = "vpn"
	CatSSH        = "ssh"
	CatPassword   = "password"
	CatEncryption = "encryption"
	CatCloud      = "cloud"
	CatDev        = "dev"
	CatMining     = "mining"
	CatWallet     = "wallet-cli"
	CatNetwork    = "network-profiles"
)

var Apps = []App{
	// ---------------- messaging
	{Name: "Telegram Desktop", Category: CatMessaging,
		Win: []string{`%ROAMING%\Telegram Desktop\tdata`},
		Lin: []string{"~/.local/share/TelegramDesktop/tdata", "~/snap/telegram-desktop/current/.local/share/TelegramDesktop/tdata",
			"~/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata"},
		Skip: []string{"user_data", "emoji", "dumps", "temp", "tdummy", "webview"}},
	{Name: "Discord", Category: CatMessaging,
		Win: []string{`%ROAMING%\discord\Local Storage`, `%ROAMING%\discord\Session Storage`, `%ROAMING%\discordptb\Local Storage`, `%ROAMING%\discordcanary\Local Storage`},
		Lin: []string{"~/.config/discord/Local Storage", "~/.config/discord/Session Storage",
			"~/.var/app/com.discordapp.Discord/config/discord/Local Storage", "~/snap/discord/current/.config/discord/Local Storage"}},
	{Name: "Signal", Category: CatMessaging,
		Win: []string{`%ROAMING%\Signal\sql`, `%ROAMING%\Signal\config.json`, `%ROAMING%\Signal\Local State`},
		Lin: []string{"~/.config/Signal/sql", "~/.config/Signal/config.json", "~/.config/Signal/Local State",
			"~/.var/app/org.signal.Signal/config/Signal/sql", "~/.var/app/org.signal.Signal/config/Signal/config.json"}},
	{Name: "WhatsApp Desktop", Category: CatMessaging,
		Win:  []string{`%LOCAL%\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState`, `%ROAMING%\WhatsApp\Local Storage`},
		Skip: []string{"transfers", "cache", "media", "thumbnails", "profilepictures", "stickers"}},
	{Name: "Viber", Category: CatMessaging,
		Win: []string{`%ROAMING%\ViberPC\*\viber.db`, `%ROAMING%\ViberPC\*\config.db`},
		Lin: []string{"~/.ViberPC/*/viber.db", "~/.ViberPC/*/config.db"}},
	{Name: "Element (Matrix)", Category: CatMessaging,
		Win: []string{`%ROAMING%\Element\Local Storage`}, Lin: []string{"~/.config/Element/Local Storage"}},

	// ---------------- mail
	{Name: "Thunderbird", Category: CatMail, MaxBytes: 2 << 30,
		Win:  []string{`%ROAMING%\Thunderbird\Profiles\*`},
		Lin:  []string{"~/.thunderbird/*", "~/snap/thunderbird/common/.thunderbird/*"},
		Skip: []string{"cache2", "startupcache", "crashes", "minidumps", "datareporting", "extensions", "storage", "saved-telemetry-pings", "safebrowsing"}},
	{Name: "Outlook data files", Category: CatMail, MaxBytes: 2 << 30,
		Win: []string{`%LOCAL%\Microsoft\Outlook\*.ost`, `%LOCAL%\Microsoft\Outlook\*.pst`, `%HOME%\Documents\Outlook Files\*.pst`}},

	// ---------------- remote access (common in fraud cases)
	{Name: "AnyDesk", Category: CatRemote,
		Win:  []string{`%ROAMING%\AnyDesk`, `%PROGRAMDATA%\AnyDesk`},
		Lin:  []string{"~/.anydesk", "/etc/anydesk", "/var/log/anydesk.trace"},
		Skip: []string{"thumbnails"}},
	{Name: "TeamViewer", Category: CatRemote,
		Win: []string{`%ROAMING%\TeamViewer`, `%PF%\TeamViewer\*.txt`, `%PF%\TeamViewer\*.log`, `%PF86%\TeamViewer\*.txt`, `%PF86%\TeamViewer\*.log`},
		Lin: []string{"~/.local/share/teamviewer*", "/var/log/teamviewer*", "/opt/teamviewer/logfiles"}},
	{Name: "RustDesk", Category: CatRemote,
		Win: []string{`%ROAMING%\RustDesk`}, Lin: []string{"~/.config/rustdesk", "~/.local/share/logs/RustDesk"}},
	{Name: "UltraViewer", Category: CatRemote,
		Win: []string{`%PF86%\UltraViewer\*.log`, `%PF86%\UltraViewer\*.Log`, `%PF%\UltraViewer\*.log`, `%ROAMING%\UltraViewer`}},
	{Name: "Remote Desktop files", Category: CatRemote,
		Win: []string{`%HOME%\Documents\*.rdp`, `%HOME%\Desktop\*.rdp`}},

	// ---------------- SSH / FTP
	{Name: "SSH", Category: CatSSH,
		Win: []string{`%HOME%\.ssh\known_hosts`, `%HOME%\.ssh\config`},
		Lin: []string{"~/.ssh/known_hosts", "~/.ssh/config", "~/.ssh/authorized_keys"}},
	{Name: "FileZilla", Category: CatSSH,
		Win: []string{`%ROAMING%\FileZilla\recentservers.xml`, `%ROAMING%\FileZilla\sitemanager.xml`},
		Lin: []string{"~/.config/filezilla/recentservers.xml", "~/.config/filezilla/sitemanager.xml"}},
	{Name: "WinSCP", Category: CatSSH, Win: []string{`%ROAMING%\WinSCP.ini`}},

	// ---------------- VPN / Tor / networks
	{Name: "OpenVPN", Category: CatVPN,
		Win: []string{`%HOME%\OpenVPN\config`, `%PF%\OpenVPN\config`, `%ROAMING%\OpenVPN Connect\profiles`},
		Lin: []string{"/etc/openvpn", "~/.config/openvpn"}},
	{Name: "WireGuard", Category: CatVPN,
		Win: []string{`%PF%\WireGuard\Data\Configurations`}, Lin: []string{"/etc/wireguard"}},
	{Name: "Tor", Category: CatVPN, Lin: []string{"/etc/tor/torrc"}},
	{Name: "NetworkManager (Wi-Fi/VPN)", Category: CatNetwork, Lin: []string{"/etc/NetworkManager/system-connections"}},

	// ---------------- password managers / encryption
	{Name: "Bitwarden", Category: CatPassword,
		Win: []string{`%ROAMING%\Bitwarden\data.json`},
		Lin: []string{"~/.config/Bitwarden/data.json", "~/snap/bitwarden/current/.config/Bitwarden/data.json"}},
	{Name: "KeePass", Category: CatPassword, Win: []string{`%ROAMING%\KeePass\KeePass.config.xml`}},
	{Name: "KeePassXC", Category: CatPassword,
		Win: []string{`%ROAMING%\KeePassXC\keepassxc.ini`, `%LOCAL%\KeePassXC\keepassxc.ini`},
		Lin: []string{"~/.config/keepassxc/keepassxc.ini", "~/.cache/keepassxc/keepassxc.ini"}},
	{Name: "pass (password store)", Category: CatPassword, Lin: []string{"~/.password-store"}},
	{Name: "GnuPG", Category: CatPassword, Win: []string{`%ROAMING%\gnupg`}, Lin: []string{"~/.gnupg"}},
	{Name: "VeraCrypt", Category: CatEncryption,
		Win: []string{`%ROAMING%\VeraCrypt\Configuration.xml`, `%ROAMING%\VeraCrypt\History.xml`, `%ROAMING%\VeraCrypt\Favorite Volumes.xml`},
		Lin: []string{"~/.config/VeraCrypt/Configuration.xml", "~/.config/VeraCrypt/History.xml", "~/.config/VeraCrypt/Favorite Volumes.xml"}},

	// ---------------- cloud accounts
	{Name: "OneDrive", Category: CatCloud, Win: []string{`%LOCAL%\Microsoft\OneDrive\settings\*\*.ini`}},
	{Name: "Dropbox", Category: CatCloud, Win: []string{`%LOCAL%\Dropbox\info.json`, `%ROAMING%\Dropbox\info.json`}, Lin: []string{"~/.dropbox/info.json"}},

	// ---------------- developer credentials (servers, tokens)
	{Name: "Git", Category: CatDev,
		Win: []string{`%HOME%\.gitconfig`, `%HOME%\.git-credentials`}, Lin: []string{"~/.gitconfig", "~/.git-credentials"}},
	{Name: "Cloud/dev credentials", Category: CatDev,
		Win: []string{`%HOME%\.aws\credentials`, `%HOME%\.aws\config`, `%HOME%\.docker\config.json`, `%HOME%\.npmrc`},
		Lin: []string{"~/.aws/credentials", "~/.aws/config", "~/.docker/config.json", "~/.npmrc", "~/.config/gcloud/configurations"}},

	// ---------------- mining software
	{Name: "NiceHash", Category: CatMining,
		Win: []string{`%LOCAL%\Programs\NiceHash Miner\configs`, `%LOCAL%\Programs\NiceHash Miner\logs`, `%PROGRAMDATA%\NiceHash Miner`}},

	// ---------------- more wallets / crypto command-line tools
	{Name: "Sui keystore", Category: CatWallet, Win: []string{`%HOME%\.sui\sui_config`}, Lin: []string{"~/.sui/sui_config"}},
	{Name: "Aptos config", Category: CatWallet, Win: []string{`%HOME%\.aptos`}, Lin: []string{"~/.aptos"}},
	{Name: "NEAR credentials", Category: CatWallet, Win: []string{`%HOME%\.near-credentials`}, Lin: []string{"~/.near-credentials"}},
	{Name: "Ape accounts", Category: CatWallet, Lin: []string{"~/.ape/accounts"}},
	{Name: "Cosmos keyrings", Category: CatWallet, Lin: []string{"~/.gaia/keyring-*", "~/.osmosisd/keyring-*", "~/.junod/keyring-*", "~/.injectived/keyring-*"}},
	{Name: "Lightning (LND)", Category: CatWallet, Win: []string{`%LOCAL%\Lnd\data\chain`}, Lin: []string{"~/.lnd/data/chain", "~/.lnd/lnd.conf"}, Skip: []string{"graph"}},
	{Name: "Core Lightning", Category: CatWallet, Lin: []string{"~/.lightning/bitcoin/hsm_secret", "~/.lightning/config"}},
	{Name: "Blockstream Green", Category: CatWallet, Win: []string{`%ROAMING%\Blockstream\Green`}, Lin: []string{"~/.blockstream/green"}},
	{Name: "BitBox App", Category: CatWallet, Win: []string{`%ROAMING%\bitbox`}, Lin: []string{"~/.config/bitbox"}},
	{Name: "Specter", Category: CatWallet, Win: []string{`%HOME%\.specter`}, Lin: []string{"~/.specter"}},
	{Name: "MyCrypto", Category: CatWallet, Win: []string{`%ROAMING%\MyCrypto`}, Lin: []string{"~/.config/MyCrypto"}},
	{Name: "Frame", Category: CatWallet, Win: []string{`%ROAMING%\frame`}, Lin: []string{"~/.config/frame"}},
	{Name: "Mist / Parity keys", Category: CatWallet, Win: []string{`%ROAMING%\Mist`, `%ROAMING%\Parity\Ethereum\keys`}, Lin: []string{"~/.local/share/io.parity.ethereum/keys"}},
	{Name: "Altcoin Core wallets", Category: CatWallet,
		Win: []string{`%ROAMING%\Qtum`, `%ROAMING%\Raven`, `%ROAMING%\DigiByte`, `%ROAMING%\Vertcoin`, `%ROAMING%\Komodo`, `%ROAMING%\PIVX`, `%ROAMING%\Namecoin`},
		Lin: []string{"~/.qtum", "~/.raven", "~/.digibyte", "~/.vertcoin", "~/.komodo", "~/.pivx", "~/.namecoin"}},
	{Name: "Trading bots", Category: CatWallet, Lin: []string{"~/hummingbot_files/conf", "~/freqtrade/user_data/config*.json"}},
}

// MinerNames: a folder with one of these names holds mining software; its
// small configuration and log files are copied (they contain the payout
// wallet address and pool).
var MinerNames = []string{"xmrig", "nicehash", "phoenixminer", "lolminer", "t-rex", "gminer", "nbminer", "teamredminer",
	"srbminer", "cgminer", "bfgminer", "ethminer", "cpuminer", "minerd", "nanominer", "bzminer", "xmr-stak", "claymore"}

// ProgramExts: executable/installer files listed (not copied) wherever found.
var ProgramExts = set("exe msi appimage deb rpm apk jar bat cmd ps1 vbs scr")

// More Chromium browsers (Windows, AppData\Local unless Base says Roaming).
var ChromiumMore = []Browser{
	{"Edge Beta", "Local", `Microsoft\Edge Beta\User Data`, false},
	{"Edge Dev", "Local", `Microsoft\Edge Dev\User Data`, false},
	{"Chrome SxS (Canary)", "Local", `Google\Chrome SxS\User Data`, false},
	{"Epic Privacy Browser", "Local", `Epic Privacy Browser\User Data`, false},
	{"Comodo Dragon", "Local", `Comodo\Dragon\User Data`, false},
	{"Coc Coc", "Local", `CocCoc\Browser\User Data`, false},
	{"360 Browser", "Local", `360Chrome\Chrome\User Data`, false},
	{"UC Browser", "Local", `UCBrowser\User Data_i18n`, false},
	{"Slimjet", "Local", `Slimjet\User Data`, false},
	{"Iridium", "Local", `Iridium\User Data`, false},
	{"Thorium", "Local", `Thorium\User Data`, false},
	{"Torch", "Local", `Torch\User Data`, false},
	{"Maxthon", "Local", `Maxthon\Application\User Data`, false},
	{"Arc", "Local", `Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data`, false},
}

var LinuxChromiumMore = []Browser{
	{"Edge Beta", "Home", ".config/microsoft-edge-beta", false},
	{"Edge Dev", "Home", ".config/microsoft-edge-dev", false},
	{"Opera Beta", "Home", ".config/opera-beta", true},
	{"Vivaldi Snapshot", "Home", ".config/vivaldi-snapshot", false},
	{"Thorium", "Home", ".config/thorium", false},
	{"Ungoogled Chromium (Flatpak)", "Home", ".var/app/io.github.ungoogled_software.ungoogled_chromium/config/chromium", false},
	{"Edge (Flatpak)", "Home", ".var/app/com.microsoft.Edge/config/microsoft-edge", false},
}

// Firefox-family profile roots on Windows (relative to the user profile).
var WinFirefoxRoots = []string{
	`AppData\Roaming\Mozilla\Firefox\Profiles`,
	`AppData\Roaming\Waterfox\Profiles`,
	`AppData\Roaming\librewolf\Profiles`,
	`AppData\Roaming\Moonchild Productions\Pale Moon\Profiles`,
	`AppData\Roaming\Mozilla\SeaMonkey\Profiles`,
	`AppData\Roaming\Floorp\Profiles`,
	`Desktop\Tor Browser\Browser\TorBrowser\Data\Browser`,
	`Downloads\Tor Browser\Browser\TorBrowser\Data\Browser`,
	`Documents\Tor Browser\Browser\TorBrowser\Data\Browser`,
}

var LinuxFirefoxMore = []string{
	".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Data/Browser",
	".local/share/torbrowser/tbb/x86_64/tor-browser_en-US/Browser/TorBrowser/Data/Browser",
	"tor-browser/Browser/TorBrowser/Data/Browser",
	"Desktop/tor-browser/Browser/TorBrowser/Data/Browser",
	"Downloads/tor-browser/Browser/TorBrowser/Data/Browser",
	".floorp",
	".var/app/io.gitlab.librewolf-community/.librewolf",
}

// Extra Chromium profile files and folders (hidden history).
var ChromiumFilesMore = []string{"Favicons", "Favicons-journal", "Network Action Predictor", "Visited Links",
	"Current Session", "Last Session", "Current Tabs", "Last Tabs", "Extension Cookies", "Web Data-journal"}
var ChromiumDirsMore = []string{"Sessions", "Platform Notifications", "Session Storage", "Sync Data\\LevelDB"}

// Extra Firefox profile files (open tabs, site icons, permissions).
var FirefoxFilesMore = []string{"favicons.sqlite", "favicons.sqlite-wal", "sessionstore.jsonlz4", "permissions.sqlite",
	"containers.json", "addons.json", "places.sqlite-shm"}
var FirefoxDirsMore = []string{"sessionstore-backups"}

// ScanExts are text-like files whose content is searched anywhere on the
// disk (size-limited) for addresses, keys and seed phrases.
var ScanExts = set("txt md rtf csv tsv log json yaml yml toml xml ini env cfg conf properties py js ts jsx tsx mjs cjs " +
	"go java kt c cpp h cs php rb rs swift dart sol vy sh bash zsh bat cmd ps1 html htm css sql tex eml srt pem asc key " +
	"keystore wallet bak old backup tmp db sqlite sqlite3 ldb dat note notes")

// BinaryScanExts are searched with a larger size limit (databases keep text
// uncompressed).
var BinaryScanExts = set("db sqlite sqlite3 ldb dat")

// PersonalDocExts are document types people write themselves; outside the
// user folders only these (plus photos and small archives) are copied.
var PersonalDocExts = set("doc docx xls xlsx xlsm ppt pptx pdf odt ods odp rtf txt csv md kdbx wallet key pem asc eml msg")

// ArchiveExts are copied outside user folders only when small.
var ArchiveExts = set("zip rar 7z")

// NameHit decides whether a file name alone justifies copying it.
// personal=false inside application/code folders: only strong names count.
func NameHit(name string, size int64, personal bool) bool {
	l := strings.ToLower(name)
	if l == ".env" || strings.HasPrefix(l, ".env.") {
		for _, x := range []string{"example", "sample", "template", "dist", "defaults"} {
			if strings.Contains(l, x) {
				return false
			}
		}
		return true
	}
	if StrongName(name) {
		return true
	}
	if !personal || InterestingName(name) == "" {
		return false
	}
	ext := extOf(l)
	return PersonalDocExts[ext] || ImageExts[ext] && size >= 30<<10
}
