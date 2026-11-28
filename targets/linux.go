package targets

// Linux (Ubuntu and similar) evidence locations. Paths use "/" and are
// relative to a user's home folder unless they start with "/".

// LinuxWallets: Base is always "Home" here.
var LinuxWallets = []Wallet{
	{"Bitcoin Core", "Home", ".bitcoin"},
	{"Litecoin Core", "Home", ".litecoin"},
	{"Dogecoin Core", "Home", ".dogecoin"},
	{"Dash Core", "Home", ".dashcore"},
	{"Zcash", "Home", ".zcash"},
	{"Electrum", "Home", ".electrum"},
	{"Electrum-LTC", "Home", ".electrum-ltc"},
	{"Electron Cash (BCH)", "Home", ".electron-cash"},
	{"Exodus", "Home", ".config/Exodus"},
	{"Atomic Wallet", "Home", ".config/atomic"},
	{"Ledger Live", "Home", ".config/Ledger Live"},
	{"Trezor Suite", "Home", ".config/@trezor"},
	{"Guarda", "Home", ".config/Guarda"},
	{"Jaxx Liberty", "Home", ".config/com.liberty.jaxx"},
	{"Binance desktop", "Home", ".config/Binance"},
	{"Ethereum keystore (Geth)", "Home", ".ethereum"},
	{"Wasabi Wallet", "Home", ".walletwasabi"},
	{"Sparrow Wallet", "Home", ".sparrow"},
	{"Armory", "Home", ".armory"},
	{"Bisq", "Home", ".local/share/Bisq"},
	{"Monero GUI wallets", "Home", "Monero"},
	{"Monero CLI", "Home", ".bitmonero"},
	{"Feather (Monero)", "Home", ".config/feather"},
	{"Solana CLI keypair", "Home", ".config/solana"},
	{"Foundry keystores", "Home", ".foundry/keystores"},
	{"Brownie accounts", "Home", ".brownie/accounts"},
	{"Exodus (Flatpak)", "Home", ".var/app/io.exodus.Exodus/config/Exodus"},
	{"Electrum (Snap)", "Home", "snap/electrum/current/.electrum"},
}

// LinuxChromium: profile folders contain "Preferences". Single=true means
// the folder itself is the profile (Opera).
var LinuxChromium = []Browser{
	{"Chrome", "Home", ".config/google-chrome", false},
	{"Chrome Beta", "Home", ".config/google-chrome-beta", false},
	{"Chromium", "Home", ".config/chromium", false},
	{"Chromium (Snap)", "Home", "snap/chromium/common/chromium", false},
	{"Edge", "Home", ".config/microsoft-edge", false},
	{"Brave", "Home", ".config/BraveSoftware/Brave-Browser", false},
	{"Brave (Snap)", "Home", "snap/brave/current/.config/BraveSoftware/Brave-Browser", false},
	{"Vivaldi", "Home", ".config/vivaldi", false},
	{"Yandex", "Home", ".config/yandex-browser", false},
	{"Opera", "Home", ".config/opera", true},
	{"Chrome (Flatpak)", "Home", ".var/app/com.google.Chrome/config/google-chrome", false},
	{"Brave (Flatpak)", "Home", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser", false},
	{"Chromium (Flatpak)", "Home", ".var/app/org.chromium.Chromium/config/chromium", false},
}

// LinuxFirefoxRoots hold Firefox profile folders (Ubuntu ships Firefox as a Snap).
var LinuxFirefoxRoots = []string{
	".mozilla/firefox",
	"snap/firefox/common/.mozilla/firefox",
	".var/app/org.mozilla.firefox/.mozilla/firefox",
	".librewolf",
	".waterfox",
}

// LinuxUserFiles: single files in the home folder, by category.
var LinuxUserFiles = map[string][]string{
	"shell-history": {".bash_history", ".zsh_history", ".local/share/fish/fish_history", ".python_history",
		".node_repl_history", ".mysql_history", ".psql_history", ".lesshst", ".viminfo"},
	"recent-files": {".local/share/recently-used.xbel"},
}

// LinuxUserDirs: whole folders in the home folder, by category.
var LinuxUserDirs = map[string][]string{
	"notes":     {".local/share/gnote", ".local/share/tomboy", ".config/xpad", ".local/share/notes"},
	"autostart": {".config/autostart", ".config/systemd/user"},
	"keyring":   {".local/share/keyrings"},
}

// LinuxSystemFiles: absolute paths (globs allowed), by category.
var LinuxSystemFiles = map[string][]string{
	"system-config": {"/etc/hostname", "/etc/os-release", "/etc/machine-id", "/etc/timezone", "/etc/passwd",
		"/etc/group", "/etc/fstab", "/etc/resolv.conf"},
	"hosts":     {"/etc/hosts"},
	"cron":      {"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/etc/cron.daily/*", "/etc/cron.hourly/*"},
	"autostart": {"/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/xdg/autostart/*.desktop", "/etc/rc.local"},
	"linux-log": {"/var/log/auth.log*", "/var/log/syslog*", "/var/log/kern.log*", "/var/log/dpkg.log*",
		"/var/log/apt/history.log*", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/installer/syslog"},
}

// LinuxWalkSkipTop: absolute folders never searched (system code, virtual
// file systems, container/snap images).
var LinuxWalkSkipTop = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true, "/snap": true, "/usr": true, "/lib": true,
	"/lib32": true, "/lib64": true, "/libx32": true, "/bin": true, "/sbin": true, "/boot": true,
	"/var/lib/docker": true, "/var/lib/snapd": true, "/var/lib/flatpak": true, "/var/cache": true,
	"/var/lib/containerd": true, "/var/lib/apt": true, "/var/lib/dpkg": true, "/lost+found": true,
}

// LinuxWalkSkipNames: folder names skipped at any depth (caches, toolchains).
var LinuxWalkSkipNames = map[string]bool{
	".cache": true, ".npm": true, ".cargo": true, ".rustup": true, ".gradle": true, ".m2": true,
	"site-packages": true, "dist-packages": true, ".vscode-server": true, ".nvm": true, ".steam": true,
	".pyenv": true, ".conda": true, "anaconda3": true, "miniconda3": true, ".android": true, "Android": true,
}
