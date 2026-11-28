// mkfixture builds a fake Windows drive with planted crypto evidence, for
// end-to-end testing on a non-Windows machine. Usage: mkfixture <dir>
package main

import (
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"

	"archive/zip"
	"bytes"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/go-pdf/fpdf"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/kritarth1107/pockethunter/hive"
	"github.com/syndtr/goleveldb/leveldb"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

var root string

func p(parts ...string) string {
	x := filepath.Join(append([]string{root}, parts...)...)
	os.MkdirAll(filepath.Dir(x), 0o755)
	return x
}

func write(data string, parts ...string) { must(os.WriteFile(p(parts...), []byte(data), 0o644)) }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func sqliteDB(path string, stmts ...string) {
	os.Remove(path)
	db, err := sql.Open("sqlite", path)
	must(err)
	defer db.Close()
	for _, s := range stmts {
		_, err := db.Exec(s)
		if err != nil {
			panic(fmt.Sprintf("%s: %v", s, err))
		}
	}
}

func ldb(dir string, kv map[string]string) {
	os.MkdirAll(dir, 0o755)
	db, err := leveldb.OpenFile(dir, nil)
	must(err)
	for k, v := range kv {
		must(db.Put([]byte(k), []byte(v), nil))
	}
	db.Close()
}

const seed12 = "legal winner thank year wave sausage worth useful legal winner thank yellow"
const ethAddr = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"

// Chrome time: microseconds since 1601.
const chrome2024 = (1704067200 + 11644473600) * 1000000

func main() {
	root = os.Args[1]
	os.RemoveAll(root)
	C := filepath.Join(root, "C")
	root = C
	u := []string{"Users", "alice"}
	local := append(u, "AppData", "Local")
	roam := append(u, "AppData", "Roaming")
	j := func(base []string, rest ...string) []string { return append(append([]string{}, base...), rest...) }

	write("", j(u, "NTUSER.DAT")...)
	// ---------------- Chrome
	prof := j(local, "Google", "Chrome", "User Data", "Default")
	write("{}", j(prof, "Preferences")...)
	sqliteDB(p(j(prof, "History")...),
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`,
		fmt.Sprintf(`INSERT INTO urls(url,title,visit_count,last_visit_time) VALUES
		 ('https://www.binance.com/en/my/wallet','Binance Wallet',57,%d),
		 ('https://etherscan.io/address/%s','Address | Etherscan',4,%d),
		 ('https://www.google.com/search?q=weather','weather',3,%d),
		 ('https://wazirx.com/exchange/USDT-INR','WazirX USDT/INR',12,%d)`, chrome2024, ethAddr, chrome2024, chrome2024, chrome2024),
		`CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, start_time INTEGER, total_bytes INTEGER)`,
		fmt.Sprintf(`INSERT INTO downloads(target_path,tab_url,start_time,total_bytes) VALUES ('C:\Users\alice\Downloads\exodus-windows-x64-24.1.0.exe','https://www.exodus.com/download/',%d,123)`, chrome2024))
	sqliteDB(p(j(prof, "Login Data")...),
		`CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB, date_created INTEGER, times_used INTEGER)`,
		fmt.Sprintf(`INSERT INTO logins VALUES ('https://accounts.binance.com/','alice.trader@example.com',x'00',%d,9),('https://mail.example.com/','alice',x'00',%d,1)`, chrome2024, chrome2024))
	sqliteDB(p(j(prof, "Web Data")...),
		`CREATE TABLE autofill(name TEXT, value TEXT, count INTEGER, date_last_used INTEGER)`,
		`INSERT INTO autofill VALUES ('withdraw_address','TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',3,1704067200),('email','alice.trader@example.com',5,1704067200)`)
	sqliteDB(p(j(prof, "Network", "Cookies")...),
		`CREATE TABLE cookies(host_key TEXT, name TEXT, last_access_utc INTEGER)`,
		fmt.Sprintf(`INSERT INTO cookies VALUES ('.coindcx.com','session',%d),('.wazirx.com','sid',%d),('.google.com','NID',%d)`, chrome2024, chrome2024, chrome2024))
	write(`{"roots":{"bookmark_bar":{"children":[{"type":"url","name":"Tronscan","url":"https://tronscan.org/#/address/TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE","date_added":"13348540800000000"}]}}}`, j(prof, "Bookmarks")...)
	mm := "nkbihfbeogaeaoehlefnkodbefgpgknn"
	write(`{"name":"__MSG_appName__","version":"11.16.0","description":"__MSG_appDescription__","default_locale":"en"}`, j(prof, "Extensions", mm, "11.16.0_0", "manifest.json")...)
	write(`{"appName":{"message":"MetaMask"},"appDescription":{"message":"An Ethereum Wallet in your Browser"}}`, j(prof, "Extensions", mm, "11.16.0_0", "_locales", "en", "messages.json")...)
	write(`{"name":"Google Docs Offline","version":"1.7"}`, j(prof, "Extensions", "ghbmnnjooekpmoecnnnilnnbdlolhkhi", "1.7_0", "manifest.json")...)
	vault := `{\"data\":\"` + strings.Repeat("U2FsdGVk", 25) + `\",\"iv\":\"q83vEjRWeJA=\",\"salt\":\"c2FsdHNhbHQ=\"}`
	ldb(p(j(prof, "Local Extension Settings", mm)...), map[string]string{
		"data": `{"KeyringController":{"vault":"` + vault + `"},"PreferencesController":{"identities":{"0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed":{"name":"Account 1"}},"selectedAddress":"0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"}}`,
	})
	ldb(p(j(prof, "Local Storage", "leveldb")...), map[string]string{
		"_https://www.binance.com\x00\x01userId": "\x01884422",
		"_https://www.google.com\x00\x01x":       "\x01y",
	})

	// ---------------- Firefox
	ff := j(roam, "Mozilla", "Firefox", "Profiles", "abcd1234.default-release")
	sqliteDB(p(j(ff, "places.sqlite")...),
		`CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER)`,
		`INSERT INTO moz_places VALUES (1,'https://www.coinbase.com/signin','Coinbase',8,1704067200000000)`,
		`CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, fk INTEGER, title TEXT, dateAdded INTEGER)`,
		`INSERT INTO moz_bookmarks VALUES (1,1,'Coinbase login',1704067200000000)`)
	write(`{"addons":[{"id":"webextension@metamask.io","type":"extension","version":"11.0","active":true,"defaultLocale":{"name":"MetaMask","description":"Ethereum wallet"}}]}`, j(ff, "extensions.json")...)

	// ---------------- Desktop wallets
	write("2024-01-01 wallet synced, receive address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\n", j(roam, "Exodus", "logs", "exodus.log")...)
	write("\x00\x01SECO-encrypted\x00\xff\xfe", j(roam, "Exodus", "exodus.wallet", "seed.seco")...)
	write(`{"keystore":{"type":"bip32","xpub":"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"},"wallet_type":"standard"}`, j(roam, "Electrum", "wallets", "default_wallet")...)
	write("\x00\x00bdb\x00name\x00"+"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"+"\x00\x00ckey\x00\x13\x37", j(roam, "Bitcoin", "wallets", "wallet.dat")...)
	write(strings.Repeat("BLOCKDATA", 1000), j(roam, "Bitcoin", "blocks", "blk00000.dat")...)

	// ---------------- User files
	write("my metamask backup\n1. legal 2. winner 3. thank 4. year\n5. wave 6. sausage 7. worth 8. useful\n9. legal 10. winner 11. thank 12. yellow\n", j(u, "Desktop", "notes.txt")...)
	var docx bytes.Buffer
	zw := zip.NewWriter(&docx)
	w, _ := zw.Create("word/document.xml")
	w.Write([]byte(`<w:document><w:body><w:p><w:r><w:t>Cold storage key: </w:t></w:r><w:r><w:t>5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ</w:t></w:r></w:p></w:body></w:document>`))
	zw.Close()
	must(os.WriteFile(p(j(u, "Documents", "accounts.docx")...), docx.Bytes(), 0o644))
	var zbuf bytes.Buffer
	zw = zip.NewWriter(&zbuf)
	w, _ = zw.Create("deploy/secret.env")
	w.Write([]byte("PRIVATE_KEY=0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318\n"))
	zw.Close()
	must(os.WriteFile(p(j(u, "Downloads", "project.zip")...), zbuf.Bytes(), 0o644))
	write("\xff\xd8\xff\xe0JFIF fake image", j(u, "Pictures", "IMG_2041.jpg")...)
	seedPhoto(p(j(u, "Pictures", "IMG_20261102_101500.png")...), []string{
		"RECOVERY PHRASE - KEEP SAFE",
		"1. legal     2. winner   3. thank",
		"4. year      5. wave     6. sausage",
		"7. worth     8. useful   9. legal",
		"10. winner  11. thank   12. yellow",
	})
	write("MNEMONIC=\""+strings.Repeat("abandon ", 23)+"art\"\n", j(u, "projects", "dapp", ".env")...)
	write("ordinary text with nothing", j(u, "Documents", "shopping.txt")...)

	// Sticky Notes, PowerShell, Notepad tabs, Recent
	sqliteDB(p(j(local, "Packages", "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe", "LocalState", "plum.sqlite")...),
		`CREATE TABLE Note(Text TEXT)`, `INSERT INTO Note VALUES ('USDT TRC20: TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE')`)
	write("Get-Process\nInvoke-WebRequest https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig.zip -OutFile x.zip\n",
		j(roam, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")...)
	write(utf16le("ledger recovery: "+seed12), j(local, "Packages", "Microsoft.WindowsNotepad_8wekyb3d8bbwe", "LocalState", "TabState", "3f2a.bin")...)
	write("L\x00\x00\x00"+utf16le(`C:\Users\alice\Documents\wallet backup.txt`), j(roam, "Microsoft", "Windows", "Recent", "wallet backup.txt.lnk")...)

	// Recycle bin
	write("send to "+ethAddr, "$Recycle.Bin", "S-1-5-21-1000", "$RX1Y2Z3.txt")

	// System
	write("x", "Windows", "Prefetch", "EXODUS.EXE-5A1B2C3D.pf")
	write("x", "Windows", "Prefetch", "XMRIG.EXE-11223344.pf")
	write("x", "Windows", "Prefetch", "NOTEPAD.EXE-AABBCCDD.pf")
	write(">>>  [Device Install (Hardware initiated) - USB\\VID_2C97&PID_4011\\0001]\n>>>  Section start 2024/02/11 18:22:31.456\n<<<  Section end\n>>>  [Device Install (Hardware initiated) - USB\\VID_046D&PID_C52B\\5&1]\n>>>  Section start 2023/01/01 10:00:00.000\n", "Windows", "INF", "setupapi.dev.log")
	write("127.0.0.1 localhost\n0.0.0.0 www.binance.com\n", "Windows", "System32", "drivers", "etc", "hosts")

	// ---------------- apps & extras (v0.4)
	write("\x00TDF$encrypted-session", j(roam, "Telegram Desktop", "tdata", "key_datas")...)
	write("Incoming    2026-11-01, 21:14    User    123456789    987654321\n", j(roam, "AnyDesk", "connection_trace.txt")...)
	write("1122334455\tScammer PC\t01-11-2026 21:10:00\t01-11-2026 22:40:00\talice\tRemoteControl\t{guid}\n", "Program Files", "TeamViewer", "Connections_incoming.txt")
	write(`<FileZilla3><RecentServers><Server><Host>185.10.10.10</Host><Port>21</Port><User>otcdesk</User><Pass encoding="base64">czNjcjN0</Pass></Server></RecentServers></FileZilla3>`, j(roam, "FileZilla", "recentservers.xml")...)
	write("vps.example.net ssh-ed25519 AAAAC3Nza...\n", j(u, ".ssh", "known_hosts")...)
	write("user_pref(\"mail.identity.id1.useremail\", \"alice.trader@example.com\");\n", j(roam, "Thunderbird", "Profiles", "t1.default", "prefs.js")...)
	write("From - Sat Nov 01 10:00:00 2026\nFrom: Binance <do-not-reply@binance.com>\nTo: alice.trader@example.com\nDate: Sat, 01 Nov 2026 10:00:00 +0530\nSubject: [Binance] Withdrawal Successful - 5,000 USDT\n\nYou have withdrawn 5000 USDT to TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE\n", j(roam, "Thunderbird", "Profiles", "t1.default", "Mail", "Local Folders", "Inbox")...)
	write("[Personal]\nUserEmail = alice.cloud@example.com\n", j(local, "Microsoft", "OneDrive", "settings", "Personal", "global.ini")...)
	write("[user]\n\tname = Alice T\n\temail = alice.dev@example.com\n", j(u, ".gitconfig")...)
	write(`<VeraCrypt><history><volume>D:\\secret.hc</volume></history></VeraCrypt>`, j(roam, "VeraCrypt", "History.xml")...)
	write(`{"pools":[{"url":"pool.supportxmr.com:3333","user":"48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD"}]}`, j(u, "Desktop", "xmrig-6.21.0", "config.json")...)
	write("MZ fake exe", j(u, "Downloads", "xmrig.exe")...)
	sqliteDB(p(j(prof, "Favicons")...), `CREATE TABLE icon_mapping(id INTEGER PRIMARY KEY, page_url TEXT, icon_id INTEGER)`,
		`INSERT INTO icon_mapping(page_url,icon_id) VALUES ('https://www.bybit.com/en/login',1),('https://news.example.com/',2)`)
	sqliteDB(p(j(prof, "Network Action Predictor")...), `CREATE TABLE network_action_predictor(id TEXT, user_text TEXT, url TEXT, number_of_hits INTEGER, number_of_misses INTEGER)`,
		`INSERT INTO network_action_predictor VALUES ('1','kuc','https://www.kucoin.com/',4,0)`)

	// ---------------- fake live data (used by the non-Windows test build)
	live := filepath.Join(filepath.Dir(C), "live")
	os.MkdirAll(live, 0o755)
	lw := func(n, d string) { must(os.WriteFile(filepath.Join(live, n), []byte(d), 0o644)) }
	lw("clipboard.txt", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
	lw("processes.csv", "\"Image Name\",\"PID\",\"Session Name\",\"Session#\",\"Mem Usage\",\"Status\",\"User Name\",\"CPU Time\",\"Window Title\"\n\"chrome.exe\",\"1200\",\"Console\",\"1\",\"200,000 K\",\"Running\",\"PC\\alice\",\"0:01:00\",\"Binance - Buy USDT - Google Chrome\"\n\"xmrig.exe\",\"4242\",\"Console\",\"1\",\"50,000 K\",\"Running\",\"PC\\alice\",\"5:00:00\",\"N/A\"\n")
	lw("netstat.txt", "\nActive Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n  TCP    192.168.1.5:50100      45.9.1.2:3333          ESTABLISHED     4242\n  TCP    192.168.1.5:50101      142.250.1.1:443        ESTABLISHED     1200\n")
	lw("dns_cache.txt", "    api.binance.com\n    ----------------------------------------\n    Record Name . . . . . : api.binance.com\n    Record Type . . . . . : 1\n\n    Record Name . . . . . : pool.supportxmr.com\n    Record Name . . . . . : www.google.com\n")
	lw("systeminfo.csv", "\"Host Name\",\"OS Name\",\"Original Install Date\",\"System Boot Time\"\n\"ALICE-PC\",\"Microsoft Windows 11 Pro\",\"01-06-2023, 10:00:00\",\"28-11-2026, 09:00:00\"\n")
	lw("scheduled_tasks.csv", "\"HostName\",\"TaskName\",\"Next Run Time\",\"Status\",\"Logon Mode\",\"Last Run Time\",\"Last Result\",\"Author\",\"Task To Run\"\n\"ALICE-PC\",\"\\WindowsUpdateHelper\",\"N/A\",\"Ready\",\"Interactive\",\"28-11-2026 09:01\",\"0\",\"alice\",\"C:\\Users\\alice\\AppData\\Roaming\\xmrig\\xmrig.exe --donate-level 1\"\n")
	lw("evt_defender.txt", "Event[0]:\n  Log Name: Microsoft-Windows-Windows Defender/Operational\n  Date: 2026-11-20T10:00:00.000\n  Event ID: 1116\nDescription:\nMicrosoft Defender Antivirus has detected malware. Name: Trojan:Win32/CoinMiner.A Path: C:\\Users\\alice\\Downloads\\xmrig.zip\n")
	lw("evt_pnp_devices.txt", "Event[0]:\n  Log Name: Microsoft-Windows-Kernel-PnP/Configuration\n  Date: 2026-10-05T14:12:00.000\n  Event ID: 400\nDescription:\nDevice USB\\VID_2C97&PID_4011\\0001 was configured.\n")
	ua := make([]byte, 72)
	binary.LittleEndian.PutUint32(ua[4:], 23)
	binary.LittleEndian.PutUint64(ua[60:], uint64((1730000000*10000000)+116444736000000000))
	reg := map[string]any{
		"installed_software": []map[string]any{
			{"DisplayName": "Exodus", "DisplayVersion": "24.1.0", "Publisher": "Exodus Movement Inc", "InstallDate": "20240101", "InstallLocation": `C:\Users\alice\AppData\Local\exodus`, "key": `HKU\...\Uninstall\exodus`},
			{"DisplayName": "Ledger Live", "DisplayVersion": "2.70.0", "Publisher": "Ledger", "InstallDate": "20240210", "key": `HKLM\...\Uninstall\Ledger Live`},
			{"DisplayName": "7-Zip 23.01", "DisplayVersion": "23.01", "Publisher": "Igor Pavlov", "key": `HKLM\...\7-Zip`},
		},
		"usb_devices": []any{map[string]any{"path": `SYSTEM\CurrentControlSet\Enum\USB`, "subkeys": []any{
			map[string]any{"path": `SYSTEM\CurrentControlSet\Enum\USB\VID_2C97&PID_4011`, "subkeys": []any{
				map[string]any{"path": `SYSTEM\CurrentControlSet\Enum\USB\VID_2C97&PID_4011\0001`, "modified_utc": "2026-10-05T14:12:00Z", "values": map[string]any{"DeviceDesc": "Nano S Plus"}}}}}}},
		"autoruns":   []any{map[string]any{"path": `S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run`, "values": map[string]any{"Exodus": `C:\Users\alice\AppData\Local\exodus\Exodus.exe --hidden`}}},
		"userassist": []any{map[string]any{"path": `S-1-5-21-1000\...\UserAssist\{CEBFF5CD}\Count`, "values": map[string]any{rot13(`C:\Users\alice\AppData\Local\exodus\Exodus.exe`): "hex:" + hex.EncodeToString(ua)}}},
	}
	reg["user_activity"] = []any{
		map[string]any{"path": `S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`, "modified_utc": "2026-11-02T10:00:00Z",
			"values": map[string]any{"0": "hex:" + hex.EncodeToString([]byte(utf16le("binance kyc")+"\x00\x00")), "MRUListEx": "hex:00000000ffffffff"}},
		map[string]any{"path": `S-1-5-21-1000\Software\Microsoft\Terminal Server Client\Servers\203.0.113.50`, "modified_utc": "2026-11-03T09:00:00Z", "values": map[string]any{"UsernameHint": "Administrator"}},
		map[string]any{"path": `S-1-5-21-1000\Software\Microsoft\IdentityCRL\UserExtendedProperties\alice.ms@example.com`, "values": map[string]any{"cid": "x"}},
	}
	reg["system_extra"] = []any{
		map[string]any{"path": `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{abc}`, "values": map[string]any{"ProfileName": "OTC-Office-WiFi", "Description": "OTC-Office-WiFi",
			"DateLastConnected": "hex:ea070b000600010015000a000000000000", "DateCreated": "hex:ea070a000300010009000000000000000000"}},
	}
	lw("wifi_nearby.txt", "Interface name : Wi-Fi\nThere are 1 networks currently visible.\n\nSSID 1 : OTC-Office-WiFi\n    Network type            : Infrastructure\n    BSSID 1                 : aa:bb:cc:dd:ee:ff\n         Signal             : 88%\n")
	lw("arp.txt", "Interface: 192.168.1.5 --- 0x7\n  Internet Address      Physical Address      Type\n  192.168.1.1           11-22-33-44-55-66     dynamic\n")
	lw("evt_logons.txt", "Event[0]:\n  Log Name: Security\n  Date: 2026-11-28T09:00:00.000\n  Event ID: 4624\nDescription:\nAn account was successfully logged on.\nNew Logon:\n\tAccount Name:\t\talice\nLogon Information:\n\tLogon Type:\t\t10\nNetwork Information:\n\tSource Network Address:\t203.0.113.77\n")
	lw("program_files.csv", "path,type,size,modified_utc\nC:\\Users\\alice\\Downloads\\xmrig.exe,.exe,11,2026-11-01T10:00:00Z\nC:\\Users\\alice\\Downloads\\WazirX.apk,.apk,99,2026-11-01T10:00:00Z\n")
	lw("download_origins.csv", "path,zone,source_url,referrer_url\nC:\\Users\\alice\\Downloads\\xmrig.exe,3,https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig.zip,https://github.com/xmrig/xmrig/releases\n")
	b, _ := json.Marshal(reg)
	lw("registry.json", string(b))
	fmt.Println("fixture ready:", C)
	linuxFixture(filepath.Join(filepath.Dir(C), "L"), filepath.Join(filepath.Dir(C), "live-linux"))
	phoneFixture(filepath.Join(filepath.Dir(C), "phone"))
	offlineWindowsFixture(filepath.Join(filepath.Dir(C), "W"))
}

// phoneFixture builds the simulated Android phone answered by testdata/fakeadb.
func phoneFixture(P string) {
	root = P
	write("[ro.product.manufacturer]: [Google]\n[ro.product.model]: [Pixel 7]\n[ro.serialno]: [FAKEPIXEL123]\n"+
		"[ro.build.version.release]: [15]\n[ro.build.version.sdk]: [35]\n[ro.build.version.security_patch]: [2026-10-05]\n"+
		"[ro.build.fingerprint]: [google/panther/panther:15/AP4A/123:user/release-keys]\n[ro.soc.model]: [Tensor G2]\n"+
		"[persist.sys.timezone]: [Asia/Kolkata]\n[ro.crypto.state]: [encrypted]\n[ro.crypto.type]: [file]\n[ro.boot.verifiedbootstate]: [green]\n", "props.txt")
	write("package:/data/app/~~a1/com.binance.dev-x1/base.apk=com.binance.dev installer=com.android.vending uid:10234\n"+
		"package:/data/app/~~a2/com.wallet.crypto.trustapp-x2/base.apk=com.wallet.crypto.trustapp installer=com.android.vending uid:10235\n"+
		"package:/data/app/~~a3/io.metamask-x3/base.apk=io.metamask installer=null uid:10236\n"+
		"package:/data/app/~~a4/com.whatsapp-x4/base.apk=com.whatsapp installer=com.android.vending uid:10237\n"+
		"package:/system/app/Calculator/Calculator.apk=com.android.calculator2 installer=null uid:10010\n", "packages.txt")
	write("Packages:\n  Package [com.binance.dev] (aa):\n    versionName=2.90.1\n    firstInstallTime=2026-03-14 18:02:11\n    lastUpdateTime=2026-11-01 09:00:00\n"+
		"  Package [io.metamask] (bb):\n    versionName=7.30.0\n    firstInstallTime=2026-04-02 21:15:40\n    lastUpdateTime=2026-04-02 21:15:40\n", "packages_dump.txt")
	write("Accounts: 2\n    Account {name=alice.phone@gmail.com, type=com.google}\n    Account {name=alice_trader, type=com.whatsapp}\n", "accounts.txt")
	write("  package=com.binance.dev lastTimeUsed=\"2026-11-28 22:10:05\" totalTimeUsed=\"01:12:44\"\n  package=io.metamask lastTimeUsed=\"2026-11-27 11:00:00\" totalTimeUsed=\"00:05:10\"\n", "usagestats.txt")
	write("  NotificationRecord(0x1: pkg=com.binance.dev user=UserHandle{0} id=7\n    android.title=Withdrawal Successful\n    android.text=You have withdrawn 500 USDT to TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE\n", "notifications.txt")
	write("WifiConfigManager:\n  ID: 0 SSID: \"OTC-Office-WiFi\" PROVIDER-NAME: null\n", "wifi.txt")
	write("11-28 22:10:05.123 I/BinanceApp( 4242): order filled BTCUSDT\n", "logcat.txt")
	write("Row: 0 _id=12, address=AX-BINANC, date=1764351000000, body=Your Binance verification code is 482913. Do not share it.\n", "sms.txt")
	seedPhoto(p("sdcard", "DCIM", "Screenshots", "Screenshot_20261101-101500.png"), []string{
		"Secret Recovery Phrase",
		"1. legal     2. winner   3. thank",
		"4. year      5. wave     6. sausage",
		"7. worth     8. useful   9. legal",
		"10. winner  11. thank   12. yellow",
	})
	write("my eth: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n", "sdcard", "Download", "notes.txt")
	write("{\"pools\":[]}", "sdcard", "Download", "metamask-backup.json")
	write("\x89PNG fake small icon", "sdcard", "Android", "data", "com.x", "cache.png")
}

func linuxFixture(L, live string) {
	root = L
	h := []string{"home", "bob"}
	j := func(rest ...string) []string { return append(append([]string{}, h...), rest...) }
	write("bob-ubuntu\n", "etc", "hostname")
	write("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\n", "etc", "os-release")
	write("0123456789abcdef0123456789abcdef\n", "etc", "machine-id")
	write("Asia/Kolkata\n", "etc", "timezone")
	write("root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000:Bob,,,:/home/bob:/bin/bash\n", "etc", "passwd")
	write("127.0.0.1 localhost\n0.0.0.0 wazirx.com\n", "etc", "hosts")
	write("*/5 * * * * bob /home/bob/.local/bin/xmrig -o pool.supportxmr.com:3333\n", "etc", "cron.d", "helper")
	write("2026-03-01T10:00:00.000000+05:30 bob-ubuntu kernel: usb 1-2: New USB device found, idVendor=2c97, idProduct=4011, bcdDevice= 2.01\n", "var", "log", "syslog")
	write("2026-02-01 09:00:00 install electrum:all <none> 4.5.5-1\n2026-02-01 09:00:01 install vim:amd64 <none> 9.1\n", "var", "log", "dpkg.log")
	// Chrome with MetaMask
	prof := j(".config", "google-chrome", "Default")
	write("{}", append(prof, "Preferences")...)
	sqliteDB(p(append(prof, "History")...),
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`,
		fmt.Sprintf(`INSERT INTO urls(url,title,visit_count,last_visit_time) VALUES ('https://coindcx.com/trade/USDTINR','CoinDCX',33,%d),('https://bscscan.com/address/0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed','BscScan',2,%d)`, chrome2024, chrome2024),
		`CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, start_time INTEGER, total_bytes INTEGER)`)
	mm := "nkbihfbeogaeaoehlefnkodbefgpgknn"
	write(`{"name":"MetaMask","version":"12.0.0"}`, append(prof, "Extensions", mm, "12.0.0_0", "manifest.json")...)
	ldb(p(append(prof, "Local Extension Settings", mm)...), map[string]string{
		"data": `{"PreferencesController":{"identities":{"0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed":{"name":"Account 1"}}}}`})
	// Snap Firefox
	ff := j("snap", "firefox", "common", ".mozilla", "firefox", "x1y2.default")
	write("user_pref(\"a\", 1);", append(ff, "prefs.js")...)
	sqliteDB(p(append(ff, "places.sqlite")...),
		`CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER)`,
		`INSERT INTO moz_places VALUES (1,'https://www.kraken.com/sign-in','Kraken',5,1704067200000000)`,
		`CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, fk INTEGER, title TEXT, dateAdded INTEGER)`)
	// Electrum, shell history, recent files, trash, desktop
	write(`{"keystore":{"xpub":"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"}}`, j(".electrum", "wallets", "default_wallet")...)
	write("ls\nwget https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-linux-x64.tar.gz\nelectrum --offline\n", j(".bash_history")...)
	write(`<?xml version="1.0"?><xbel><bookmark href="file:///home/bob/Documents/binance%20recovery.txt" added="2026-01-01T10:00:00Z" modified="2026-01-02T10:00:00Z" visited="2026-01-02T10:00:00Z"/></xbel>`, j(".local", "share", "recently-used.xbel")...)
	write("seed: "+seed12+"\n", j(".local", "share", "Trash", "files", "old.txt")...)
	write("[Trash Info]\nPath=/home/bob/Desktop/old.txt\nDeletionDate=2026-03-03T11:00:00\n", j(".local", "share", "Trash", "info", "old.txt.trashinfo")...)
	write("TRON deposit TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE\n", j("Desktop", "todo.txt")...)
	scannedPDF(p(j("Documents", "scan_0042.pdf")...), []string{
		"WALLET BACKUP",
		"1. legal     2. winner   3. thank",
		"4. year      5. wave     6. sausage",
		"7. worth     8. useful   9. legal",
		"10. winner  11. thank   12. yellow",
	})
	write("[Desktop Entry]\nExec=/home/bob/.local/bin/xmrig --background\n", j(".config", "autostart", "helper.desktop")...)

	os.MkdirAll(live, 0o755)
	lw := func(n, d string) { must(os.WriteFile(filepath.Join(live, n), []byte(d), 0o644)) }
	lw("processes.txt", "bob 4242 1 Sat Nov 28 09:00:00 2026 05:00:00 99.0 1.0 /home/bob/.local/bin/xmrig -o pool.supportxmr.com:3333\nbob 1200 1 Sat Nov 28 09:00:00 2026 01:00:00 5.0 3.0 /snap/firefox/123/usr/lib/firefox/firefox\n")
	lw("sockets.txt", "tcp ESTAB 0 0 192.168.1.9:50100 45.9.1.2:3333 users:((\"xmrig\",pid=4242,fd=12))\n")
	lw("dns_cache.txt", "pool.supportxmr.com IN A 45.9.1.2\napi.binance.com IN A 13.1.1.1\nwww.google.com IN A 142.250.1.1\n")
	lw("packages_dpkg.tsv", "electrum\t4.5.5-1\tii \tDebian\nlibk5crypto3\t1.20\tii \tUbuntu\nvim\t9.1\tii \tUbuntu\n")
	lw("packages_snap.txt", "Name Version Rev Tracking Publisher Notes\nfirefox 133.0 5000 latest/stable mozilla** -\nexodus 24.1 12 latest/stable exodus -\n")
	lw("journal_kernel.txt", "2026-03-01T10:00:00+0530 bob-ubuntu kernel: usb 1-2: New USB device found, idVendor=1209, idProduct=53c1\n")
	lw("usb_now.txt", "Bus 001 Device 005: ID 2c97:4011 Ledger Nano S Plus\n")
	lw("clipboard.txt", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
	write("[connection]\nid=OTC-Office-WiFi\ntype=wifi\ntimestamp=1764300000\n[wifi]\nssid=OTC-Office-WiFi\n[wifi-security]\npsk=otc12345\n", "etc", "NetworkManager", "system-connections", "OTC-Office-WiFi.nmconnection")
	write("|1|abc= ssh-rsa AAAA\nvps2.example.org ssh-ed25519 AAAA\n", j(".ssh", "known_hosts")...)
	write("ELF fake", j("Downloads", "exodus-linux-x64-24.1.0.deb")...)
	if err := unix.Setxattr(p(j("Downloads", "exodus-linux-x64-24.1.0.deb")...), "user.xdg.origin.url", []byte("https://downloads.exodus.com/releases/exodus-linux-x64-24.1.0.deb"), 0); err != nil {
		fmt.Println("note: xattr not supported here:", err)
	}
	lw("journal_ssh.txt", "2026-11-20T10:00:00+0530 bob-ubuntu sshd[1]: Accepted password for bob from 198.51.100.9 port 5555 ssh2\n")
	lw("docker_containers.txt", "CONTAINER ID IMAGE COMMAND\nabc123 metal3d/xmrig:latest \"xmrig\"\n")
}

// seedPhoto renders text like a phone photo of a written-down seed phrase
// (large dark text on a light background) for the OCR test.
func seedPhoto(path string, lines []string) {
	const scale = 4
	w, h := 300, 16*len(lines)+20
	small := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(small, small.Bounds(), &image.Uniform{color.RGBA{245, 242, 232, 255}}, image.Point{}, draw.Src)
	d := &font.Drawer{Dst: small, Src: image.NewUniform(color.RGBA{30, 30, 40, 255}), Face: basicfont.Face7x13}
	for i, l := range lines {
		d.Dot = fixed.P(10, 22+16*i)
		d.DrawString(l)
	}
	big := image.NewRGBA(image.Rect(0, 0, w*scale, h*scale))
	for y := 0; y < h*scale; y++ {
		for x := 0; x < w*scale; x++ {
			big.Set(x, y, small.At(x/scale, y/scale))
		}
	}
	f, err := os.Create(path)
	must(err)
	defer f.Close()
	must(png.Encode(f, big))
}

// scannedPDF makes a PDF whose only content is a page image (a scan).
func scannedPDF(path string, lines []string) {
	tmp := path + ".png"
	seedPhoto(tmp, lines)
	f, err := os.Open(tmp)
	must(err)
	img, err := png.Decode(f)
	f.Close()
	must(err)
	os.Remove(tmp)
	var jb bytes.Buffer
	must(jpeg.Encode(&jb, img, &jpeg.Options{Quality: 90}))
	doc := fpdf.New("P", "mm", "A4", "")
	doc.AddPage()
	doc.RegisterImageOptionsReader("scan", fpdf.ImageOptions{ImageType: "JPG"}, &jb)
	doc.ImageOptions("scan", 10, 10, 190, 0, false, fpdf.ImageOptions{ImageType: "JPG"}, 0, "")
	must(doc.OutputFileAndClose(path))
}

func utf16le(s string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// offlineWindowsFixture builds a Windows disk as boot mode sees it: Windows
// is not running, so evidence is in registry hive files and .evtx logs.
// Folder names use mixed case on purpose (Linux mounts keep disk case).
func offlineWindowsFixture(W string) {
	root = W
	when := time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)
	ft := func(t time.Time) []byte {
		b := make([]byte, 24) // BAM entry: FILETIME + padding
		binary.LittleEndian.PutUint64(b, uint64(t.UnixNano()/100)+116444736000000000)
		return b
	}
	sys := hive.NewBuilder(when)
	sys.Set(`Select`, "Current", uint32(1))
	cs := `ControlSet001`
	sys.Set(cs+`\Control\ComputerName\ComputerName`, "ComputerName", "BOB-LAPTOP")
	sys.Set(cs+`\Control\TimeZoneInformation`, "TimeZoneKeyName", "India Standard Time")
	sys.Set(cs+`\Control\TimeZoneInformation`, "ActiveTimeBias", uint32(0xFFFFFEB6)) // -330 minutes
	sys.Set(cs+`\Control\Windows`, "ShutdownTime", ft(when)[:8])
	sys.Set(cs+`\Control\SystemInformation`, "SystemManufacturer", "LENOVO")
	sys.Set(cs+`\Control\SystemInformation`, "SystemProductName", "ThinkPad E14")
	sys.Set(cs+`\Enum\USB\VID_2C97&PID_4011\0001`, "DeviceDesc", "Nano X")
	sys.Set(cs+`\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Ultra\4C530001`, "FriendlyName", "SanDisk Ultra USB Device")
	sys.Set(cs+`\Services\Tcpip\Parameters\Interfaces\{11111111-2222}`, "DhcpIPAddress", "192.168.29.44")
	sys.Set(cs+`\Services\bam\State\UserSettings\S-1-5-21-2000-1001`, `\Device\HarddiskVolume3\Users\bob\Downloads\electrum-4.5.5-setup.exe`, ft(when.Add(-48*time.Hour)))
	sys.Set(cs+`\Services\bam\State\UserSettings\S-1-5-21-2000-1001`, `\Device\HarddiskVolume3\Windows\System32\notepad.exe`, ft(when))
	must(sys.WriteFile(p("Windows", "system32", "config", "SYSTEM")))

	soft := hive.NewBuilder(when)
	cv := `Microsoft\Windows NT\CurrentVersion`
	soft.Set(cv, "ProductName", "Windows 10 Pro")
	soft.Set(cv, "DisplayVersion", "23H2")
	soft.Set(cv, "CurrentBuild", "22631")
	soft.Set(cv, "UBR", uint32(4460))
	soft.Set(cv, "InstallDate", uint32(1767225600))
	soft.Set(cv, "RegisteredOwner", "bob")
	soft.Set(`Microsoft\Cryptography`, "MachineGuid", "8f2c1d3e-5a6b-4c7d-9e0f-112233445566")
	soft.Set(cv+`\ProfileList\S-1-5-21-2000-1001`, "ProfileImagePath", `C:\Users\bob`)
	soft.Set(`Microsoft\Windows\CurrentVersion\Uninstall\Electrum`, "DisplayName", "Electrum")
	soft.Set(`Microsoft\Windows\CurrentVersion\Uninstall\Electrum`, "DisplayVersion", "4.5.5")
	soft.Set(`Microsoft\Windows\CurrentVersion\Uninstall\Electrum`, "Publisher", "Electrum Technologies GmbH")
	soft.Set(`Microsoft\Windows\CurrentVersion\Uninstall\Electrum`, "InstallDate", "20261118")
	soft.Set(`Microsoft\Windows\CurrentVersion\Uninstall\7-Zip`, "DisplayName", "7-Zip 24.08")
	soft.Set(`Microsoft\Windows\CurrentVersion\Run`, "Electrum", `C:\Program Files (x86)\Electrum\electrum-4.5.5.exe`)
	soft.Set(cv+`\NetworkList\Profiles\{abcd}`, "ProfileName", "Crypto-Cafe-WiFi")
	soft.Set(cv+`\NetworkList\Profiles\{abcd}`, "Description", "Crypto-Cafe-WiFi")
	must(soft.WriteFile(p("Windows", "system32", "config", "SOFTWARE")))
	write("not a hive, only copied", "Windows", "system32", "config", "SAM")

	nt := hive.NewBuilder(when)
	exp := `Software\Microsoft\Windows\CurrentVersion\Explorer`
	nt.Set(exp+`\WordWheelQuery`, "0", []byte(utf16le("electrum seed backup")+"\x00\x00"))
	nt.Set(exp+`\WordWheelQuery`, "MRUListEx", []byte{0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
	nt.Set(exp+`\TypedPaths`, "url1", `C:\Users\bob\Documents\wallet keys`)
	ua := make([]byte, 72)
	binary.LittleEndian.PutUint32(ua[4:], 14)
	binary.LittleEndian.PutUint64(ua[60:], uint64(when.UnixNano()/100)+116444736000000000)
	nt.Set(exp+`\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count`, rot13(`C:\Program Files (x86)\Electrum\electrum-4.5.5.exe`), ua)
	nt.Set(`Software\Microsoft\Terminal Server Client\Servers\198.51.100.20`, "UsernameHint", "admin")
	nt.Set(`Software\Microsoft\Windows\CurrentVersion\Uninstall\Exodus`, "DisplayName", "Exodus")
	nt.Set(`Software\Microsoft\Windows\CurrentVersion\Uninstall\Exodus`, "Publisher", "Exodus Movement Inc")
	must(nt.WriteFile(p("Users", "bob", "NTUSER.DAT")))
	write("", "Users", "bob", "NTUSER.DAT.LOG1")

	am := hive.NewBuilder(when)
	am.Set(`Root\InventoryApplication\0000f00d`, "Name", "Atomic Wallet")
	am.Set(`Root\InventoryApplication\0000f00d`, "Publisher", "Atomic Protocol Systems")
	am.Set(`Root\InventoryApplication\0000f00d`, "Version", "2.70.0")
	am.Set(`Root\InventoryApplication\0000f00d`, "InstallDate", "11/05/2026 10:00:00")
	am.Set(`Root\InventoryApplicationFile\atomic wallet.exe|1a2b`, "LowerCaseLongPath", `c:\users\bob\appdata\local\programs\atomic\atomic wallet.exe`)
	am.Set(`Root\InventoryApplicationFile\atomic wallet.exe|1a2b`, "ProductName", "atomic wallet")
	am.Set(`Root\InventoryApplicationFile\atomic wallet.exe|1a2b`, "FileId", "0000da39a3ee5e6b4b0d3255bfef95601890afd80709")
	must(am.WriteFile(p("Windows", "appcompat", "Programs", "Amcache.hve")))

	for _, l := range []string{"Security.evtx", "System.evtx"} {
		b, err := os.ReadFile(filepath.Join("testdata", "thirdparty", l))
		must(err)
		must(os.WriteFile(p("Windows", "system32", "winevt", "Logs", l), b, 0o644))
	}
	write(`<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Crypto-Cafe-WiFi</name>
	<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption>
	<sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB</keyMaterial></sharedKey></security></MSM>
</WLANProfile>
`, "ProgramData", "Microsoft", "Wlansvc", "Profiles", "Interfaces", "{9A1B}", "{77AA}.xml")

	write(`{"addr_history": {"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq": []}, "seed_version": 53, "wallet_type": "standard"}`,
		"Users", "bob", "AppData", "Roaming", "Electrum", "wallets", "default_wallet")
	write("backup words: "+seed12+"\n", "Users", "bob", "Documents", "electrum-backup.txt")
	write("{}", "Users", "bob", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Preferences")
	fmt.Println("offline Windows fixture ready:", W)
}
