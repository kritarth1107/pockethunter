package analyze

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/targets"
)

const (
	TAccounts = "Accounts & Apps"
	TRemote   = "Remote Access, VPN & Networks"
	TMail     = "Email"
)

func (a *Analyzer) appTables() {
	a.table(TAccounts, "Accounts, identities and the communication/security apps with data on the PC.", "Kind", "App / source", "User", "Account / value", "Detail", "Source")
	a.table(TRemote, "Remote-access tools, remote servers, VPNs, proxies and networks the PC used or saw.", "Kind", "Name / host", "Time", "Detail", "User", "Source")
	a.table(TMail, "E-mails that mention crypto (Thunderbird).", "Date", "From", "To", "Subject", "Matched", "Source")
}

var (
	reEmail   = regexp.MustCompile(`[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}`)
	reURL     = regexp.MustCompile(`https?://[^\s"'<>\\\x00]{4,400}`)
	reIPv4    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reXMLTag  = func(tag string) *regexp.Regexp { return regexp.MustCompile(`<` + tag + `[^>]*>([^<]*)</` + tag + `>`) }
	reFZHost  = reXMLTag("Host")
	reFZUser  = reXMLTag("User")
	reFZPass  = regexp.MustCompile(`<Pass encoding="base64">([^<]*)</Pass>`)
	reVCVol   = reXMLTag("volume")
	reKdbx    = regexp.MustCompile(`(?i)[^\s"'=<>|]{3,300}\.kdbx`)
	reBWEmail = regexp.MustCompile(`"email"\s*:\s*"([^"]+@[^"]+)"`)
)

func uniq(xs []string) []string {
	m := map[string]bool{}
	var out []string
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x != "" && !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	return out
}

// apps parses data of messaging, mail, remote, VPN, password, cloud, dev,
// mining and wallet-tool programs, plus Windows jump lists, Start menu,
// scheduled-task XML and Defender logs.
func (a *Analyzer) apps() {
	type agg struct {
		app, cat, user string
		files          int
		bytes          int64
	}
	groups := map[string]*agg{}
	var order []string
	for _, r := range a.rows {
		if r.Status != "OK" {
			continue
		}
		user := userOf(r.Source)
		base := winBase(r.Source)
		switch {
		case strings.HasPrefix(r.Category, "app:"):
			parts := strings.SplitN(r.Category, ":", 3)
			if len(parts) < 3 {
				continue
			}
			cat, app := parts[1], parts[2]
			k := cat + "|" + app + "|" + user
			g := groups[k]
			if g == nil {
				g = &agg{app: app, cat: cat, user: user}
				groups[k] = g
				order = append(order, k)
			}
			g.files++
			var n int64
			fmt.Sscan(r.Size, &n)
			g.bytes += n
			a.appFile(r, cat, app, user, base)
		case r.Category == "mining-config":
			a.scan(detect.Strings(a.read(r)), r.Source, "Mining software config", user, true)
			a.add(TExec, "Mining software file", base, a.fmtS(r.Modified), filepath.Dir(r.Source), user, "miner", r.Source)
		case r.Category == "jumplist":
			for _, p := range uniq(reWinPath.FindAllString(detect.Strings(a.read(r)), -1)) {
				if kw := detect.MatchKeyword(p); kw != "" || targets.InterestingName(winBase(p)) != "" {
					a.add(TExec, "Opened via an app (jump list)", winBase(p), a.fmtS(r.Modified), p, user, kw, r.Source)
				}
			}
		case r.Category == "start-menu":
			name := strings.TrimSuffix(base, ".lnk")
			kw := detect.MatchKeyword(name)
			a.add(TSoftware, name, "", "Start-menu shortcut", "", filepath.Dir(r.Source), kw)
			if kw != "" {
				a.add(TExec, "Start-menu shortcut", name, a.fmtS(r.Modified), lnkTarget(detect.Strings(a.read(r))), user, kw, r.Source)
			}
		case r.Category == "scheduled-task":
			t := detect.Strings(a.read(r))
			cmd := strings.Join(reXMLTag("Command").FindAllString(t, -1), " ") + " " + strings.Join(reXMLTag("Arguments").FindAllString(t, -1), " ")
			cmd = regexp.MustCompile(`<[^>]+>`).ReplaceAllString(cmd, "")
			if kw := strongKW(cmd + " " + base); kw != "" {
				a.add(TExec, "Scheduled task (definition)", base, a.fmtS(r.Modified), shorten(strings.TrimSpace(cmd), 300), "", kw, r.Source)
			}
		case r.Category == "av-log":
			for _, line := range strings.Split(detect.Strings(a.read(r)), "\n") {
				if kw := logKW(line); kw != "" || strings.Contains(line, "CoinMiner") || strings.Contains(line, "PWS:") {
					a.add(TExec, "Antivirus log", shorten(strings.TrimSpace(line), 300), "", "", "", kw, r.Source)
				}
			}
		}
	}
	for _, k := range order {
		g := groups[k]
		note := map[string]string{
			targets.CatMessaging:  "chat app data copied (often encrypted; open with a forensic chat tool)",
			targets.CatMail:       "mail data copied",
			targets.CatRemote:     "remote-access tool used on this PC",
			targets.CatVPN:        "VPN/Tor configuration present",
			targets.CatSSH:        "remote server connections saved",
			targets.CatPassword:   "password manager / key store present",
			targets.CatEncryption: "disk/volume encryption tool used",
			targets.CatCloud:      "cloud storage account",
			targets.CatDev:        "developer credentials (servers, tokens)",
			targets.CatMining:     "crypto-mining software",
			targets.CatWallet:     "crypto wallet tool data",
			targets.CatNetwork:    "saved network connections",
		}[g.cat]
		a.add(TAccounts, "App data on PC", g.app, g.user, fmt.Sprintf("%d files, %.1f MB", g.files, float64(g.bytes)/(1<<20)), note, g.cat)
		if g.cat == targets.CatWallet || g.cat == targets.CatMining {
			a.add(TWallets, "Wallet / mining tool", g.app, g.user, "", "", "", fmt.Sprintf("%d files", g.files), "", note)
		}
	}
}

func (a *Analyzer) appFile(r ManRow, cat, app, user, base string) {
	data := a.read(r)
	lbase := strings.ToLower(base)
	switch cat {
	case targets.CatMessaging:
		dir := filepath.Dir(a.path(r.Stored))
		if isLevelDB(dir) {
			if !a.doneDir[dir] {
				a.doneDir[dir] = true
				t, _, _ := a.levelDBText(dir)
				a.scan(t, filepath.Dir(r.Source), app+" app storage", user, false)
				for _, e := range uniq(reEmail.FindAllString(t, 20)) {
					a.add(TAccounts, "E-mail seen in app data", app, user, e, "", r.Source)
				}
			}
			return
		}
		if strings.HasSuffix(lbase, ".db") && app == "Viber" {
			a.scan(a.sqliteText(r.Source, data), r.Source, "Viber messages", user, false)
		}
	case targets.CatMail:
		a.mailFile(r, data, user, lbase)
	case targets.CatRemote:
		a.remoteLog(r, data, app, user, lbase)
	case targets.CatSSH:
		a.sshFile(r, data, app, user, lbase)
	case targets.CatVPN:
		for _, line := range strings.Split(string(data), "\n") {
			l := strings.TrimSpace(line)
			ll := strings.ToLower(l)
			if strings.HasPrefix(ll, "remote ") || strings.HasPrefix(ll, "endpoint") || strings.HasPrefix(ll, "hiddenservicedir") ||
				strings.HasPrefix(ll, "socksport") || strings.HasPrefix(ll, "bridge ") {
				a.add(TRemote, "VPN / Tor setting ("+app+")", l, a.fmtS(r.Modified), base, user, r.Source)
			}
		}
	case targets.CatNetwork:
		a.nmConnection(r, data)
	case targets.CatPassword:
		t := string(data)
		switch {
		case app == "Bitwarden":
			for _, m := range reBWEmail.FindAllStringSubmatch(t, 10) {
				a.add(TAccounts, "Password manager account", app, user, m[1], "vault is encrypted", r.Source)
			}
		case app == "pass (password store)":
			a.add(TAccounts, "Password store entry", app, user, strings.TrimSuffix(strings.TrimPrefix(r.Source[strings.Index(r.Source, ".password-store"):], ".password-store/"), ".gpg"), "entry name only (encrypted)", r.Source)
		case app == "GnuPG":
			for _, e := range uniq(reEmail.FindAllString(detect.Strings(data), 20)) {
				a.add(TAccounts, "PGP key identity", app, user, e, "", r.Source)
			}
		default:
			for _, k := range uniq(reKdbx.FindAllString(t, 20)) {
				a.add(TAccounts, "Password database used", app, user, k, "KeePass database (copy it if found)", r.Source)
			}
		}
	case targets.CatEncryption:
		for _, m := range reVCVol.FindAllStringSubmatch(string(data), -1) {
			a.add(TExec, "Encrypted volume used (VeraCrypt)", m[1], a.fmtS(r.Modified), "from "+base, user, "", r.Source)
		}
	case targets.CatCloud:
		for _, e := range uniq(reEmail.FindAllString(detect.Strings(data), 10)) {
			a.add(TAccounts, "Cloud storage account", app, user, e, "", r.Source)
		}
	case targets.CatDev:
		a.devFile(r, string(data), app, user, lbase)
	case targets.CatMining, targets.CatWallet:
		a.scan(detect.Strings(data), r.Source, app, user, true)
	}
}

func (a *Analyzer) devFile(r ManRow, t, app, user, lbase string) {
	switch {
	case lbase == ".gitconfig":
		for _, line := range strings.Split(t, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "email") || strings.HasPrefix(l, "name") {
				a.add(TAccounts, "Git identity", "Git", user, l, "", r.Source)
			}
		}
	case lbase == ".git-credentials":
		for _, line := range strings.Split(t, "\n") {
			if l := strings.TrimSpace(line); l != "" {
				a.add(TAccounts, "Saved server credential", "Git", user, maskURLPassword(l), "token/password saved in plain text (full value in evidence)", r.Source)
			}
		}
	case lbase == "credentials" || lbase == "config" && strings.Contains(r.Source, ".aws"):
		for _, line := range strings.Split(t, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "[") || strings.HasPrefix(l, "aws_access_key_id") || strings.HasPrefix(l, "region") {
				a.add(TAccounts, "Cloud (AWS) account", "AWS", user, l, "", r.Source)
			}
		}
	case strings.HasSuffix(lbase, "config.json") && strings.Contains(r.Source, ".docker"):
		var x struct{ Auths map[string]any }
		json.Unmarshal([]byte(t), &x)
		for h := range x.Auths {
			a.add(TAccounts, "Docker registry login", "Docker", user, h, "", r.Source)
		}
	default:
		for _, line := range strings.Split(t, "\n") {
			if strings.Contains(line, "registry") || strings.Contains(line, "_authToken") {
				a.add(TAccounts, "Package registry login", app, user, maskURLPassword(strings.TrimSpace(line)), "", r.Source)
			}
		}
	}
	a.scan(t, r.Source, "Developer credentials", user, false)
}

var reURLPass = regexp.MustCompile(`(://[^:/@\s]+:)([^@\s]{4})[^@\s]*@`)

func maskURLPassword(s string) string { return reURLPass.ReplaceAllString(s, "${1}${2}…@") }

func (a *Analyzer) sshFile(r ManRow, data []byte, app, user, lbase string) {
	t := string(data)
	switch {
	case lbase == "known_hosts":
		for _, line := range strings.Split(t, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || strings.HasPrefix(f[0], "#") {
				continue
			}
			h := f[0]
			if strings.HasPrefix(h, "|1|") {
				h = "(hashed host name)"
			}
			a.add(TRemote, "SSH server connected before", h, "", f[1], user, r.Source)
		}
	case lbase == "config" || lbase == "authorized_keys":
		for _, line := range strings.Split(t, "\n") {
			l := strings.TrimSpace(line)
			ll := strings.ToLower(l)
			if strings.HasPrefix(ll, "host ") || strings.HasPrefix(ll, "hostname") || strings.HasPrefix(ll, "user ") {
				a.add(TRemote, "SSH config", l, "", "", user, r.Source)
			}
			if lbase == "authorized_keys" && l != "" && !strings.HasPrefix(l, "#") {
				f := strings.Fields(l)
				a.add(TRemote, "Key allowed to log in to this PC (SSH)", f[len(f)-1], "", f[0], user, r.Source)
			}
		}
	case strings.HasSuffix(lbase, ".xml"): // FileZilla
		hosts, users, passes := reFZHost.FindAllStringSubmatch(t, -1), reFZUser.FindAllStringSubmatch(t, -1), reFZPass.FindAllStringSubmatch(t, -1)
		for i, h := range hosts {
			u, p := "", ""
			if i < len(users) {
				u = users[i][1]
			}
			if i < len(passes) {
				if b, err := base64.StdEncoding.DecodeString(passes[i][1]); err == nil {
					p = "; password saved: " + string(b)
				}
			}
			a.add(TRemote, "FTP/SFTP server ("+app+")", h[1], "", "user "+u+p, user, r.Source)
		}
	case strings.HasSuffix(lbase, ".ini"): // WinSCP
		for _, line := range strings.Split(t, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "HostName=") || strings.HasPrefix(l, "UserName=") {
				a.add(TRemote, "SFTP/SCP server (WinSCP)", l, "", "", user, r.Source)
			}
		}
	}
}

var remoteWords = []string{"incoming", "outgoing", "logged in from", "accepting", "remote id", "client-id", "connect", "session", "authenticated", "ip address"}

func (a *Analyzer) remoteLog(r ManRow, data []byte, app, user, lbase string) {
	t := string(data)
	if strings.HasSuffix(lbase, ".rdp") {
		for _, line := range strings.Split(t, "\n") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "full address") || strings.HasPrefix(strings.ToLower(line), "username") {
				a.add(TRemote, "Remote desktop file (.rdp)", strings.TrimSpace(line), a.fmtS(r.Modified), winBase(r.Source), user, r.Source)
			}
		}
		return
	}
	if strings.HasPrefix(lbase, "connections") && strings.HasSuffix(lbase, ".txt") { // TeamViewer: tab separated
		for _, line := range strings.Split(t, "\n") {
			f := strings.Split(strings.TrimSpace(line), "\t")
			if len(f) >= 3 {
				detail := strings.Join(f[1:], " | ")
				a.add(TRemote, "TeamViewer connection ("+strings.TrimSuffix(lbase, ".txt")+")", f[0], f[min(2, len(f)-1)], detail, user, r.Source)
			}
		}
		return
	}
	if lbase == "connection_trace.txt" { // AnyDesk
		for _, line := range strings.Split(t, "\n") {
			if l := strings.TrimSpace(line); l != "" {
				a.add(TRemote, "AnyDesk connection", strings.Join(strings.Fields(l), " "), "", "", user, r.Source)
			}
		}
		return
	}
	if !(strings.Contains(lbase, "trace") || strings.HasSuffix(lbase, ".log") || strings.HasSuffix(lbase, ".txt") || lbase == "connectionlog.log") {
		return
	}
	type g struct {
		first, last, line string
		n                 int
	}
	groups := map[string]*g{}
	var order []string
	for _, line := range strings.Split(t, "\n") {
		ll := strings.ToLower(line)
		hit := false
		for _, w := range remoteWords {
			if strings.Contains(ll, w) {
				hit = true
				break
			}
		}
		if !hit || !(reIPv4.MatchString(line) || strings.Contains(ll, "id") || strings.Contains(ll, "incoming")) {
			continue
		}
		msg := strings.TrimSpace(line)
		key := reDigits.ReplaceAllString(msg, "#")
		if len(key) > 120 {
			key = key[:120]
		}
		gr := groups[key]
		if gr == nil {
			if len(groups) >= 150 {
				continue
			}
			gr = &g{first: logTime(msg), line: msg}
			groups[key] = gr
			order = append(order, key)
		}
		gr.n++
		gr.last = logTime(msg)
		gr.line = msg
	}
	for _, k := range order {
		gr := groups[k]
		ips := strings.Join(uniq(reIPv4.FindAllString(gr.line, 3)), ", ")
		a.add(TRemote, app+" log", shorten(gr.line, 300), strings.Trim(gr.first+" … "+gr.last, " …"), fmt.Sprintf("%d similar line(s); IPs: %s", gr.n, ips), user, r.Source)
	}
}

func (a *Analyzer) mailFile(r ManRow, data []byte, user, lbase string) {
	switch {
	case lbase == "prefs.js":
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, ".useremail\"") || strings.Contains(line, ".useremail'") {
				for _, e := range reEmail.FindAllString(line, 1) {
					a.add(TAccounts, "E-mail account (Thunderbird)", "Thunderbird", user, e, "", r.Source)
				}
			}
		}
	case strings.HasPrefix(lbase, "global-messages-db.sqlite"):
		db, done := a.openDB(r)
		if db == nil {
			return
		}
		defer done()
		a.query(db, r.Source, `SELECT c1subject, c3author, c4recipients, c0body FROM messagesText_content`, func(v []any) {
			subj, from, to, body := s(v[0]), s(v[1]), s(v[2]), s(v[3])
			if kw := detect.MatchKeyword(subj + " " + from); kw != "" {
				a.add(TMail, "", from, shorten(to, 200), subj, kw, r.Source)
			}
			a.scan(body, r.Source, "E-mail body (Thunderbird index)", user, false)
		})
	case filepath.Ext(lbase) == "" || strings.HasSuffix(lbase, ".mbox") || strings.HasSuffix(lbase, ".eml"):
		a.mbox(r, data, user)
	}
}

// mbox splits a Thunderbird mailbox file into messages.
func (a *Analyzer) mbox(r ManRow, data []byte, user string) {
	if !bytes.HasPrefix(data, []byte("From ")) && !bytes.Contains(data[:min(len(data), 4096)], []byte("\nSubject:")) {
		return
	}
	msgs := bytes.Split(data, []byte("\nFrom "))
	for _, m := range msgs {
		hdrEnd := bytes.Index(m, []byte("\n\n"))
		if hdrEnd < 0 {
			hdrEnd = min(len(m), 8192)
		}
		hdr := string(m[:hdrEnd])
		get := func(k string) string {
			for _, line := range strings.Split(hdr, "\n") {
				if strings.HasPrefix(strings.ToLower(line), strings.ToLower(k)+":") {
					return strings.TrimSpace(line[len(k)+1:])
				}
			}
			return ""
		}
		subj, from := get("Subject"), get("From")
		body := string(m[hdrEnd:])
		kw := detect.MatchKeyword(subj + " " + from)
		if kw != "" {
			a.add(TMail, get("Date"), from, shorten(get("To"), 200), subj, kw, r.Source)
		}
		if kw != "" || len(body) < 200000 {
			a.scan(body, r.Source, "E-mail (Thunderbird)", user, false)
		}
	}
}

// nmConnection parses a NetworkManager connection file (Wi-Fi, VPN, wired).
func (a *Analyzer) nmConnection(r ManRow, data []byte) {
	vals := map[string]string{}
	sec := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			sec = strings.Trim(l, "[]")
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			vals[sec+"."+k] = v
		}
	}
	when := ""
	if ts := vals["connection.timestamp"]; ts != "" {
		var n int64
		fmt.Sscan(ts, &n)
		when = a.fmtT(time.Unix(n, 0))
	}
	typ := vals["connection.type"]
	detail := "type " + typ
	if ssid := vals["wifi.ssid"]; ssid != "" {
		detail += "; Wi-Fi " + ssid
	}
	if psk := vals["wifi-security.psk"]; psk != "" {
		detail += "; saved password: " + psk
	}
	if gw := vals["vpn.remote"] + vals["vpn.gateway"] + vals["wireguard-peer.endpoint"]; gw != "" {
		detail += "; server " + gw
	}
	a.add(TRemote, "Saved network (NetworkManager)", vals["connection.id"], when, detail, "", r.Source)
}

// ---------------------------------------------------------------- live extras

func (a *Analyzer) liveExtras(read func(string) []byte, files map[string]ManRow) {
	// Wi-Fi profiles exported by netsh (Windows)
	for name, r := range files {
		if strings.HasPrefix(r.Stored, "live/wifi/") && strings.HasSuffix(name, ".xml") {
			t := string(a.read(r))
			ssid := firstSub(reXMLTag("name"), t)
			auth := firstSub(reXMLTag("authentication"), t)
			key := firstSub(reXMLTag("keyMaterial"), t)
			d := "security " + auth
			if key != "" {
				d += "; saved password: " + key
			}
			a.add(TRemote, "Wi-Fi network saved", ssid, "", d, "", r.Stored)
		}
	}
	if b := read("wifi_nearby.txt"); b != nil {
		t := string(b)
		if strings.Contains(t, "SSID") && strings.Contains(t, "BSSID") && !strings.Contains(t, "Network type") { // nmcli
			for i, line := range strings.Split(t, "\n") {
				if i > 0 && strings.TrimSpace(line) != "" {
					a.add(TRemote, "Wi-Fi nearby at collection", strings.Join(strings.Fields(line), " "), "at collection", "location clue", "", "live/wifi_nearby.txt")
				}
			}
		} else {
			ssid := ""
			for _, line := range strings.Split(t, "\n") {
				l := strings.TrimSpace(line)
				if strings.HasPrefix(l, "SSID ") {
					_, ssid, _ = strings.Cut(l, ": ")
				}
				if strings.HasPrefix(l, "BSSID ") {
					_, bssid, _ := strings.Cut(l, ": ")
					a.add(TRemote, "Wi-Fi nearby at collection", ssid, "at collection", "BSSID "+bssid+" (location clue)", "", "live/wifi_nearby.txt")
				}
			}
		}
	}
	for _, n := range []string{"arp.txt", "arp_neighbours.txt"} {
		for _, line := range strings.Split(string(read(n)), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && reIPv4.MatchString(f[0]) && (strings.Contains(line, "dynamic") || strings.Contains(line, "lladdr")) {
				a.add(TRemote, "Device on local network", f[0], "at collection", strings.Join(f[1:], " "), "", a.liveSrc(n))
			}
		}
	}
	for _, x := range []struct{ file, kind string }{{"shares.txt", "Shared folder"}, {"mapped_drives.txt", "Mapped network drive"}} {
		for _, line := range strings.Split(string(read(x.file)), "\n") {
			if strings.Contains(line, `\\`) || strings.Contains(line, `:\`) {
				a.add(TRemote, x.kind, strings.Join(strings.Fields(line), " "), "at collection", "", "", "live/"+x.file)
			}
		}
	}
	if b := read("administrators.txt"); b != nil {
		in := false
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "---") {
				in = true
				continue
			}
			if in && l != "" && !strings.HasPrefix(l, "The command") {
				a.add(TAccounts, "Administrator account", "Windows", "", l, "", "live/administrators.txt")
			}
		}
	}
	a.logonEvents(read("evt_logons.txt"))
	for _, ev := range events(read("evt_rdp.txt")) {
		if i := strings.Index(ev.text, "Source Network Address:"); i >= 0 {
			addr := strings.Fields(ev.text[i+len("Source Network Address:"):])
			if len(addr) > 0 && addr[0] != "LOCAL" {
				a.add(TRemote, "Remote desktop session (incoming)", addr[0], ev.date, shorten(ev.desc, 150), "", a.liveSrc("evt_rdp.txt"))
			}
		}
	}
	for _, ev := range events(read("evt_powershell.txt")) {
		if kw := logKW(ev.text); kw != "" {
			a.add(TExec, "PowerShell script run", shorten(ev.desc, 300), ev.date, "", "", kw, a.liveSrc("evt_powershell.txt"))
		}
	}
	for _, ev := range events(read("evt_bits_downloads.txt")) {
		for _, u := range reURL.FindAllString(ev.text, 3) {
			kw := detect.MatchKeyword(u)
			a.add(TBrowser, "Background download (BITS)", "Windows", "", "", ev.date, u, "", kw)
		}
	}
	for _, x := range []struct{ file, kind string }{{"defender_settings.txt", "Antivirus exclusion / setting"}, {"defender_threats.txt", "Defender threat detected"}} {
		for _, line := range strings.Split(string(read(x.file)), "\n") {
			l := strings.TrimSpace(line)
			if (strings.HasPrefix(l, "Exclusion") || strings.HasPrefix(l, "DisableRealtime") || x.file == "defender_threats.txt" && (strings.HasPrefix(l, "Resources") || strings.HasPrefix(l, "ThreatID") || strings.HasPrefix(l, "InitialDetectionTime"))) && strings.Contains(l, ":") && !strings.HasSuffix(l, ":") && !strings.HasSuffix(l, "{}") {
				a.add(TExec, x.kind, shorten(l, 300), "", "", "", "", "live/"+x.file)
			}
		}
	}
	for _, x := range []string{"store_apps.txt", "program_folders.txt", "opt_folders.txt"} {
		for i, line := range strings.Split(string(read(x)), "\n") {
			l := strings.TrimSpace(line)
			if i < 3 || l == "" || strings.HasPrefix(l, "---") || strings.HasPrefix(l, "total") {
				continue
			}
			f := strings.Fields(l)
			name := f[len(f)-1]
			if x == "store_apps.txt" {
				name = f[0]
			}
			kw := strongKW(l)
			a.add(TSoftware, name, "", strings.TrimSuffix(x, ".txt"), "", shorten(l, 200), kw)
			if kw != "" {
				a.add(TExec, "Installed program ("+strings.TrimSuffix(x, ".txt")+")", name, "", shorten(l, 200), "", kw, "live/"+x)
			}
		}
	}
	for _, x := range []struct{ file, kind string }{{"docker_containers.txt", "Docker container"}, {"docker_images.txt", "Docker image"}} {
		for i, line := range strings.Split(string(read(x.file)), "\n") {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			kw := strongKW(line)
			l := shorten(strings.Join(strings.Fields(line), " "), 250)
			if kw != "" {
				a.add(TExec, x.kind, l, "", "", "", kw, "live/"+x.file)
			} else {
				a.add(TSoftware, l, "", x.kind, "", "", "")
			}
		}
	}
	for i, line := range strings.Split(string(read("network_profiles.txt")), "\n") {
		if i > 0 && strings.TrimSpace(line) != "" {
			a.add(TRemote, "Network profile (NetworkManager)", strings.Join(strings.Fields(line), " "), "", "", "", "live/network_profiles.txt")
		}
	}
	a.sshLogins(read("journal_ssh.txt"))
	a.programList(read("program_files.csv"))
	a.downloadOrigins(read("download_origins.csv"))
}

func firstSub(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func (a *Analyzer) logonEvents(b []byte) {
	type g struct {
		first, last string
		n           int
	}
	groups := map[string]*g{}
	var order []string
	for _, ev := range events(b) {
		id := ""
		for _, line := range strings.Split(ev.text, "\n") {
			if l := strings.TrimSpace(line); strings.HasPrefix(l, "Event ID:") {
				id = strings.TrimSpace(strings.TrimPrefix(l, "Event ID:"))
			}
		}
		acct, typ, src := "", "", ""
		lines := strings.Split(ev.text, "\n")
		for i, line := range lines {
			l := strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(l, "Account Name:") && acct == "" && i > 0 && strings.Contains(ev.text, "New Logon:"):
				// the first Account Name is the subject; keep the last one (new logon)
				fallthrough
			case strings.HasPrefix(l, "Account Name:"):
				v := strings.TrimSpace(strings.TrimPrefix(l, "Account Name:"))
				if v != "-" && v != "" {
					acct = v
				}
			case strings.HasPrefix(l, "Logon Type:"):
				typ = strings.TrimSpace(strings.TrimPrefix(l, "Logon Type:"))
			case strings.HasPrefix(l, "Source Network Address:"):
				src = strings.TrimSpace(strings.TrimPrefix(l, "Source Network Address:"))
			}
		}
		if strings.HasSuffix(acct, "$") || acct == "SYSTEM" || acct == "LOCAL SERVICE" || acct == "NETWORK SERVICE" ||
			strings.HasPrefix(acct, "UMFD-") || strings.HasPrefix(acct, "DWM-") || acct == "ANONYMOUS LOGON" {
			continue
		}
		kind := map[string]string{"4624": "logon", "4625": "FAILED logon", "4648": "logon with other credentials", "4720": "user account CREATED", "4732": "user ADDED to a group"}[id]
		key := kind + "|" + acct + "|" + typ + "|" + src
		gr := groups[key]
		if gr == nil {
			gr = &g{first: ev.date}
			groups[key] = gr
			order = append(order, key)
		}
		gr.n++
		gr.last = ev.date
	}
	for _, k := range order {
		p := strings.Split(k, "|")
		gr := groups[k]
		detail := fmt.Sprintf("%d time(s); logon type %s", gr.n, p[2])
		if p[3] != "" && p[3] != "-" {
			detail += "; from " + p[3]
		}
		a.add(TAccounts, "Windows "+p[0], "Security log", "", p[1], detail+"; "+gr.last+" … "+gr.first, a.liveSrc("evt_logons.txt"))
	}
}

var reSSHAccept = regexp.MustCompile(`(Accepted|Failed) (\S+) for (invalid user )?(\S+) from (\S+)`)

func (a *Analyzer) sshLogins(b []byte) {
	type g struct {
		first, last string
		n           int
	}
	groups := map[string]*g{}
	var order []string
	for _, line := range strings.Split(string(b), "\n") {
		m := reSSHAccept.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		k := m[1] + "|" + m[4] + "|" + m[5] + "|" + m[2]
		gr := groups[k]
		if gr == nil {
			gr = &g{first: logTime(line)}
			groups[k] = gr
			order = append(order, k)
		}
		gr.n++
		gr.last = logTime(line)
	}
	for _, k := range order {
		p := strings.Split(k, "|")
		gr := groups[k]
		a.add(TRemote, "SSH login to this PC ("+p[0]+")", p[2], gr.first+" … "+gr.last, fmt.Sprintf("user %s by %s, %d time(s)", p[1], p[3], gr.n), p[1], "live/journal_ssh.txt")
	}
}

func readCSV(b []byte) [][]string {
	if b == nil {
		return nil
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	recs, _ := r.ReadAll()
	if len(recs) > 0 {
		recs = recs[1:]
	}
	return recs
}

func (a *Analyzer) programList(b []byte) {
	for _, rec := range readCSV(b) {
		if len(rec) < 4 {
			continue
		}
		p := rec[0]
		name := winBase(p)
		kw := detect.MatchKeyword(name)
		miner := ""
		for _, m := range targets.MinerNames {
			if strings.Contains(strings.ToLower(name), m) {
				miner = m
			}
		}
		switch {
		case miner != "":
			a.add(TExec, "Mining program file on disk", name, a.fmtS(rec[3]), p, userOf(p), miner, "live/program_files.csv")
		case kw != "" && !weakKW[kw]:
			a.add(TExec, "Program file on disk", name, a.fmtS(rec[3]), p, userOf(p), kw, "live/program_files.csv")
		case rec[1] == ".apk" && !strings.Contains(p, "/build/") && !strings.Contains(p, `\build\`) && !strings.Contains(p, "outputs"):
			a.add(TExec, "Android app file (.apk)", name, a.fmtS(rec[3]), p, userOf(p), "", "live/program_files.csv")
		}
	}
}

func (a *Analyzer) downloadOrigins(b []byte) {
	for _, rec := range readCSV(b) {
		if len(rec) < 4 {
			continue
		}
		p, src, ref := rec[0], rec[2], rec[3]
		kw := detect.MatchKeyword(src + " " + ref + " " + winBase(p))
		a.add(TBrowser, "Downloaded file origin", "", "", userOf(p), "", firstNonEmpty(src, ref), p+"  (page: "+ref+")", kw)
		if kw != "" {
			for _, u := range []string{src, ref} {
				if d := domainOf(u); d != "" && detect.MatchKeyword(d) != "" {
					a.site(d).Downloads++
				}
			}
		}
	}
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// ---------------------------------------------------------------- registry extras

func (a *Analyzer) registryExtras(user, system []*regKey) {
	var walk func(k *regKey, fn func(*regKey))
	walk = func(k *regKey, fn func(*regKey)) {
		if k == nil {
			return
		}
		fn(k)
		for _, c := range k.Subkeys {
			walk(c, fn)
		}
	}
	for _, root := range user {
		walk(root, func(k *regKey) {
			p := k.Path
			switch {
			case strings.HasSuffix(p, `\WordWheelQuery`):
				for n, v := range k.Values {
					if n != "MRUListEx" {
						a.add(TExec, "Search typed in Windows Explorer", regText(v), a.fmtS(k.Modified), "", "", detect.MatchKeyword(regText(v)), "registry: "+p)
					}
				}
			case strings.HasSuffix(p, `\RunMRU`):
				for n, v := range k.Values {
					if n != "MRUList" {
						t := strings.TrimSuffix(s(v), `\1`)
						a.add(TExec, "Command typed in Run dialog (Win+R)", t, a.fmtS(k.Modified), "", "", detect.MatchKeyword(t), "registry: "+p)
					}
				}
			case strings.HasSuffix(p, `\TypedPaths`):
				for _, v := range k.Values {
					a.add(TExec, "Path typed in Explorer", s(v), a.fmtS(k.Modified), "", "", detect.MatchKeyword(s(v)), "registry: "+p)
				}
			case strings.Contains(p, `\RecentDocs`):
				for n, v := range k.Values {
					if n == "MRUListEx" {
						continue
					}
					t := regText(v)
					if kw := detect.MatchKeyword(t); kw != "" || targets.InterestingName(t) != "" {
						a.add(TExec, "Recently opened document (RecentDocs)", t, a.fmtS(k.Modified), "", "", kw, "registry: "+p)
					}
				}
			case strings.Contains(p, `\Terminal Server Client\Servers\`):
				a.add(TRemote, "Remote desktop (RDP) connection made", lastSeg(p), a.fmtS(k.Modified), "user hint: "+s(k.Values["UsernameHint"]), "", "registry: "+p)
			case strings.Contains(p, `\PuTTY\Sessions\`):
				a.add(TRemote, "PuTTY saved session", lastSeg(p), a.fmtS(k.Modified), "host "+s(k.Values["HostName"])+" user "+s(k.Values["UserName"]), "", "registry: "+p)
			case strings.HasSuffix(p, `\SshHostKeys`):
				for n := range k.Values {
					a.add(TRemote, "SSH server connected (PuTTY)", n, a.fmtS(k.Modified), "", "", "registry: "+p)
				}
			case strings.Contains(p, `\WinSCP 2\Sessions\`):
				a.add(TRemote, "WinSCP saved session", lastSeg(p), a.fmtS(k.Modified), "host "+s(k.Values["HostName"])+" user "+s(k.Values["UserName"]), "", "registry: "+p)
			case strings.Contains(p, `\IdentityCRL\UserExtendedProperties\`):
				a.add(TAccounts, "Microsoft account signed in", "Windows", "", lastSeg(p), "", "registry: "+p)
			case strings.Contains(p, `\OneDrive\Accounts\`):
				if e := s(k.Values["UserEmail"]); e != "" {
					a.add(TAccounts, "OneDrive account", "OneDrive", "", e, s(k.Values["UserFolder"]), "registry: "+p)
				}
			case strings.Contains(p, `\Office\16.0\Common\Identity\Identities\`):
				if e := s(k.Values["EmailAddress"]); e != "" {
					a.add(TAccounts, "Microsoft Office account", "Office", "", e, s(k.Values["FriendlyName"]), "registry: "+p)
				}
			case strings.HasSuffix(p, `\Internet Settings`):
				if px := s(k.Values["ProxyServer"]); px != "" || s(k.Values["AutoConfigURL"]) != "" {
					a.add(TRemote, "Proxy setting", px+" "+s(k.Values["AutoConfigURL"]), a.fmtS(k.Modified), "enabled="+s(k.Values["ProxyEnable"]), "", "registry: "+p)
				}
			case strings.Contains(p, `\MountPoints2\##`):
				a.add(TRemote, "Network share opened", strings.ReplaceAll(lastSeg(p), "#", `\`), a.fmtS(k.Modified), "", "", "registry: "+p)
			}
		})
	}
	for _, root := range system {
		walk(root, func(k *regKey) {
			p := k.Path
			switch {
			case strings.Contains(p, `\NetworkList\Profiles\`):
				a.add(TRemote, "Network connected (Windows)", s(k.Values["ProfileName"]), sysTime(s(k.Values["DateLastConnected"])),
					"first: "+sysTime(s(k.Values["DateCreated"]))+"; "+s(k.Values["Description"]), "", "registry: "+p)
			case strings.Contains(p, `\ProfileList\S-1-5-21`):
				a.add(TAccounts, "Windows user profile", "Windows", "", s(k.Values["ProfileImagePath"]), lastSeg(p), "registry: "+p)
			case strings.Contains(p, `\Windows Defender\Exclusions\`):
				for n := range k.Values {
					a.add(TExec, "Antivirus exclusion ("+lastSeg(p)+")", n, a.fmtS(k.Modified), "files/programs Defender will not scan", "", "", "registry: "+p)
				}
			case strings.HasSuffix(p, `Control\Windows`):
				if v := s(k.Values["ShutdownTime"]); strings.HasPrefix(v, "hex:") {
					if b := hexBytes(v); len(b) >= 8 {
						ft := int64(binary.LittleEndian.Uint64(b))
						a.Meta["LastShutdown"] = a.fmtT(time.Unix(0, (ft-116444736000000000)*100))
					}
				}
			}
		})
	}
}

func lastSeg(p string) string { return p[strings.LastIndex(p, `\`)+1:] }

// regText decodes a REG_BINARY value holding a UTF-16 string (MRU lists).
func regText(v any) string {
	str := s(v)
	if !strings.HasPrefix(str, "hex:") {
		return str
	}
	b := hexBytes(str)
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func hexBytes(v string) []byte {
	var out []byte
	h := strings.TrimPrefix(v, "hex:")
	for i := 0; i+1 < len(h); i += 2 {
		var x byte
		fmt.Sscanf(h[i:i+2], "%02x", &x)
		out = append(out, x)
	}
	return out
}

// sysTime decodes a 16-byte SYSTEMTIME (NetworkList dates).
func sysTime(v string) string {
	b := hexBytes(v)
	if len(b) < 16 {
		return ""
	}
	u := func(i int) int { return int(binary.LittleEndian.Uint16(b[i:])) }
	return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", u(0), u(2), u(6), u(8), u(10), u(12))
}

// ---------------------------------------------------------------- browser extras

func (a *Analyzer) browserExtra(r ManRow, br, prof, user, base string) bool {
	switch {
	case base == "Favicons":
		db, done := a.openDB(r)
		if db == nil {
			return true
		}
		defer done()
		seen := map[string]bool{}
		a.query(db, r.Source, `SELECT page_url FROM icon_mapping`, func(v []any) { a.iconSeen(s(v[0]), br, prof, user, seen) })
		return true
	case base == "favicons.sqlite":
		db, done := a.openDB(r)
		if db == nil {
			return true
		}
		defer done()
		seen := map[string]bool{}
		a.query(db, r.Source, `SELECT page_url FROM moz_pages_w_icons`, func(v []any) { a.iconSeen(s(v[0]), br, prof, user, seen) })
		return true
	case base == "Network Action Predictor":
		db, done := a.openDB(r)
		if db == nil {
			return true
		}
		defer done()
		a.query(db, r.Source, `SELECT user_text, url, number_of_hits FROM network_action_predictor`, func(v []any) {
			if kw := detect.MatchKeyword(s(v[0]) + " " + s(v[1])); kw != "" {
				a.add(TBrowser, "Typed in address bar (predictor)", br, prof, user, "", s(v[1]), fmt.Sprintf("typed %q, %d hit(s)", s(v[0]), i64(v[2])), kw)
			}
		})
		return true
	case strings.Contains(r.Source, "Sessions") || base == "Current Session" || base == "Last Session" || base == "Current Tabs" || base == "Last Tabs":
		a.urlsFrom(detect.Strings(a.read(r)), "Open / recent tab (session file)", br, prof, user, r.Source)
		return true
	case strings.HasSuffix(base, ".jsonlz4") || strings.HasSuffix(base, ".baklz4") || strings.Contains(base, "recovery") && strings.Contains(r.Source, "sessionstore"):
		if js, err := mozLz4(a.read(r)); err == nil {
			a.urlsFrom(string(js), "Open / recent tab (session file)", br, prof, user, r.Source)
		}
		return true
	}
	return false
}

func (a *Analyzer) iconSeen(u, br, prof, user string, seen map[string]bool) {
	d := domainOf(u)
	if d == "" || seen[d] || detect.MatchKeyword(d) == "" {
		return
	}
	seen[d] = true
	a.add(TBrowser, "Site seen (icon cache, survives history deletion)", br, prof, user, "", u, "", detect.MatchKeyword(d))
	st := a.site(d)
	st.Browsers[br] = true
	if st.Visits == 0 {
		st.Bookmarks += 0
	}
}

func (a *Analyzer) urlsFrom(text, kind, br, prof, user, src string) {
	seen := map[string]bool{}
	for _, u := range reURL.FindAllString(text, -1) {
		u = strings.TrimRight(u, `",;)}]`)
		if seen[u] {
			continue
		}
		seen[u] = true
		if kw := detect.MatchKeyword(u); kw != "" {
			a.add(TBrowser, kind, br, prof, user, "", u, "", kw)
		}
	}
	a.scan(text, src, kind, user, false)
}

// mozLz4 decodes Firefox's "mozLz40" compressed JSON files.
func mozLz4(b []byte) ([]byte, error) {
	if len(b) < 12 || string(b[:8]) != "mozLz40\x00" {
		return nil, fmt.Errorf("not mozlz4")
	}
	size := int(binary.LittleEndian.Uint32(b[8:12]))
	if size > 200<<20 {
		return nil, fmt.Errorf("too large")
	}
	return lz4Block(b[12:], size)
}

// lz4Block decompresses one raw LZ4 block.
func lz4Block(src []byte, size int) ([]byte, error) {
	dst := make([]byte, 0, size)
	i := 0
	for i < len(src) {
		tok := src[i]
		i++
		lit := int(tok >> 4)
		if lit == 15 {
			for i < len(src) {
				c := src[i]
				i++
				lit += int(c)
				if c != 255 {
					break
				}
			}
		}
		if i+lit > len(src) {
			return dst, fmt.Errorf("corrupt")
		}
		dst = append(dst, src[i:i+lit]...)
		i += lit
		if i >= len(src) {
			break
		}
		if i+2 > len(src) {
			return dst, fmt.Errorf("corrupt")
		}
		off := int(src[i]) | int(src[i+1])<<8
		i += 2
		ml := int(tok & 15)
		if ml == 15 {
			for i < len(src) {
				c := src[i]
				i++
				ml += int(c)
				if c != 255 {
					break
				}
			}
		}
		ml += 4
		if off == 0 || off > len(dst) {
			return dst, fmt.Errorf("corrupt offset")
		}
		start := len(dst) - off
		for k := 0; k < ml; k++ {
			dst = append(dst, dst[start+k])
		}
	}
	return dst, nil
}

var _ = sort.Strings
var _ = os.Stat
