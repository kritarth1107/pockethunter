package analyze

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/targets"
)

// weakKW are keywords too common in Linux package names and system logs
// (libcrypto, atomic modesetting, kwallet…) to report on their own there.
var weakKW = map[string]bool{"crypto": true, "atomic": true, "wallet": true, "p2p": true, "kyc": true, "blockchain": false}

func strongKW(s string) string {
	kw := detect.MatchKeyword(s)
	if weakKW[kw] {
		return ""
	}
	return kw
}

// logDeny are keywords that appear in ordinary system logs for unrelated
// reasons (tracker-miner indexer, SSH private keys, nftables, …).
var logDeny = map[string]bool{"miner": true, "private key": true, "nft": true, "p2p": true, "kyc": true, "defi": true,
	"staking": true, "eth": true, "btc": true, "usdt": true, "airdrop": true, "mixer": true, "seed phrase": true,
	"mnemonic": true, "keystore": true, "satoshi": true, "ledger": true, "stratum": false, "tradingview": true}

func logKW(s string) string {
	kw := strongKW(s)
	if logDeny[kw] {
		return ""
	}
	return kw
}

var reDigits = regexp.MustCompile(`[0-9]+`)

func gunzipIf(name string, b []byte) []byte {
	if strings.HasSuffix(name, ".gz") {
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if out, err := io.ReadAll(io.LimitReader(zr, maxRead)); err == nil {
				return out
			}
		}
	}
	return b
}

var (
	reZshTime = regexp.MustCompile(`^: (\d{9,11}):\d+;`)
	reXbel    = regexp.MustCompile(`<bookmark href="([^"]+)"[^>]*?modified="([^"]+)"`)
	reLogTime = regexp.MustCompile(`^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)`)
)

func logTime(line string) string {
	if m := reLogTime.FindString(line); m != "" {
		return m
	}
	return ""
}

// linuxArtifact handles files copied from a Linux system.
func (a *Analyzer) linuxArtifact(r ManRow, user string) {
	name := winBase(r.Source)
	data := gunzipIf(name, a.read(r))
	text := string(data)
	switch r.Category {
	case "shell-history":
		a.scan(text, r.Source, "Shell history", user, false)
		for _, line := range strings.Split(text, "\n") {
			when := ""
			if m := reZshTime.FindStringSubmatch(line); m != nil {
				sec, _ := strconv.ParseInt(m[1], 10, 64)
				when = a.fmtT(time.Unix(sec, 0))
				line = line[len(m[0]):]
			}
			if kw := detect.MatchKeyword(line); kw != "" {
				a.add(TExec, "Shell command ("+name+")", shorten(strings.TrimSpace(line), 300), when, "", user, kw, r.Source)
			}
		}
	case "recent-files":
		for _, m := range reXbel.FindAllStringSubmatch(text, -1) {
			p, _ := url.PathUnescape(strings.TrimPrefix(m[1], "file://"))
			base := winBase(p)
			kw := detect.MatchKeyword(p)
			if kw != "" || targets.InterestingName(base) != "" {
				t, _ := time.Parse(time.RFC3339, m[2])
				a.add(TExec, "Recently opened file", base, a.fmtT(t), p, user, kw, r.Source)
			}
		}
	case "notes":
		a.scan(detect.Strings(data), r.Source, "Desktop notes", user, false)
	case "autostart", "cron":
		kind := "Starts automatically (autostart/service)"
		if r.Category == "cron" {
			kind = "Scheduled task (cron)"
		}
		a.scan(text, r.Source, kind, user, false)
		for _, line := range strings.Split(text, "\n") {
			if kw := strongKW(line); kw != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				a.add(TExec, kind, shorten(strings.TrimSpace(line), 300), a.fmtS(r.Modified), winBase(r.Source), user, kw, r.Source)
			}
		}
	case "keyring":
		a.add(TFiles, r.Source, "desktop keyring (saved passwords, encrypted with the login password)", "0", r.Size, a.fmtS(r.Modified), r.SHA256)
	case "linux-log":
		a.linuxLog(name, text, r.Source)
	}
}

func (a *Analyzer) linuxLog(name, text, src string) {
	type agg struct {
		first, last, line, kw string
		n                     int
	}
	groups := map[string]*agg{}
	var order []string
	for _, line := range strings.Split(text, "\n") {
		if hw := hwMatch(line); hw != "" {
			a.add(THardware, hw, logTime(line), "USB connection in system log", shorten(strings.TrimSpace(line), 300), src)
			continue
		}
		switch {
		case strings.HasPrefix(name, "dpkg.log"):
			if f := strings.Fields(line); len(f) >= 4 && (f[2] == "install" || f[2] == "remove" || f[2] == "purge") {
				if kw := strongKW(f[3]); kw != "" {
					a.add(TExec, "Package "+f[2]+" (dpkg log)", f[3], f[0]+" "+f[1], strings.Join(f[4:], " "), "", kw, src)
				}
			}
		case strings.HasPrefix(name, "history.log"):
			if strings.HasPrefix(line, "Commandline:") {
				if kw := strongKW(line); kw != "" {
					a.add(TExec, "Package command (apt history)", strings.TrimSpace(strings.TrimPrefix(line, "Commandline:")), "", "", "", kw, src)
				}
			}
		default:
			kw := logKW(line)
			if kw == "" {
				continue
			}
			t := logTime(line)
			msg := strings.TrimSpace(strings.TrimPrefix(line, t))
			key := reDigits.ReplaceAllString(msg, "#")
			g := groups[key]
			if g == nil {
				if len(groups) >= 300 {
					continue
				}
				g = &agg{first: t, line: msg, kw: kw}
				groups[key] = g
				order = append(order, key)
			}
			g.n++
			g.last = t
		}
	}
	for _, k := range order {
		g := groups[k]
		when := g.first
		if g.n > 1 {
			when = g.first + " … " + g.last
		}
		a.add(TExec, "System log ("+name+")", shorten(g.line, 300), when, fmt.Sprintf("%d similar line(s)", g.n), "", g.kw, src)
	}
}

var poolPorts = map[string]bool{"3333": true, "4444": true, "5555": true, "7777": true, "14433": true, "14444": true, "45560": true, "45700": true}

// linuxLive parses command output collected on a running Linux system.
func (a *Analyzer) linuxLive(read func(string) []byte) {
	if b := read("processes.txt"); b != nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			// user pid ppid lstart(5 fields) etime pcpu pmem args…
			if len(f) < 12 {
				continue
			}
			cmd := strings.Join(f[11:], " ")
			if kw := strongKW(cmd); kw != "" {
				a.add(TExec, "Running process", shorten(cmd, 200), "started "+strings.Join(f[3:8], " "),
					"PID "+f[1]+", CPU "+f[9]+"%, running "+f[8], f[0], kw, "live/processes.txt")
			}
		}
		a.scan(string(b), "Running processes (command lines)", "Live processes", "", false)
	}
	if b := read("sockets.txt"); b != nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 6 {
				continue
			}
			peer := f[5]
			port := peer[strings.LastIndex(peer, ":")+1:]
			if poolPorts[port] {
				proc := ""
				if len(f) > 6 {
					proc = strings.Join(f[6:], " ")
				}
				a.add(TNetwork, "Connection on a common mining-pool port", peer, "state "+f[1]+"; "+proc, "port "+port)
			}
		}
	}
	if b := read("dns_cache.txt"); b != nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[1] != "IN" {
				continue
			}
			d := strings.TrimSuffix(strings.ToLower(f[0]), ".")
			if seen[d] {
				continue
			}
			seen[d] = true
			if kw := detect.MatchKeyword(d); kw != "" {
				a.add(TNetwork, "DNS cache (recently looked up)", d, strings.Join(f[1:], " "), kw)
				a.site(d).InDNS = true
			}
		}
	}
	if b := read("packages_dpkg.tsv"); b != nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, "\t")
			if len(f) < 2 || f[0] == "" {
				continue
			}
			kw := strongKW(f[0])
			maint := ""
			if len(f) > 3 {
				maint = f[3]
			}
			a.add(TSoftware, f[0], f[1], maint, "", "dpkg", kw)
			if kw != "" {
				a.add(TExec, "Installed package (dpkg)", f[0], "", "version "+f[1], "", kw, "live/packages_dpkg.tsv")
			}
		}
	}
	for _, n := range []string{"packages_snap.txt", "packages_flatpak.txt"} {
		b := read(n)
		if b == nil {
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || (i == 0 && n == "packages_snap.txt") {
				continue
			}
			ver := ""
			if len(f) > 1 {
				ver = f[1]
			}
			src := strings.TrimSuffix(strings.TrimPrefix(n, "packages_"), ".txt")
			kw := strongKW(f[0])
			a.add(TSoftware, f[0], ver, "", "", src, kw)
			if kw != "" {
				a.add(TExec, "Installed package ("+src+")", f[0], "", "version "+ver, "", kw, "live/"+n)
			}
		}
	}
	for _, n := range []string{"services.txt", "timers.txt", "crontabs.txt"} {
		for _, line := range strings.Split(string(read(n)), "\n") {
			if kw := strongKW(line); kw != "" {
				a.add(TExec, "Service / scheduled job", shorten(strings.TrimSpace(line), 250), "", "", "", kw, "live/"+n)
			}
		}
	}
	a.linuxLog("journal", string(read("journal.txt")), "live/journal.txt")
	for _, line := range strings.Split(string(read("journal_kernel.txt")), "\n") {
		if hw := hwMatch(line); hw != "" {
			a.add(THardware, hw, logTime(line), "USB connection in kernel log (all boots)", shorten(strings.TrimSpace(line), 300), "live/journal_kernel.txt")
		}
	}
	for _, line := range strings.Split(string(read("usb_now.txt")), "\n") {
		if hw := hwMatch(line); hw != "" {
			a.add(THardware, hw, "at collection", "connected while collecting (lsusb)", strings.TrimSpace(line), "live/usb_now.txt")
		}
	}
}
