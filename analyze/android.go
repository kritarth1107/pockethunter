package analyze

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/kritarth1107/pockethunter/detect"
)

var (
	rePkgLine    = regexp.MustCompile(`^package:(\S+?\.apk)=([A-Za-z0-9_.]+)(?:\s+installer=(\S+))?(?:\s+uid:(\d+))?`)
	rePkgDump    = regexp.MustCompile(`Package \[([A-Za-z0-9_.]+)\]`)
	reAccount    = regexp.MustCompile(`Account \{name=([^,]+), type=([^}]+)\}`)
	reUsage      = regexp.MustCompile(`package=([A-Za-z0-9_.]+).*?lastTimeUsed="([^"]+)"(?:.*?totalTimeUsed="([^"]+)")?`)
	reWifiSSID   = regexp.MustCompile(`SSID: "([^"]+)"`)
	reSMSRow     = regexp.MustCompile(`address=([^,]*), .*?body=(.*)$`)
	reNotifTitle = regexp.MustCompile(`android\.(?:title|text|bigText)=(.*)`)
)

// androidLive parses data collected from a phone over adb.
func (a *Analyzer) androidLive(read func(string) []byte) {
	installed := map[string][2]string{} // package -> first install, last update
	cur := ""
	for _, l := range strings.Split(string(read("packages_dump.txt")), "\n") {
		if m := rePkgDump.FindStringSubmatch(l); m != nil {
			cur = m[1]
			continue
		}
		t := strings.TrimSpace(l)
		if v := installed[cur]; cur != "" {
			if strings.HasPrefix(t, "firstInstallTime=") {
				v[0] = strings.TrimPrefix(t, "firstInstallTime=")
			}
			if strings.HasPrefix(t, "lastUpdateTime=") {
				v[1] = strings.TrimPrefix(t, "lastUpdateTime=")
			}
			installed[cur] = v
		}
	}
	for _, l := range strings.Split(string(read("packages.txt")), "\n") {
		m := rePkgLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		pkg, path, installer := m[2], m[1], m[3]
		if installer == "" || installer == "null" {
			installer = "sideloaded / preinstalled"
		}
		dates := installed[pkg]
		kw := appKW(pkg)
		a.add(TSoftware, pkg, "", "Android app ("+installer+")", dates[0], path, kw)
		if kw != "" {
			a.add(TWallets, "Phone app", pkg, "", "Android", pkg, "", "installed "+dash(dates[0]), "", "installed from "+installer+"; last update "+dash(dates[1]))
			a.add(TExec, "Crypto app installed on phone", pkg, dates[0], "from "+installer, "", kw, "live/packages.txt")
		}
	}
	for _, m := range reAccount.FindAllStringSubmatch(string(read("accounts.txt")), -1) {
		a.add(TAccounts, "Account on phone", strings.TrimSpace(m[2]), "", strings.TrimSpace(m[1]), "", "live/accounts.txt")
	}
	seenUse := map[string]bool{}
	for _, m := range reUsage.FindAllStringSubmatch(string(read("usagestats.txt")), -1) {
		if kw := appKW(m[1]); kw != "" && !seenUse[m[1]] {
			seenUse[m[1]] = true
			a.add(TExec, "Crypto app used on phone (usage stats)", m[1], m[2], "total time "+dash(m[3]), "", kw, "live/usagestats.txt")
		}
	}
	notif := string(read("notifications.txt"))
	for _, m := range reNotifTitle.FindAllStringSubmatch(notif, -1) {
		if kw := detect.MatchKeyword(m[1]); kw != "" {
			a.add(TBrowser, "Phone notification", "Android", "", "", "", "", strings.TrimSpace(m[1]), kw)
		}
	}
	a.scan(notif, "Phone notifications", "Phone notifications", "", false)
	for _, s := range uniqSub(reWifiSSID.FindAllStringSubmatch(string(read("wifi.txt")), -1)) {
		a.add(TRemote, "Wi-Fi network saved (phone)", s, "", "", "", "live/wifi.txt")
	}
	sms := string(read("sms.txt"))
	if !strings.Contains(sms, "Permission Denial") {
		for _, l := range strings.Split(sms, "\n") {
			if m := reSMSRow.FindStringSubmatch(l); m != nil {
				if kw := detect.MatchKeyword(m[1] + " " + m[2]); kw != "" {
					a.add(TMail, "", "SMS from "+m[1], "phone", shorten(m[2], 200), kw, "live/sms.txt")
				}
			}
		}
		a.scan(sms, "Phone SMS", "Phone SMS", "", false)
	}
	a.linuxLog("logcat", string(read("logcat.txt")), "live/logcat.txt")
	for _, l := range strings.Split(string(read("processes.txt")), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 {
			if kw := appKW(f[2]); kw != "" {
				a.add(TExec, "Running app on phone", f[2], "at collection", "PID "+f[1], f[0], kw, "live/processes.txt")
			}
		}
	}
	if n := len(a.Tables[TWallets].Rows); n > 0 {
		a.logf("  phone: %d crypto app(s)", n)
	}
	_ = fmt.Sprint
}

// uniq for regex submatch lists (first group).
func uniqSub(ms [][]string) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m[1])
	}
	return uniq(out)
}

// appKW matches crypto words in an Android package name. Unlike Linux
// packages, "wallet" and "crypto" are meaningful here (com.wallet.crypto.trustapp);
// Android's own system packages are ignored.
func appKW(pkg string) string {
	if strings.HasPrefix(pkg, "com.android.") || strings.HasPrefix(pkg, "android.") {
		return ""
	}
	return detect.MatchKeyword(strings.NewReplacer(".", " ", "_", " ").Replace(pkg))
}
