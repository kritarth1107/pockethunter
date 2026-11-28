package analyze

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/hive"
	"github.com/kritarth1107/pockethunter/winlog"
)

// Boot mode (and removed disks): Windows was not running, so the collector
// copied registry hives and event logs as files. offlineDerived turns them
// into the same inputs live mode produces (registry.json and the wevtutil
// text logs), so every live-mode table is filled the same way. It also
// returns rows only the raw files give (Amcache, BAM, Wi-Fi events).
func (a *Analyzer) offlineDerived() map[string][]byte {
	out := map[string][]byte{}
	hives := map[string]ManRow{} // "system", "software", "ntuser:<user>", "amcache"
	var logs []ManRow
	logFiles := map[string]bool{}
	for _, r := range a.rows {
		if r.Status != "OK" {
			continue
		}
		switch r.Category {
		case "registry-hive":
			base := strings.ToLower(filepath.Base(filepath.FromSlash(r.Stored)))
			if strings.HasSuffix(base, ".log1") || strings.HasSuffix(base, ".log2") || strings.HasSuffix(base, ".log") {
				logFiles[strings.ToLower(r.Stored)] = true
				continue
			}
			switch base {
			case "system", "software", "amcache.hve":
				hives[strings.TrimSuffix(base, ".hve")] = r
			case "ntuser.dat":
				hives["ntuser:"+userOfPath(r.Source)] = r
			}
		case "event-log":
			logs = append(logs, r)
		case "wifi-profile":
			a.wifiProfile(r)
		}
	}
	open := func(r ManRow) *hive.Hive {
		p := a.path(r.Stored)
		var lg []string
		for _, ext := range []string{".LOG1", ".LOG2", ".LOG"} {
			for _, c := range []string{r.Stored + ext, r.Stored + strings.ToLower(ext)} {
				if logFiles[strings.ToLower(c)] {
					lg = append(lg, a.path(c))
					break
				}
			}
		}
		h, err := hive.Open(p, lg...)
		if err != nil {
			a.errf("registry hive %s: %v", r.Stored, err)
			return nil
		}
		if h.Recover != "" {
			a.errf("registry hive %s: %s", r.Stored, h.Recover)
		}
		return h
	}
	if len(hives) > 0 {
		if b := a.offlineRegistry(hives, open); b != nil {
			out["registry.json"] = b
		}
	}
	for name, b := range a.offlineLogs(logs) {
		out[name] = b
	}
	return out
}

// userOfPath returns the profile folder name after "Users" in a path.
func userOfPath(p string) string {
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "Users") {
			return parts[i+1]
		}
	}
	return "unknown"
}

var userActivityKeys = []struct {
	path  string
	depth int
}{
	{`Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`, 0},
	{`Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, 0},
	{`Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`, 0},
	{`Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`, 1},
	{`Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`, 1},
	{`Software\Microsoft\Terminal Server Client\Servers`, 1},
	{`Software\SimonTatham\PuTTY\Sessions`, 1},
	{`Software\SimonTatham\PuTTY\SshHostKeys`, 0},
	{`Software\Martin Prikryl\WinSCP 2\Sessions`, 1},
	{`Software\Microsoft\IdentityCRL\UserExtendedProperties`, 1},
	{`Software\Microsoft\OneDrive\Accounts`, 1},
	{`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, 0},
	{`Software\Microsoft\Office\16.0\Common\Identity\Identities`, 1},
}

func (a *Analyzer) offlineRegistry(hives map[string]ManRow, open func(ManRow) *hive.Hive) []byte {
	reg := map[string]any{}
	var installed []map[string]any
	var usb, autoruns, userassist, user, system []*hive.Key
	uninstall := func(h *hive.Hive, path, label string) {
		for _, sub := range h.Subkeys(path) {
			k := path + `\` + sub
			e := map[string]any{"key": label + `\` + k}
			for _, f := range []string{"DisplayName", "DisplayVersion", "Publisher", "InstallDate", "InstallLocation", "UninstallString"} {
				if v := h.String(k, f); v != "" {
					e[f] = v
				}
			}
			if d := h.Dump(k, 0, ""); d.Modified != "" {
				e["KeyModifiedUTC"] = d.Modified
			}
			if e["DisplayName"] != nil {
				installed = append(installed, e)
			}
		}
	}
	sids := map[string]string{} // profile folder (lower case) -> SID
	if r, ok := hives["software"]; ok {
		if h := open(r); h != nil {
			pl := `Microsoft\Windows NT\CurrentVersion\ProfileList`
			for _, sid := range h.Subkeys(pl) {
				if p := h.String(pl+`\`+sid, "ProfileImagePath"); p != "" {
					sids[strings.ToLower(userOfPath(p))] = sid
				}
			}
			uninstall(h, `Microsoft\Windows\CurrentVersion\Uninstall`, "SOFTWARE")
			uninstall(h, `WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "SOFTWARE")
			for _, p := range []string{`Microsoft\Windows\CurrentVersion\Run`, `Microsoft\Windows\CurrentVersion\RunOnce`, `WOW6432Node\Microsoft\Windows\CurrentVersion\Run`} {
				autoruns = append(autoruns, h.Dump(p, 0, "SOFTWARE"))
			}
			system = append(system, h.Dump(`Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`, 1, "SOFTWARE"),
				h.Dump(pl, 1, "SOFTWARE"), h.Dump(`Microsoft\Windows Defender\Exclusions`, 1, "SOFTWARE"))
			h.Close()
		}
	}
	if r, ok := hives["system"]; ok {
		if h := open(r); h != nil {
			cs := h.ControlSet()
			for _, e := range []string{"USB", "USBSTOR", "HID"} {
				usb = append(usb, h.Dump(cs+`\Enum\`+e, 2, "SYSTEM"))
			}
			system = append(system, h.Dump(cs+`\Control\Windows`, 0, "SYSTEM"), h.Dump(`MountedDevices`, 0, "SYSTEM"))
			a.bam(h, cs)
			h.Close()
		}
	}
	var names []string
	for k := range hives {
		if strings.HasPrefix(k, "ntuser:") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		h := open(hives[k])
		if h == nil {
			continue
		}
		u := strings.TrimPrefix(k, "ntuser:")
		label := sids[strings.ToLower(u)]
		if label == "" {
			label = "user " + u
		}
		uninstall(h, `Software\Microsoft\Windows\CurrentVersion\Uninstall`, label)
		for _, p := range []string{`Software\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\RunOnce`} {
			autoruns = append(autoruns, h.Dump(p, 0, label))
		}
		userassist = append(userassist, h.Dump(`Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`, 2, label))
		for _, uk := range userActivityKeys {
			user = append(user, h.Dump(uk.path, uk.depth, label))
		}
		h.Close()
	}
	if r, ok := hives["amcache"]; ok {
		if h := open(r); h != nil {
			a.amcache(h, r.Stored)
			h.Close()
		}
	}
	reg["installed_software"] = installed
	reg["usb_devices"] = usb
	reg["autoruns"] = autoruns
	reg["userassist"] = userassist
	reg["user_activity"] = user
	reg["system_extra"] = system
	reg["source"] = "derived by the analyzer from registry hive files (Windows was not running)"
	b, err := json.Marshal(reg)
	if err != nil {
		return nil
	}
	return b
}

// bam lists programs the Background Activity Moderator recorded as run,
// with the last run time (Windows 10 1709 and later).
func (a *Analyzer) bam(h *hive.Hive, cs string) {
	for _, base := range []string{cs + `\Services\bam\State\UserSettings`, cs + `\Services\bam\UserSettings`} {
		for _, sid := range h.Subkeys(base) {
			k := h.Dump(base+`\`+sid, 0, "")
			for name, v := range k.Values {
				if !strings.Contains(name, `\`) {
					continue
				}
				when := ""
				if s, ok := v.(string); ok && strings.HasPrefix(s, "hex:") {
					if raw := hexBytes(s); len(raw) >= 8 {
						when = a.fmtT(hive.FileTime(binary.LittleEndian.Uint64(raw)))
					}
				}
				kw := detect.MatchKeyword(name)
				if kw != "" {
					a.add(TExec, "Program run (BAM, last run time)", name, when, "user SID "+sid, "", kw, "registry: SYSTEM\\"+base+`\`+sid)
				}
			}
		}
	}
}

// amcache lists programs Windows inventoried (installed or just present).
func (a *Analyzer) amcache(h *hive.Hive, src string) {
	for _, sub := range h.Subkeys(`Root\InventoryApplication`) {
		k := `Root\InventoryApplication\` + sub
		name := h.String(k, "Name")
		if name == "" {
			continue
		}
		pub, ver := h.String(k, "Publisher"), h.String(k, "Version")
		kw := detect.MatchKeyword(name + " " + pub)
		a.add(TSoftware, name, ver, pub, h.String(k, "InstallDate"), h.String(k, "RootDirPath"), kw)
		if kw != "" {
			a.add(TExec, "Program known to Windows (Amcache)", name, h.String(k, "InstallDate"), "version "+ver+"; "+h.String(k, "RootDirPath"), "", kw, src)
		}
	}
	for _, sub := range h.Subkeys(`Root\InventoryApplicationFile`) {
		k := `Root\InventoryApplicationFile\` + sub
		p := h.String(k, "LowerCaseLongPath")
		if p == "" {
			continue
		}
		if kw := detect.MatchKeyword(p + " " + h.String(k, "Publisher") + " " + h.String(k, "ProductName")); kw != "" {
			d := h.Dump(k, 0, "")
			a.add(TExec, "Program file seen by Windows (Amcache)", p, a.fmtS(d.Modified), "product "+h.String(k, "ProductName")+"; SHA-1 "+strings.TrimPrefix(h.String(k, "FileId"), "0000"), "", kw, src)
		}
	}
}

// offlineLogs renders copied .evtx files as the text logs live mode saves.
func (a *Analyzer) offlineLogs(rows []ManRow) map[string][]byte {
	type rule struct {
		file, out string
		ids       map[int]bool
		max       int
	}
	set := func(ids ...int) map[int]bool {
		m := map[int]bool{}
		for _, i := range ids {
			m[i] = true
		}
		return m
	}
	rules := []rule{
		{"security.evtx", "evt_logons.txt", set(4624, 4625, 4648, 4720, 4732), 3000},
		{"system.evtx", "evt_service_installs.txt", set(7045), 500},
		{"application.evtx", "evt_application.txt", nil, 3000},
		{"microsoft-windows-windows defender%4operational.evtx", "evt_defender.txt", nil, 1000},
		{"microsoft-windows-kernel-pnp%4configuration.evtx", "evt_pnp_devices.txt", nil, 3000},
		{"microsoft-windows-terminalservices-localsessionmanager%4operational.evtx", "evt_rdp.txt", set(21, 22, 24, 25), 1000},
		{"microsoft-windows-terminalservices-remoteconnectionmanager%4operational.evtx", "evt_rdp.txt", set(1149), 1000},
		{"microsoft-windows-powershell%4operational.evtx", "evt_powershell.txt", set(4104), 1000},
		{"microsoft-windows-bits-client%4operational.evtx", "evt_bits_downloads.txt", nil, 1000},
	}
	out := map[string][]byte{}
	for _, r := range rows {
		base := strings.ToLower(filepath.Base(filepath.FromSlash(r.Stored)))
		if base == "microsoft-windows-wlan-autoconfig%4operational.evtx" {
			a.wifiEvents(r)
			continue
		}
		for _, ru := range rules {
			if ru.file != base {
				continue
			}
			ids := ru.ids
			evs, err := winlog.Read(a.path(r.Stored), func(e *winlog.Event) bool { return ids == nil || ids[e.ID] }, ru.max)
			if err != nil {
				a.errf("event log %s: %v", r.Stored, err)
				continue
			}
			out[ru.out] = append(out[ru.out], winlog.Text(evs, a.fmtT)...)
			if a.derivedSrc == nil {
				a.derivedSrc = map[string]string{}
			}
			a.derivedSrc[ru.out] = strings.TrimPrefix(a.derivedSrc[ru.out]+", ", ", ") + r.Stored
		}
	}
	return out
}

// wifiEvents lists Wi-Fi networks the PC connected to (WLAN-AutoConfig 8001).
func (a *Analyzer) wifiEvents(r ManRow) {
	evs, err := winlog.Read(a.path(r.Stored), func(e *winlog.Event) bool { return e.ID == 8001 }, 2000)
	if err != nil {
		a.errf("event log %s: %v", r.Stored, err)
		return
	}
	type g struct {
		first, last time.Time
		n           int
		auth        string
	}
	seen := map[string]*g{}
	var order []string
	for _, e := range evs {
		ssid := e.Get("SSID")
		if ssid == "" {
			continue
		}
		x := seen[ssid]
		if x == nil {
			x = &g{first: e.Time, auth: e.Get("AuthenticationAlgorithm")}
			seen[ssid] = x
			order = append(order, ssid)
		}
		x.n++
		x.last = e.Time
	}
	for _, s := range order {
		x := seen[s]
		a.add(TRemote, "Wi-Fi connected (event log)", s, a.fmtT(x.last), fmt.Sprintf("%d connection(s), first %s; security %s", x.n, a.fmtT(x.first), x.auth), "", r.Stored)
	}
}

// wifiProfile reads a saved Wi-Fi profile XML copied from the disk. Offline
// the password is encrypted with the PC's system key and is not shown.
func (a *Analyzer) wifiProfile(r ManRow) {
	t := string(a.read(r))
	ssid := firstSub(reXMLTag("name"), t)
	if ssid == "" {
		return
	}
	d := "security " + firstSub(reXMLTag("authentication"), t)
	if key := firstSub(reXMLTag("keyMaterial"), t); key != "" {
		if reProtected.MatchString(t) {
			d += "; password saved (encrypted by Windows, readable only on the running PC)"
		} else {
			d += "; saved password: " + key
		}
	}
	a.add(TRemote, "Wi-Fi network saved", ssid, "", d, "", r.Stored)
}

var reProtected = regexp.MustCompile(`<protected>\s*true\s*</protected>`)

// liveHives reads Amcache and BAM from the copies live mode saves with
// esentutl / reg save.
func (a *Analyzer) liveHives(files map[string]ManRow) {
	if r, ok := files["Amcache.hve"]; ok {
		if h, err := hive.Open(a.path(r.Stored)); err == nil {
			a.amcache(h, r.Stored)
			h.Close()
		}
	}
	if r, ok := files["SYSTEM.hiv"]; ok {
		if h, err := hive.Open(a.path(r.Stored)); err == nil {
			a.bam(h, h.ControlSet())
			h.Close()
		}
	}
}

// liveSrc names where a live-data file came from: the live folder, or the
// event log file it was derived from (boot mode).
func (a *Analyzer) liveSrc(name string) string {
	if s := a.derivedSrc[name]; s != "" {
		return s
	}
	return "live/" + name
}
