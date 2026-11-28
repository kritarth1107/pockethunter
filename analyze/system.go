package analyze

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/targets"
)

func (a *Analyzer) system() {
	for _, r := range a.rows {
		if r.Status != "OK" {
			continue
		}
		user := userOf(r.Source)
		switch r.Category {
		case "shell-history", "notes", "autostart", "cron", "linux-log", "recent-files", "keyring", "system-config":
			if r.Category == "recent-files" && strings.HasSuffix(strings.ToLower(r.Source), ".lnk") {
				a.windowsRecent(r, user)
				continue
			}
			a.linuxArtifact(r, user)
		case "prefetch":
			name := strings.TrimSuffix(filepath.Base(winBase(r.Source)), ".pf")
			if i := strings.LastIndex(name, "-"); i > 0 {
				name = name[:i]
			}
			if kw := detect.MatchKeyword(name); kw != "" {
				a.add(TExec, "Program was run (Prefetch)", name, a.fmtS(r.Modified), "last run ≈ file time; Windows keeps up to 8 run times inside", "", kw, r.Source)
			}
		case "usb-log":
			a.setupAPI(r)
		case "hosts":
			for _, line := range strings.Split(string(a.read(r)), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if kw := detect.MatchKeyword(line); kw != "" {
					a.add(TNetwork, "hosts file entry", line, "can redirect crypto sites (phishing/blocking)", kw)
				}
			}
		case "powershell-history":
			t := string(a.read(r))
			a.scan(t, r.Source, "PowerShell history", user, false)
			for _, line := range strings.Split(t, "\n") {
				if kw := detect.MatchKeyword(line); kw != "" {
					a.add(TExec, "PowerShell command", strings.TrimSpace(line), "", "", user, kw, r.Source)
				}
			}
		case "sticky-notes":
			if strings.HasSuffix(r.Source, "plum.sqlite") {
				db, done := a.openDB(r)
				if db != nil {
					var all strings.Builder
					a.query(db, r.Source, `SELECT Text FROM Note`, func(v []any) { all.WriteString(s(v[0]) + "\n") })
					done()
					a.scan(all.String(), r.Source, "Sticky Notes", user, false)
				}
			}
		case "notepad-tabs":
			a.scan(detect.Strings(a.read(r)), r.Source, "Notepad unsaved tab", user, false)
		case "timeline":
			if strings.HasSuffix(r.Source, ".db") {
				db, done := a.openDB(r)
				if db != nil {
					a.query(db, r.Source, `SELECT AppId, Payload, StartTime FROM Activity`, func(v []any) {
						t := s(v[0]) + " " + s(v[1])
						if kw := detect.MatchKeyword(t); kw != "" {
							a.add(TExec, "Windows Timeline activity", shorten(appName(s(v[0])), 120), a.fmtT(time.Unix(i64(v[2]), 0)), shorten(s(v[1]), 200), user, kw, r.Source)
						}
					})
					done()
				}
			}
		}
	}
}

func (a *Analyzer) windowsRecent(r ManRow, user string) {
	name := strings.TrimSuffix(winBase(r.Source), ".lnk")
	txt := detect.Strings(a.read(r))
	if kw := detect.MatchKeyword(name); kw != "" || targets.InterestingName(name) != "" {
		a.add(TExec, "Recently opened file", name, a.fmtS(r.Modified), lnkTarget(txt), user, kw, r.Source)
	}
}

func winBase(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func shorten(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var reAppName = regexp.MustCompile(`"application"\s*:\s*"([^"]+)"`)

func appName(js string) string {
	if m := reAppName.FindStringSubmatch(js); m != nil {
		return m[1]
	}
	return js
}

var reWinPath = regexp.MustCompile(`[A-Za-z]:\\[^\n\x00]{3,200}`)

func lnkTarget(txt string) string {
	if m := reWinPath.FindString(txt); m != "" {
		return "target: " + m
	}
	return ""
}

// hwMatch finds hardware-wallet USB IDs in Windows form (VID_2C97&PID_…)
// and Linux form (idVendor=2c97, idProduct=…; lsusb "ID 2c97:…").
func hwMatch(s string) string {
	u := strings.ToUpper(s)
	l := strings.ToLower(s)
	for key, name := range targets.HardwareWalletUSB {
		if strings.Contains(u, key) {
			return name
		}
		vid := strings.ToLower(strings.TrimPrefix(strings.SplitN(key, "&", 2)[0], "VID_"))
		pid := ""
		if i := strings.Index(key, "PID_"); i >= 0 {
			pid = strings.ToLower(key[i+4:])
		}
		if pid == "" {
			if strings.Contains(l, "idvendor="+vid) || strings.Contains(l, "id "+vid+":") {
				return name
			}
		} else if strings.Contains(l, "idvendor="+vid) && strings.Contains(l, "idproduct="+pid) || strings.Contains(l, "id "+vid+":"+pid) {
			return name
		}
	}
	return ""
}

func (a *Analyzer) setupAPI(r ManRow) {
	sc := bufio.NewScanner(bytes.NewReader(a.read(r)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	pending := ""
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "[Device Install") {
			pending = ""
			if hw := hwMatch(line); hw != "" {
				pending = hw + "|" + strings.TrimSpace(line)
			}
			continue
		}
		if pending != "" && strings.Contains(line, "Section start") {
			p := strings.SplitN(pending, "|", 2)
			t := strings.TrimSpace(line[strings.Index(line, "Section start")+len("Section start"):])
			a.add(THardware, p[0], t, "first install of this device on the PC (setupapi.dev.log)", p[1], r.Source)
			pending = ""
		}
	}
}

// ---------------------------------------------------------------- live

func (a *Analyzer) live() {
	files := map[string]ManRow{}
	for _, r := range a.rows {
		if r.Category == "live" && r.Status == "OK" {
			files[filepath.Base(r.Stored)] = r
		}
	}
	var derived map[string][]byte
	if live, _ := a.Meta["Live"].(bool); !live && a.Meta["Layout"] != "android" && a.Meta["Layout"] != "linux" {
		derived = a.offlineDerived()
	}
	read := func(n string) []byte {
		if r, ok := files[n]; ok {
			return a.read(r)
		}
		return derived[n]
	}
	a.liveHives(files)
	if b := read("clipboard.txt"); len(b) > 0 {
		t := string(b)
		a.scan(t, "Clipboard (at collection time)", "Clipboard", "", false)
		a.Meta["Clipboard"] = shorten(strings.TrimSpace(t), 300)
	}
	if b := read("systeminfo.csv"); b != nil {
		recs, _ := csv.NewReader(bytes.NewReader(b)).ReadAll()
		if len(recs) >= 2 {
			for i, h := range recs[0] {
				if i >= len(recs[1]) {
					break
				}
				v := recs[1][i]
				switch h { // fallback only, when the WMI query failed
				case "OS Name":
					if a.Sys.OSName == "" {
						a.Sys.OSName = v
					}
				case "Original Install Date":
					if a.Sys.OSInstallDate == "" {
						a.Sys.OSInstallDate = v
					}
				case "System Boot Time":
					if a.Sys.LastBoot == "" {
						a.Sys.LastBoot = v
					}
				case "System Manufacturer":
					if a.Sys.Manufacturer == "" {
						a.Sys.Manufacturer = v
					}
				case "System Model":
					if a.Sys.Model == "" {
						a.Sys.Model = v
					}
				}
			}
		}
	}
	pids := map[string]string{}
	if b := read("processes.csv"); b != nil {
		r := csv.NewReader(bytes.NewReader(b))
		r.FieldsPerRecord = -1
		recs, _ := r.ReadAll()
		for i, rec := range recs {
			if i == 0 || len(rec) < 2 {
				continue
			}
			pids[rec[1]] = rec[0]
			title := ""
			if len(rec) >= 9 {
				title = rec[8]
			}
			if kw := detect.MatchKeyword(rec[0] + " " + title); kw != "" {
				user := ""
				if len(rec) >= 7 {
					user = rec[6]
				}
				a.add(TExec, "Running process", rec[0], "at collection", "PID "+rec[1]+"; window: "+title, user, kw, "live/processes.csv")
			}
		}
		a.scan(string(b), "Running processes (window titles)", "Live processes", "", false)
	}
	if b := read("netstat.txt"); b != nil {
		pool := map[string]bool{"3333": true, "4444": true, "5555": true, "7777": true, "14433": true, "14444": true, "45560": true, "45700": true}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || (f[0] != "TCP" && f[0] != "UDP") {
				continue
			}
			remote := f[2]
			port := remote[strings.LastIndex(remote, ":")+1:]
			if pool[port] {
				pid := f[len(f)-1]
				a.add(TNetwork, "Connection on a common mining-pool port", remote, fmt.Sprintf("state %s, process %s (PID %s)", f[3], pids[pid], pid), "port "+port)
			}
		}
	}
	if b := read("dns_cache.txt"); b != nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.Contains(line, "Record Name") {
				continue
			}
			i := strings.Index(line, ":")
			if i < 0 {
				continue
			}
			d := strings.ToLower(strings.TrimSpace(line[i+1:]))
			if seen[d] {
				continue
			}
			seen[d] = true
			if kw := detect.MatchKeyword(d); kw != "" {
				a.add(TNetwork, "DNS cache (recently looked up)", d, "", kw)
				a.site(d).InDNS = true
			}
		}
	}
	if b := read("scheduled_tasks.csv"); b != nil {
		r := csv.NewReader(bytes.NewReader(b))
		r.FieldsPerRecord = -1
		recs, _ := r.ReadAll()
		var hdr []string
		for _, rec := range recs {
			if len(rec) > 1 && rec[1] == "TaskName" {
				hdr = rec
				continue
			}
			get := func(name string) string {
				for i, h := range hdr {
					if h == name && i < len(rec) {
						return rec[i]
					}
				}
				return ""
			}
			if kw := detect.MatchKeyword(get("TaskName") + " " + get("Task To Run")); kw != "" {
				a.add(TExec, "Scheduled task", get("TaskName"), get("Last Run Time"), "runs: "+get("Task To Run"), get("Author"), kw, "live/scheduled_tasks.csv")
			}
		}
	}
	for _, n := range []string{"evt_defender.txt", "evt_application.txt", "evt_service_installs.txt"} {
		for _, ev := range events(read(n)) {
			if kw := detect.MatchKeyword(ev.text); kw != "" {
				a.add(TExec, "Event log: "+strings.TrimSuffix(strings.TrimPrefix(n, "evt_"), ".txt"), shorten(ev.desc, 150), ev.date, shorten(ev.text, 400), "", kw, a.liveSrc(n))
			}
		}
	}
	for _, ev := range events(read("evt_pnp_devices.txt")) {
		if hw := hwMatch(ev.text); hw != "" {
			a.add(THardware, hw, ev.date, "device event (Kernel-PnP log)", shorten(ev.desc, 200), a.liveSrc("evt_pnp_devices.txt"))
		}
	}
	if a.Meta["Layout"] == "android" {
		a.androidLive(read)
		return
	}
	a.linuxLive(read)
	a.liveExtras(read, files)
	if b := read("registry.json"); b != nil {
		a.registry(b)
	}
}

type event struct{ date, desc, text string }

func events(b []byte) []event {
	if b == nil {
		return nil
	}
	var out []event
	for _, blk := range strings.Split(string(b), "Event[")[1:] {
		if i := strings.Index(blk, "\n"); i >= 0 {
			blk = blk[i+1:]
		}
		ev := event{text: strings.TrimSpace(blk)}
		for _, line := range strings.Split(blk, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "Date:") {
				ev.date = strings.TrimSpace(strings.TrimPrefix(l, "Date:"))
			}
		}
		if i := strings.Index(blk, "Description:"); i >= 0 {
			ev.desc = strings.Join(strings.Fields(blk[i+12:]), " ")
		}
		out = append(out, ev)
	}
	return out
}

type regKey struct {
	Path     string         `json:"path"`
	Modified string         `json:"modified_utc"`
	Values   map[string]any `json:"values"`
	Subkeys  []*regKey      `json:"subkeys"`
}

func (a *Analyzer) registry(b []byte) {
	var reg struct {
		Installed  []map[string]any `json:"installed_software"`
		USB        []*regKey        `json:"usb_devices"`
		Autoruns   []*regKey        `json:"autoruns"`
		UserAssist []*regKey        `json:"userassist"`
		User       []*regKey        `json:"user_activity"`
		System     []*regKey        `json:"system_extra"`
	}
	if err := json.Unmarshal(b, &reg); err != nil {
		a.errf("registry.json: %v", err)
		return
	}
	a.registryExtras(reg.User, reg.System)
	for _, e := range reg.Installed {
		g := func(k string) string { return s(e[k]) }
		kw := detect.MatchKeyword(g("DisplayName") + " " + g("Publisher"))
		a.add(TSoftware, g("DisplayName"), g("DisplayVersion"), g("Publisher"), g("InstallDate"), g("InstallLocation"), kw)
		if kw != "" {
			a.add(TExec, "Installed program", g("DisplayName"), g("InstallDate"), "version "+g("DisplayVersion")+"; "+g("InstallLocation"), userOf(g("InstallLocation")), kw, "registry: "+g("key"))
		}
	}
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
	for _, root := range reg.USB {
		walk(root, func(k *regKey) {
			hw := hwMatch(k.Path)
			if hw == "" || len(k.Values) == 0 {
				return
			}
			desc := s(k.Values["FriendlyName"])
			if desc == "" {
				desc = s(k.Values["DeviceDesc"])
			}
			a.add(THardware, hw, a.fmtS(k.Modified), "USB device registry key (time = last change, usually last connection)", desc+" — "+k.Path, "registry")
		})
	}
	for _, root := range reg.Autoruns {
		walk(root, func(k *regKey) {
			for n, v := range k.Values {
				if kw := detect.MatchKeyword(n + " " + s(v)); kw != "" {
					a.add(TExec, "Starts with Windows (Run key)", n, a.fmtS(k.Modified), s(v), "", kw, "registry: "+k.Path)
				}
			}
		})
	}
	for _, root := range reg.UserAssist {
		walk(root, func(k *regKey) {
			for n, v := range k.Values {
				name := rot13(n)
				kw := detect.MatchKeyword(name)
				if kw == "" {
					continue
				}
				count, last := userAssistData(s(v))
				a.add(TExec, "Program run by user (UserAssist)", name, a.fmtT(last), fmt.Sprintf("run count %d", count), "", kw, "registry: "+k.Path)
			}
		})
	}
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

func userAssistData(v string) (int, time.Time) {
	b, err := hex.DecodeString(strings.TrimPrefix(v, "hex:"))
	if err != nil || len(b) < 68 {
		return 0, time.Time{}
	}
	count := int(binary.LittleEndian.Uint32(b[4:8]))
	ft := int64(binary.LittleEndian.Uint64(b[60:68]))
	if ft == 0 {
		return count, time.Time{}
	}
	return count, time.Unix(0, (ft-116444736000000000)*100)
}

var _ = os.Stat
