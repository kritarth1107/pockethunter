//go:build windows

package collect

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Built-in Windows commands only; nothing is installed or left behind.
var liveCommands = []struct {
	file string
	exe  string
	args []string
}{
	{"processes.csv", "tasklist.exe", []string{"/v", "/fo", "csv"}},
	{"netstat.txt", "netstat.exe", []string{"-ano"}},
	{"dns_cache.txt", "ipconfig.exe", []string{"/displaydns"}},
	{"ipconfig.txt", "ipconfig.exe", []string{"/all"}},
	{"systeminfo.csv", "systeminfo.exe", []string{"/fo", "csv"}},
	{"scheduled_tasks.csv", "schtasks.exe", []string{"/query", "/fo", "csv", "/v"}},
	{"local_users.txt", "net.exe", []string{"user"}},
	{"evt_defender.txt", "wevtutil.exe", []string{"qe", "Microsoft-Windows-Windows Defender/Operational", "/f:text", "/c:1000", "/rd:true"}},
	{"evt_application.txt", "wevtutil.exe", []string{"qe", "Application", "/f:text", "/c:3000", "/rd:true"}},
	{"evt_service_installs.txt", "wevtutil.exe", []string{"qe", "System", "/q:*[System[(EventID=7045)]]", "/f:text", "/c:500", "/rd:true"}},
	{"evt_pnp_devices.txt", "wevtutil.exe", []string{"qe", "Microsoft-Windows-Kernel-PnP/Configuration", "/f:text", "/c:3000", "/rd:true"}},
	{"evt_logons.txt", "wevtutil.exe", []string{"qe", "Security", "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4720 or EventID=4732)]]", "/f:text", "/c:3000", "/rd:true"}},
	{"evt_rdp.txt", "wevtutil.exe", []string{"qe", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "/f:text", "/c:1000", "/rd:true"}},
	{"evt_powershell.txt", "wevtutil.exe", []string{"qe", "Microsoft-Windows-PowerShell/Operational", "/q:*[System[(EventID=4104)]]", "/f:text", "/c:1000", "/rd:true"}},
	{"evt_bits_downloads.txt", "wevtutil.exe", []string{"qe", "Microsoft-Windows-Bits-Client/Operational", "/f:text", "/c:1000", "/rd:true"}},
	{"arp.txt", "arp.exe", []string{"-a"}},
	{"routes.txt", "route.exe", []string{"print"}},
	{"shares.txt", "net.exe", []string{"share"}},
	{"mapped_drives.txt", "net.exe", []string{"use"}},
	{"administrators.txt", "net.exe", []string{"localgroup", "administrators"}},
	{"sessions.txt", "quser.exe", nil},
	{"wifi_profiles.txt", "netsh.exe", []string{"wlan", "show", "profiles"}},
	{"wifi_interfaces.txt", "netsh.exe", []string{"wlan", "show", "interfaces"}},
	{"wifi_nearby.txt", "netsh.exe", []string{"wlan", "show", "networks", "mode=bssid"}},
	{"bitlocker.txt", "manage-bde.exe", []string{"-status"}},
	{"time_sync.txt", "w32tm.exe", []string{"/query", "/status"}},
	{"drivers.csv", "driverquery.exe", []string{"/fo", "csv"}},
}

// psLive are read-only PowerShell queries (built into Windows).
var psLive = []struct{ file, script string }{
	{"store_apps.txt", "Get-AppxPackage -AllUsers | Select-Object Name,Version,InstallLocation | Format-Table -AutoSize | Out-String -Width 400"},
	{"defender_settings.txt", "Get-MpPreference | Select-Object Exclusion*,DisableRealtimeMonitoring | Format-List | Out-String -Width 400"},
	{"defender_threats.txt", "Get-MpThreatDetection | Format-List | Out-String -Width 400"},
	{"program_folders.txt", "Get-ChildItem 'C:\\Program Files','C:\\Program Files (x86)','C:\\ProgramData',\"$env:LOCALAPPDATA\\Programs\" -Directory -ErrorAction SilentlyContinue | Select-Object FullName,CreationTime,LastWriteTime | Format-Table -AutoSize | Out-String -Width 400"},
}

func (c *Collector) collectLive() {
	dir := filepath.Join(c.cfg.OutDir, "live")
	os.MkdirAll(dir, 0o755)
	sys32 := filepath.Join(os.Getenv("SystemRoot"), "System32")

	// Clipboard first: it changes the moment anyone copies something.
	if txt, err := clipboardText(); err == nil {
		c.saveLive(dir, "clipboard.txt", "clipboard", []byte(txt))
	} else {
		c.liveNotes = append(c.liveNotes, "clipboard: "+err.Error())
	}

	for _, lc := range liveCommands {
		c.tick("running " + lc.exe + " " + strings.Join(lc.args, " "))
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		cmd := exec.CommandContext(ctx, filepath.Join(sys32, lc.exe), lc.args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.Output()
		cancel()
		if err != nil && len(out) == 0 {
			c.liveNotes = append(c.liveNotes, fmt.Sprintf("%s: %v", lc.file, err))
			continue
		}
		c.saveLive(dir, lc.file, "command: "+lc.exe+" "+fmt.Sprint(lc.args), out)
	}

	c.tick("reading registry (software, USB devices, autoruns)")
	reg := map[string]any{}
	reg["installed_software"] = installedSoftware()
	reg["usb_devices"] = []any{
		dumpKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\USB`, 2),
		dumpKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\USBSTOR`, 2),
		dumpKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\HID`, 2),
	}
	var autoruns, userassist []any
	for _, p := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`} {
		autoruns = append(autoruns, dumpKey(registry.LOCAL_MACHINE, p, 0))
	}
	for _, sid := range loadedUserSIDs() {
		for _, p := range []string{`Software\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\RunOnce`} {
			autoruns = append(autoruns, dumpKey(registry.USERS, sid+`\`+p, 0))
		}
		userassist = append(userassist, dumpKey(registry.USERS, sid+`\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`, 2))
	}
	reg["autoruns"] = autoruns
	reg["userassist"] = userassist
	var user []any
	for _, sid := range loadedUserSIDs() {
		for _, k := range []struct {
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
		} {
			user = append(user, dumpKey(registry.USERS, sid+`\`+k.path, k.depth))
		}
	}
	reg["user_activity"] = user
	reg["system_extra"] = []any{
		dumpKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`, 1),
		dumpKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, 1),
		dumpKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Exclusions`, 1),
		dumpKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Windows`, 0),
		dumpKey(registry.LOCAL_MACHINE, `SYSTEM\MountedDevices`, 0),
	}
	b, _ := json.MarshalIndent(reg, "", " ")
	c.saveLive(dir, "registry.json", "registry (installed software, USB, autoruns, UserAssist)", b)
	for _, q := range psLive {
		c.tick("PowerShell: " + q.file)
		ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", q.script)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, _ := cmd.Output()
		cancel()
		if len(out) > 0 {
			c.saveLive(dir, q.file, "powershell: "+q.script, out)
		}
	}
	c.wifiExport(dir)
	if !c.cfg.NoDeep {
		c.deepCopies(dir)
	}
	c.logf("live data saved (%d commands + PowerShell + registry + clipboard)", len(liveCommands))
}

// wifiExport saves every Wi-Fi profile (network name and, with
// administrator rights, the saved password) as XML.
func (c *Collector) wifiExport(dir string) {
	wdir := filepath.Join(dir, "wifi")
	os.MkdirAll(wdir, 0o755)
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe"), "wlan", "export", "profile", "key=clear", "folder="+wdir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Run()
	c.recordDir(wdir, "netsh wlan export profile key=clear")
}

// deepCopies saves full copies for other forensic tools: registry hives
// (reg save), event logs (wevtutil epl) and locked databases (esentutl
// /vss: SRUM app/network usage, Amcache program history). These are only
// written to the pen drive.
func (c *Collector) deepCopies(dir string) {
	sys32 := filepath.Join(os.Getenv("SystemRoot"), "System32")
	run := func(source string, exe string, args ...string) {
		c.tick(source)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(sys32, exe), args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if out, err := cmd.CombinedOutput(); err != nil {
			c.liveNotes = append(c.liveNotes, fmt.Sprintf("%s: %v %s", source, err, strings.TrimSpace(string(out))))
		}
	}
	hives := filepath.Join(dir, "hives")
	os.MkdirAll(hives, 0o755)
	run("saving registry hive SYSTEM", "reg.exe", "save", `HKLM\SYSTEM`, filepath.Join(hives, "SYSTEM.hiv"), "/y")
	run("saving registry hive SOFTWARE", "reg.exe", "save", `HKLM\SOFTWARE`, filepath.Join(hives, "SOFTWARE.hiv"), "/y")
	for _, sid := range loadedUserSIDs() {
		run("saving user registry "+sid, "reg.exe", "save", `HKU\`+sid, filepath.Join(hives, "NTUSER_"+sid+".hiv"), "/y")
		run("saving user registry (classes) "+sid, "reg.exe", "save", `HKU\`+sid+"_Classes", filepath.Join(hives, "UsrClass_"+sid+".hiv"), "/y")
	}
	c.recordDir(hives, "reg save (registry hives)")
	evtx := filepath.Join(dir, "evtx")
	os.MkdirAll(evtx, 0o755)
	for _, l := range []string{"Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational",
		"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-Windows Defender/Operational",
		"Microsoft-Windows-Bits-Client/Operational", "Microsoft-Windows-Kernel-PnP/Configuration", "Microsoft-Windows-WLAN-AutoConfig/Operational"} {
		name := strings.NewReplacer("/", "_", " ", "_").Replace(l) + ".evtx"
		run("exporting event log "+l, "wevtutil.exe", "epl", l, filepath.Join(evtx, name))
	}
	c.recordDir(evtx, "wevtutil epl (full event logs)")
	locked := filepath.Join(dir, "system_db")
	os.MkdirAll(locked, 0o755)
	win := os.Getenv("SystemRoot")
	for _, f := range []string{filepath.Join(win, "System32", "sru", "SRUDB.dat"), filepath.Join(win, "appcompat", "Programs", "Amcache.hve")} {
		run("copying "+filepath.Base(f)+" (shadow copy)", "esentutl.exe", "/y", "/vss", f, "/d", filepath.Join(locked, filepath.Base(f)))
	}
	c.recordDir(locked, "esentutl /y /vss (SRUM, Amcache)")
}

// recordDir hashes files written straight to the pen drive by a command.
func (c *Collector) recordDir(dir, source string) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		sum, _ := hashFile(p)
		fi, _ := os.Stat(p)
		rel, _ := filepath.Rel(c.cfg.OutDir, p)
		c.counts["live"]++
		c.record("live", source+": "+d.Name(), filepath.ToSlash(rel), fi, sum, "OK")
		return nil
	})
}

// ---- registry

type regKey struct {
	Path     string         `json:"path"`
	Modified string         `json:"modified_utc,omitempty"`
	Values   map[string]any `json:"values,omitempty"`
	Subkeys  []*regKey      `json:"subkeys,omitempty"`
	Error    string         `json:"error,omitempty"`
}

func dumpKey(root registry.Key, path string, depth int) *regKey {
	rk := &regKey{Path: path}
	k, err := registry.OpenKey(root, path, registry.READ|registry.WOW64_64KEY)
	if err != nil {
		rk.Error = err.Error()
		return rk
	}
	defer k.Close()
	if st, err := k.Stat(); err == nil {
		rk.Modified = st.ModTime().UTC().Format(time.RFC3339)
	}
	if names, err := k.ReadValueNames(-1); err == nil && len(names) > 0 {
		rk.Values = map[string]any{}
		for _, n := range names {
			rk.Values[n] = readValue(k, n)
		}
	}
	if depth > 0 {
		subs, _ := k.ReadSubKeyNames(-1)
		for _, s := range subs {
			rk.Subkeys = append(rk.Subkeys, dumpKey(root, path+`\`+s, depth-1))
		}
	}
	return rk
}

func readValue(k registry.Key, name string) any {
	buf := make([]byte, 0)
	n, typ, err := k.GetValue(name, buf)
	if err != nil && n == 0 {
		return nil
	}
	buf = make([]byte, n)
	n, typ, err = k.GetValue(name, buf)
	if err != nil {
		return nil
	}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		s, _, _ := k.GetStringValue(name)
		return s
	case registry.MULTI_SZ:
		s, _, _ := k.GetStringsValue(name)
		return s
	case registry.DWORD, registry.QWORD:
		v, _, _ := k.GetIntegerValue(name)
		return v
	}
	if len(buf) > 4096 {
		buf = buf[:4096]
	}
	return "hex:" + hex.EncodeToString(buf)
}

func installedSoftware() []map[string]any {
	var out []map[string]any
	type src struct {
		root registry.Key
		path string
		flag uint32
	}
	srcs := []src{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_32KEY},
	}
	for _, sid := range loadedUserSIDs() {
		srcs = append(srcs, src{registry.USERS, sid + `\Software\Microsoft\Windows\CurrentVersion\Uninstall`, 0})
	}
	for _, s := range srcs {
		k, err := registry.OpenKey(s.root, s.path, registry.READ|s.flag)
		if err != nil {
			continue
		}
		subs, _ := k.ReadSubKeyNames(-1)
		for _, sub := range subs {
			sk, err := registry.OpenKey(k, sub, registry.READ)
			if err != nil {
				continue
			}
			e := map[string]any{"key": s.path + `\` + sub}
			for _, f := range []string{"DisplayName", "DisplayVersion", "Publisher", "InstallDate", "InstallLocation", "UninstallString"} {
				if v, _, err := sk.GetStringValue(f); err == nil {
					e[f] = v
				}
			}
			if st, err := sk.Stat(); err == nil {
				e["KeyModifiedUTC"] = st.ModTime().UTC().Format(time.RFC3339)
			}
			sk.Close()
			if e["DisplayName"] != nil {
				out = append(out, e)
			}
		}
		k.Close()
	}
	return out
}

func loadedUserSIDs() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, s := range subs {
		if len(s) > 8 && s[:8] == "S-1-5-21" && filepath.Ext(s) != "_Classes" {
			out = append(out, s)
		}
	}
	return out
}

// ---- clipboard

var (
	user32           = windows.NewLazySystemDLL("user32.dll")
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	pOpenClipboard   = user32.NewProc("OpenClipboard")
	pCloseClipboard  = user32.NewProc("CloseClipboard")
	pGetClipboardDat = user32.NewProc("GetClipboardData")
	pGlobalLock      = kernel32.NewProc("GlobalLock")
	pGlobalUnlock    = kernel32.NewProc("GlobalUnlock")
)

func clipboardText() (string, error) {
	if r, _, err := pOpenClipboard.Call(0); r == 0 {
		return "", fmt.Errorf("open clipboard: %v", err)
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboardDat.Call(13) // CF_UNICODETEXT
	if h == 0 {
		return "", fmt.Errorf("clipboard holds no text")
	}
	ptr, _, _ := pGlobalLock.Call(h)
	if ptr == 0 {
		return "", fmt.Errorf("clipboard lock failed")
	}
	defer pGlobalUnlock.Call(h)
	return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(ptr))), nil
}
