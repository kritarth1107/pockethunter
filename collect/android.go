package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/targets"
)

// ADB drives Android Debug Bridge for one connected phone. The phone must
// be unlocked, have USB debugging on, and the officer must accept the
// "Allow USB debugging" prompt. Nothing is installed on the phone.
type ADB struct {
	Path   string // adb program
	Serial string // device serial (adb -s)
}

// Device is a phone listed by "adb devices -l".
type Device struct {
	Serial, State, Model string
}

// FindADB locates adb: PH_ADB, platform-tools on the pen drive, PATH.
func FindADB() string {
	exe := "adb"
	if runtime.GOOS == "windows" {
		exe = "adb.exe"
	}
	for _, c := range []string{os.Getenv("PH_ADB"), filepath.Join(ProgramDir(), "platform-tools", exe), filepath.Join(ProgramDir(), exe)} {
		if c != "" {
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				return c
			}
		}
	}
	if p, err := exec.LookPath(exe); err == nil {
		return p
	}
	return ""
}

func (a *ADB) cmd(ctx context.Context, args ...string) *exec.Cmd {
	if a.Serial != "" {
		args = append([]string{"-s", a.Serial}, args...)
	}
	cmd := exec.CommandContext(ctx, a.Path, args...)
	hideWindow(cmd)
	return cmd
}

// Run runs an adb command and returns its output.
func (a *ADB) Run(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return a.cmd(ctx, args...).Output()
}

// Shell runs a shell command on the phone.
func (a *ADB) Shell(cmd string) string {
	out, _ := a.Run(3*time.Minute, "shell", cmd)
	return strings.TrimRight(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
}

// Devices lists connected phones.
func Devices(adbPath string) ([]Device, error) {
	a := &ADB{Path: adbPath}
	out, err := a.Run(30*time.Second, "devices", "-l")
	if err != nil {
		return nil, err
	}
	var ds []Device
	for _, l := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		d := Device{Serial: f[0], State: f[1]}
		for _, x := range f[2:] {
			if strings.HasPrefix(x, "model:") {
				d.Model = strings.ReplaceAll(strings.TrimPrefix(x, "model:"), "_", " ")
			}
		}
		ds = append(ds, d)
	}
	return ds, nil
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// IdentifyAndroid reads the phone's identity.
func IdentifyAndroid(a *ADB) *SystemInfo {
	props := map[string]string{}
	for _, l := range strings.Split(a.Shell("getprop"), "\n") {
		// [ro.product.model]: [Pixel 7]
		if k, v, ok := strings.Cut(l, "]: ["); ok {
			props[strings.TrimPrefix(k, "[")] = strings.TrimSuffix(v, "]")
		}
	}
	p := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(props[k]); v != "" {
				return v
			}
		}
		return ""
	}
	now := time.Now()
	tz, off := now.Zone()
	s := &SystemInfo{Raw: map[string]any{"getprop_count": len(props)}}
	s.Manufacturer = p("ro.product.manufacturer", "ro.product.vendor.manufacturer")
	s.Model = p("ro.product.model", "ro.product.vendor.model")
	name := strings.TrimSpace(a.Shell("settings get global device_name"))
	if name == "" || name == "null" {
		name = strings.TrimSpace(s.Manufacturer + " " + s.Model)
	}
	s.ComputerName = name
	s.SerialNumber = p("ro.serialno", "ro.boot.serialno")
	if s.SerialNumber == "" {
		s.SerialNumber = a.Serial
	}
	s.MachineGUID = strings.TrimSpace(a.Shell("settings get secure android_id"))
	s.OSName = "Android " + p("ro.build.version.release")
	s.OSVersion = "API " + p("ro.build.version.sdk") + ", security patch " + p("ro.build.version.security_patch")
	s.OSBuild = p("ro.build.fingerprint", "ro.build.display.id")
	s.CPU = p("ro.soc.model", "ro.board.platform", "ro.hardware")
	s.TimeZone = p("persist.sys.timezone") + " — PC " + fmt.Sprintf("%s (UTC%+.1f)", tz, float64(off)/3600)
	s.Encryption = []string{strings.TrimSpace("crypto state: " + p("ro.crypto.state") + " " + p("ro.crypto.type"))}
	s.SecureBoot = "verified boot: " + p("ro.boot.verifiedbootstate") + ", bootloader " + p("ro.boot.flash.locked", "ro.boot.vbmeta.device_state")
	s.LoggedOnUser = strings.TrimSpace(a.Shell("am get-current-user"))
	for _, l := range strings.Split(a.Shell("pm list users"), "\n") {
		if strings.Contains(l, "UserInfo{") {
			s.UserProfiles = append(s.UserProfiles, strings.TrimSpace(l))
		}
	}
	if up := strings.Fields(a.Shell("cat /proc/uptime")); len(up) > 0 {
		if sec, err := strconv.ParseFloat(up[0], 64); err == nil {
			s.LastBoot = now.Add(-time.Duration(sec)*time.Second).Format("2006-01-02 15:04:05") + " (from phone uptime)"
		}
	}
	for _, l := range strings.Split(a.Shell("cat /proc/meminfo"), "\n") {
		var kb float64
		if n, _ := fmt.Sscanf(l, "MemTotal: %f kB", &kb); n == 1 {
			s.RAM = fmt.Sprintf("%.1f GB", kb/(1<<20))
		}
	}
	if d := a.Shell("df -h /data"); d != "" {
		s.Disks = []string{strings.Join(strings.Fields(strings.Split(d, "\n")[len(strings.Split(d, "\n"))-1]), " ")}
	}
	s.CollectedAt = now.Format("2006-01-02 15:04:05")
	s.CollectedUTC = now.UTC().Format(time.RFC3339)
	if pt := strings.TrimSpace(a.Shell("date '+%Y-%m-%d %H:%M:%S %Z'")); pt != "" {
		s.Raw["phone_clock"] = pt
		s.CollectedAt += " (phone clock: " + pt + ")"
	}
	return s
}

// Android live data: shell commands that work for the adb shell user
// without root. Commands the phone refuses are noted, not fatal.
var androidLive = []struct{ file, cmd string }{
	{"getprop.txt", "getprop"},
	{"packages.txt", "pm list packages -f -i -U"},
	{"packages_dump.txt", "dumpsys package packages"},
	{"accounts.txt", "dumpsys account"},
	{"usagestats.txt", "dumpsys usagestats"},
	{"notifications.txt", "dumpsys notification --noredact"},
	{"wifi.txt", "dumpsys wifi"},
	{"settings_global.txt", "settings list global"},
	{"settings_secure.txt", "settings list secure"},
	{"logcat.txt", "logcat -d -v time"},
	{"sms.txt", "content query --uri content://sms"},
	{"calllog.txt", "content query --uri content://call_log/calls"},
	{"contacts.txt", "content query --uri content://com.android.contacts/data/phones"},
	{"processes.txt", "ps -A -o USER,PID,NAME"},
	{"date.txt", "date; uptime"},
}

// androidLive saves the phone's live data (step 1).
func (c *Collector) androidLive() {
	a := c.cfg.Android
	dir := filepath.Join(c.cfg.OutDir, "live")
	os.MkdirAll(dir, 0o755)
	for _, lc := range androidLive {
		c.tick("phone: " + lc.cmd)
		out := a.Shell(lc.cmd)
		if out == "" || strings.Contains(out, "Permission Denial") || strings.Contains(out, "SecurityException") {
			c.liveNotes = append(c.liveNotes, "phone: "+lc.cmd+": not allowed by Android without root, or empty")
			if out == "" {
				continue
			}
		}
		c.saveLive(dir, lc.file, "adb shell "+lc.cmd, []byte(out))
	}
}

// runAndroid lists the phone's shared storage and plans the copy (step 2).
func (c *Collector) runAndroid() {
	a := c.cfg.Android
	dir := filepath.Join(c.cfg.OutDir, "live")
	listing := a.Shell(`find /sdcard/ -type f -not -path '*/Android/data/*' -not -path '*/Android/obb/*' -not -path '*/.thumbnails/*' -exec stat -c '%s|%Y|%n' {} + 2>/dev/null`)
	c.saveLive(dir, "storage_listing.txt", "adb shell find /sdcard -type f (shared storage listing)", []byte(listing))
	for _, l := range strings.Split(listing, "\n") {
		parts := strings.SplitN(l, "|", 3)
		if len(parts) != 3 {
			continue
		}
		size, _ := strconv.ParseInt(parts[0], 10, 64)
		mtime, _ := strconv.ParseInt(parts[1], 10, 64)
		p := parts[2]
		c.prog.Checked++
		c.tick(p)
		name := p[strings.LastIndex(p, "/")+1:]
		ext := strings.ToLower(filepath.Ext(name))
		cat := ""
		switch {
		case targets.NameHit(name, size, true):
			cat = "user-file:named"
		case targets.DocExts[ext] || targets.ScanExts[ext]:
			cat = "user-file:document"
		case targets.ImageExts[ext]:
			cat = "user-file:image"
		}
		if cat != "" {
			c.planRemote(p, cat, size, time.Unix(mtime, 0))
		}
	}
	if c.prog.Checked == 0 {
		c.liveNotes = append(c.liveNotes, "phone: shared storage could not be listed (phone locked or storage not allowed)")
	}
}

// planRemote adds a phone file to the copy plan.
func (c *Collector) planRemote(p, cat string, size int64, mtime time.Time) {
	if c.planned[p] {
		return
	}
	isImage := targets.ImageExts[strings.ToLower(filepath.Ext(p))]
	switch {
	case size > c.cfg.MaxFile:
		c.mf.Write([]string{cat, p, "", fmt.Sprint(size), mtime.UTC().Format(time.RFC3339), "", "", fmt.Sprintf("SKIPPED: larger than %d MB", c.cfg.MaxFile>>20)})
		c.skipped["too large"]++
		return
	case isImage && c.planImg+size > c.cfg.MaxImages:
		c.skipped["image budget full"]++
		return
	}
	c.planned[p] = true
	c.jobs = append(c.jobs, job{src: p, category: cat, size: size, image: isImage, remote: true, mtime: mtime})
	c.planBytes += size
	if isImage {
		c.planImg += size
	}
	c.prog.FilesTotal, c.prog.BytesTotal = len(c.jobs), c.planBytes
}

// copyRemote streams one phone file to the pen drive with its hash.
func (c *Collector) copyRemote(j job) bool {
	stored := filepath.Join("artifacts", "android", filepath.FromSlash(strings.TrimPrefix(j.src, "/")))
	dst := filepath.Join(c.cfg.OutDir, stored)
	rec := func(sum, status string) {
		c.mf.Write([]string{j.category, j.src, filepath.ToSlash(stored), fmt.Sprint(j.size), j.mtime.UTC().Format(time.RFC3339), "", sum, status})
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		rec("", "ERROR: "+err.Error())
		return true
	}
	out, err := os.Create(dst)
	if err != nil {
		rec("", "ERROR: "+err.Error())
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := c.cfg.Android.cmd(ctx, "exec-out", "cat "+shQuote(j.src))
	pipe, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		out.Close()
		rec("", "ERROR: "+err.Error())
		return true
	}
	h := sha256.New()
	cw := &countWriter{c: c}
	n, err := io.Copy(io.MultiWriter(out, h, cw), pipe)
	werr := cmd.Wait()
	out.Close()
	c.prog.BytesDone += j.size - cw.n
	if err == nil && werr != nil {
		err = werr
	}
	if err == nil && n != j.size {
		err = errors.New(fmt.Sprintf("size changed: listed %d bytes, read %d", j.size, n))
	}
	os.Chtimes(dst, j.mtime, j.mtime)
	if err != nil {
		rec(hex.EncodeToString(h.Sum(nil)), "ERROR (copy): "+err.Error())
		return true
	}
	c.total += n
	c.counts[j.category]++
	rec(hex.EncodeToString(h.Sum(nil)), "OK")
	return true
}
