// Package collect copies crypto-related evidence from a Windows PC to the
// Pocket Hunter pen drive. It installs nothing, analyses nothing and writes
// nothing to the suspect PC: every output file goes to the collection folder
// on the drive, with a SHA-256 hash of each copied file.
//
// It works in two passes so the officer sees real progress: first it finds
// everything worth copying (plan), then it copies with a byte-accurate
// progress bar.
package collect

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/license"
	"github.com/kritarth1107/pockethunter/targets"
)

// Version is set at build time: -ldflags "-X github.com/kritarth1107/pockethunter/collect.Version=1.2.3"
var Version = "0.4.0-dev"

// Progress is reported to the screen while collecting.
type Progress struct {
	Phase      string // what is happening now
	Step       int    // phase number (1..Steps)
	Steps      int
	Current    string // file, folder or command being handled
	Checked    int    // files looked at while searching
	FilesDone  int
	FilesTotal int
	BytesDone  int64
	BytesTotal int64
}

type Config struct {
	Root        string   // system drive root, e.g. `C:\`
	ExtraDrives []string // other fixed drives to search by file name
	OutDir      string   // collection folder on the pen drive
	System      *SystemInfo
	MaxFile     int64 // largest single file copied (bytes)
	MaxImages   int64 // total budget for images
	MaxTotal    int64 // total budget for everything (0 = no limit)
	NoDriveWalk bool
	Live        bool            // Root is the running system: also collect live data
	NoDeep      bool            // skip full registry hives / event logs / SRUM copies
	PenDrive    string          // volume serial of the pen drive (case.json)
	Android     *ADB            // collect from this connected phone instead of a disk
	License     *license.Status // licence check result (case.json)
	Device      string          // collector device ID (case.json)
	Notes       []string        // extra notes for case.json (e.g. from the boot system)
	OnProgress  func(Progress)
}

type job struct {
	src, category string
	size          int64
	image         bool
	remote        bool      // file on a connected phone (adb)
	mtime         time.Time // remote files: modification time from the phone
}

type Collector struct {
	cfg        Config
	mf         *csv.Writer
	mfFile     *os.File
	logFile    *os.File
	planned    map[string]bool
	jobs       []job
	locked     []job
	total      int64
	planBytes  int64
	planImg    int64
	counts     map[string]int
	skipped    map[string]int
	excludes   []string
	started    time.Time
	liveNotes  []string
	prog       Progress
	lastTick   time.Time
	layout     string     // "windows" or "linux"
	inventory  [][]string // program files found (not copied)
	origins    [][]string // download origin of files
	originSeen map[string]bool
	searched   int // files whose content was searched
}

// Meta is written to case.json.
type Meta struct {
	Hostname, CollectorVersion, OS, Arch string
	System                               *SystemInfo
	PenDriveSerial                       string
	Device                               string `json:",omitempty"` // collector device ID
	Live                                 bool   // collected from the running system
	License                              *license.Status
	StartedUTC, FinishedUTC              string
	LocalTimezone                        string
	TZOffsetSeconds                      int
	Elevated                             bool
	Root                                 string
	Layout                               string
	ExtraDrives                          []string
	FilesCopied                          int
	BytesCopied                          int64
	Counts                               map[string]int
	Skipped                              map[string]int
	LockedFiles                          []string
	Notes                                []string
}

func New(cfg Config) (*Collector, error) {
	if cfg.MaxFile == 0 {
		cfg.MaxFile = 100 << 20
	}
	if cfg.MaxImages == 0 {
		cfg.MaxImages = 4 << 30
	}
	if cfg.OnProgress == nil {
		cfg.OnProgress = func(Progress) {}
	}
	if err := os.MkdirAll(filepath.Join(cfg.OutDir, "artifacts"), 0o755); err != nil {
		return nil, err
	}
	c := &Collector{cfg: cfg, planned: map[string]bool{}, counts: map[string]int{}, skipped: map[string]int{}, started: time.Now(),
		originSeen: map[string]bool{}}
	c.prog.Steps = 4
	c.liveNotes = append(c.liveNotes, cfg.Notes...)
	c.layout = Layout(cfg.Root)
	if cfg.Android != nil {
		c.layout = "android"
	}
	var err error
	if c.mfFile, err = os.Create(filepath.Join(cfg.OutDir, "manifest.csv")); err != nil {
		return nil, err
	}
	c.mf = csv.NewWriter(c.mfFile)
	c.mf.Write([]string{"category", "source_path", "stored_path", "size", "modified_utc", "created_utc", "sha256", "status"})
	c.logFile, _ = os.Create(filepath.Join(cfg.OutDir, "collection.log"))
	abs, _ := filepath.Abs(cfg.OutDir)
	c.excludes = append(c.excludes, strings.ToLower(filepath.Dir(abs)))
	c.excludes = append(c.excludes, strings.ToLower(ProgramDir()))
	return c, nil
}

// logf writes to collection.log only; the screen shows the progress view.
func (c *Collector) logf(format string, a ...any) {
	if c.logFile != nil {
		io.WriteString(c.logFile, time.Now().Format("15:04:05 ")+fmt.Sprintf(format, a...)+"\n")
	}
}

func (c *Collector) phase(step int, name string) {
	c.prog.Step, c.prog.Phase, c.prog.Current = step, name, ""
	c.logf("[%d/%d] %s", step, c.prog.Steps, name)
	c.cfg.OnProgress(c.prog)
}

// tick reports what is being looked at, at most 10 times a second.
func (c *Collector) tick(current string) {
	c.prog.Current = current
	if time.Since(c.lastTick) > 100*time.Millisecond {
		c.lastTick = time.Now()
		c.cfg.OnProgress(c.prog)
	}
}

func (c *Collector) excluded(p string) bool {
	l := strings.ToLower(p)
	for _, e := range c.excludes {
		if l == e || strings.HasPrefix(l, e+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// storedPath maps a source path to artifacts/<drive>/<relative path>.
func (c *Collector) storedPath(src string) string {
	roots := append([]string{c.cfg.Root}, c.cfg.ExtraDrives...)
	for _, r := range roots {
		rel, err := filepath.Rel(r, src)
		if err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("artifacts", driveLabel(r), rel)
		}
	}
	return filepath.Join("artifacts", "other", strings.NewReplacer(":", "", `\\`, "_").Replace(src))
}

func driveLabel(root string) string {
	if v := filepath.VolumeName(root); v != "" {
		return strings.TrimSuffix(v, ":")
	}
	b := filepath.Base(root)
	if b == "/" || b == "." {
		return "root"
	}
	return b
}

// Copy adds one file to the copy plan (size limits are applied here).
func (c *Collector) Copy(src, category string) { c.copyLimit(src, category, c.cfg.MaxFile) }

// copyLimit plans a file with its own size limit (registry hives and event
// logs can be larger than ordinary files and are always wanted).
func (c *Collector) copyLimit(src, category string, limit int64) {
	if c.planned[src] || c.excluded(src) {
		return
	}
	fi, err := os.Lstat(src)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	c.tick(src)
	isImage := targets.ImageExts[strings.ToLower(filepath.Ext(src))]
	switch {
	case fi.Size() > limit:
		c.record(category, src, "", fi, "", fmt.Sprintf("SKIPPED: larger than %d MB", limit>>20))
		c.skipped["too large"]++
		return
	case isImage && c.planImg+fi.Size() > c.cfg.MaxImages:
		c.skipped["image budget full"]++
		return
	case c.cfg.MaxTotal > 0 && c.planBytes+fi.Size() > c.cfg.MaxTotal:
		c.skipped["total budget full"]++
		return
	}
	c.planned[src] = true
	c.jobs = append(c.jobs, job{src: src, category: category, size: fi.Size(), image: isImage})
	c.planBytes += fi.Size()
	if isImage {
		c.planImg += fi.Size()
	}
	c.prog.FilesTotal, c.prog.BytesTotal = len(c.jobs), c.planBytes
}

type countWriter struct {
	c *Collector
	n int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	w.c.prog.BytesDone += int64(len(p))
	w.n += int64(len(p))
	if time.Since(w.c.lastTick) > 100*time.Millisecond {
		w.c.lastTick = time.Now()
		w.c.cfg.OnProgress(w.c.prog)
	}
	return len(p), nil
}

// copyNow copies one planned file; returns false if it was locked.
func (c *Collector) copyNow(j job) bool {
	if j.remote {
		return c.copyRemote(j)
	}
	src, category := j.src, j.category
	c.prog.Current = src
	fi, err := os.Lstat(src)
	if err != nil {
		c.record(category, src, "", nil, "", "ERROR: "+err.Error())
		return true
	}
	stored := c.storedPath(src)
	dst := filepath.Join(c.cfg.OutDir, stored)
	in, err := openShared(src)
	if err != nil {
		if isLocked(err) {
			return false
		}
		c.record(category, src, "", fi, "", "ERROR: "+err.Error())
		return true
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		c.record(category, src, "", fi, "", "ERROR: "+err.Error())
		return true
	}
	out, err := os.Create(dst)
	if err != nil {
		c.record(category, src, "", fi, "", "ERROR: "+err.Error())
		return true
	}
	h := sha256.New()
	cw := &countWriter{c: c}
	n, err := io.Copy(io.MultiWriter(out, h, cw), in)
	out.Close()
	c.prog.BytesDone += j.size - cw.n // keep the bar exact if the file changed size
	if err != nil {
		c.record(category, src, stored, fi, "", "ERROR (partial copy): "+err.Error())
		return true
	}
	os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	c.total += n
	c.counts[category]++
	c.record(category, src, stored, fi, hex.EncodeToString(h.Sum(nil)), "OK")
	return true
}

func (c *Collector) record(category, src, stored string, fi os.FileInfo, sum, status string) {
	var size, mod, created string
	if fi != nil {
		size = fmt.Sprint(fi.Size())
		mod = fi.ModTime().UTC().Format(time.RFC3339)
		created = createdTime(fi)
	}
	c.mf.Write([]string{category, src, filepath.ToSlash(stored), size, mod, created, sum, status})
}

// CopyDir plans every file under dir, skipping cache/blockchain folders.
func (c *Collector) CopyDir(dir, category string) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != dir && (targets.SkipDirs[strings.ToLower(d.Name())] || c.excluded(p)) {
				return filepath.SkipDir
			}
			return nil
		}
		c.Copy(p, category)
		return nil
	})
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Run performs the whole collection. Call Finish afterwards.
func (c *Collector) Run() error {
	c.logf("Pocket Hunter collector %s; saving to %s", Version, c.cfg.OutDir)

	c.phase(1, "Saving system details and live data")
	c.saveSystem()
	switch {
	case c.layout == "android":
		c.androidLive()
	case os.Getenv("PH_FAKE_LIVE") != "":
		c.fakeLive(os.Getenv("PH_FAKE_LIVE"))
	case c.cfg.Live:
		c.collectLive()
	default:
		c.liveNotes = append(c.liveNotes, "Live data not collected: the disk was not the running system (-root)")
	}

	c.phase(2, "Finding crypto evidence")
	switch c.layout {
	case "android":
		c.runAndroid()
	case "linux":
		c.runLinux()
	default:
		c.runWindows()
	}
	c.saveLists()
	c.logf("plan: %d files, %.1f MB", len(c.jobs), float64(c.planBytes)/(1<<20))

	c.fitToDrive()

	c.phase(3, "Copying to the pen drive")
	for _, j := range c.jobs {
		if !c.copyNow(j) {
			c.locked = append(c.locked, j)
			c.prog.BytesDone += j.size
		}
		c.prog.FilesDone++
		c.tick(j.src)
	}
	c.mf.Flush()
	c.logf("copied: %d files, %.1f MB; locked: %d", c.fileCount(), float64(c.total)/(1<<20), len(c.locked))
	return nil
}

// fitToDrive drops the least important files if the pen drive is too small:
// pictures first, then the largest user documents. Wallet, browser and
// system files are always kept.
func (c *Collector) fitToDrive() {
	free := freeBytes(c.cfg.OutDir)
	if free <= 0 || c.planBytes+(32<<20) <= free {
		return
	}
	need := c.planBytes + (32 << 20) - free
	c.logf("pen drive too small: %.0f MB free, %.0f MB planned", float64(free)/(1<<20), float64(c.planBytes)/(1<<20))
	order := make([]int, 0, len(c.jobs))
	for i, j := range c.jobs {
		if j.image || strings.HasPrefix(j.category, "user-file") {
			order = append(order, i)
		}
	}
	sort.SliceStable(order, func(a, b int) bool {
		ja, jb := c.jobs[order[a]], c.jobs[order[b]]
		if ja.image != jb.image {
			return ja.image
		}
		return ja.size > jb.size
	})
	drop := map[int]bool{}
	for _, i := range order {
		if need <= 0 {
			break
		}
		drop[i] = true
		need -= c.jobs[i].size
		c.skipped["pen drive full"]++
		c.record(c.jobs[i].category, c.jobs[i].src, "", nil, "", "SKIPPED: pen drive full")
	}
	kept := c.jobs[:0]
	c.planBytes = 0
	for i, j := range c.jobs {
		if !drop[i] {
			kept = append(kept, j)
			c.planBytes += j.size
		}
	}
	c.jobs = kept
	c.prog.FilesTotal, c.prog.BytesTotal = len(c.jobs), c.planBytes
	c.liveNotes = append(c.liveNotes, fmt.Sprintf("Pen drive too small: %d lower-priority files (pictures/large documents) were not copied", len(drop)))
}

func (c *Collector) runWindows() {
	c.systemFiles()
	users := c.users()
	c.logf("user profiles: %s", strings.Join(baseNames(users), ", "))
	if !c.cfg.Live && !c.cfg.NoDeep {
		c.offlineWindows(users)
	}
	for _, u := range users {
		c.walletApps(u)
		c.browsers(u)
		c.userAppFiles(u)
	}
	c.collectApps(users)
	c.windowsExtras(users)
	for _, u := range append(users, filepath.Join(c.cfg.Root, "Users", "Public")) {
		c.userDocs(u)
	}
	if !c.cfg.NoDriveWalk {
		for _, r := range append([]string{c.cfg.Root}, c.cfg.ExtraDrives...) {
			c.fullWalk(r)
		}
	}
}

// fakeLive copies sample command outputs (end-to-end tests only).
func (c *Collector) fakeLive(dir string) {
	ents, _ := os.ReadDir(dir)
	out := filepath.Join(c.cfg.OutDir, "live")
	os.MkdirAll(out, 0o755)
	for _, e := range ents {
		if e.Name() == "program_files.csv" || e.Name() == "download_origins.csv" {
			continue // written by the collector itself (saveLists)
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		c.saveLive(out, e.Name(), "test sample: "+e.Name(), b)
	}
	c.liveNotes = append(c.liveNotes, "TEST RUN: live data taken from sample files")
}

// saveLive writes one live-data file and records it in the manifest.
func (c *Collector) saveLive(dir, name, source string, data []byte) {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return
	}
	sum, _ := hashFile(p)
	fi, _ := os.Stat(p)
	c.counts["live"]++
	c.record("live", source, filepath.ToSlash(filepath.Join("live", name)), fi, sum, "OK")
}

// RetryLocked tries locked files again (e.g. after the browser is closed).
func (c *Collector) RetryLocked() int {
	l := c.locked
	c.locked = nil
	c.prog.FilesDone, c.prog.FilesTotal = 0, len(l)
	c.prog.BytesDone, c.prog.BytesTotal = 0, 0
	for _, j := range l {
		c.prog.BytesTotal += j.size
	}
	c.phase(3, "Copying files that were locked")
	for _, j := range l {
		if !c.copyNow(j) {
			c.locked = append(c.locked, j)
			c.prog.BytesDone += j.size
		}
		c.prog.FilesDone++
		c.tick(j.src)
	}
	return len(c.locked)
}

func (c *Collector) Locked() []string {
	var s []string
	for _, l := range c.locked {
		s = append(s, l.src)
	}
	return s
}

func (c *Collector) fileCount() int {
	n := 0
	for _, v := range c.counts {
		n += v
	}
	return n
}

func (c *Collector) saveSystem() {
	if c.cfg.System == nil {
		return
	}
	c.tick("system details")
	b, _ := json.MarshalIndent(c.cfg.System, "", "  ")
	p := filepath.Join(c.cfg.OutDir, "system.json")
	if os.WriteFile(p, b, 0o644) == nil {
		sum, _ := hashFile(p)
		fi, _ := os.Stat(p)
		c.counts["system"]++
		c.record("system", "system details (registry, WMI, network adapters)", "system.json", fi, sum, "OK")
	}
}

// Finish writes case.json, closes the manifest and seals the collection.
func (c *Collector) Finish() (*Meta, error) {
	c.phase(4, "Sealing the collection")
	for _, l := range c.locked {
		c.record(l.category, l.src, "", nil, "", "LOCKED: in use by another program, not copied")
	}
	c.mf.Flush()
	c.mfFile.Sync()
	c.mfFile.Close()
	host, _ := os.Hostname()
	tz, off := time.Now().Zone()
	m := &Meta{
		Hostname: host, CollectorVersion: Version, PenDriveSerial: c.cfg.PenDrive, Device: c.cfg.Device, License: c.cfg.License, Live: c.cfg.Live, OS: runtime.GOOS, Arch: runtime.GOARCH, System: c.cfg.System,
		StartedUTC: c.started.UTC().Format(time.RFC3339), FinishedUTC: time.Now().UTC().Format(time.RFC3339),
		LocalTimezone: fmt.Sprintf("%s (UTC%+.1f)", tz, float64(off)/3600), TZOffsetSeconds: off, Elevated: isElevated(),
		Root: c.cfg.Root, Layout: c.layout, ExtraDrives: c.cfg.ExtraDrives, FilesCopied: c.fileCount(), BytesCopied: c.total,
		Counts: c.counts, Skipped: c.skipped, LockedFiles: c.Locked(), Notes: c.liveNotes,
	}
	if sy := c.cfg.System; sy != nil && sy.PCTZOffsetSeconds != nil && !c.cfg.Live {
		m.TZOffsetSeconds = *sy.PCTZOffsetSeconds
		m.LocalTimezone = sy.TimeZone
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	writeSynced(filepath.Join(c.cfg.OutDir, "case.json"), b, 0o644)
	// Seal: hash of the manifest and case file, so later changes are detectable.
	var seal strings.Builder
	for _, f := range []string{"manifest.csv", "case.json"} {
		if sum, err := hashFile(filepath.Join(c.cfg.OutDir, f)); err == nil {
			fmt.Fprintf(&seal, "%s  %s\n", sum, f)
		}
	}
	writeSynced(filepath.Join(c.cfg.OutDir, "SEAL.sha256"), []byte(seal.String()), 0o444)
	syncDrive(c.cfg.OutDir) // make sure everything is physically on the pen drive
	c.logf("sealed")
	if c.logFile != nil {
		c.logFile.Sync()
		c.logFile.Close()
	}
	return m, nil
}

// SyncDrive flushes files written to the collection's drive.
func SyncDrive(dir string) { syncDrive(dir) }

// ProgramDir is the folder the collector runs from (the pen drive). The
// Linux launcher passes it in PH_HOME because the program may run from memory.
func ProgramDir() string {
	if h := os.Getenv("PH_HOME"); h != "" {
		return h
	}
	exe, _ := os.Executable()
	return filepath.Dir(exe)
}

func writeSynced(p string, b []byte, mode os.FileMode) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return
	}
	f.Write(b)
	f.Sync()
	f.Close()
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func baseNames(ps []string) []string {
	var s []string
	for _, p := range ps {
		s = append(s, filepath.Base(p))
	}
	return s
}

// ---------------------------------------------------------------- stages

func (c *Collector) users() []string {
	var out []string
	entries, _ := os.ReadDir(filepath.Join(c.cfg.Root, "Users"))
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if !e.IsDir() || n == "public" || n == "default" || n == "default user" || n == "all users" || n == "defaultapppool" {
			continue
		}
		p := filepath.Join(c.cfg.Root, "Users", e.Name())
		if exists(filepath.Join(p, "AppData")) || exists(filepath.Join(p, "NTUSER.DAT")) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func base(user, b string) string {
	switch b {
	case "Roaming":
		return filepath.Join(user, "AppData", "Roaming")
	case "Local":
		return filepath.Join(user, "AppData", "Local")
	}
	return user
}

func winPath(p string) string { return filepath.Join(strings.Split(p, `\`)...) }

func (c *Collector) systemFiles() {
	win := filepath.Join(c.cfg.Root, "Windows")
	if ents, err := os.ReadDir(filepath.Join(win, "Prefetch")); err == nil {
		for _, e := range ents {
			if strings.EqualFold(filepath.Ext(e.Name()), ".pf") {
				c.Copy(filepath.Join(win, "Prefetch", e.Name()), "prefetch")
			}
		}
	} else {
		c.liveNotes = append(c.liveNotes, "Prefetch folder not readable (needs administrator, or Prefetch disabled)")
	}
	c.Copy(filepath.Join(win, "INF", "setupapi.dev.log"), "usb-log")
	c.Copy(filepath.Join(win, "System32", "drivers", "etc", "hosts"), "hosts")
}

func (c *Collector) walletApps(user string) {
	for _, w := range targets.Wallets {
		d := filepath.Join(base(user, w.Base), winPath(w.Path))
		if exists(d) {
			c.logf("    wallet data: %s (%s)", w.Name, filepath.Base(user))
			c.CopyDir(d, "wallet:"+w.Name)
		}
	}
}

func (c *Collector) browsers(user string) {
	for _, b := range append(append([]targets.Browser{}, targets.Chromium...), targets.ChromiumMore...) {
		udd := filepath.Join(base(user, b.Base), winPath(b.Path))
		if !exists(udd) {
			continue
		}
		var profiles []string
		if b.Single {
			profiles = append(profiles, udd)
			if side, _ := filepath.Glob(filepath.Join(udd, "_side_profiles", "*")); side != nil {
				profiles = append(profiles, side...)
			}
		} else {
			ents, _ := os.ReadDir(udd)
			for _, e := range ents {
				if e.IsDir() && exists(filepath.Join(udd, e.Name(), "Preferences")) && e.Name() != "System Profile" {
					profiles = append(profiles, filepath.Join(udd, e.Name()))
				}
			}
		}
		for _, p := range profiles {
			c.logf("browser: %s / %s (%s)", b.Name, filepath.Base(p), filepath.Base(user))
			c.chromiumProfile(p, "browser:"+b.Name)
		}
	}
	for _, r := range targets.WinFirefoxRoots {
		profs, _ := filepath.Glob(filepath.Join(user, winPath(r), "*"))
		for _, p := range profs {
			if !exists(filepath.Join(p, "prefs.js")) && !exists(filepath.Join(p, "places.sqlite")) {
				continue
			}
			c.logf("browser: %s / %s (%s)", firefoxName(r), filepath.Base(p), filepath.Base(user))
			c.firefoxProfile(p, firefoxName(r))
		}
	}
}

// firefoxName labels Firefox-family browsers by their profile root.
func firefoxName(root string) string {
	switch {
	case strings.Contains(root, "Tor Browser") || strings.Contains(root, "tor-browser") || strings.Contains(root, "torbrowser"):
		return "Tor Browser"
	case strings.Contains(root, "Waterfox"), strings.Contains(root, "waterfox"):
		return "Waterfox"
	case strings.Contains(strings.ToLower(root), "librewolf"):
		return "LibreWolf"
	case strings.Contains(root, "Pale Moon"):
		return "Pale Moon"
	case strings.Contains(root, "SeaMonkey"):
		return "SeaMonkey"
	case strings.Contains(strings.ToLower(root), "floorp"):
		return "Floorp"
	}
	return "Firefox"
}

func (c *Collector) chromiumProfile(p, cat string) {
	for _, f := range targets.ChromiumFiles {
		c.Copy(filepath.Join(p, winPath(f)), cat)
	}
	for _, d := range targets.ChromiumDirs {
		c.CopyDir(filepath.Join(p, winPath(d)), cat)
	}
	for _, f := range targets.ChromiumFilesMore {
		c.Copy(filepath.Join(p, winPath(f)), cat)
	}
	for _, d := range targets.ChromiumDirsMore {
		c.CopyDir(filepath.Join(p, winPath(d)), cat)
	}
	idb, _ := filepath.Glob(filepath.Join(p, "IndexedDB", "chrome-extension_*"))
	for _, d := range idb {
		c.CopyDir(d, cat)
	}
	// website databases of crypto sites (exchanges, web wallets)
	sites, _ := filepath.Glob(filepath.Join(p, "IndexedDB", "http*"))
	for _, d := range sites {
		if detect.MatchKeyword(filepath.Base(d)) != "" {
			c.CopyDir(d, cat)
		}
	}
	// Extension manifests and English names only (not the code).
	mans, _ := filepath.Glob(filepath.Join(p, "Extensions", "*", "*", "manifest.json"))
	for _, m := range mans {
		c.Copy(m, cat)
		for _, loc := range []string{"en", "en_US", "en_GB"} {
			c.Copy(filepath.Join(filepath.Dir(m), "_locales", loc, "messages.json"), cat)
		}
	}
}

func (c *Collector) firefoxProfile(p, name string) {
	cat := "browser:" + name
	for _, f := range append(append([]string{}, targets.FirefoxFiles...), targets.FirefoxFilesMore...) {
		c.Copy(filepath.Join(p, f), cat)
	}
	for _, d := range targets.FirefoxDirsMore {
		c.CopyDir(filepath.Join(p, d), cat)
	}
	sites, _ := filepath.Glob(filepath.Join(p, "storage", "default", "http*"))
	for _, d := range sites {
		if detect.MatchKeyword(filepath.Base(d)) != "" {
			c.CopyDir(d, cat)
		}
	}
	ext, _ := filepath.Glob(filepath.Join(p, "storage", "default", "moz-extension*"))
	for _, d := range ext {
		c.CopyDir(d, cat)
	}
}

func (c *Collector) userAppFiles(user string) {
	roam, local := base(user, "Roaming"), base(user, "Local")
	c.Copy(filepath.Join(roam, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt"), "powershell-history")
	sticky := filepath.Join(local, "Packages", "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe", "LocalState")
	for _, f := range []string{"plum.sqlite", "plum.sqlite-wal", "plum.sqlite-shm"} {
		c.Copy(filepath.Join(sticky, f), "sticky-notes")
	}
	c.CopyDir(filepath.Join(local, "Packages", "Microsoft.WindowsNotepad_8wekyb3d8bbwe", "LocalState", "TabState"), "notepad-tabs")
	lnks, _ := filepath.Glob(filepath.Join(roam, "Microsoft", "Windows", "Recent", "*.lnk"))
	for _, l := range lnks {
		c.Copy(l, "recent-files")
	}
	tl, _ := filepath.Glob(filepath.Join(local, "ConnectedDevicesPlatform", "*", "ActivitiesCache.db*"))
	for _, f := range tl {
		c.Copy(f, "timeline")
	}
}

func (c *Collector) userDocs(user string, roots ...string) {
	if len(roots) == 0 {
		for _, d := range []string{"Desktop", "Documents", "Downloads", "Pictures"} {
			roots = append(roots, filepath.Join(user, d))
		}
	}
	if od, _ := filepath.Glob(filepath.Join(user, "OneDrive*")); od != nil {
		roots = append(roots, od...)
	}
	roots = append(roots, filepath.Join(user, "Dropbox"))
	for _, r := range roots {
		c.sweep(r, "user-file")
	}
}

// projectMarkers identify a software project folder.
var projectMarkers = []string{"package.json", ".git", "go.mod", "pyproject.toml", "requirements.txt", "Cargo.toml",
	"composer.json", "pom.xml", "build.gradle", "CMakeLists.txt", "pubspec.yaml", "Gemfile", "setup.py", "angular.json"}

var configExts = map[string]bool{".toml": true, ".ini": true, ".cfg": true, ".conf": true, ".yaml": true, ".yml": true,
	".pem": true, ".key": true, ".asc": true, ".kdbx": true, ".wallet": true, ".txt": true}

// sweep copies documents and pictures under root. Inside software projects
// (thousands of source files) it keeps only files where keys and seed
// phrases are usually left: .env files, configuration, notes and files with
// wallet-related names.
func (c *Collector) sweep(root, cat string) {
	inProj := map[string]bool{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && (targets.SkipDirs[strings.ToLower(d.Name())] || targets.LinuxWalkSkipNames[d.Name()] || c.excluded(p)) {
				return filepath.SkipDir
			}
			proj := inProj[filepath.Dir(p)]
			if !proj {
				for _, m := range projectMarkers {
					if exists(filepath.Join(p, m)) {
						proj = true
						break
					}
				}
			}
			inProj[p] = proj
			return nil
		}
		c.prog.Checked++
		c.tick(p)
		name := d.Name()
		ext := strings.ToLower(filepath.Ext(p))
		var size int64
		if fi, err := d.Info(); err == nil {
			size = fi.Size()
		}
		named := targets.NameHit(name, size, !inProj[filepath.Dir(p)])
		if inProj[filepath.Dir(p)] {
			lower := strings.ToLower(name)
			keep := named || strings.HasPrefix(lower, ".env") || configExts[ext] ||
				ext == ".json" && (strings.Contains(lower, "secret") || strings.Contains(lower, "key") ||
					strings.Contains(lower, "account") || strings.Contains(lower, "credential") || strings.Contains(lower, "config"))
			if keep {
				if fi, err := d.Info(); err == nil && (named || fi.Size() <= 256<<10) {
					c.Copy(p, cat+":project-file")
				}
			}
			return nil
		}
		if targets.ProgramExts[ext] || named || targets.DocExts[ext] {
			c.noteOrigin(p)
		}
		switch {
		case named:
			c.Copy(p, cat+":named")
		case targets.DocExts[ext]:
			c.Copy(p, cat+":document")
		case targets.ImageExts[ext]:
			c.Copy(p, cat+":image")
		case ext == ".trashinfo":
			c.Copy(p, cat+":document")
		}
		return nil
	})
}

var walkSkip = map[string]bool{
	"windows": true, "program files": true, "program files (x86)": true, "system volume information": true,
	"$windows.~bt": true, "$windows.~ws": true, "windowsapps": true, "winsxs": true, "msocache": true,
	"recovery": true, "perflogs": true, "intel": true, "amd": true, "nvidia": true, "drivers": true,
}
