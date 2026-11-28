// Package analyze runs on the officer's PC. It reads a case folder made by
// the collector, finds crypto evidence and writes an Excel report and an
// HTML dashboard. Evidence files are only read; databases are opened from
// temporary copies.
package analyze

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/kritarth1107/pockethunter/device"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/collect"
	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/license"
	"github.com/kritarth1107/pockethunter/targets"
)

type ManRow struct {
	Category, Source, Stored, Size, Modified, Created, SHA256, Status string
}

type Occ struct {
	detect.Finding
	Source string // original path on the suspect PC
	Module string // what produced it, e.g. "Browser extension: MetaMask"
	User   string
}

type Table struct {
	Title   string
	Note    string
	Headers []string
	Rows    [][]string
}

type Site struct {
	Domain    string
	Visits    int
	LastVisit time.Time
	Logins    map[string]bool
	Cookies   int
	InDNS     bool
	Bookmarks int
	Downloads int
	Storage   bool
	Browsers  map[string]bool
}

type Analyzer struct {
	derivedSrc map[string]string // boot mode: text log name -> source .evtx
	CaseDir    string
	Meta       map[string]any
	tz         *time.Location
	rows       []ManRow
	byDir      map[string][]ManRow
	Occ        []Occ
	Tables     map[string]*Table
	Sites      map[string]*Site
	work       string
	Errors     []string
	Integ      Integrity
	doneDir    map[string]bool
	extName    map[string]string // extension id -> display name
	extWal     map[string]bool   // extension id -> is wallet
	Summary    []KV
	Log        io.Writer
	Sys        collect.SystemInfo
	Details    Details
	// AnalyzerLicense is the licence of the analyzer that made the report.
	AnalyzerLicense *license.Status
	// OCR: path of the Tesseract program ("" = search), off switch, limit.
	OCRPath  string
	OCROff   bool
	OCRMax   int
	ocrQueue []ocrItem
	ocrNote  string
}

// Details are entered by the officer in the analyzer (all optional).
type Details struct {
	CaseID, Officer, Notes string
}

func (a *Analyzer) detailsPath() string { return filepath.Join(a.CaseDir, "analysis", "details.json") }

// SaveDetails stores the officer's case details next to the report.
func (a *Analyzer) SaveDetails(d Details) error {
	a.Details = d
	os.MkdirAll(filepath.Dir(a.detailsPath()), 0o755)
	b, _ := json.MarshalIndent(d, "", "  ")
	return os.WriteFile(a.detailsPath(), b, 0o644)
}

// PCTag is the computer label used to group collections.
func (a *Analyzer) PCTag() string {
	if a.Sys.ComputerName == "" {
		return filepath.Base(a.CaseDir)
	}
	t := a.Sys.Tag()
	return t
}

type Integrity struct {
	SealOK          bool
	SealMsg         string
	DeviceOK        bool   // collection signed by a genuine collector device
	DeviceMsg       string // what the device signature check found
	Device          *device.SealRecord
	Checked, Failed int
	FailedFiles     []string
}

type KV struct{ K, V string }

// Table names, in report order.
const (
	TWallets  = "Wallets & Extensions"
	TSites    = "Crypto Websites"
	TBrowser  = "Browser Activity"
	THardware = "Hardware Wallets"
	TExec     = "Software & Execution"
	TNetwork  = "Network"
	TFiles    = "Files of Interest"
	TSoftware = "All Installed Software"
)

var TableOrder = []string{TWallets, TSites, TBrowser, THardware, TAccounts, TRemote, TMail, TExec, TNetwork, TFiles, TSoftware}

func New(caseDir string, log io.Writer) (*Analyzer, error) {
	a := &Analyzer{CaseDir: caseDir, byDir: map[string][]ManRow{}, Tables: map[string]*Table{}, Sites: map[string]*Site{},
		doneDir: map[string]bool{}, extName: map[string]string{}, extWal: map[string]bool{}, tz: time.UTC, Log: log}
	b, err := os.ReadFile(filepath.Join(caseDir, "case.json"))
	if err != nil {
		return nil, fmt.Errorf("not a Pocket Hunter case folder (no case.json): %w", err)
	}
	json.Unmarshal(b, &a.Meta)
	if off, ok := a.Meta["TZOffsetSeconds"].(float64); ok {
		name, _ := a.Meta["LocalTimezone"].(string)
		a.tz = time.FixedZone(strings.Fields(name + " UTC")[0], int(off))
	}
	if sys, ok := a.Meta["System"]; ok && sys != nil {
		b, _ := json.Marshal(sys)
		json.Unmarshal(b, &a.Sys)
	} else if b, err := os.ReadFile(filepath.Join(caseDir, "system.json")); err == nil {
		json.Unmarshal(b, &a.Sys)
	}
	if live, _ := a.Meta["Live"].(bool); a.Sys.ComputerName == "" && live {
		a.Sys.ComputerName, _ = a.Meta["Hostname"].(string) // only valid when collected live
	}
	if b, err := os.ReadFile(a.detailsPath()); err == nil {
		json.Unmarshal(b, &a.Details)
	}
	f, err := os.Open(filepath.Join(caseDir, "manifest.csv"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("manifest unreadable: %w", err)
	}
	for i, r := range recs {
		if i == 0 || len(r) < 8 {
			continue
		}
		m := ManRow{r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]}
		a.rows = append(a.rows, m)
		if m.Status == "OK" && m.Stored != "" {
			d := filepath.Dir(m.Stored)
			a.byDir[d] = append(a.byDir[d], m)
		}
	}
	a.table(TWallets, "Desktop wallets and browser wallet extensions found on the PC.", "Kind", "Name", "User", "Browser / profile", "ID / location", "Version", "Stored data", "Findings", "Notes")
	a.table(TSites, "Crypto exchanges, explorers and services the PC has used (history, cookies, saved logins, DNS cache, bookmarks).", "Domain", "Visits", "Last visit", "Saved login usernames", "Cookies", "In DNS cache", "Bookmarks", "Downloads", "Site storage", "Browsers")
	a.table(TBrowser, "Browser records that mention crypto.", "Kind", "Browser", "Profile", "User", "Time", "URL / site", "Title / value", "Matched")
	a.table(THardware, "Signs that a hardware wallet (Ledger, Trezor, KeepKey) was connected.", "Device", "Time", "Evidence", "Detail", "Source")
	a.table(TExec, "Crypto-related programs: installed, run, scheduled, running.", "Kind", "Name", "Time", "Detail", "User", "Matched", "Source")
	a.table(TNetwork, "Crypto-related network traces.", "Kind", "Value", "Detail", "Matched")
	a.table(TFiles, "User files with crypto findings or crypto-related names.", "Original path", "Why", "Findings", "Size", "Modified", "SHA-256")
	a.appTables()
	a.table(TSoftware, "Every installed program (registry, packages, Store apps, Start menu, program folders).", "Name", "Version", "Publisher", "Install date", "Location", "Crypto match")
	return a, nil
}

func (a *Analyzer) table(name, note string, headers ...string) {
	a.Tables[name] = &Table{Title: name, Note: note, Headers: headers}
}

func (a *Analyzer) add(t string, cells ...string) { a.Tables[t].Rows = append(a.Tables[t].Rows, cells) }

func (a *Analyzer) logf(f string, x ...any) {
	if a.Log != nil {
		fmt.Fprintf(a.Log, f+"\n", x...)
	}
}

func (a *Analyzer) errf(f string, x ...any) { a.Errors = append(a.Errors, fmt.Sprintf(f, x...)) }

func (a *Analyzer) path(stored string) string {
	return filepath.Join(a.CaseDir, filepath.FromSlash(stored))
}

// fmtS converts an RFC3339 UTC string to PC local time.
func (a *Analyzer) fmtS(v string) string {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return v
	}
	return a.fmtT(t)
}

func (a *Analyzer) fmtT(t time.Time) string {
	if t.IsZero() || t.Year() < 1990 {
		return ""
	}
	return t.In(a.tz).Format("2006-01-02 15:04:05")
}

// baseDomain reduces api.binance.com to binance.com (and x.co.in to x.co.in).
func baseDomain(d string) string {
	d = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(d), "."), ".")
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	n := 2
	switch parts[len(parts)-2] {
	case "co", "com", "org", "net", "gov", "ac", "edu":
		if len(parts[len(parts)-1]) == 2 {
			n = 3
		}
	}
	return strings.Join(parts[len(parts)-n:], ".")
}

func (a *Analyzer) site(domain string) *Site {
	domain = baseDomain(domain)
	s := a.Sites[domain]
	if s == nil {
		s = &Site{Domain: domain, Logins: map[string]bool{}, Browsers: map[string]bool{}}
		a.Sites[domain] = s
	}
	return s
}

// scan runs the detectors and records occurrences.
func (a *Analyzer) scan(text, source, module, user string, walletCtx bool) int {
	if text == "" {
		return 0
	}
	defer func() {
		if r := recover(); r != nil {
			a.errf("%s: could not be searched (%v)", source, r)
		}
	}()
	fs := detect.Scan(text, detect.Options{WalletContext: walletCtx})
	fs = a.thinAddressLists(fs, source)
	n := 0
	for _, f := range fs {
		if walletCtx && f.Confidence == detect.Medium && strings.HasPrefix(f.Chain, "Ethereum") {
			f.Confidence = detect.High
			f.Note = "stored by a wallet"
		}
		if f.Type == "Seed-phrase keyword" && walletCtx {
			continue // wallet code mentions "mnemonic" constantly
		}
		if strings.HasPrefix(f.Type, "BIP39 wordlist") {
			continue
		}
		a.Occ = append(a.Occ, Occ{f, source, module, user})
		n++
	}
	return n
}

var reTokenish = regexp.MustCompile(`(?i)symbol|decimals|logo|tokenlist|coingecko|iconurl|"contract|erc20|bep20|trc20|pair|pool|router|chainlist`)

// thinAddressLists handles files holding hundreds of addresses (token
// lists, explorer caches, web3 libraries): token contracts are dropped and
// the rest are kept as one summary plus a sample, so the user's own
// addresses are not buried.
func (a *Analyzer) thinAddressLists(fs []detect.Finding, source string) []detect.Finding {
	isAddr := func(f detect.Finding) bool { return f.Type == "Address" || f.Type == "Possible address" }
	count := 0
	for _, f := range fs {
		if isAddr(f) {
			count++
		}
	}
	if count <= 50 {
		return fs
	}
	var out []detect.Finding
	kept, dropped, guesses := 0, 0, 0
	for _, f := range fs {
		if !isAddr(f) {
			out = append(out, f)
			continue
		}
		if reTokenish.MatchString(f.Context) {
			dropped++
			continue
		}
		if f.Type == "Possible address" {
			if guesses++; guesses > 10 {
				dropped++
				continue
			}
		}
		if kept++; kept > 100 {
			dropped++
			continue
		}
		f.Confidence = detect.Low
		f.Note = fmt.Sprintf("one of %d addresses in this file (list/cache) — %s", count, f.Note)
		out = append(out, f)
	}
	out = append(out, detect.Finding{Type: "Address list (token list / cache)", Chain: "Several",
		Value: fmt.Sprintf("%d addresses in one file", count), Confidence: detect.Low,
		Note:    fmt.Sprintf("%d look like token/contract entries or extra guesses and are not listed; open the evidence file to review", dropped),
		Context: source})
	return out
}

func userOf(p string) string {
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	for i, s := range parts {
		if (strings.EqualFold(s, "Users") || s == "home") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	if strings.HasPrefix(p, "/root/") {
		return "root"
	}
	return ""
}

// Run performs the full analysis.
func (a *Analyzer) Run() error {
	var err error
	a.work, err = os.MkdirTemp("", "pockethunter-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(a.work)

	a.logf("  checking evidence integrity…")
	a.verify()
	a.logf("  live system data…")
	a.live()
	a.logf("  browsers and wallet extensions…")
	a.browsers()
	a.logf("  desktop wallets…")
	a.wallets()
	a.logf("  system artifacts…")
	a.system()
	a.logf("  apps, accounts, remote access…")
	a.apps()
	a.logf("  user files…")
	a.userFiles()
	a.runOCR()
	a.finishSites()
	a.summary()
	return nil
}

// verify checks the seal and re-hashes every copied file.
func (a *Analyzer) verify() {
	seal, err := os.ReadFile(filepath.Join(a.CaseDir, "SEAL.sha256"))
	if err != nil {
		a.Integ.SealMsg = "SEAL.sha256 missing"
	} else {
		ok := true
		for _, line := range strings.Split(strings.TrimSpace(string(seal)), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			if sum, _ := hashFile(filepath.Join(a.CaseDir, f[1])); sum != f[0] {
				ok = false
				a.Integ.SealMsg += f[1] + " changed since collection. "
			}
		}
		a.Integ.SealOK = ok
		if ok {
			a.Integ.SealMsg = "manifest and case file unchanged since collection"
		}
	}
	a.Integ.Device, a.Integ.DeviceOK, a.Integ.DeviceMsg = CheckDeviceSeal(a.CaseDir, nil)
	for _, r := range a.rows {
		if r.Status != "OK" || r.SHA256 == "" {
			continue
		}
		a.Integ.Checked++
		if sum, _ := hashFile(a.path(r.Stored)); sum != r.SHA256 {
			a.Integ.Failed++
			a.Integ.FailedFiles = append(a.Integ.FailedFiles, r.Stored)
		}
	}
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

func (a *Analyzer) read(r ManRow) []byte {
	f, err := os.Open(a.path(r.Stored))
	if err != nil {
		a.errf("cannot read %s: %v", r.Stored, err)
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxRead))
	return b
}

// ---------------------------------------------------------------- wallets

func (a *Analyzer) wallets() {
	type agg struct {
		name, user, root string
		files            int
		findings         int
		notes            map[string]bool
	}
	groups := map[string]*agg{}
	var keys []string
	for _, r := range a.rows {
		if r.Status != "OK" || !strings.HasPrefix(r.Category, "wallet:") {
			continue
		}
		name := strings.TrimPrefix(r.Category, "wallet:")
		user := userOf(r.Source)
		k := name + "|" + user
		g := groups[k]
		if g == nil {
			g = &agg{name: name, user: user, notes: map[string]bool{}}
			src := strings.ToLower(filepath.ToSlash(strings.ReplaceAll(r.Source, `\`, "/")))
			for _, w := range append(append([]targets.Wallet{}, targets.Wallets...), targets.LinuxWallets...) {
				if w.Name == name && strings.Contains(src, strings.ToLower(strings.ReplaceAll(w.Path, `\`, "/"))) {
					g.root = w.Path
				}
			}
			groups[k] = g
			keys = append(keys, k)
		}
		g.files++
		module := "Desktop wallet: " + name
		base := strings.ToLower(filepath.Base(r.Source))
		switch {
		case base == "wallet.dat":
			g.notes["wallet.dat present (keys may be encrypted; crack offline with a password list)"] = true
		case strings.HasPrefix(base, "utc--"):
			g.notes["Ethereum keystore file(s)"] = true
		case base == "seed.seco":
			g.notes["Exodus encrypted seed (seed.seco)"] = true
		case strings.Contains(strings.ToLower(r.Source), "electrum") && strings.Contains(strings.ToLower(r.Source), "wallets"):
			g.notes["Electrum wallet file(s)"] = true
		}
		dir := filepath.Dir(a.path(r.Stored))
		if isLevelDB(dir) {
			if !a.doneDir[dir] {
				a.doneDir[dir] = true
				t, _, note := a.levelDBText(dir)
				if note != "" {
					a.errf("%s: %s", r.Source, note)
				}
				g.findings += a.scan(t, filepath.Dir(r.Source), module, user, true)
			}
			continue
		}
		t, _ := a.extractBytes(r.Source, a.read(r), 0)
		g.findings += a.scan(t, r.Source, module, user, true)
	}
	for _, k := range keys {
		g := groups[k]
		a.add(TWallets, "Desktop wallet", g.name, g.user, "", g.root, "", fmt.Sprintf("%d files", g.files), fmt.Sprint(g.findings), joinKeys(g.notes))
	}
}

func isLevelDB(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "CURRENT")); err == nil {
		return true
	}
	m, _ := filepath.Glob(filepath.Join(dir, "MANIFEST-*"))
	return len(m) > 0
}

func joinKeys(m map[string]bool) string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return strings.Join(s, "; ")
}

// ---------------------------------------------------------------- user files

func (a *Analyzer) userFiles() {
	for _, r := range a.rows {
		if r.Status != "OK" {
			continue
		}
		c := r.Category
		if !(strings.HasPrefix(c, "user-file") || c == "named-file" || strings.HasPrefix(c, "recycle-bin") ||
			strings.HasPrefix(c, "content-hit") || strings.HasPrefix(c, "disk-file")) {
			continue
		}
		data := a.read(r)
		why := targets.InterestingName(filepath.Base(r.Source))
		ext := strings.ToLower(filepath.Ext(r.Source))
		var text, note string
		if targets.ImageExts[ext] {
			a.ocrQueue = append(a.ocrQueue, ocrItem{r: r, path: a.path(r.Stored)})
			// Metadata (EXIF/XMP/PNG text) here; text in the picture via OCR later.
			lim := data
			if len(lim) > 512<<10 {
				lim = lim[:512<<10]
			}
			text = detect.Strings(lim)
		} else {
			text, note = a.extractBytes(r.Source, data, 0)
			if ext == ".pdf" && (strings.HasPrefix(note, "scanned PDF") || strings.Contains(note, "not readable")) {
				a.queueScannedPDF(r, data) // scanned document: OCR its page images
			}
		}
		walletCtx := why == "wallet file" || why == "Ethereum keystore file"
		n := a.scan(text, r.Source, "User file", userOf(r.Source), walletCtx)
		if note != "" {
			why = strings.TrimPrefix(why+"; "+note, "; ")
		}
		if strings.HasPrefix(c, "recycle-bin") {
			why = strings.TrimPrefix(why+"; in Recycle Bin (deleted)", "; ")
		}
		if n > 0 || targets.StrongName(winBase(r.Source)) {
			if why == "" {
				why = "crypto data inside the file"
			}
			a.add(TFiles, r.Source, why, fmt.Sprint(n), r.Size, a.fmtS(r.Modified), r.SHA256)
		}
	}
}

// ---------------------------------------------------------------- summary

func (a *Analyzer) finishSites() {
	var ds []string
	for d := range a.Sites {
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool {
		si, sj := a.Sites[ds[i]], a.Sites[ds[j]]
		if si.Visits != sj.Visits {
			return si.Visits > sj.Visits
		}
		return ds[i] < ds[j]
	})
	for _, d := range ds {
		s := a.Sites[d]
		yn := func(b bool) string {
			if b {
				return "yes"
			}
			return ""
		}
		a.add(TSites, d, fmt.Sprint(s.Visits), a.fmtT(s.LastVisit), joinKeys(s.Logins), fmt.Sprint(s.Cookies), yn(s.InDNS),
			fmt.Sprint(s.Bookmarks), fmt.Sprint(s.Downloads), yn(s.Storage), joinKeys(s.Browsers))
	}
}

// Unique groups occurrences by type+value.
type Unique struct {
	detect.Finding
	Count   int
	Sources []string
	Rank    int
}

func rank(f detect.Finding) int {
	t := f.Type
	switch {
	case strings.Contains(t, "PRIVATE"), strings.HasPrefix(t, "Seed phrase"), strings.HasPrefix(t, "Encrypted"):
		return 0
	case strings.HasPrefix(t, "Possible seed"), strings.HasPrefix(t, "Extended public"):
		return 1
	case f.Confidence == detect.High:
		return 2
	case f.Confidence == detect.Medium:
		return 3
	}
	return 4
}

func (a *Analyzer) UniqueFindings() []Unique {
	idx := map[string]*Unique{}
	var out []*Unique
	for _, o := range a.Occ {
		k := o.Type + "|" + o.Value
		u := idx[k]
		if u == nil {
			u = &Unique{Finding: o.Finding, Rank: rank(o.Finding)}
			idx[k] = u
			out = append(out, u)
		}
		u.Count++
		if len(u.Sources) < 5 && !contains(u.Sources, o.Source) {
			u.Sources = append(u.Sources, o.Source)
		}
		if o.Confidence == detect.High && u.Confidence != detect.High {
			u.Confidence, u.Note = detect.High, o.Note
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Rank != out[j].Rank {
			return out[i].Rank < out[j].Rank
		}
		return out[i].Count > out[j].Count
	})
	res := make([]Unique, len(out))
	for i, u := range out {
		res[i] = *u
	}
	return res
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func (a *Analyzer) summary() {
	m := func(k string) string {
		if v, ok := a.Meta[k]; ok {
			return fmt.Sprint(v)
		}
		return ""
	}
	u := a.UniqueFindings()
	var seeds, keys, vaults, addrs int
	chains := map[string]int{}
	for _, f := range u {
		switch {
		case strings.HasPrefix(f.Type, "Seed phrase"):
			seeds++
		case strings.Contains(f.Type, "PRIVATE"):
			keys++
		case strings.HasPrefix(f.Type, "Encrypted"):
			vaults++
		case f.Type == "Address" && f.Confidence != detect.Low:
			addrs++
			chains[strings.SplitN(f.Chain, " ", 2)[0]]++
		}
	}
	var cs []string
	for c, n := range chains {
		cs = append(cs, fmt.Sprintf("%s %d", c, n))
	}
	sort.Strings(cs)
	integ := fmt.Sprintf("%d of %d files verified", a.Integ.Checked-a.Integ.Failed, a.Integ.Checked)
	if a.Integ.Failed > 0 {
		integ += fmt.Sprintf(" — %d CHANGED since collection", a.Integ.Failed)
	}
	sy := a.Sys
	var macs, ips []string
	for _, n := range sy.Network {
		if n.MAC != "" && n.MAC != "<nil>" {
			macs = append(macs, n.MAC+" ("+n.Name+")")
		}
		for _, ip := range n.IPs {
			if !strings.HasPrefix(ip, "fe80") {
				ips = append(ips, ip)
			}
		}
	}
	a.Summary = nil
	add := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			a.Summary = append(a.Summary, KV{k, v})
		}
	}
	add("Case / FIR", a.Details.CaseID)
	add("Officer", a.Details.Officer)
	add("Case notes", a.Details.Notes)
	add("PC tag", a.PCTag())
	add("Computer name", sy.ComputerName)
	add("Maker / model", strings.TrimSpace(sy.Manufacturer+" "+sy.Model))
	add("Serial number", sy.SerialNumber)
	add("System ID (MachineGuid / machine-id)", sy.MachineGUID)
	osn := sy.OSName
	if sy.OSVersion != "" && !strings.Contains(osn, sy.OSVersion) {
		osn += " " + sy.OSVersion
	}
	if sy.OSBuild != "" {
		osn += " (" + sy.OSBuild + ")"
	}
	add("Operating system", osn)
	add("System installed on", sy.OSInstallDate)
	add("Last boot", sy.LastBoot)
	add("Logged-on user", sy.LoggedOnUser)
	add("Registered owner", sy.RegisteredUser)
	add("Domain / workgroup", sy.Domain)
	add("User profiles", strings.Join(sy.UserProfiles, ", "))
	add("CPU / RAM", strings.Trim(sy.CPU+" / "+sy.RAM, " /"))
	add("Disks", strings.Join(sy.Disks, "\n"))
	add("Graphics cards (several = possible mining rig)", strings.Join(sy.GPUs, "\n"))
	add("Antivirus", strings.Join(sy.Antivirus, ", "))
	add("Disk encryption", strings.Join(sy.Encryption, ", "))
	add("Secure Boot / TPM", strings.Trim(sy.SecureBoot+" / "+sy.TPM, " /"))
	add("Local accounts", strings.Join(sy.LocalAccounts, "\n"))
	add("Last shutdown", m("LastShutdown"))
	add("Network adapters (MAC)", strings.Join(macs, "\n"))
	add("IP addresses", strings.Join(ips, ", "))
	add("PC clock at collection", sy.CollectedAt+"  ("+sy.TimeZone+")")
	add("Collected (UTC)", m("StartedUTC")+" → "+m("FinishedUTC"))
	add("Collector ran as administrator", m("Elevated"))
	add("Pen drive serial", m("PenDriveSerial"))
	if l, ok := a.Meta["License"].(map[string]any); ok && l["enforced"] == true {
		state := "valid"
		if l["ok"] != true {
			state = "NOT VALID: " + fmt.Sprint(l["problem"])
		}
		add("Collector licence", fmt.Sprintf("%v — %v (%v), until %v — %s", l["id"], l["licensee"], l["agency"], l["expires"], state))
	}
	if al := a.AnalyzerLicense; al != nil && al.Enforced {
		state := "valid"
		if !al.OK {
			state = "NOT VALID: " + al.Problem
		}
		add("Analyzer licence", fmt.Sprintf("%s — %s (%s), until %s — %s", al.ID, al.Licensee, al.Agency, al.Expires, state))
	}
	add("Files collected", m("FilesCopied"))
	add("Evidence integrity", integ+"; "+a.Integ.SealMsg)
	add("Collector device signature", a.Integ.DeviceMsg)
	add("Seed phrases (checksum valid)", fmt.Sprint(seeds))
	add("Private keys", fmt.Sprint(keys))
	add("Encrypted wallets / keystores", fmt.Sprint(vaults))
	add("Crypto addresses", fmt.Sprintf("%d (%s)", addrs, strings.Join(cs, ", ")))
	add("Wallets & extensions", fmt.Sprint(len(a.Tables[TWallets].Rows)))
	add("Crypto websites", fmt.Sprint(len(a.Sites)))
	add("Hardware wallet traces", fmt.Sprint(len(a.Tables[THardware].Rows)))
	add("Accounts & app entries", fmt.Sprint(len(a.Tables[TAccounts].Rows)))
	add("Remote access / network entries", fmt.Sprint(len(a.Tables[TRemote].Rows)))
	add("Crypto e-mails", fmt.Sprint(len(a.Tables[TMail].Rows)))
	add("Times shown in", a.tz.String()+" (suspect PC local time)")
	add("Clipboard at collection", m("Clipboard"))
}

// CheckDeviceSeal checks DEVICE-SEAL.json in a collection: the device's
// signature, and that it covers this collection's SEAL.sha256. With a
// device licence, the device must also be one the licence lists.
func CheckDeviceSeal(dir string, lic *license.License) (*device.SealRecord, bool, string) {
	r, err := device.LoadSeal(filepath.Join(dir, device.SealFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, "not signed (collected with a pen drive, not a PocketHunter device)"
		}
		return nil, false, "INVALID: " + err.Error()
	}
	sum, err := hashFile(filepath.Join(dir, "SEAL.sha256"))
	switch {
	case err != nil:
		return r, false, "INVALID: SEAL.sha256 missing"
	case r.Verify() != nil:
		return r, false, "INVALID: " + r.Verify().Error() + " (the seal was changed or not made by this device)"
	case r.SealSHA256 != sum:
		return r, false, "INVALID: the collection seal was changed after the device signed it"
	case lic != nil && lic.DeviceLicense() && !lic.AllowsDevice(r.PublicKey):
		return r, false, "NOT REGISTERED: device " + r.DeviceID + " is not covered by this analyzer's licence"
	case lic != nil && r.KeySource != "efuse" && !lic.AllowDevKeys:
		return r, false, "NOT ACCEPTED: device " + r.DeviceID + " has a prototype key"
	}
	msg := fmt.Sprintf("VALID — signed by device %s, its collection no. %d, at %s (PC clock)", r.DeviceID, r.Counter,
		time.Unix(r.Time, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	if r.KeySource != "efuse" {
		msg += "; PROTOTYPE device key"
	}
	return r, true, msg
}
