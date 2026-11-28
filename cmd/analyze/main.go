// Pocket Hunter Analyzer — runs on the officer's PC (not on the pen drive).
// It imports collections from a plugged-in Pocket Hunter pen drive into a
// local evidence store, verifies them, analyses them and opens the reports.
// Case/FIR number and officer name are optional and entered here.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/analyze"
	"github.com/kritarth1107/pockethunter/collect"
	"github.com/kritarth1107/pockethunter/license"
)

var in = bufio.NewReader(os.Stdin)

func main() {
	from := flag.String("from", "", "folder holding collections (default: search plugged-in drives for a Cases folder)")
	store := flag.String("store", "", "local evidence store (default: Documents\\PocketHunter\\Cases)")
	redo := flag.Bool("redo", false, "analyse again even if a report exists")
	edit := flag.Bool("edit", false, "add or change case/FIR and officer details of existing collections")
	noOpen := flag.Bool("noopen", false, "do not open the report in the browser")
	ocrPath := flag.String("tesseract", "", "path of the Tesseract OCR program (default: search)")
	noOCR := flag.Bool("noocr", false, "do not read text inside pictures")
	ocrMax := flag.Int("ocrmax", 5000, "most pictures to read with OCR per collection")
	address := flag.String("address", "", "make an address report (PDF) from all analysed collections and exit")
	chat := flag.Bool("chat", false, "open the address assistant (ask about addresses and the evidence)")
	aiModel := flag.String("ai", "", "local AI model (Ollama) for summaries and questions (default: smallest installed)")
	noAI := flag.Bool("noai", false, "do not use a local AI model")
	licPath := flag.String("license", "", "licence file (default: next to this program or in Documents/PocketHunter)")
	batch := flag.Bool("batch", false, "no questions (case details stay empty)")
	flag.Parse()

	fmt.Println("=====================================================")
	fmt.Println(" POCKET HUNTER — Analyzer " + collect.Version)
	fmt.Println("=====================================================")
	if *store == "" {
		home, _ := os.UserHomeDir()
		*store = filepath.Join(home, "Documents", "PocketHunter", "Cases")
	}
	if err := os.MkdirAll(*store, 0o755); err != nil {
		fmt.Println("Cannot create the evidence store:", err)
		pause(*batch)
		return
	}
	fmt.Println("Evidence store:", *store)

	// Address assistant: works on the collections already in the store.
	if *address != "" || *chat {
		var ai *analyze.LocalAI
		if !*noAI {
			ai = analyze.FindLocalAI(*aiModel)
		}
		if *address != "" {
			r, p, err := analyze.AddressPDF(*store, *address, ai)
			fmt.Println(r.Facts())
			if r.AISummary != "" {
				fmt.Printf("Assistant summary (%s):\n%s\n\n", r.AIModel, r.AISummary)
			}
			if err != nil {
				fmt.Println("PDF could not be written:", err)
				os.Exit(1)
			}
			fmt.Println("PDF report:", p)
			if !*noOpen {
				openFile(p)
			}
			return
		}
		analyze.Chat(*store, os.Stdin, os.Stdout, ai)
		return
	}

	// Licence: needed to import new collections; existing ones always open.
	exe, _ := os.Executable()
	if *licPath == "" {
		*licPath = license.Find(filepath.Dir(exe), filepath.Dir(*store))
	}
	lic := license.Check(*licPath, "", time.Now())
	canImport := true
	if license.Enforced() {
		if lic.OK {
			fmt.Printf("Licensed to %s — valid until %s\n", lic.Licensee, lic.Expires)
			if lic.DaysLeft <= 30 {
				fmt.Printf("Licence expires in %d day(s) — renew soon.\n", lic.DaysLeft)
			}
		} else {
			canImport = false
			fmt.Println("LICENCE PROBLEM: " + lic.Problem)
			fmt.Println("New collections cannot be imported; existing collections can still be opened.")
		}
	}

	// 1. Import from pen drive(s).
	sources := []string{*from}
	if *from == "" {
		sources = findPenDrives()
	}
	if !canImport {
		sources = nil
	}
	imported := 0
	for _, src := range sources {
		if src == "" {
			continue
		}
		for _, d := range listCollections(src) {
			dst := filepath.Join(*store, filepath.Base(d))
			if _, err := os.Stat(filepath.Join(dst, "case.json")); err == nil {
				continue
			}
			if license.Enforced() && lic.Terms != nil && lic.Terms.DeviceLicense() {
				if _, ok, msg := analyze.CheckDeviceSeal(d, lic.Terms); !ok {
					fmt.Printf("Not importing %s: %s\n", filepath.Base(d), msg)
					continue
				}
			}
			fmt.Printf("Importing %s from %s … ", filepath.Base(d), src)
			n, err := copyTree(d, dst)
			if err != nil {
				fmt.Println("FAILED:", err)
				continue
			}
			fmt.Printf("%d files copied\n", n)
			imported++
		}
	}
	if len(sources) == 0 || (len(sources) == 1 && sources[0] == "") {
		fmt.Println("No Pocket Hunter pen drive found — using collections already in the store.")
	} else if imported == 0 {
		fmt.Println("Nothing new to import from the pen drive.")
	}

	// 2. Analyse.
	all := listCollections(*store)
	if len(all) == 0 {
		fmt.Println("No collections yet. Plug in the pen drive and run again.")
		pause(*batch)
		return
	}
	var last string
	for _, d := range all {
		report := filepath.Join(d, "analysis", "report.html")
		_, err := os.Stat(report)
		done := err == nil
		if done && !*redo && !*edit {
			last = report
			continue
		}
		a, err := analyze.New(d, nil)
		if err == nil {
			a.AnalyzerLicense = &lic
			a.OCRPath, a.OCROff, a.OCRMax = *ocrPath, *noOCR, *ocrMax
		}
		if err != nil {
			fmt.Println("  skipped:", err)
			continue
		}
		fmt.Println()
		fmt.Printf("Collection: %s\n  PC %s  %s  serial %s  collected %s\n", filepath.Base(d), a.Sys.ComputerName,
			strings.TrimSpace(a.Sys.Manufacturer+" "+a.Sys.Model), dash(a.Sys.SerialNumber), a.Sys.CollectedAt)
		if !*batch && (!done || *edit) {
			det := a.Details
			fmt.Println("  Case details are optional — press Enter to skip or keep.")
			det.CaseID = ask("  Case / FIR number", det.CaseID)
			det.Officer = ask("  Officer name and ID", det.Officer)
			det.Notes = ask("  Notes", det.Notes)
			a.SaveDetails(det)
		}
		start := time.Now()
		fmt.Print("  analysing… ")
		if err := a.Run(); err != nil {
			fmt.Println("error:", err)
			continue
		}
		p, err := a.Write()
		if err != nil {
			fmt.Println("report error:", err)
			continue
		}
		last = p
		u := a.UniqueFindings()
		fmt.Printf("done in %s — %d findings\n", time.Since(start).Round(time.Second), len(u))
		if a.Integ.Failed > 0 {
			fmt.Printf("  WARNING: %d file(s) changed since collection — see report.\n", a.Integ.Failed)
		}
	}

	idx := writeIndex(*store, all)
	target := idx
	if len(all) == 1 && last != "" {
		target = last
	}
	fmt.Println()
	fmt.Println("Reports:", idx)
	if !*noOpen && target != "" {
		openFile(target)
	}
	pause(*batch)
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func ask(q, cur string) string {
	if cur != "" {
		fmt.Printf("%s [%s]: ", q, cur)
	} else {
		fmt.Printf("%s: ", q)
	}
	s, _ := in.ReadString('\n')
	if s = strings.TrimSpace(s); s == "" {
		return cur
	}
	return s
}

// listCollections returns sub-folders of dir that are sealed collections.
func listCollections(dir string) []string {
	var out []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() && fileExists(filepath.Join(p, "case.json")) && fileExists(filepath.Join(p, "SEAL.sha256")) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// findPenDrives looks for a Cases folder made by Collect.exe on every
// mounted drive other than the system drive.
func findPenDrives() []string {
	var roots []string
	switch runtime.GOOS {
	case "windows":
		sys := strings.ToUpper(os.Getenv("SystemDrive"))
		for c := 'D'; c <= 'Z'; c++ {
			r := string(c) + `:\`
			if string(c)+":" != sys {
				roots = append(roots, r)
			}
		}
	case "darwin":
		roots, _ = filepath.Glob("/Volumes/*")
	default:
		a, _ := filepath.Glob("/media/*/*")
		b, _ := filepath.Glob("/run/media/*/*")
		roots = append(a, b...)
	}
	var out []string
	for _, r := range roots {
		for _, c := range []string{filepath.Join(r, "Cases"), filepath.Join(r, "PocketHunter", "Cases")} {
			if len(listCollections(c)) > 0 {
				out = append(out, c)
			}
		}
	}
	return out
}

// copyTree copies a collection folder, preserving file times.
func copyTree(src, dst string) (int, error) {
	n := 0
	tmp := dst + ".importing"
	os.RemoveAll(tmp)
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(tmp, rel)
		if d.IsDir() {
			return os.MkdirAll(t, 0o755)
		}
		if rel == "analysis" || strings.HasPrefix(rel, "analysis"+string(os.PathSeparator)) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		r, err := os.Open(p)
		if err != nil {
			return err
		}
		defer r.Close()
		w, err := os.Create(t)
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, r); err != nil {
			w.Close()
			return err
		}
		w.Close()
		os.Chtimes(t, fi.ModTime(), fi.ModTime())
		n++
		return nil
	})
	if err != nil {
		os.RemoveAll(tmp)
		return n, err
	}
	return n, os.Rename(tmp, dst)
}

type caseRow struct {
	Name, Link, Excel, When, Case, Findings string
}

type pcGroup struct {
	Tag, Title string
	Rows       []caseRow
}

func writeIndex(store string, dirs []string) string {
	groups := map[string]*pcGroup{}
	var order []string
	for _, d := range dirs {
		if !fileExists(filepath.Join(d, "analysis", "report.html")) {
			continue
		}
		var meta struct{ System collect.SystemInfo }
		if b, err := os.ReadFile(filepath.Join(d, "case.json")); err == nil {
			json.Unmarshal(b, &meta)
		}
		var det analyze.Details
		if b, err := os.ReadFile(filepath.Join(d, "analysis", "details.json")); err == nil {
			json.Unmarshal(b, &det)
		}
		var fj struct {
			Summary []analyze.KV `json:"summary"`
		}
		if b, err := os.ReadFile(filepath.Join(d, "analysis", "findings.json")); err == nil {
			json.Unmarshal(b, &fj)
		}
		var parts []string
		for _, kv := range fj.Summary {
			switch kv.K {
			case "Seed phrases (checksum valid)", "Private keys", "Crypto addresses", "Wallets & extensions":
				parts = append(parts, kv.K+": "+strings.SplitN(kv.V, " ", 2)[0])
			}
		}
		tag := meta.System.Tag()
		g := groups[tag]
		if g == nil {
			g = &pcGroup{Tag: tag, Title: strings.TrimSpace(fmt.Sprintf("%s — %s %s — serial %s", meta.System.ComputerName, meta.System.Manufacturer, meta.System.Model, dash(meta.System.SerialNumber)))}
			groups[tag] = g
			order = append(order, tag)
		}
		rel, _ := filepath.Rel(store, d)
		g.Rows = append(g.Rows, caseRow{filepath.Base(d), filepath.ToSlash(filepath.Join(rel, "analysis", "report.html")),
			filepath.ToSlash(filepath.Join(rel, "analysis", "report.xlsx")), meta.System.CollectedAt, det.CaseID, strings.Join(parts, " · ")})
	}
	sort.Strings(order)
	var gs []*pcGroup
	for _, t := range order {
		gs = append(gs, groups[t])
	}
	p := filepath.Join(store, "index.html")
	f, err := os.Create(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	template.Must(template.New("i").Parse(`<!doctype html><meta charset="utf-8"><title>Pocket Hunter — collections</title>
<style>body{font-family:Segoe UI,Arial;margin:0;background:#f4f6fa}header{background:#1f3864;color:#fff;padding:16px 24px}
main{padding:16px 24px}.pc{background:#fff;border-radius:8px;padding:12px 16px;margin-bottom:14px;box-shadow:0 1px 3px #0002}
h3{margin:0 0 8px;color:#1f3864}table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e7ef}a{color:#1f3864}</style>
<header><h2 style="margin:0">Pocket Hunter — collections by computer</h2></header><main>
{{range .}}<div class="pc"><h3>{{.Title}}</h3><table><tr><th>Collected</th><th>Case / FIR</th><th>Findings</th><th>Report</th></tr>
{{range .Rows}}<tr><td>{{.When}}</td><td>{{.Case}}</td><td>{{.Findings}}</td><td><a href="{{.Link}}">Open</a> · <a href="{{.Excel}}">Excel</a></td></tr>{{end}}
</table></div>{{end}}</main>`)).Execute(f, gs)
	return p
}

func openFile(p string) {
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", p).Start()
	case "darwin":
		exec.Command("open", p).Start()
	default:
		exec.Command("xdg-open", p).Start()
	}
}

func pause(batch bool) {
	if !batch {
		fmt.Print("\nPress Enter to close.")
		in.ReadString('\n')
	}
}
