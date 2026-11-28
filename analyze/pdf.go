package analyze

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-pdf/fpdf"

	"github.com/kritarth1107/pockethunter/collect"
)

//go:embed assets/logo.png
var logoPNG []byte

// PDF colours (logo palette).
var (
	pdfGold = [3]int{214, 165, 49}
	pdfInk  = [3]int{23, 23, 27}
	pdfRed  = [3]int{226, 59, 78}
	pdfGrn  = [3]int{40, 140, 70}
	pdfGrey = [3]int{120, 120, 128}
	pdfBand = [3]int{246, 241, 228}
)

const pdfRowLimit = 150

type pdfDoc struct {
	*fpdf.Fpdf
	tr func(string) string
}

// clean makes text printable with the PDF core fonts (Windows-1252);
// other characters become '?', long unbroken strings get break points.
func (d *pdfDoc) clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' {
			return ' '
		}
		if r < 32 || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	return d.tr(s)
}

func (d *pdfDoc) color(c [3]int) { d.SetTextColor(c[0], c[1], c[2]) }
func (d *pdfDoc) fill(c [3]int)  { d.SetFillColor(c[0], c[1], c[2]) }

// lines wraps text to width (greedy word wrap on the Windows-1252 text),
// also splitting words longer than a line (hashes, URLs).
func (d *pdfDoc) lines(s string, w float64) []string {
	s = d.clean(s)
	var out []string
	cur := ""
	push := func(word string) {
		for d.GetStringWidth(word) > w && len(word) > 1 {
			cut := len(word)
			for cut > 1 && d.GetStringWidth(word[:cut]) > w {
				cut--
			}
			out = append(out, word[:cut])
			word = word[cut:]
		}
		cur = word
	}
	for _, word := range strings.Split(s, " ") {
		switch {
		case cur == "":
			push(word)
		case d.GetStringWidth(cur+" "+word) <= w:
			cur += " " + word
		default:
			out = append(out, cur)
			push(word)
		}
	}
	out = append(out, cur)
	return out
}

func (d *pdfDoc) heading(t string) {
	if _, y := d.GetXY(); y > 250 {
		d.AddPage()
	}
	d.Ln(3)
	d.SetFont("Helvetica", "B", 13)
	d.color(pdfInk)
	d.CellFormat(0, 8, d.clean(t), "", 1, "L", false, 0, "")
	x, y := d.GetXY()
	d.SetDrawColor(pdfGold[0], pdfGold[1], pdfGold[2])
	d.SetLineWidth(0.6)
	d.Line(x, y, x+40, y)
	d.SetLineWidth(0.2)
	d.Ln(2)
}

func (d *pdfDoc) note(t string) {
	d.SetFont("Helvetica", "", 8.5)
	d.color(pdfGrey)
	d.MultiCell(0, 4, d.clean(t), "", "L", false)
	d.Ln(1)
}

// keyValues prints a two-column table.
func (d *pdfDoc) keyValues(kv [][2]string) {
	rows := make([][]string, 0, len(kv))
	for _, p := range kv {
		if strings.TrimSpace(p[1]) != "" {
			rows = append(rows, []string{p[0], p[1]})
		}
	}
	d.table(nil, rows, []float64{55, 125}, nil)
}

// table prints rows with wrapped cells and repeats the header on new pages.
func (d *pdfDoc) table(headers []string, rows [][]string, widths []float64, highlight func(int) bool) {
	const lh = 3.6
	drawHeader := func() {
		if headers == nil {
			return
		}
		d.SetFont("Helvetica", "B", 7.5)
		d.SetTextColor(255, 255, 255)
		d.fill(pdfInk)
		for i, h := range headers {
			d.CellFormat(widths[i], 6, d.clean(h), "1", 0, "L", true, 0, "")
		}
		d.Ln(-1)
	}
	drawHeader()
	d.SetFont("Helvetica", "", 7.5)
	_, pageH := d.GetPageSize()
	_, _, _, bottom := d.GetMargins()
	for r, row := range rows {
		cells := make([][]string, len(widths))
		n := 1
		for i := range widths {
			v := ""
			if i < len(row) {
				v = row[i]
			}
			cells[i] = d.lines(v, widths[i]-2)
			if len(cells[i]) > 12 { // keep rows readable
				cells[i] = append(cells[i][:12], "…")
			}
			if len(cells[i]) > n {
				n = len(cells[i])
			}
		}
		h := float64(n)*lh + 1.6
		if _, y := d.GetXY(); y+h > pageH-bottom-6 {
			d.AddPage()
			drawHeader()
			d.SetFont("Helvetica", "", 7.5)
		}
		x0, y0 := d.GetXY()
		hi := highlight != nil && highlight(r)
		for i, w := range widths {
			x := x0
			for j := 0; j < i; j++ {
				x += widths[j]
			}
			if hi {
				d.SetFillColor(248, 215, 218)
				d.Rect(x, y0, w, h, "FD")
			} else if headers == nil && i == 0 {
				d.fill(pdfBand)
				d.Rect(x, y0, w, h, "FD")
			} else {
				d.Rect(x, y0, w, h, "D")
			}
			if headers == nil && i == 0 {
				d.SetFont("Helvetica", "B", 7.5)
			} else {
				d.SetFont("Helvetica", "", 7.5)
			}
			d.color(pdfInk)
			for k, l := range cells[i] {
				d.SetXY(x+1, y0+0.8+float64(k)*lh)
				d.CellFormat(w-2, lh, l, "", 0, "L", false, 0, "")
			}
		}
		d.SetXY(x0, y0+h)
	}
	d.Ln(2)
}

func fileSum(p string) string {
	if sum, err := hashFile(p); err == nil {
		return sum
	}
	return "(missing)"
}

// writePDF creates the court-ready report.
func (a *Analyzer) writePDF(path string, uniq []Unique, reportFiles []string) error {
	pdf := fpdf.New("P", "mm", "A4", "")
	d := &pdfDoc{Fpdf: pdf, tr: pdf.UnicodeTranslatorFromDescriptor("")}
	d.SetMargins(15, 15, 15)
	d.SetAutoPageBreak(true, 16)
	d.AliasNbPages("{nb}")
	d.SetTitle("PocketHunter report "+a.PCTag(), true)
	d.SetAuthor("PocketHunter "+collect.Version, true)
	d.SetCreator("PocketHunter "+collect.Version, true)
	generated := time.Now()
	caseLabel := a.Details.CaseID
	if caseLabel == "" {
		caseLabel = "no case number"
	}
	d.SetHeaderFuncMode(func() {
		d.fill(pdfGold)
		d.Rect(0, 0, 210, 3, "F")
	}, false)
	d.SetFooterFunc(func() {
		d.SetY(-12)
		d.SetFont("Helvetica", "", 7)
		d.color(pdfGrey)
		d.CellFormat(0, 5, d.clean(fmt.Sprintf("PocketHunter %s  |  %s  |  %s  |  generated %s  |  page %d of {nb}",
			collect.Version, caseLabel, a.PCTag(), generated.Format("2006-01-02 15:04"), d.PageNo())), "", 0, "C", false, 0, "")
	})

	// ---------------- cover
	d.AddPage()
	d.RegisterImageOptionsReader("logo", fpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(logoPNG))
	d.ImageOptions("logo", 15, 18, 130, 0, false, fpdf.ImageOptions{ImageType: "PNG"}, 0, "")
	d.SetY(38)
	d.SetFont("Helvetica", "B", 20)
	d.color(pdfInk)
	d.CellFormat(0, 10, "Cryptocurrency Evidence Report", "", 1, "L", false, 0, "")
	d.SetFont("Helvetica", "", 10)
	d.color(pdfGrey)
	d.CellFormat(0, 6, d.clean("Computer "+a.Sys.ComputerName+"  ·  collected "+a.Sys.CollectedAt), "", 1, "L", false, 0, "")
	d.Ln(4)

	// integrity banner
	okInteg := a.Integ.Failed == 0 && a.Integ.SealOK
	if okInteg {
		d.fill(pdfGrn)
	} else {
		d.fill(pdfRed)
	}
	d.SetTextColor(255, 255, 255)
	d.SetFont("Helvetica", "B", 10)
	msg := fmt.Sprintf("EVIDENCE INTEGRITY VERIFIED: %d of %d files match their SHA-256 hashes; collection seal intact.", a.Integ.Checked, a.Integ.Checked)
	if !okInteg {
		msg = fmt.Sprintf("INTEGRITY WARNING: %d of %d files changed since collection; seal: %s", a.Integ.Failed, a.Integ.Checked, a.Integ.SealMsg)
	}
	d.MultiCell(0, 7, d.clean(msg), "", "L", true)
	d.Ln(4)

	d.heading("Case and computer")
	kv := [][2]string{}
	for _, s := range a.Summary {
		switch s.K {
		case "Seed phrases (checksum valid)", "Private keys", "Encrypted wallets / keystores", "Crypto addresses",
			"Wallets & extensions", "Crypto websites", "Hardware wallet traces", "Accounts & app entries",
			"Remote access / network entries", "Crypto e-mails", "Evidence integrity", "Clipboard at collection":
			continue
		}
		kv = append(kv, [2]string{s.K, s.V})
	}
	kv = append(kv, [2]string{"Report generated", generated.Format("2006-01-02 15:04:05 MST")}, [2]string{"Analyzer version", collect.Version})
	d.keyValues(kv)

	// ---------------- summary
	d.heading("Summary of findings")
	var sum [][]string
	for _, s := range a.Summary {
		switch s.K {
		case "Seed phrases (checksum valid)", "Private keys", "Encrypted wallets / keystores", "Crypto addresses",
			"Wallets & extensions", "Crypto websites", "Hardware wallet traces", "Accounts & app entries",
			"Remote access / network entries", "Crypto e-mails":
			sum = append(sum, []string{s.K, s.V})
		}
	}
	d.table(nil, sum, []float64{70, 110}, nil)
	d.note("Seed phrases, private keys and encrypted wallet vaults can give control of funds. Addresses were validated with their checksums. " +
		"Times are shown in the suspect PC's local time unless marked UTC.")

	// ---------------- key findings
	d.AddPage()
	d.heading("Key findings")
	var rows [][]string
	var hi []bool
	low := 0
	for _, u := range uniq {
		if u.Confidence == "Low" {
			low++
			continue
		}
		if len(rows) >= pdfRowLimit*2 {
			break
		}
		where := ""
		if len(u.Sources) > 0 {
			where = u.Sources[0]
		}
		rows = append(rows, []string{u.Type, u.Chain, u.Value, u.Confidence, fmt.Sprint(u.Count), where})
		hi = append(hi, u.Rank == 0)
	}
	if len(rows) == 0 {
		d.note("No seed phrases, keys or medium/high-confidence addresses were found.")
	} else {
		d.table([]string{"Type", "Chain", "Value", "Conf.", "Seen", "Where (first)"}, rows, []float64{30, 26, 52, 13, 10, 49}, func(i int) bool { return hi[i] })
	}
	if low > 0 {
		d.note(fmt.Sprintf("%d low-confidence item(s) (token lists, guesses, app secrets) are listed in the Excel report only.", low))
	}

	// ---------------- sections
	for _, t := range TableOrder {
		if t == TSoftware {
			continue
		}
		tb := a.Tables[t]
		if len(tb.Rows) == 0 {
			continue
		}
		d.heading(fmt.Sprintf("%s (%d)", t, len(tb.Rows)))
		d.note(tb.Note)
		cols := len(tb.Headers)
		if cols > 6 {
			cols = 6
		}
		widths := make([]float64, cols)
		for i := range widths {
			widths[i] = 180 / float64(cols)
		}
		var rs [][]string
		for i, r := range tb.Rows {
			if i == pdfRowLimit {
				break
			}
			if len(r) > cols {
				r = r[:cols]
			}
			rs = append(rs, r)
		}
		d.table(tb.Headers[:cols], rs, widths, nil)
		if len(tb.Rows) > pdfRowLimit {
			d.note(fmt.Sprintf("Showing %d of %d rows; the Excel report has all rows and columns.", pdfRowLimit, len(tb.Rows)))
		}
	}

	// ---------------- chain of custody
	d.AddPage()
	d.heading("Chain of custody")
	m := func(k string) string {
		if v, ok := a.Meta[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	custody := [][2]string{
		{"Case / FIR", a.Details.CaseID}, {"Officer", a.Details.Officer},
		{"Computer (tag)", a.PCTag()}, {"Serial number", a.Sys.SerialNumber}, {"System ID", a.Sys.MachineGUID},
		{"Collector version", m("CollectorVersion")}, {"Collection started (UTC)", m("StartedUTC")},
		{"Collection finished (UTC)", m("FinishedUTC")}, {"PC clock at collection", a.Sys.CollectedAt + " (" + a.Sys.TimeZone + ")"},
		{"Ran as administrator", m("Elevated")}, {"Pen drive serial", m("PenDriveSerial")},
		{"Files collected", m("FilesCopied")},
		{"manifest.csv SHA-256", fileSum(filepath.Join(a.CaseDir, "manifest.csv"))},
		{"case.json SHA-256", fileSum(filepath.Join(a.CaseDir, "case.json"))},
		{"Collection seal", a.Integ.SealMsg},
		{"Collector device signature", a.Integ.DeviceMsg},
		{"Files verified", fmt.Sprintf("%d of %d match the hash recorded at collection", a.Integ.Checked-a.Integ.Failed, a.Integ.Checked)},
		{"Analyzer version", collect.Version}, {"Report generated", generated.Format("2006-01-02 15:04:05 MST")},
	}
	for _, f := range reportFiles {
		custody = append(custody, [2]string{filepath.Base(f) + " SHA-256", fileSum(f)})
	}
	d.keyValues(custody)
	d.note("The SHA-256 of this PDF itself is recorded in analysis/REPORT.sha256 next to it. " +
		"Every copied file is listed with its hash in manifest.csv inside the collection folder.")
	if len(a.Integ.FailedFiles) > 0 {
		d.heading("Files changed after collection")
		var fr [][]string
		for i, f := range a.Integ.FailedFiles {
			if i == 50 {
				break
			}
			fr = append(fr, []string{f})
		}
		d.table([]string{"Stored path"}, fr, []float64{180}, func(int) bool { return true })
	}

	d.heading("Custody transfer log")
	var blank [][]string
	for i := 0; i < 6; i++ {
		blank = append(blank, []string{"\n\n", "", "", "", ""})
	}
	d.table([]string{"Date / time", "Released by (name, rank, ID)", "Received by (name, rank, ID)", "Purpose", "Signatures"}, blank, []float64{28, 42, 42, 30, 38}, nil)

	d.heading("Examiner declaration")
	d.SetFont("Helvetica", "", 9)
	d.color(pdfInk)
	d.MultiCell(0, 5, d.clean(fmt.Sprintf("I, ______________________________ (name, rank, ID), examined the evidence collected from computer %s using "+
		"PocketHunter %s. The hash values above were verified at the time of this report. The findings in this report are "+
		"a true account of the data found in the collection.", a.PCTag(), collect.Version)), "", "L", false)
	d.Ln(10)
	d.CellFormat(90, 6, "Signature: ______________________________", "", 0, "L", false, 0, "")
	d.CellFormat(90, 6, "Date: ____________________", "", 1, "L", false, 0, "")

	// ---------------- limits
	d.heading("Problems and limits")
	var pr [][]string
	for _, p := range a.problems() {
		pr = append(pr, []string{p})
	}
	d.table(nil, pr, []float64{180}, nil)

	if err := d.OutputFileAndClose(path); err != nil {
		return err
	}
	return nil
}

// writeReportHashes records the SHA-256 of every report file.
func writeReportHashes(dir string, files []string) {
	var b strings.Builder
	for _, f := range files {
		if _, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s  %s\n", fileSum(f), filepath.Base(f))
		}
	}
	os.WriteFile(filepath.Join(dir, "REPORT.sha256"), []byte(b.String()), 0o644)
}
