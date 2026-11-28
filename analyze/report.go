package analyze

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/kritarth1107/pockethunter/collect"
)

// Write creates analysis/report.xlsx, report.html and findings.json.
func (a *Analyzer) Write() (htmlPath string, err error) {
	out := filepath.Join(a.CaseDir, "analysis")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return "", err
	}
	uniq := a.UniqueFindings()
	if err := a.writeXLSX(filepath.Join(out, "report.xlsx"), uniq); err != nil {
		return "", fmt.Errorf("excel: %w", err)
	}
	b, _ := json.MarshalIndent(map[string]any{"summary": a.Summary, "findings": uniq, "occurrences": a.Occ, "tables": a.Tables, "problems": a.problems()}, "", " ")
	os.WriteFile(filepath.Join(out, "findings.json"), b, 0o644)
	htmlPath = filepath.Join(out, "report.html")
	if err := a.writeHTML(htmlPath, uniq); err != nil {
		return "", err
	}
	others := []string{htmlPath, filepath.Join(out, "report.xlsx"), filepath.Join(out, "findings.json")}
	if _, err := os.Stat(a.detailsPath()); err == nil {
		others = append(others, a.detailsPath())
	}
	pdfPath := filepath.Join(out, "report.pdf")
	if err := a.writePDF(pdfPath, uniq, others); err != nil {
		a.errf("PDF report: %v", err)
	}
	writeReportHashes(out, append(others, pdfPath))
	return htmlPath, nil
}

func (a *Analyzer) problems() []string {
	var p []string
	for _, f := range a.Integ.FailedFiles {
		p = append(p, "HASH MISMATCH (file changed after collection): "+f)
	}
	if l, ok := a.Meta["LockedFiles"].([]any); ok {
		for _, f := range l {
			p = append(p, fmt.Sprint("Not collected (locked by a running program): ", f))
		}
	}
	if sk, ok := a.Meta["Skipped"].(map[string]any); ok {
		for k, v := range sk {
			p = append(p, fmt.Sprintf("Skipped during collection — %s: %v file(s)", k, v))
		}
	}
	if n, ok := a.Meta["Notes"].([]any); ok {
		for _, x := range n {
			p = append(p, fmt.Sprint("Collector note: ", x))
		}
	}
	if a.ocrNote != "" {
		p = append(p, a.ocrNote)
	}
	return append(p, a.Errors...)
}

func findingRow(u Unique) []string {
	return []string{u.Type, u.Chain, u.Value, u.Confidence, fmt.Sprint(u.Count), strings.Join(u.Sources, "\n"), u.Note, u.Context}
}

var findingHeaders = []string{"Type", "Chain / coin", "Value", "Confidence", "Times seen", "Where (first 5)", "Note", "Context"}

func (a *Analyzer) writeXLSX(path string, uniq []Unique) error {
	f := excelize.NewFile()
	defer f.Close()
	hdr, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true, Color: "FFFFFF"},
		Fill: excelize.Fill{Type: "pattern", Color: []string{"1F3864"}, Pattern: 1}})
	red, _ := f.NewStyle(&excelize.Style{Fill: excelize.Fill{Type: "pattern", Color: []string{"F8D7DA"}, Pattern: 1}, Alignment: &excelize.Alignment{WrapText: true, Vertical: "top"}})
	wrap, _ := f.NewStyle(&excelize.Style{Alignment: &excelize.Alignment{WrapText: true, Vertical: "top"}})

	sheet := func(name string, headers []string, rows [][]string, hi func(int) bool) {
		name = safeSheet(name)
		if _, err := f.NewSheet(name); err != nil {
			return
		}
		sw, err := f.NewStreamWriter(name)
		if err != nil {
			return
		}
		for i := range headers {
			w := 22.0
			if i == 2 || len(headers) <= 3 {
				w = 60
			}
			sw.SetColWidth(i+1, i+1, w)
		}
		row := make([]any, len(headers))
		for i, h := range headers {
			row[i] = excelize.Cell{StyleID: hdr, Value: h}
		}
		sw.SetRow("A1", row, excelize.RowOpts{})
		for r, cells := range rows {
			st := wrap
			if hi != nil && hi(r) {
				st = red
			}
			vals := make([]any, len(cells))
			for i, c := range cells {
				if len(c) > 32000 {
					c = c[:32000]
				}
				vals[i] = excelize.Cell{StyleID: st, Value: c}
			}
			cell, _ := excelize.CoordinatesToCellName(1, r+2)
			sw.SetRow(cell, vals)
		}
		sw.SetPanes(&excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"})
		sw.Flush()
		if len(rows) > 0 {
			end, _ := excelize.CoordinatesToCellName(len(headers), len(rows)+1)
			f.AutoFilter(name, "A1:"+end, nil)
		}
	}

	var sum [][]string
	for _, kv := range a.Summary {
		sum = append(sum, []string{kv.K, kv.V})
	}
	sheet("Summary", []string{"Item", "Value"}, sum, nil)
	f.DeleteSheet("Sheet1")
	var fr [][]string
	for _, u := range uniq {
		fr = append(fr, findingRow(u))
	}
	sheet("Key Findings", findingHeaders, fr, func(i int) bool { return uniq[i].Rank == 0 })
	for _, t := range TableOrder {
		tb := a.Tables[t]
		sheet(t, tb.Headers, tb.Rows, nil)
	}
	var occ [][]string
	for _, o := range a.Occ {
		occ = append(occ, []string{o.Type, o.Chain, o.Value, o.Confidence, o.Source, o.Module, o.User, o.Context})
	}
	sheet("All Occurrences", []string{"Type", "Chain / coin", "Value", "Confidence", "Source", "Found by", "User", "Context"}, occ, nil)
	var pr [][]string
	for _, p := range a.problems() {
		pr = append(pr, []string{p})
	}
	sheet("Problems & Limits", []string{"Item"}, pr, nil)
	f.SetActiveSheet(0)
	return f.SaveAs(path)
}

func safeSheet(n string) string {
	n = strings.NewReplacer("/", "-", "\\", "-", "?", "", "*", "", "[", "(", "]", ")", ":", "-").Replace(n)
	if len(n) > 31 {
		n = n[:31]
	}
	return n
}

// ---------------------------------------------------------------- HTML

type htmlTable struct {
	ID, Title, Note string
	Headers         []string
	Rows            [][]string
	Hi              []bool
	Total           int
}

const htmlLimit = 3000

func (a *Analyzer) writeHTML(path string, uniq []Unique) error {
	var tabs []htmlTable
	ft := htmlTable{ID: "findings", Title: "Key Findings", Headers: findingHeaders, Total: len(uniq),
		Note: "Seed phrases, private keys, encrypted wallets and addresses. Red rows give control of funds or lead to it."}
	for i, u := range uniq {
		if i == htmlLimit {
			break
		}
		ft.Rows = append(ft.Rows, findingRow(u))
		ft.Hi = append(ft.Hi, u.Rank == 0)
	}
	tabs = append(tabs, ft)
	for i, t := range TableOrder {
		tb := a.Tables[t]
		h := htmlTable{ID: fmt.Sprintf("t%d", i), Title: t, Note: tb.Note, Headers: tb.Headers, Total: len(tb.Rows)}
		for j, r := range tb.Rows {
			if j == htmlLimit {
				break
			}
			h.Rows = append(h.Rows, r)
			h.Hi = append(h.Hi, false)
		}
		tabs = append(tabs, h)
	}
	pt := htmlTable{ID: "problems", Title: "Problems & Limits", Headers: []string{"Item"}}
	for _, p := range a.problems() {
		pt.Rows = append(pt.Rows, []string{p})
		pt.Hi = append(pt.Hi, strings.HasPrefix(p, "HASH"))
	}
	pt.Total = len(pt.Rows)
	tabs = append(tabs, pt)

	cards := []KV{}
	for _, kv := range a.Summary {
		switch kv.K {
		case "Seed phrases (checksum valid)", "Private keys", "Encrypted wallets / keystores", "Crypto addresses", "Wallets & extensions", "Crypto websites", "Hardware wallet traces":
			cards = append(cards, kv)
		}
	}
	data := map[string]any{"Summary": a.Summary, "Cards": cards, "Tabs": tabs, "Generated": time.Now().Format("2006-01-02 15:04:05"), "Version": collect.Version,
		"Case": a.Details.CaseID, "Host": a.Sys.ComputerName, "Tag": a.PCTag(),
		"Model": strings.TrimSpace(a.Sys.Manufacturer + " " + a.Sys.Model), "Serial": a.Sys.SerialNumber,
		"When": a.Sys.CollectedAt, "Limit": htmlLimit}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return reportTpl.Execute(f, data)
}

var reportTpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"first": func(s string) string { return strings.SplitN(s, " ", 2)[0] },
}).Parse(`<!doctype html><html><head><meta charset="utf-8">
<title>Pocket Hunter — {{.Host}}{{if .Case}} — {{.Case}}{{end}}</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6fa;color:#1d2433}
header{background:#1f3864;color:#fff;padding:16px 24px}
header h1{margin:0;font-size:22px} header div{opacity:.8;font-size:13px}
.cards{display:flex;flex-wrap:wrap;gap:12px;padding:16px 24px}
.card{background:#fff;border-radius:8px;padding:12px 16px;min-width:150px;box-shadow:0 1px 3px #0002}
.card b{display:block;font-size:22px;color:#1f3864}.card span{font-size:12px;color:#556}
nav{padding:0 24px;display:flex;flex-wrap:wrap;gap:6px}
nav a{background:#dde3ef;padding:6px 10px;border-radius:6px;text-decoration:none;color:#1f3864;font-size:13px}
nav a.on{background:#1f3864;color:#fff}
section{display:none;padding:12px 24px}section.on{display:block}
table{border-collapse:collapse;width:100%;background:#fff;font-size:12px}
th{background:#1f3864;color:#fff;text-align:left;padding:6px;position:sticky;top:0}
td{border-bottom:1px solid #e3e7ef;padding:5px 6px;vertical-align:top;word-break:break-word;max-width:520px;white-space:pre-wrap}
tr.hi td{background:#f8d7da}
input{padding:6px 10px;width:320px;margin:8px 0;border:1px solid #bbc;border-radius:6px}
.note{color:#556;font-size:13px}.sum td:first-child{font-weight:600;width:260px}
</style></head><body>
<header><h1>Pocket Hunter — crypto evidence report</h1><div>Computer <b>{{.Host}}</b>{{if .Model}} · {{.Model}}{{end}}{{if .Serial}} · serial {{.Serial}}{{end}} · collected {{.When}}{{if .Case}} · Case {{.Case}}{{end}} · report generated {{.Generated}} · PocketHunter {{.Version}}</div></header>
<div class="cards">{{range .Cards}}<div class="card"><b>{{first .V}}</b><span>{{.K}}</span></div>{{end}}</div>
<nav><a href="#" data-t="summary" class="on">Summary</a>{{range .Tabs}}<a href="#" data-t="{{.ID}}">{{.Title}} ({{.Total}})</a>{{end}}</nav>
<section id="summary" class="on"><table class="sum">{{range .Summary}}<tr><td>{{.K}}</td><td>{{.V}}</td></tr>{{end}}</table></section>
{{range .Tabs}}<section id="{{.ID}}"><p class="note">{{.Note}}{{if gt .Total $.Limit}} Showing first {{$.Limit}} of {{.Total}}; the Excel report has all rows.{{end}}</p>
<input placeholder="Filter rows…" oninput="f(this)"><table><thead><tr>{{range .Headers}}<th>{{.}}</th>{{end}}</tr></thead><tbody>
{{$hi := .Hi}}{{range $i, $r := .Rows}}<tr{{if index $hi $i}} class="hi"{{end}}>{{range $r}}<td>{{.}}</td>{{end}}</tr>{{end}}
</tbody></table></section>{{end}}
<script>
document.querySelectorAll('nav a').forEach(a=>a.onclick=e=>{e.preventDefault();
document.querySelectorAll('nav a,section').forEach(x=>x.classList.remove('on'));
a.classList.add('on');document.getElementById(a.dataset.t).classList.add('on')});
function f(i){var q=i.value.toLowerCase();i.nextElementSibling.querySelectorAll('tbody tr').forEach(r=>r.style.display=r.textContent.toLowerCase().includes(q)?'':'none')}
</script></body></html>`))
