package analyze

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/go-pdf/fpdf"

	"github.com/kritarth1107/pockethunter/collect"
)

func newPDF(title, footer string) *pdfDoc {
	pdf := fpdf.New("P", "mm", "A4", "")
	d := &pdfDoc{Fpdf: pdf, tr: pdf.UnicodeTranslatorFromDescriptor("")}
	d.SetMargins(15, 15, 15)
	d.SetAutoPageBreak(true, 16)
	d.AliasNbPages("{nb}")
	d.SetTitle(title, true)
	d.SetCreator("PocketHunter "+collect.Version, true)
	d.SetHeaderFuncMode(func() {
		d.fill(pdfGold)
		d.Rect(0, 0, 210, 3, "F")
	}, false)
	d.SetFooterFunc(func() {
		d.SetY(-12)
		d.SetFont("Helvetica", "", 7)
		d.color(pdfGrey)
		d.CellFormat(0, 5, d.clean(fmt.Sprintf("%s  |  page %d of {nb}", footer, d.PageNo())), "", 0, "C", false, 0, "")
	})
	d.AddPage()
	d.RegisterImageOptionsReader("logo", fpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(logoPNG))
	d.ImageOptions("logo", 15, 18, 110, 0, false, fpdf.ImageOptions{ImageType: "PNG"}, 0, "")
	d.SetY(36)
	return d
}

func writeAddressPDF(path string, r *AddrReport) error {
	d := newPDF("PocketHunter address report "+r.Query, fmt.Sprintf("PocketHunter %s  |  address report  |  generated %s", collect.Version, r.Generated.Format("2006-01-02 15:04")))
	d.SetFont("Helvetica", "B", 18)
	d.color(pdfInk)
	d.CellFormat(0, 9, "Crypto Address Report", "", 1, "L", false, 0, "")
	d.SetFont("Courier", "B", 10)
	d.MultiCell(0, 5, d.clean(r.Query), "", "L", false)
	d.Ln(3)

	// sanctions banner
	d.SetFont("Helvetica", "B", 10)
	d.SetTextColor(255, 255, 255)
	if len(r.OFAC) > 0 {
		d.fill(pdfRed)
		d.MultiCell(0, 7, d.clean("ON THE OFAC SANCTIONS LIST ("+strings.Join(r.OFAC, ", ")+"). Dealing with this address may be a sanctions offence."), "", "L", true)
	} else {
		d.fill(pdfGrn)
		d.MultiCell(0, 7, d.clean(fmt.Sprintf("Not on the bundled OFAC sanctions list (%d addresses).", OFACCount())), "", "L", true)
	}
	d.Ln(3)

	d.heading("Address")
	valid := "yes"
	if !r.Valid {
		valid = "NO"
	}
	d.keyValues([][2]string{
		{"Address", r.Query}, {"Type", r.Kind}, {"Chain / coin", r.Chain}, {"Valid format and checksum", valid + " — " + r.Note},
		{"Seen in collections", fmt.Sprintf("%d time(s) on %d computer(s)", len(r.Hits), len(r.Collections))},
		{"Sanctions data", r.OFACSource},
		{"Balance and transactions", "not checked — this report is made offline from the collected evidence only"},
		{"Report generated", r.Generated.Format("2006-01-02 15:04:05 MST") + " by PocketHunter " + collect.Version},
	})

	if r.AISummary != "" {
		d.heading("Assistant summary")
		d.note(fmt.Sprintf("Written by a local AI model (%s) running on this PC from the facts in this report. Verify every point against the evidence below.", r.AIModel))
		d.SetFont("Helvetica", "", 9)
		d.color(pdfInk)
		d.MultiCell(0, 4.6, d.clean(r.AISummary), "", "L", false)
		d.Ln(2)
	}

	d.heading(fmt.Sprintf("Where it was found (%d)", len(r.Hits)))
	if len(r.Hits) == 0 {
		d.note("The address does not appear in any analysed collection in this evidence store.")
	} else {
		var rows [][]string
		for _, h := range r.Hits {
			rows = append(rows, []string{h.PCTag, dash(h.Case), h.Module, h.Source, h.Confidence})
		}
		d.table([]string{"Computer", "Case", "Found by", "File / source", "Conf."}, rows, []float64{32, 22, 34, 78, 14}, nil)
		d.heading("Text around it")
		var ctxRows [][]string
		for i, h := range r.Hits {
			if i == 30 {
				break
			}
			ctxRows = append(ctxRows, []string{h.Source, h.Context})
		}
		d.table([]string{"File / source", "Context"}, ctxRows, []float64{60, 120}, nil)
	}

	if len(r.CoSeen) > 0 {
		d.heading(fmt.Sprintf("Found in the same files (%d)", len(r.CoSeen)))
		d.note("Other seed phrases, keys and addresses in the files where this address appears — often the same owner.")
		var rows [][]string
		for _, c := range r.CoSeen {
			rows = append(rows, []string{c.Type, c.Chain, c.Value, c.Source})
		}
		d.table([]string{"Type", "Chain", "Value", "File"}, rows, []float64{32, 30, 64, 54}, func(i int) bool {
			t := r.CoSeen[i].Type
			return strings.HasPrefix(t, "Seed phrase") || strings.Contains(t, "PRIVATE")
		})
	}

	for _, c := range r.Collections {
		d.heading("Computer " + c.PCTag)
		d.keyValues([][2]string{
			{"Computer", strings.TrimSpace(c.Computer)}, {"Case", c.Case}, {"Collected", c.Collected}, {"Collection folder", c.Collection},
			{"Wallets and extensions", strings.Join(c.Wallets, "\n")},
			{"Crypto websites used", strings.Join(c.Sites, ", ")},
			{"Accounts (e-mail)", strings.Join(c.Accounts, "\n")},
		})
	}
	return d.OutputFileAndClose(path)
}
