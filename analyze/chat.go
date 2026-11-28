package analyze

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kritarth1107/pockethunter/detect"
)

var reSafeFile = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// AddressPDF builds the report for addr, asks the local AI for a summary
// (if ai != nil) and writes the PDF into store/address-reports.
func AddressPDF(store, addr string, ai *LocalAI) (*AddrReport, string, error) {
	r := BuildAddressReport(store, addr)
	r.Summarise(ai)
	dir := filepath.Join(store, "address-reports")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return r, "", err
	}
	name := reSafeFile.ReplaceAllString(addr, "_")
	if len(name) > 80 {
		name = name[:80]
	}
	p := filepath.Join(dir, fmt.Sprintf("%s_%s.pdf", name, r.Generated.Format("20060102-150405")))
	return r, p, r.WritePDF(p)
}

// StoreDigest is a compact text summary of every analysed collection, used
// to answer free questions with the local AI.
func StoreDigest(store string) string {
	var b strings.Builder
	for _, dir := range Collections(store) {
		f, sum, err := loadFindings(dir)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "\n## Computer %s (case %s), collected %s\n", sum["PC tag"], dash(sum["Case / FIR"]), sum["PC clock at collection"])
		for _, k := range []string{"Operating system", "Seed phrases (checksum valid)", "Private keys", "Crypto addresses", "Wallets & extensions", "Crypto websites", "Hardware wallet traces"} {
			if v := sum[k]; v != "" {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		for _, row := range f.Tables[TWallets].Rows {
			if len(row) > 1 {
				fmt.Fprintf(&b, "wallet: %s (%s)\n", row[1], row[0])
			}
		}
		for i, row := range f.Tables[TSites].Rows {
			if i == 10 {
				break
			}
			if len(row) > 1 {
				fmt.Fprintf(&b, "site: %s (visits %s)\n", row[0], row[1])
			}
		}
		n := 0
		for _, o := range f.Occurrences {
			if o.Confidence != detect.High || n >= 40 {
				continue
			}
			n++
			v := o.Value
			if strings.HasPrefix(o.Type, "Seed phrase") || strings.Contains(o.Type, "PRIVATE") {
				v = "(secret, see report)" // never send secrets to the model
			}
			fmt.Fprintf(&b, "finding: %s %s %s in %s\n", o.Type, o.Chain, v, o.Source)
		}
		if b.Len() > 14000 {
			break
		}
	}
	return b.String()
}

// Chat runs the interactive address assistant.
func Chat(store string, in io.Reader, out io.Writer, ai *LocalAI) {
	fmt.Fprintln(out, "PocketHunter address assistant — offline.")
	fmt.Fprintf(out, "Evidence store: %s (%d analysed collection(s)); OFAC list: %d addresses.\n", store, len(Collections(store)), OFACCount())
	if ai != nil {
		fmt.Fprintf(out, "Local AI: %s (runs on this PC; nothing is sent to the internet).\n", ai.Model)
	} else {
		fmt.Fprintln(out, "Local AI: not available (install Ollama with a model for free-text questions). Address reports still work.")
	}
	help := "Type a crypto address to get its report (PDF saved), 'list' for the collections, 'help', or 'quit'."
	if ai != nil {
		help = "Type a crypto address for its report (PDF saved), or ask a question about the evidence. 'list', 'help', 'quit'."
	}
	fmt.Fprintln(out, help)
	sc := bufio.NewScanner(in)
	for {
		fmt.Fprint(out, "\nask> ")
		if !sc.Scan() {
			return
		}
		q := strings.TrimSpace(sc.Text())
		switch strings.ToLower(q) {
		case "":
			continue
		case "quit", "exit", "q":
			return
		case "help", "?":
			fmt.Fprintln(out, help)
			continue
		case "list":
			for _, d := range Collections(store) {
				_, sum, _ := loadFindings(d)
				fmt.Fprintf(out, "- %s  case %s  addresses: %s\n", sum["PC tag"], dash(sum["Case / FIR"]), sum["Crypto addresses"])
			}
			continue
		}
		if addr := addressIn(q); addr != "" {
			r, p, err := AddressPDF(store, addr, ai)
			fmt.Fprintln(out, r.Facts())
			if r.AISummary != "" {
				fmt.Fprintf(out, "Assistant summary (%s):\n%s\n", r.AIModel, r.AISummary)
			}
			if err != nil {
				fmt.Fprintln(out, "PDF could not be written:", err)
			} else {
				fmt.Fprintln(out, "PDF report:", p)
			}
			continue
		}
		if ai == nil {
			fmt.Fprintln(out, "No crypto address recognised. "+help)
			continue
		}
		ans, err := ai.Ask(aiSystem, "Evidence summary:\n"+StoreDigest(store)+"\n\nInvestigator's question: "+q)
		if err != nil {
			fmt.Fprintln(out, "Local AI error:", err)
			continue
		}
		fmt.Fprintln(out, ans)
		fmt.Fprintln(out, "(Answer written by the local AI from the evidence summary — verify in the reports.)")
	}
}

// addressIn returns the first crypto address in text, or a single long
// token the user evidently meant as an address.
func addressIn(text string) string {
	for _, f := range detect.Scan(" "+text+" ", detect.Options{WalletContext: true}) {
		if f.Type == "Address" || f.Type == "Possible address" || strings.HasPrefix(f.Type, "Extended public") {
			return f.Value
		}
	}
	if f := strings.Fields(text); len(f) == 1 && len(f[0]) >= 25 {
		return f[0]
	}
	return ""
}
