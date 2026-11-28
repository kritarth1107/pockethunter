package analyze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kritarth1107/pockethunter/detect"
)

func TestOFACLabel(t *testing.T) {
	if OFACCount() < 500 {
		t.Fatalf("OFAC list too small: %d", OFACCount())
	}
	var eth string
	for _, l := range strings.Split(ofacTSV, "\n") {
		if strings.HasPrefix(l, "ETH\t") {
			eth = strings.TrimPrefix(l, "ETH\t")
			break
		}
	}
	if eth == "" || len(OFACLabel(eth)) == 0 || len(OFACLabel(strings.ToUpper(eth[:2])+strings.ToUpper(eth[2:]))) == 0 {
		t.Fatalf("listed ETH address %q not found (case-insensitive)", eth)
	}
	if len(OFACLabel("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")) != 0 {
		t.Fatal("unlisted address reported as sanctioned")
	}
}

func TestAddressIn(t *testing.T) {
	if got := addressIn("where was 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed seen?"); !strings.EqualFold(got, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed") {
		t.Fatalf("address not recognised in a question: %q", got)
	}
	if addressIn("which computers have metamask") != "" {
		t.Fatal("question without address treated as an address")
	}
}

func TestBuildAddressReport(t *testing.T) {
	store := t.TempDir()
	dir := filepath.Join(store, "PC1_20260101")
	os.MkdirAll(filepath.Join(dir, "analysis"), 0o755)
	addr := "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE"
	f := map[string]any{
		"summary": []KV{{"PC tag", "PC1_SER"}, {"Case / FIR", "FIR-1"}},
		"occurrences": []Occ{
			{Finding: detect.Finding{Type: "Address", Chain: "TRON", Value: addr, Confidence: "High"}, Source: `C:\notes.txt`, Module: "User file"},
			{Finding: detect.Finding{Type: "PRIVATE KEY (WIF)", Chain: "Bitcoin", Value: "5Hue…", Confidence: "High"}, Source: `C:\notes.txt`, Module: "User file"},
		},
		"tables": map[string]any{TWallets: map[string]any{"Rows": [][]string{{"Browser extension", "TronLink"}}}},
	}
	b, _ := json.Marshal(f)
	os.WriteFile(filepath.Join(dir, "analysis", "findings.json"), b, 0o644)
	r := BuildAddressReport(store, addr)
	if !r.Valid || !strings.HasPrefix(r.Chain, "TRON") || len(r.Hits) != 1 || len(r.CoSeen) != 1 || len(r.Collections) != 1 || r.Collections[0].Wallets[0] != "TronLink (Browser extension)" {
		t.Fatalf("unexpected report: %+v", r)
	}
	p := filepath.Join(store, "r.pdf")
	if err := r.WritePDF(p); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Size() < 2000 {
		t.Fatal("PDF not written")
	}
}
