package analyze

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
)

//go:embed assets/ofac.tsv
var ofacTSV string

var ofacIndex map[string][]string // normalized address -> coins
var ofacSource string

func init() {
	ofacIndex = map[string][]string{}
	sc := bufio.NewScanner(strings.NewReader(ofacTSV))
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "#") {
			ofacSource = strings.TrimSpace(strings.TrimPrefix(l, "#"))
			continue
		}
		coin, addr, ok := strings.Cut(l, "\t")
		if !ok {
			continue
		}
		k := normAddr(addr)
		ofacIndex[k] = append(ofacIndex[k], coin)
	}
}

// normAddr makes addresses comparable: hex (0x…) and bech32 are case-insensitive.
func normAddr(a string) string {
	a = strings.TrimSpace(a)
	l := strings.ToLower(a)
	if strings.HasPrefix(l, "0x") || strings.HasPrefix(l, "bc1") || strings.HasPrefix(l, "ltc1") || strings.HasPrefix(l, "tb1") {
		return l
	}
	return a
}

// OFACLabel returns the coins under which an address is on the OFAC SDN list.
func OFACLabel(addr string) []string { return ofacIndex[normAddr(addr)] }

// OFACCount is the number of sanctioned addresses bundled.
func OFACCount() int { return len(ofacIndex) }

// AddrHit is one place an address was seen.
type AddrHit struct {
	Collection, PCTag, Case string
	Type, Chain, Confidence string
	Value                   string
	Source, Module, User    string
	Context                 string
}

// CollectionFacts summarises a collection that contains the address.
type CollectionFacts struct {
	Collection, PCTag, Case, Computer, Collected string
	Wallets, Sites, Accounts                     []string
}

// AddrReport is the offline analysis of one address.
type AddrReport struct {
	Query       string
	Kind, Chain string
	Valid       bool
	Note        string
	OFAC        []string
	OFACSource  string
	Hits        []AddrHit
	Collections []CollectionFacts
	CoSeen      []AddrHit // other secrets/addresses in the same files
	Generated   time.Time
	AIModel     string
	AISummary   string
}

type storedFindings struct {
	Summary     []KV                   `json:"summary"`
	Occurrences []Occ                  `json:"occurrences"`
	Tables      map[string]storedTable `json:"tables"`
}

type storedTable struct {
	Rows [][]string `json:"Rows"`
}

// Collections lists analysed collections in an evidence store.
func Collections(store string) []string {
	var out []string
	ents, _ := os.ReadDir(store)
	for _, e := range ents {
		p := filepath.Join(store, e.Name())
		if _, err := os.Stat(filepath.Join(p, "analysis", "findings.json")); err == nil {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func loadFindings(dir string) (*storedFindings, map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "analysis", "findings.json"))
	if err != nil {
		return nil, nil, err
	}
	var f storedFindings
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, nil, err
	}
	sum := map[string]string{}
	for _, kv := range f.Summary {
		sum[kv.K] = kv.V
	}
	return &f, sum, nil
}

// classify validates an address with the detectors.
func classify(addr string) (kind, chain, note string, valid bool) {
	for _, f := range detect.Scan(" "+addr+" ", detect.Options{WalletContext: true}) {
		if normAddr(f.Value) == normAddr(addr) {
			return f.Type, f.Chain, f.Note, f.Confidence != detect.Low
		}
	}
	return "Unknown", "not recognised", "not a valid address for any supported coin (checksum or format failed)", false
}

// BuildAddressReport searches every analysed collection for an address.
func BuildAddressReport(store, addr string) *AddrReport {
	addr = strings.TrimSpace(addr)
	r := &AddrReport{Query: addr, Generated: time.Now(), OFAC: OFACLabel(addr), OFACSource: ofacSource}
	r.Kind, r.Chain, r.Note, r.Valid = classify(addr)
	want := normAddr(addr)
	for _, dir := range Collections(store) {
		f, sum, err := loadFindings(dir)
		if err != nil {
			continue
		}
		tag := sum["PC tag"]
		var hitSources = map[string]bool{}
		for _, o := range f.Occurrences {
			if normAddr(o.Value) != want {
				continue
			}
			r.Hits = append(r.Hits, AddrHit{filepath.Base(dir), tag, sum["Case / FIR"], o.Type, o.Chain, o.Confidence, o.Value, o.Source, o.Module, o.User, o.Context})
			hitSources[o.Source] = true
		}
		if len(hitSources) == 0 {
			continue
		}
		for _, o := range f.Occurrences {
			if hitSources[o.Source] && normAddr(o.Value) != want && o.Confidence != detect.Low && len(r.CoSeen) < 100 {
				r.CoSeen = append(r.CoSeen, AddrHit{filepath.Base(dir), tag, sum["Case / FIR"], o.Type, o.Chain, o.Confidence, o.Value, o.Source, o.Module, o.User, o.Context})
			}
		}
		cf := CollectionFacts{Collection: filepath.Base(dir), PCTag: tag, Case: sum["Case / FIR"], Computer: sum["Computer name"] + " " + sum["Maker / model"], Collected: sum["PC clock at collection"]}
		for _, row := range f.Tables[TWallets].Rows {
			if len(row) > 1 {
				cf.Wallets = append(cf.Wallets, row[1]+" ("+row[0]+")")
			}
		}
		for i, row := range f.Tables[TSites].Rows {
			if i < 15 && len(row) > 0 {
				cf.Sites = append(cf.Sites, row[0])
			}
		}
		for _, row := range f.Tables[TAccounts].Rows {
			if len(row) > 3 && strings.Contains(row[3], "@") {
				cf.Accounts = append(cf.Accounts, row[3]+" ("+row[1]+")")
			}
		}
		cf.Wallets, cf.Accounts = uniq(cf.Wallets), uniq(cf.Accounts)
		r.Collections = append(r.Collections, cf)
	}
	return r
}

// Facts is a plain-text digest of the report (shown in chat, given to the AI).
func (r *AddrReport) Facts() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Address: %s\n", r.Query)
	fmt.Fprintf(&b, "Type: %s; chain: %s; valid: %v (%s)\n", r.Kind, r.Chain, r.Valid, r.Note)
	if len(r.OFAC) > 0 {
		fmt.Fprintf(&b, "OFAC SANCTIONS LIST: LISTED (%s)\n", strings.Join(r.OFAC, ", "))
	} else {
		fmt.Fprintf(&b, "OFAC sanctions list: not listed (offline list of %d addresses)\n", OFACCount())
	}
	fmt.Fprintf(&b, "Seen %d time(s) in %d collection(s)\n", len(r.Hits), len(r.Collections))
	for _, h := range r.Hits {
		fmt.Fprintf(&b, "- seen on %s (case %s) in %s [%s], user %s, confidence %s\n", h.PCTag, dash(h.Case), h.Source, h.Module, dash(h.User), h.Confidence)
	}
	for _, c := range r.Collections {
		fmt.Fprintf(&b, "Computer %s (%s), collected %s\n", c.PCTag, strings.TrimSpace(c.Computer), c.Collected)
		if len(c.Wallets) > 0 {
			fmt.Fprintf(&b, "  wallets on this PC: %s\n", strings.Join(c.Wallets, "; "))
		}
		if len(c.Sites) > 0 {
			fmt.Fprintf(&b, "  crypto websites used: %s\n", strings.Join(c.Sites, ", "))
		}
		if len(c.Accounts) > 0 {
			fmt.Fprintf(&b, "  accounts: %s\n", strings.Join(c.Accounts, "; "))
		}
	}
	for i, c := range r.CoSeen {
		if i == 20 {
			fmt.Fprintf(&b, "  … %d more items in the same files\n", len(r.CoSeen)-20)
			break
		}
		fmt.Fprintf(&b, "- in the same file (%s): %s %s %s\n", c.Source, c.Type, c.Chain, c.Value)
	}
	return b.String()
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// ---------------------------------------------------------------- local AI

// LocalAI talks to a local Ollama server (no data leaves the PC).
type LocalAI struct {
	URL   string
	Model string
}

// FindLocalAI returns a local AI if an Ollama server is running on this PC.
// model "" picks the smallest installed model.
func FindLocalAI(model string) *LocalAI {
	url := os.Getenv("PH_OLLAMA")
	if url == "" {
		url = "http://127.0.0.1:11434"
	}
	if !strings.HasPrefix(url, "http://127.0.0.1") && !strings.HasPrefix(url, "http://localhost") {
		return nil // only a model on this PC: evidence must not leave it
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(url + "/api/tags")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var tags struct {
		Models []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"models"`
	}
	if json.NewDecoder(resp.Body).Decode(&tags) != nil || len(tags.Models) == 0 {
		return nil
	}
	if model == "" {
		sort.Slice(tags.Models, func(i, j int) bool { return tags.Models[i].Size < tags.Models[j].Size })
		model = tags.Models[0].Name
	}
	return &LocalAI{URL: url, Model: model}
}

var reThink = regexp.MustCompile(`(?s)<think>.*?</think>`)

// Ask sends a prompt to the local model and returns its answer.
func (ai *LocalAI) Ask(system, prompt string) (string, error) {
	body, _ := json.Marshal(map[string]any{"model": ai.Model, "system": system, "prompt": prompt, "stream": false, "think": false,
		"options": map[string]any{"temperature": 0.1}})
	c := http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Post(ai.URL+"/api/generate", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Response string `json:"response"`
		Error    string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Error != "" {
		return "", fmt.Errorf("%s", out.Error)
	}
	return strings.TrimSpace(reThink.ReplaceAllString(out.Response, "")), nil
}

const aiSystem = `You are a careful assistant to a police cryptocurrency investigator.
Use ONLY the facts given. Never invent addresses, amounts, names, transactions or dates.
If something is not in the facts, say it is not known from the collected evidence.
Write plain English, short sentences, no markdown tables.`

// Summarise asks the local AI for an investigator summary of the report.
func (r *AddrReport) Summarise(ai *LocalAI) {
	if ai == nil {
		return
	}
	ans, err := ai.Ask(aiSystem, "Facts from the evidence:\n"+r.Facts()+
		"\nWrite a summary for the investigator in 4 to 8 sentences: what the address is, whether it is sanctioned, "+
		"where and on which computers it was found, what other wallets, sites, accounts and secrets were found with it, "+
		"and what to check next. End with: 'Verify every point against the evidence listed in this report.'")
	if err != nil {
		r.AISummary = "Local AI summary failed: " + err.Error()
		return
	}
	r.AIModel, r.AISummary = ai.Model, ans
}

// WritePDF writes the address report.
func (r *AddrReport) WritePDF(path string) error { return writeAddressPDF(path, r) }
