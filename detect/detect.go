// Package detect finds cryptocurrency artifacts in text: seed phrases,
// addresses, private keys and encrypted wallet blobs. Every candidate is
// validated with its checksum where the format has one.
package detect

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/sha3"
)

//go:embed english.txt
var englishList string

var (
	bip39Index = map[string]int{}
	bip39Words []string
)

func init() {
	for i, w := range strings.Fields(englishList) {
		bip39Index[w] = i
		bip39Words = append(bip39Words, w)
	}
}

// Confidence levels.
const (
	High   = "High"
	Medium = "Medium"
	Low    = "Low"
)

// Finding is one detected artifact.
type Finding struct {
	Type       string // e.g. "Seed phrase (BIP39)", "Address"
	Chain      string // e.g. "Bitcoin", "Ethereum/EVM"
	Value      string
	Confidence string
	Note       string
	Context    string
}

// Options tune detection.
type Options struct {
	// WalletContext enables formats without checksums (e.g. Solana) that
	// would be too noisy in ordinary files.
	WalletContext bool
}

// Scan runs every detector over text.
func Scan(text string, opt Options) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(f Finding) {
		k := f.Type + "|" + f.Value
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, f)
	}
	for _, f := range scanSeeds(text) {
		add(f)
	}
	for _, f := range scanTokens(text, opt) {
		add(f)
	}
	for _, f := range scanRegexes(text) {
		add(f)
	}
	return out
}

func ctx(text string, start, end int) string {
	a, b := start-50, end+50
	if a < 0 {
		a = 0
	}
	if b > len(text) {
		b = len(text)
	}
	s := text[a:b]
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// ---------------------------------------------------------------- seeds

type wordTok struct {
	w          string
	start, end int
}

func scanSeeds(text string) []Finding {
	var out []Finding
	var run []wordTok
	lastEnd := -1
	flush := func() {
		if len(run) >= 12 {
			out = append(out, evalRun(text, run)...)
		}
		run = run[:0]
	}
	i := 0
	n := len(text)
	for i < n {
		c := text[i]
		if isLetter(c) {
			j := i
			for j < n && isLetter(text[j]) {
				j++
			}
			// BIP39 words are 3–8 letters; lowercase into a small buffer.
			var w string
			ok := false
			if l := j - i; l >= 3 && l <= 8 {
				var buf [8]byte
				for k := 0; k < l; k++ {
					buf[k] = text[i+k] | 0x20
				}
				if _, ok = bip39Index[string(buf[:l])]; ok {
					w = string(buf[:l])
				}
			}
			if ok && (len(run) == 0 || i-lastEnd <= 12 && seedGap(text[lastEnd:i])) {
				run = append(run, wordTok{w, i, j})
				lastEnd = j
			} else {
				flush()
				if ok {
					run = append(run, wordTok{w, i, j})
					lastEnd = j
				} else {
					lastEnd = -1
				}
			}
			i = j
			continue
		}
		i++
	}
	flush()
	return out
}

// seedGap reports whether the text between two words looks like a seed
// phrase separator (space, newline, numbering, comma, quotes) rather than
// program code (ADD_TOAST, object.field, a/b, x=y).
func seedGap(g string) bool {
	soft := false
	for i := 0; i < len(g); i++ {
		switch c := g[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == '"' || c == '\'' || c >= '0' && c <= '9':
			soft = true
		case c == '.' || c == ')' || c == '(' || c == '-' || c == ':' || c == ';' || c == '[' || c == ']' || c == '|' || c == '\\':
		default:
			return false
		}
	}
	return soft
}

// numberedOne reports whether the word at run[s] is preceded by "1" as a
// number ("1.", "1)", "1,", "#1").
func numberedOne(text string, run []wordTok, s int) bool {
	from := 0
	if s > 0 {
		from = run[s-1].end
	}
	gap := text[from:run[s].start]
	for i := 0; i < len(gap); i++ {
		if gap[i] == '1' && (i == 0 || gap[i-1] < '0' || gap[i-1] > '9') && (i+1 == len(gap) || gap[i+1] < '0' || gap[i+1] > '9') {
			return true
		}
	}
	return false
}

func distinct(words []string) int {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return len(m)
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func evalRun(text string, run []wordTok) []Finding {
	if len(run) > 60 {
		return []Finding{{
			Type: "BIP39 wordlist (wallet software or reference copy)", Chain: "Any",
			Value: fmt.Sprintf("%d consecutive BIP39 words", len(run)), Confidence: Low,
			Context: ctx(text, run[0].start, run[0].end),
		}}
	}
	words := make([]string, len(run))
	for i, t := range run {
		words[i] = t.w
	}
	var out []Finding
	covered := make([]bool, len(run))
	for _, size := range []int{24, 21, 18, 15, 12} {
		if len(run) > size+3 { // a seed stands alone, not inside a long run of words
			continue
		}
		// all checksum-valid windows of this size; when they overlap, prefer
		// the one that starts at the number "1" (how seeds are written down)
		var starts []int
		for s := 0; s+size <= len(run); s++ {
			if !anyCovered(covered, s, size) && bip39Valid(words[s:s+size]) {
				starts = append(starts, s)
			}
		}
		sort.SliceStable(starts, func(i, j int) bool {
			return numberedOne(text, run, starts[i]) && !numberedOne(text, run, starts[j])
		})
		for _, s := range starts {
			if anyCovered(covered, s, size) {
				continue
			}
			{
				typ, conf, note := "Seed phrase (BIP39, checksum valid)", High, fmt.Sprintf("%d words", size)
				if distinct(words[s:s+size]) < size-3 {
					typ, conf, note = "Sample/test seed phrase (checksum valid, repeated words)", Low, "repeated words: usually a documentation or test example, check context"
				}
				out = append(out, Finding{
					Type: typ, Chain: "Any (BIP39 wallets)",
					Value: strings.Join(words[s:s+size], " "), Confidence: conf,
					Note:    note,
					Context: ctx(text, run[s].start, run[s+size-1].end),
				})
				markCovered(covered, s, size)
			}
		}
	}
	for _, size := range []int{12, 13} {
		if len(run) > size+2 {
			continue
		}
		for s := 0; s+size <= len(run); s++ {
			if anyCovered(covered, s, size) {
				continue
			}
			if v := electrumVersion(words[s : s+size]); v != "" && distinct(words[s:s+size]) >= size-1 {
				out = append(out, Finding{
					Type: "Seed phrase (Electrum)", Chain: "Bitcoin",
					Value: strings.Join(words[s:s+size], " "), Confidence: High,
					Note:    "Electrum seed type: " + v,
					Context: ctx(text, run[s].start, run[s+size-1].end),
				})
				markCovered(covered, s, size)
			}
		}
	}
	if len(out) == 0 && distinct(words) >= 9 && len(words) <= 30 {
		out = append(out, Finding{
			Type: "Possible seed phrase (checksum not valid)", Chain: "Any",
			Value: strings.Join(words, " "), Confidence: Medium,
			Note:    fmt.Sprintf("%d BIP39 words in a row; may contain a typo or be partial", len(words)),
			Context: ctx(text, run[0].start, run[len(run)-1].end),
		})
	}
	return out
}

func anyCovered(c []bool, s, n int) bool {
	for i := s; i < s+n; i++ {
		if c[i] {
			return true
		}
	}
	return false
}
func markCovered(c []bool, s, n int) {
	for i := s; i < s+n; i++ {
		c[i] = true
	}
}

func bip39Valid(words []string) bool {
	n := len(words)
	totalBits := n * 11
	csBits := totalBits / 33
	entBits := totalBits - csBits
	bits := new(big.Int)
	for _, w := range words {
		bits.Lsh(bits, 11)
		bits.Or(bits, big.NewInt(int64(bip39Index[w])))
	}
	cs := new(big.Int).And(bits, big.NewInt(int64(1<<csBits-1)))
	ent := new(big.Int).Rsh(bits, uint(csBits))
	entBytes := make([]byte, entBits/8)
	ent.FillBytes(entBytes)
	h := sha256.Sum256(entBytes)
	want := int64(h[0]) >> (8 - csBits)
	return cs.Int64() == want
}

func electrumVersion(words []string) string {
	m := hmac.New(sha512.New, []byte("Seed version"))
	m.Write([]byte(strings.Join(words, " ")))
	h := hex.EncodeToString(m.Sum(nil))
	switch {
	case strings.HasPrefix(h, "01"):
		return "standard"
	case strings.HasPrefix(h, "100"):
		return "segwit"
	case strings.HasPrefix(h, "101"):
		return "2FA"
	case strings.HasPrefix(h, "102"):
		return "2FA segwit"
	}
	return ""
}

// ---------------------------------------------------------------- tokens

func isAlnum(c byte) bool { return isLetter(c) || (c >= '0' && c <= '9') }

func scanTokens(text string, opt Options) []Finding {
	var out []Finding
	n := len(text)
	i := 0
	for i < n {
		if !isAlnum(text[i]) {
			i++
			continue
		}
		j := i
		for j < n && isAlnum(text[j]) {
			j++
		}
		tok := text[i:j]
		if l := len(tok); l >= 25 && l <= 120 {
			if f, ok := classify(tok, opt); ok {
				f.Context = ctx(text, i, j)
				out = append(out, f)
			}
		}
		i = j
	}
	return out
}

func classify(tok string, opt Options) (Finding, bool) {
	if f, ok := classifyEth(tok); ok {
		return f, true
	}
	if f, ok := classifyBech32(tok); ok {
		return f, true
	}
	if f, ok := classifyMonero(tok); ok {
		return f, true
	}
	if f, ok := classifyBase58(tok, opt); ok {
		return f, true
	}
	return Finding{}, false
}

// ---- Ethereum / EVM

func classifyEth(tok string) (Finding, bool) {
	if len(tok) != 42 || tok[0] != '0' || (tok[1] != 'x' && tok[1] != 'X') {
		return Finding{}, false
	}
	body := tok[2:]
	if _, err := hex.DecodeString(body); err != nil {
		return Finding{}, false
	}
	lower := strings.ToLower(body)
	if strings.Trim(lower, "0") == "" || strings.Trim(lower, "f") == "" || strings.Trim(lower, "e") == "" {
		return Finding{}, false
	}
	f := Finding{Type: "Address", Chain: "Ethereum/EVM (ETH, BSC, Polygon, …)", Value: "0x" + eip55(lower)}
	if body == lower || body == strings.ToUpper(body) {
		f.Confidence = Medium
		f.Note = "valid format; no mixed-case checksum to verify"
		return f, true
	}
	if eip55(lower) == body {
		f.Confidence = High
		f.Note = "EIP-55 checksum valid"
		return f, true
	}
	return Finding{}, false
}

func eip55(lowerHex string) string {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(lowerHex))
	hash := hex.EncodeToString(h.Sum(nil))
	b := []byte(lowerHex)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'f' && hash[i] >= '8' {
			b[i] -= 32
		}
	}
	return string(b)
}

// ---- Bech32 / Bech32m

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32HRP = map[string]string{
	"bc": "Bitcoin", "tb": "Bitcoin testnet", "ltc": "Litecoin",
	"cosmos": "Cosmos", "osmo": "Osmosis", "terra": "Terra",
	"addr": "Cardano", "stake": "Cardano (stake)", "bnb": "BNB Beacon Chain",
	"inj": "Injective", "kava": "Kava", "juno": "Juno", "zil": "Zilliqa",
}

func classifyBech32(tok string) (Finding, bool) {
	if tok != strings.ToLower(tok) && tok != strings.ToUpper(tok) {
		return Finding{}, false
	}
	s := strings.ToLower(tok)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return Finding{}, false
	}
	hrp := s[:pos]
	chain, ok := bech32HRP[hrp]
	if !ok {
		return Finding{}, false
	}
	data := make([]int, 0, len(s)-pos-1)
	for _, c := range s[pos+1:] {
		v := strings.IndexRune(bech32Charset, c)
		if v < 0 {
			return Finding{}, false
		}
		data = append(data, v)
	}
	pm := bech32Polymod(append(hrpExpand(hrp), data...))
	var note string
	switch pm {
	case 1:
		note = "bech32 checksum valid"
	case 0x2bc830a3:
		note = "bech32m checksum valid (Taproot-style)"
	default:
		return Finding{}, false
	}
	return Finding{Type: "Address", Chain: chain, Value: s, Confidence: High, Note: note}, true
}

func hrpExpand(h string) []int {
	r := make([]int, 0, len(h)*2+1)
	for _, c := range h {
		r = append(r, int(c)>>5)
	}
	r = append(r, 0)
	for _, c := range h {
		r = append(r, int(c)&31)
	}
	return r
}

func bech32Polymod(v []int) int {
	gen := []int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, x := range v {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ x
		for i := 0; i < 5; i++ {
			if (b>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// ---- Base58 (Bitcoin alphabet and Ripple alphabet)

const (
	b58Bitcoin = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	b58Ripple  = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
)

var big58 = big.NewInt(58)

func b58Decode(s, alphabet string) ([]byte, bool) {
	num := new(big.Int)
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(alphabet, s[i])
		if v < 0 {
			return nil, false
		}
		num.Mul(num, big58)
		num.Add(num, big.NewInt(int64(v)))
	}
	b := num.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == alphabet[0] {
		zeros++
	}
	return append(make([]byte, zeros), b...), true
}

func b58Check(s, alphabet string) ([]byte, bool) {
	raw, ok := b58Decode(s, alphabet)
	if !ok || len(raw) < 5 {
		return nil, false
	}
	p, c := raw[:len(raw)-4], raw[len(raw)-4:]
	h1 := sha256.Sum256(p)
	h2 := sha256.Sum256(h1[:])
	if string(h2[:4]) != string(c) {
		return nil, false
	}
	return p, true
}

var addrVersions = map[byte][2]string{
	0x00: {"Bitcoin (P2PKH; also Bitcoin Cash legacy)", ""},
	0x05: {"Bitcoin (P2SH)", ""},
	0x30: {"Litecoin", ""},
	0x32: {"Litecoin (P2SH)", ""},
	0x1e: {"Dogecoin", ""},
	0x16: {"Dogecoin (P2SH)", ""},
	0x41: {"TRON", ""},
	0x4c: {"Dash", ""},
	0x6f: {"Bitcoin testnet", ""},
}

var wifVersions = map[byte]string{0x80: "Bitcoin", 0xb0: "Litecoin", 0x9e: "Dogecoin", 0xcc: "Dash", 0xef: "Bitcoin testnet"}

var xkeyVersions = map[string][2]string{
	"0488b21e": {"xpub", "public"}, "0488ade4": {"xprv", "private"},
	"049d7cb2": {"ypub", "public"}, "049d7878": {"yprv", "private"},
	"04b24746": {"zpub", "public"}, "04b2430c": {"zprv", "private"},
	"0295b43f": {"Ypub", "public"}, "0295b005": {"Yprv", "private"},
	"02aa7ed3": {"Zpub", "public"}, "02aa7a99": {"Zprv", "private"},
	"043587cf": {"tpub", "public"}, "04358394": {"tprv", "private"},
	"019da462": {"Ltub", "public"}, "019d9cfe": {"Ltpv", "private"},
}

func classifyBase58(tok string, opt Options) (Finding, bool) {
	if p, ok := b58Check(tok, b58Bitcoin); ok {
		switch {
		case len(p) == 21:
			if v, ok := addrVersions[p[0]]; ok {
				return Finding{Type: "Address", Chain: v[0], Value: tok, Confidence: High, Note: "Base58Check checksum valid"}, true
			}
			return Finding{Type: "Address (unknown coin)", Chain: fmt.Sprintf("version byte 0x%02x", p[0]), Value: tok, Confidence: Low, Note: "Base58Check checksum valid"}, true
		case len(p) == 22 && p[0] == 0x1c && (p[1] == 0xb8 || p[1] == 0xbd):
			return Finding{Type: "Address", Chain: "Zcash (transparent)", Value: tok, Confidence: High, Note: "Base58Check checksum valid"}, true
		case (len(p) == 33 || (len(p) == 34 && p[33] == 0x01)):
			if c, ok := wifVersions[p[0]]; ok {
				return Finding{Type: "PRIVATE KEY (WIF)", Chain: c, Value: tok, Confidence: High, Note: "Base58Check checksum valid; gives full control of funds"}, true
			}
		case len(p) == 78:
			if v, ok := xkeyVersions[hex.EncodeToString(p[:4])]; ok {
				if v[1] == "private" {
					return Finding{Type: "EXTENDED PRIVATE KEY (" + v[0] + ")", Chain: "Bitcoin-family HD wallet", Value: tok, Confidence: High, Note: "controls every address in the wallet"}, true
				}
				return Finding{Type: "Extended public key (" + v[0] + ")", Chain: "Bitcoin-family HD wallet", Value: tok, Confidence: High, Note: "reveals all addresses and balances of the wallet (watch-only)"}, true
			}
		}
	}
	if tok[0] == 'r' && len(tok) >= 25 && len(tok) <= 35 {
		if p, ok := b58Check(tok, b58Ripple); ok && len(p) == 21 && p[0] == 0 {
			return Finding{Type: "Address", Chain: "XRP", Value: tok, Confidence: High, Note: "Base58Check (Ripple alphabet) checksum valid"}, true
		}
	}
	if opt.WalletContext {
		if raw, ok := b58Decode(tok, b58Bitcoin); ok {
			if len(raw) == 32 && len(tok) >= 32 && len(tok) <= 44 {
				return Finding{Type: "Possible address", Chain: "Solana (or other ed25519 chain)", Value: tok, Confidence: Low, Note: "32-byte base58 value in wallet data; no checksum exists"}, true
			}
			if len(raw) == 64 && len(tok) >= 86 && len(tok) <= 88 {
				return Finding{Type: "Possible PRIVATE KEY", Chain: "Solana", Value: tok, Confidence: Medium, Note: "64-byte base58 secret key format used by Phantom/Solflare exports"}, true
			}
		}
	}
	return Finding{}, false
}

// ---- Monero (block base58 + Keccak checksum)

var moneroBlockLen = map[int]int{0: 0, 2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}

func classifyMonero(tok string) (Finding, bool) {
	if (len(tok) != 95 && len(tok) != 106) || (tok[0] != '4' && tok[0] != '8') {
		return Finding{}, false
	}
	var out []byte
	for i := 0; i < len(tok); i += 11 {
		end := i + 11
		if end > len(tok) {
			end = len(tok)
		}
		blk := tok[i:end]
		size, ok := moneroBlockLen[len(blk)]
		if !ok {
			return Finding{}, false
		}
		num := new(big.Int)
		for k := 0; k < len(blk); k++ {
			v := strings.IndexByte(b58Bitcoin, blk[k])
			if v < 0 {
				return Finding{}, false
			}
			num.Mul(num, big58)
			num.Add(num, big.NewInt(int64(v)))
		}
		b := num.Bytes()
		if len(b) > size {
			return Finding{}, false
		}
		out = append(out, append(make([]byte, size-len(b)), b...)...)
	}
	if len(out) < 5 {
		return Finding{}, false
	}
	p, c := out[:len(out)-4], out[len(out)-4:]
	h := sha3.NewLegacyKeccak256()
	h.Write(p)
	if string(h.Sum(nil)[:4]) != string(c) {
		return Finding{}, false
	}
	kind := "standard"
	switch p[0] {
	case 0x2a:
		kind = "subaddress"
	case 0x13:
		kind = "integrated"
	}
	return Finding{Type: "Address", Chain: "Monero (" + kind + ")", Value: tok, Confidence: High, Note: "Keccak checksum valid"}, true
}

// ---------------------------------------------------------------- regexes

var (
	reHexKey   = regexp.MustCompile(`(?i)(private[_ -]?key|privkey|priv_key|secret[_ -]?key|wallet[_ -]?key|secret)["']?\s*[:=]\s*["']?(0x)?([0-9a-f]{64})\b`)
	reKeystore = regexp.MustCompile(`(?s)"ciphertext"\s*:\s*"[0-9a-f]+".{0,400}?"kdf"`)
	reKsAddr   = regexp.MustCompile(`"address"\s*:\s*"(?:0x)?([0-9a-fA-F]{40})"`)
	reVault    = regexp.MustCompile(`\\*"data\\*"\s*:\s*\\*"([A-Za-z0-9+/=]{60,})\\*"\s*,\s*\\*"iv\\*"\s*:\s*\\*"[A-Za-z0-9+/=]+\\*"`)
	reSeedKW   = regexp.MustCompile(`(?i)\b(mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase|secret[ _-]?recovery|backup[ _-]?phrase)\b`)
)

// asciiLower lowercases A–Z only; unlike strings.ToLower it never changes
// the byte length, so indexes found in the result are valid in the input.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// spans returns merged [a,b) windows around every occurrence of any needle
// in lower, so expensive regexes only run where they can match.
func spans(lower string, needles []string, before, after int) [][2]int {
	var out [][2]int
	for _, n := range needles {
		off := 0
		for {
			i := strings.Index(lower[off:], n)
			if i < 0 {
				break
			}
			i += off
			a, b := i-before, i+len(n)+after
			if a < 0 {
				a = 0
			}
			if b > len(lower) {
				b = len(lower)
			}
			out = append(out, [2]int{a, b})
			off = i + len(n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	var m [][2]int
	for _, s := range out {
		if len(m) > 0 && s[0] <= m[len(m)-1][1] {
			if s[1] > m[len(m)-1][1] {
				m[len(m)-1][1] = s[1]
			}
			continue
		}
		m = append(m, s)
	}
	return m
}

func scanRegexes(text string) []Finding {
	var out []Finding
	lower := asciiLower(text) // same length as text, so positions match
	for _, sp := range spans(lower, []string{"key", "secret"}, 40, 110) {
		seg := text[sp[0]:sp[1]]
		for _, m := range reHexKey.FindAllStringSubmatchIndex(seg, 20) {
			label := strings.ToLower(seg[m[2]:m[3]])
			f := Finding{Type: "PRIVATE KEY (hex)", Chain: "EVM / other", Value: seg[m[6]:m[7]], Confidence: High,
				Note: "64-hex value labelled as a private key", Context: ctx(text, sp[0]+m[0], sp[0]+m[1])}
			switch {
			case strings.Contains(label, "priv") || strings.Contains(label, "wallet"):
			case strings.Contains(label, "key"):
				f.Type, f.Confidence, f.Note = "Possible private key (hex secret)", Medium, "64-hex value labelled as a secret key: may be an app secret (JWT/API), not a crypto key"
			default:
				f.Type, f.Confidence, f.Note = "Possible private key (hex secret)", Low, "64-hex value labelled only 'secret': usually an app secret"
			}
			out = append(out, f)
		}
	}
	if strings.Contains(text, `"ciphertext"`) {
		if m := reKeystore.FindStringIndex(text); m != nil {
			f := Finding{Type: "Encrypted keystore (Ethereum UTC/JSON)", Chain: "Ethereum/EVM", Confidence: High,
				Note: "password-protected private key; can be attacked offline with the right password list", Context: ctx(text, m[0], m[1])}
			if a := reKsAddr.FindStringSubmatch(text); a != nil {
				f.Value = "0x" + a[1]
			} else {
				f.Value = "(address not stored)"
			}
			out = append(out, f)
		}
	}
	for _, sp := range spans(text, []string{`"iv`}, 4000, 200) {
		seg := text[sp[0]:sp[1]]
		for _, m := range reVault.FindAllStringSubmatchIndex(seg, 5) {
			v := seg[m[2]:m[3]]
			out = append(out, Finding{Type: "Encrypted wallet vault (MetaMask-style)", Chain: "EVM wallet extension",
				Value: fmt.Sprintf("%s… (%d chars)", v[:40], len(v)), Confidence: High,
				Note: "holds the encrypted seed phrase; full copy is in the evidence folder", Context: ctx(text, sp[0]+m[0], sp[0]+m[0]+80)})
		}
	}
	n := 0
	for _, sp := range spans(lower, []string{"mnemonic", "seed", "recovery", "backup"}, 2, 30) {
		seg := text[sp[0]:sp[1]]
		for _, m := range reSeedKW.FindAllStringIndex(seg, 10) {
			if n++; n > 10 {
				break
			}
			out = append(out, Finding{Type: "Seed-phrase keyword", Chain: "Any", Value: seg[m[0]:m[1]], Confidence: Low,
				Note: "check nearby text manually", Context: ctx(text, sp[0]+m[0], sp[0]+m[1])})
		}
	}
	return out
}

// ---------------------------------------------------------------- helpers

// Strings extracts printable ASCII and UTF-16LE runs (min length 4) from
// binary data, like the Unix `strings` tool.
func Strings(b []byte) string {
	var sb strings.Builder
	start := -1
	for i, c := range b {
		if c >= 32 && c < 127 || c == '\t' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 4 {
			sb.Write(b[start:i])
			sb.WriteByte('\n')
		}
		start = -1
	}
	if start >= 0 && len(b)-start >= 4 {
		sb.Write(b[start:])
		sb.WriteByte('\n')
	}
	// UTF-16LE runs
	var u []uint16
	flushU := func() {
		if len(u) >= 4 {
			sb.WriteString(string(utf16.Decode(u)))
			sb.WriteByte('\n')
		}
		u = u[:0]
	}
	// Only Latin (high byte 0) and Devanagari (0x09xx) code units count;
	// anything else is usually two ASCII bytes misread as one character.
	for off := 0; off < 2; off++ {
		for i := off; i+1 < len(b); i += 2 {
			lo, hi := b[i], b[i+1]
			if (hi == 0 && (lo >= 32 && lo < 127 || lo == '\t')) || hi == 0x09 {
				u = append(u, uint16(lo)|uint16(hi)<<8)
				continue
			}
			flushU()
		}
		flushU()
	}
	return sb.String()
}

// Crypto keywords for names, URLs, software and processes.
// Specific names come first so the most telling match is reported.
var Keywords = []string{
	"metamask", "phantom", "exodus", "electrum", "trezor", "binance", "coinbase", "kraken", "kucoin", "bybit",
	"okx", "huobi", "htx", "gate.io", "wazirx", "coindcx", "zebpay", "coinswitch", "bitbns", "mudrex",
	"giottus", "bitget", "mexc", "bitfinex", "bitstamp", "gemini.com", "crypto.com", "etherscan", "bscscan", "tronscan",
	"polygonscan", "solscan", "blockchair", "mempool.space", "blockstream", "tronlink", "trustwallet", "trust wallet", "guarda", "coinomi",
	"uniswap", "pancakeswap", "opensea", "1inch", "sushiswap", "wallet.dat", "xmrig", "nicehash", "phoenixminer", "t-rex",
	"lolminer", "nbminer", "gminer", "teamredminer", "cgminer", "bfgminer", "localbitcoins", "supportxmr", "nanopool", "2miners", "f2pool", "ethermine", "hashvault", "moneroocean", "minexmr", "herominers", "unmineable", "c3pool", "nicehash", "viabtc", "antpool", "binance pool", "paxful", "tornado", "chipmixer",
	"wasabi", "sparrow", "samourai", "ronin", "keplr", "rabby", "safepal", "bitkeep", "tokenpocket", "imtoken",
	"mathwallet", "coin98", "ledger live", "trezor suite", "bitpay", "changelly", "changenow", "fixedfloat", "simpleswap", "sideshift",
	"thorchain", "bisq", "hodlhodl", "pump.fun", "dexscreener", "dextools", "coinmarketcap", "coingecko", "tradingview", "bitcoin",
	"btc", "ethereum", "eth", "crypto", "wallet", "blockchain", "usdt", "tether", "defi", "nft",
	"p2p", "kyc", "airdrop", "staking", "miner", "mixer", "atomic", "ledger", "seed phrase", "mnemonic",
	"private key", "keystore", "monero", "xmr", "litecoin", "dogecoin", "solana", "satoshi", "stratum",
}

// ignorePhrases are removed before matching: well-known names that only
// look like crypto words (Ubuntu's file indexer, a colour name, …).
var ignorePhrases = []string{"tracker-miner", "file system miner", "tracker miner", "bisque", "minerva", "gemini api", "google gemini"}

// shortKeywords must match a whole word to avoid noise (e.g. "eth" in "method").
var shortKeywords = map[string]bool{"bisq": true, "btc": true, "eth": true, "okx": true, "htx": true, "xmr": true, "nft": true, "p2p": true, "kyc": true, "defi": true, "usdt": true, "miner": true}

// MatchKeyword returns the first crypto keyword found in s, or "".
func MatchKeyword(s string) string {
	l := strings.ToLower(s)
	for _, x := range ignorePhrases {
		if strings.Contains(l, x) {
			l = strings.ReplaceAll(l, x, " ")
		}
	}
	for _, k := range Keywords {
		idx := strings.Index(l, k)
		for idx >= 0 {
			if !shortKeywords[k] || wordBoundary(l, idx, idx+len(k)) {
				return k
			}
			next := strings.Index(l[idx+1:], k)
			if next < 0 {
				break
			}
			idx += next + 1
		}
	}
	return ""
}

func wordBoundary(s string, a, b int) bool {
	left := a == 0 || !isAlnum(s[a-1])
	right := b >= len(s) || !isAlnum(s[b])
	return left && right
}

// HasCrypto reports whether text contains anything worth keeping: a
// checksum-valid address, key, seed phrase or encrypted wallet blob. The
// collector uses it to decide which files to copy; it records nothing.
func HasCrypto(text string) bool {
	for _, f := range Scan(text, Options{}) {
		if f.Confidence != Low {
			return true
		}
	}
	return false
}

// ScanOCR scans text read from an image. It repairs typical OCR misreads
// of seed-phrase words (digits for letters, one wrong/missing/extra/swapped
// letter). Where a misread fits more than one BIP39 word, each candidate is
// tried and the phrase checksum decides.
func ScanOCR(text string) []Finding {
	toks := ocrTokens(text)
	base := ocrJoin(toks, nil)
	out := Scan(base, Options{})
	valid := map[string]bool{}
	for _, f := range out {
		if strings.HasPrefix(f.Type, "Seed phrase") {
			valid[f.Value] = true
		}
	}
	// vary each ambiguous word (first 12) through its candidates
	amb := 0
	for i, t := range toks {
		if len(t.cands) < 2 {
			continue
		}
		if amb++; amb > 12 {
			break
		}
		for c := 1; c < len(t.cands); c++ {
			for _, f := range Scan(ocrJoin(toks, map[int]int{i: c}), Options{}) {
				if strings.HasPrefix(f.Type, "Seed phrase") && !valid[f.Value] {
					valid[f.Value] = true
					f.Note += "; one unclear word resolved by the checksum"
					out = append(out, f)
				}
			}
		}
	}
	if len(valid) > 0 { // drop partial guesses when a valid phrase was found
		kept := out[:0]
		for _, f := range out {
			if !strings.HasPrefix(f.Type, "Possible seed") {
				kept = append(kept, f)
			}
		}
		out = kept
	}
	for i := range out {
		out[i].Note = strings.TrimPrefix(out[i].Note+"; read from a photo by OCR — check the image", "; ")
	}
	return out
}

// NormalizeOCR returns the text with OCR misreads repaired (first candidate
// for ambiguous words).
func NormalizeOCR(text string) string { return ocrJoin(ocrTokens(text), nil) }

type ocrTok struct {
	raw   string
	word  bool
	cands []string
}

func ocrTokens(text string) []ocrTok {
	var toks []ocrTok
	n := len(text)
	i := 0
	for i < n {
		j := i
		if !isAlnum(text[i]) {
			for j < n && !isAlnum(text[j]) {
				j++
			}
			toks = append(toks, ocrTok{raw: text[i:j]})
			i = j
			continue
		}
		for j < n && isAlnum(text[j]) {
			j++
		}
		toks = append(toks, ocrTok{raw: text[i:j], word: true, cands: fixOCRWord(text[i:j])})
		i = j
	}
	return toks
}

func ocrJoin(toks []ocrTok, pick map[int]int) string {
	var sb strings.Builder
	for i, t := range toks {
		switch {
		case !t.word:
			// OCR noise between words (¥, ©, |, _) becomes a space
			sb.WriteString(strings.Map(func(r rune) rune {
				if r > 127 || strings.ContainsRune("_=<>{}&?$*+~^`@#%!/", r) {
					return ' '
				}
				return r
			}, t.raw))
		case len(t.cands) == 0:
			sb.WriteString(t.raw)
		default:
			sb.WriteString(t.cands[pick[i]])
		}
	}
	return sb.String()
}

var ocrDigit = strings.NewReplacer("0", "o", "1", "l", "5", "s", "8", "b", "6", "g", "9", "g", "2", "z", "4", "a", "7", "t", "3", "e")

// fixOCRWord returns BIP39 candidates for a token (nil = leave unchanged).
func fixOCRWord(tok string) []string {
	hasLetter, hasDigit := false, false
	for k := 0; k < len(tok); k++ {
		if isLetter(tok[k]) {
			hasLetter = true
		} else {
			hasDigit = true
		}
	}
	if !hasLetter {
		return nil // numbering such as "1." or "12)"
	}
	w := strings.ToLower(tok)
	if hasDigit {
		k := 0 // numbering glued to the word: "10winner"
		for k < len(w) && w[k] >= '0' && w[k] <= '9' {
			k++
		}
		if k > 0 && k < len(w) {
			if _, ok := bip39Index[w[k:]]; ok {
				return []string{tok[:k] + " " + w[k:]}
			}
		}
		w = ocrDigit.Replace(w)
	}
	if _, ok := bip39Index[w]; ok {
		return []string{w}
	}
	if len(w) < 4 || len(w) > 9 {
		return nil
	}
	var cands []string
	for _, c := range bip39Words {
		if d := len(c) - len(w); d > 1 || d < -1 {
			continue
		}
		if editDistance1(w, c) {
			cands = append(cands, c)
		}
	}
	if len(cands) > 6 {
		return nil // too unclear
	}
	if len(cands) == 0 && len(w) >= 6 {
		// longer words: allow two errors when only one word is that close
		for _, c := range bip39Words {
			if d := len(c) - len(w); d > 2 || d < -2 {
				continue
			}
			if osaDistance(w, c) <= 2 {
				cands = append(cands, c)
			}
		}
		if len(cands) != 1 {
			return nil
		}
	}
	return cands
}

// osaDistance is the edit distance counting adjacent swaps as one edit.
func osaDistance(a, b string) int {
	la, lb := len(a), len(b)
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[la][lb]
}

// editDistance1 reports whether a and b differ by one edit: a changed,
// missing or extra letter, or two neighbouring letters swapped.
func editDistance1(a, b string) bool {
	if a == b {
		return false
	}
	if len(a) == len(b) {
		diff := []int{}
		for i := 0; i < len(a); i++ {
			if a[i] != b[i] {
				diff = append(diff, i)
			}
		}
		if len(diff) == 1 {
			return true
		}
		return len(diff) == 2 && diff[1] == diff[0]+1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]]
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) != 1 {
		return false
	}
	i, j, skipped := 0, 0, false
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			i++
			j++
			continue
		}
		if skipped {
			return false
		}
		skipped = true
		j++
	}
	return true
}
