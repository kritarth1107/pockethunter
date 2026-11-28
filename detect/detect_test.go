package detect

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func b58Encode(b []byte) string {
	h1 := sha256.Sum256(b)
	h2 := sha256.Sum256(h1[:])
	b = append(append([]byte{}, b...), h2[:4]...)
	var out []byte
	num := make([]byte, len(b))
	copy(num, b)
	for {
		allZero := true
		rem := 0
		for i := range num {
			v := rem*256 + int(num[i])
			num[i] = byte(v / 58)
			rem = v % 58
			if num[i] != 0 {
				allZero = false
			}
		}
		out = append([]byte{b58Bitcoin[rem]}, out...)
		if allZero {
			break
		}
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append([]byte{'1'}, out...)
	}
	return strings.TrimLeft(string(out), "") // leading '1' handled above
}

func has(fs []Finding, typ, val string) bool {
	for _, f := range fs {
		if strings.HasPrefix(f.Type, typ) && (val == "" || f.Value == val) {
			return true
		}
	}
	return false
}

func TestSeeds(t *testing.T) {
	s := "my backup: 1. abandon 2. abandon 3. abandon 4. abandon 5. abandon 6. abandon 7. abandon 8. abandon 9. abandon 10. abandon 11. abandon 12. about"
	fs := Scan(s, Options{})
	if !has(fs, "Sample/test seed phrase", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about") {
		t.Fatalf("12-word seed not found: %+v", fs)
	}
	s24 := strings.Repeat("abandon ", 23) + "art"
	if !has(Scan(s24, Options{}), "Sample/test seed phrase", "") {
		t.Fatal("24-word test vector not classified as sample")
	}
	real := "legal winner thank year wave sausage worth useful legal winner thank yellow"
	if !has(Scan("backup: "+real, Options{}), "Seed phrase (BIP39", real) {
		t.Fatal("real-looking seed not found")
	}
	code := "const actionTypes = { ADD_TOAST: 'ADD_TOAST', UPDATE_TOAST: 'UPDATE_TOAST', REMOVE_TOAST: 'REMOVE_TOAST', DISMISS_TOAST: 'DISMISS_TOAST', ADD_TOAST, UPDATE_TOAST }"
	if fs := Scan(code, Options{}); has(fs, "Possible seed", "") || has(fs, "Seed phrase", "") {
		t.Fatalf("code flagged as seed: %+v", fs)
	}
	bad := "legal winner thank year wave sausage worth useful legal winner thank zoo"
	fs = Scan(bad, Options{})
	if has(fs, "Seed phrase (BIP39", "") || !has(fs, "Possible seed", "") {
		t.Fatalf("bad checksum handling wrong: %+v", fs)
	}
	prose := "The quick brown fox jumps over the lazy dog and then walks to the river to drink some water."
	if len(scanSeeds(prose)) != 0 {
		t.Fatal("prose flagged as seed")
	}
}

func TestAddresses(t *testing.T) {
	cases := map[string]string{
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa":                             "Bitcoin",
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4":                     "Bitcoin",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0": "Bitcoin",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed":                     "Ethereum",
		"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh":                             "XRP",
	}
	payload := make([]byte, 21)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	payload[0] = 0x41
	cases[b58Encode(payload)] = "TRON"
	payload[0] = 0x30
	cases[b58Encode(payload)] = "Litecoin"
	payload[0] = 0x1e
	cases[b58Encode(payload)] = "Dogecoin"
	for addr, chain := range cases {
		fs := Scan("send to "+addr+" please", Options{})
		ok := false
		for _, f := range fs {
			if f.Value == addr && strings.HasPrefix(f.Chain, chain) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%s (%s) not detected: %+v", addr, chain, fs)
		}
	}
	// a typo must not be reported
	if has(Scan("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", Options{}), "Address", "") {
		t.Error("invalid BTC checksum reported")
	}
	if has(Scan("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", Options{}), "Address", "") {
		t.Error("invalid EIP-55 reported")
	}
}

func TestKeys(t *testing.T) {
	fs := Scan("key=5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ", Options{})
	if !has(fs, "PRIVATE KEY (WIF)", "") {
		t.Errorf("WIF not found %+v", fs)
	}
	fs = Scan("xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", Options{})
	if !has(fs, "Extended public key (xpub)", "") {
		t.Errorf("xpub not found %+v", fs)
	}
	fs = Scan(`PRIVATE_KEY="0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"`, Options{})
	if !has(fs, "PRIVATE KEY (hex)", "") {
		t.Errorf("hex key not found %+v", fs)
	}
	ks := `{"address":"008aeeda4d805471df9b2a5b0f38a0c3bcba786b","crypto":{"cipher":"aes-128-ctr","ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","cipherparams":{"iv":"6087dab2f9fdbbfaddc31a909735c1e6"},"kdf":"scrypt"}}`
	if !has(Scan(ks, Options{}), "Encrypted keystore", "0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b") {
		t.Error("keystore not found")
	}
	vault := `{"vault":"{\"data\":\"` + strings.Repeat("QUJD", 30) + `\",\"iv\":\"abcd==\",\"salt\":\"xyz\"}"}`
	if !has(Scan(vault, Options{}), "Encrypted wallet vault", "") {
		t.Error("vault not found")
	}
}

func TestKeyword(t *testing.T) {
	for _, n := range []string{"/usr/libexec/tracker-miner-fs-3", "color: bisque", "getMethod"} {
		if k := MatchKeyword(n); k != "" {
			t.Errorf("%q matched %q", n, k)
		}
	}
	if MatchKeyword("getMethod") != "" {
		t.Error("eth matched inside method")
	}
	if MatchKeyword("https://www.binance.com/en/my") != "binance" {
		t.Error("binance not matched")
	}
	if MatchKeyword("buy ETH now") != "eth" {
		t.Error("ETH word not matched")
	}
}

func TestUnicodeNoPanic(t *testing.T) {
	s := strings.Repeat("İstanbul ẞ ǅ ", 5000) + " private_key=0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318 mnemonic"
	if !has(Scan(s, Options{}), "PRIVATE KEY (hex)", "") {
		t.Fatal("key after unicode text not found")
	}
}

func TestNumberedRealSeed(t *testing.T) {
	s := "wallet backup\n1. legal 2. winner 3. thank 4. year\n5. wave 6. sausage 7. worth 8. useful\n9. legal 10. winner 11. thank 12. yellow\n"
	if !has(Scan(s, Options{}), "Seed phrase (BIP39", "legal winner thank year wave sausage worth useful legal winner thank yellow") {
		t.Fatalf("numbered seed not found: %+v", Scan(s, Options{}))
	}
}

func TestNormalizeOCR(t *testing.T) {
	ocr := "1. 1egal 2. w1nner 3. thank 4. yaer 5. wave 6. sausaqe\n7. worth 8. usefu1 9. legal 10.winner 11. thnk 12. yellow"
	want := "legal winner thank year wave sausage worth useful legal winner thank yellow"
	fs := ScanOCR(ocr)
	if !has(fs, "Seed phrase (BIP39", want) {
		t.Fatalf("OCR seed not repaired:\n%s\n%+v", NormalizeOCR(ocr), fs)
	}
	if got := NormalizeOCR("the cat sat"); got != "the cat sat" {
		t.Fatalf("short words changed: %q", got)
	}
}

func TestScanOCRRealOutput(t *testing.T) {
	// actual Tesseract output for the test photo (two-letter error in "sausage")
	ocr := "RECOVERY PHRASE - KEEP SAFE\n\n1, legal 2, winner 4, thank\n4. year 5, wave 6, Sausacve\n¥, worth 8, useful 9, legal\n\n19, winner 11, thank 17, yellow\n"
	want := "legal winner thank year wave sausage worth useful legal winner thank yellow"
	if fs := ScanOCR(ocr); !has(fs, "Seed phrase (BIP39", want) {
		t.Fatalf("seed not recovered from OCR output:\n%s\n%+v", NormalizeOCR(ocr), fs)
	}
}
