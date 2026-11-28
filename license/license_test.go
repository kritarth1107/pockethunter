package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

func TestSignVerifyCheck(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	PublicKey = base64.StdEncoding.EncodeToString(pub)
	defer func() { PublicKey = "" }()
	l := License{ID: "PH-1", Product: "PocketHunter", Licensee: "Test Police", Issued: "2026-01-01", Expires: "2028-12-31", Drives: []string{"1A2B-3C4D"}}
	f, err := Sign(l, base64.StdEncoding.EncodeToString(priv.Seed()))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), FileName)
	f.Save(p)
	now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.Local)

	if st := Check(p, "1a2b3c4d", now); !st.OK {
		t.Fatalf("valid license rejected: %s", st.Problem)
	}
	if st := Check(p, "FFFF-0000", now); st.OK {
		t.Fatal("wrong drive accepted")
	}
	if st := Check(p, "1A2B-3C4D", time.Date(2029, 1, 2, 0, 0, 0, 0, time.Local)); st.OK {
		t.Fatal("expired license accepted")
	}
	if st := Check(p, "1A2B-3C4D", time.Date(2025, 6, 1, 0, 0, 0, 0, time.Local)); st.OK {
		t.Fatal("clock before issue date accepted")
	}
	if st := Check(p, "", now); !st.OK {
		t.Fatal("analyzer check (no drive) rejected")
	}
	// tampering: extend the expiry without re-signing
	f2, _ := Load(p)
	f2.License.Expires = "2099-12-31"
	f2.Save(p)
	if st := Check(p, "1A2B-3C4D", now); st.OK {
		t.Fatal("tampered license accepted")
	}
	// other vendor key
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	PublicKey = base64.StdEncoding.EncodeToString(other)
	f.Save(p)
	if st := Check(p, "1A2B-3C4D", now); st.OK {
		t.Fatal("license signed by another key accepted")
	}
	if st := Check("", "", now); st.OK || st.Problem == "" {
		t.Fatal("missing license accepted")
	}
}

func TestAnyDrive(t *testing.T) {
	l := License{Drives: []string{"ANY"}}
	if !l.AllowsDrive("1234-5678") {
		t.Fatal("ANY should allow every drive")
	}
}
