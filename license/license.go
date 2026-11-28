// Package license implements PocketHunter's signed, time-limited licenses.
//
// A license file (pockethunter.lic) is a JSON document signed with the
// vendor's Ed25519 private key. Release builds embed the matching public
// key (set with -ldflags "-X .../license.PublicKey=<base64>"); builds
// without a key do not enforce licensing (development / community builds).
//
// The collector requires a valid, unexpired license bound either to the
// PocketHunter collector device (its built-in public key, proven by a
// challenge the device signs) or, for older pen-drive kits, to the serial
// number of the pen drive it runs from. The analyzer requires a valid
// license to import new collections, but always opens existing ones so
// that evidence stays accessible for court.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileName is the license file looked for on the pen drive and next to
// the analyzer.
const FileName = "pockethunter.lic"

// AnyDrive in Drives allows any pen drive (vendor/demo licenses).
const AnyDrive = "ANY"

// PublicKey is the base64 Ed25519 public key; empty = not enforced.
var PublicKey = ""

// License holds the signed terms.
type License struct {
	ID       string   `json:"id"`
	Product  string   `json:"product"`
	Licensee string   `json:"licensee"`
	Agency   string   `json:"agency"`
	Edition  string   `json:"edition"`
	Issued   string   `json:"issued"`  // YYYY-MM-DD
	Expires  string   `json:"expires"` // YYYY-MM-DD (valid through this day)
	Drives   []string `json:"drives"`  // pen drive volume serials, or "ANY"
	Notes    string   `json:"notes,omitempty"`
	// Devices are the public keys (hex, uncompressed P-256) of the
	// collector devices this licence covers. A licence with devices is a
	// device licence: collections must be sealed by one of these devices.
	Devices []string `json:"devices,omitempty"`
	// AllowDevKeys accepts prototype devices whose key is kept in software
	// (not burned into the chip). Never set for field licences.
	AllowDevKeys bool `json:"allow_dev_keys,omitempty"`
}

// DeviceLicense reports whether the licence is bound to collector devices.
func (l License) DeviceLicense() bool { return len(l.Devices) > 0 }

// AllowsDevice reports whether a device public key (hex) is covered.
func (l License) AllowsDevice(pubHex string) bool {
	for _, d := range l.Devices {
		if strings.EqualFold(strings.TrimSpace(d), pubHex) {
			return true
		}
	}
	return false
}

// File is the on-disk license: terms plus signature.
type File struct {
	License   License `json:"license"`
	Signature string  `json:"signature"` // base64 Ed25519 over Payload()
}

// Enforced reports whether this build checks licenses.
func Enforced() bool { return PublicKey != "" }

// Payload is the exact byte string that is signed.
func (l License) Payload() []byte {
	b, _ := json.Marshal(l)
	return b
}

// Sign creates a signed license file with a base64 private key (seed or full key).
func Sign(l License, privB64 string) (*File, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(raw)
	default:
		return nil, errors.New("private key has the wrong length")
	}
	return &File{License: l, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, l.Payload()))}, nil
}

// Load reads a license file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("license file is damaged: %w", err)
	}
	return &f, nil
}

// Save writes a license file.
func (f *File) Save(path string) error {
	b, _ := json.MarshalIndent(f, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Verify checks the signature with pubB64 (or the embedded key if empty).
func (f *File) Verify(pubB64 string) error {
	if pubB64 == "" {
		pubB64 = PublicKey
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("no valid public key to check the license")
	}
	sig, err := base64.StdEncoding.DecodeString(f.Signature)
	if err != nil {
		return errors.New("license signature is damaged")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), f.License.Payload(), sig) {
		return errors.New("license signature is not valid (file was changed or is not genuine)")
	}
	return nil
}

func day(s string) (time.Time, error) { return time.ParseInLocation("2006-01-02", s, time.Local) }

// CheckDates verifies issue and expiry dates against now.
func (l License) CheckDates(now time.Time) error {
	iss, err := day(l.Issued)
	if err != nil {
		return errors.New("license issue date is damaged")
	}
	exp, err := day(l.Expires)
	if err != nil {
		return errors.New("license expiry date is damaged")
	}
	if now.Before(iss.Add(-24 * time.Hour)) {
		return fmt.Errorf("this PC's clock (%s) is earlier than the license issue date %s — check the date and time", now.Format("2006-01-02"), l.Issued)
	}
	if now.After(exp.Add(24 * time.Hour)) {
		return fmt.Errorf("license expired on %s", l.Expires)
	}
	return nil
}

// NormalizeSerial makes volume serials comparable ("1a2b-3c4d" == "1A2B3C4D").
func NormalizeSerial(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "", ":", "").Replace(strings.TrimSpace(s)))
}

// AllowsDrive reports whether the license covers a pen drive serial.
func (l License) AllowsDrive(serial string) bool {
	n := NormalizeSerial(serial)
	for _, d := range l.Drives {
		if strings.EqualFold(d, AnyDrive) || (n != "" && NormalizeSerial(d) == n) {
			return true
		}
	}
	return false
}

// DaysLeft returns whole days until expiry (negative when expired).
func (l License) DaysLeft(now time.Time) int {
	exp, err := day(l.Expires)
	if err != nil {
		return 0
	}
	return int(exp.Add(24*time.Hour).Sub(now).Hours() / 24)
}

// Find returns the first license file found in dirs.
func Find(dirs ...string) string {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		p := filepath.Join(d, FileName)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// Status is a license check result shown to users and stored with evidence.
type Status struct {
	OK       bool   `json:"ok"`
	Enforced bool   `json:"enforced"`
	ID       string `json:"id,omitempty"`
	Licensee string `json:"licensee,omitempty"`
	Agency   string `json:"agency,omitempty"`
	Expires  string `json:"expires,omitempty"`
	DaysLeft int    `json:"days_left,omitempty"`
	Drive    string `json:"drive,omitempty"`
	Device   string `json:"device,omitempty"` // collector device ID (device licences)
	Problem  string `json:"problem,omitempty"`
	// Terms are the checked licence terms (nil when the file is unreadable).
	Terms *License `json:"-"`
}

// Check loads and fully validates a license. driveSerial == "" skips the
// drive binding (analyzer).
func Check(path, driveSerial string, now time.Time) Status {
	st := Status{Enforced: Enforced(), Drive: driveSerial}
	if path == "" {
		st.Problem = "no license file (" + FileName + ") found"
		return st
	}
	f, err := Load(path)
	if err != nil {
		st.Problem = err.Error()
		return st
	}
	l := f.License
	st.Terms = &l
	st.ID, st.Licensee, st.Agency, st.Expires, st.DaysLeft = l.ID, l.Licensee, l.Agency, l.Expires, l.DaysLeft(now)
	if err := f.Verify(""); err != nil {
		st.Problem = err.Error()
		return st
	}
	if err := l.CheckDates(now); err != nil {
		st.Problem = err.Error()
		return st
	}
	if driveSerial != "" && !l.DeviceLicense() && !l.AllowsDrive(driveSerial) {
		st.Problem = "license is not issued for this pen drive (serial " + driveSerial + ")"
		return st
	}
	st.OK = true
	return st
}
