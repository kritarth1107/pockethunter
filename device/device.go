// Package device talks to the PocketHunter collector device over its USB
// control port (CDC-ACM serial, no driver needed) using the PH1 protocol in
// docs/DEVICE-PROTOCOL.md: identity, challenge-response, progress screen,
// and signing finished collections with the device's built-in key.
package device

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EvidenceLabel is the volume label of the device's evidence drive.
const EvidenceLabel = "PH-EVIDENCE"

// SealFile is written next to SEAL.sha256 in each collection.
const SealFile = "DEVICE-SEAL.json"

// Port is an open serial port with a read deadline.
type Port interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
}

// Device is a connected PocketHunter device.
type Device struct {
	Port    string
	ID      string
	FW      string
	Pub     []byte // 65-byte uncompressed P-256 public key
	Counter uint64
	KeySrc  string // "efuse" (production) or "dev"

	mu sync.Mutex
	p  Port
	r  *bufio.Reader
}

// ErrNotFound means no device answered.
var ErrNotFound = errors.New("PocketHunter device not connected")

// Open opens a port and checks that a PocketHunter device answers on it.
func Open(path string) (*Device, error) {
	p, err := openPort(path)
	if err != nil {
		return nil, err
	}
	d := &Device{Port: path, p: p, r: bufio.NewReader(p)}
	d.drain()
	resp, err := d.cmd("HELLO", 1500*time.Millisecond)
	if err != nil {
		p.Close()
		return nil, err
	}
	f := strings.Fields(resp)
	if len(f) != 3 || f[0] != "POCKETHUNTER" {
		p.Close()
		return nil, fmt.Errorf("%s: not a PocketHunter device (%q)", path, resp)
	}
	d.FW, d.ID = f[1], f[2]
	if err := d.info(); err != nil {
		p.Close()
		return nil, err
	}
	return d, nil
}

// Find returns the first connected device. PH_DEVICE_PORT overrides the
// search (tests, or a port the system names differently).
func Find() (*Device, error) {
	ports := candidates()
	if p := os.Getenv("PH_DEVICE_PORT"); p != "" {
		ports = []string{p}
	}
	var last error = ErrNotFound
	for _, p := range ports {
		d, err := Open(p)
		if err == nil {
			return d, nil
		}
		last = err
	}
	if len(ports) == 0 {
		return nil, ErrNotFound
	}
	if errors.Is(last, ErrNotFound) {
		return nil, last
	}
	return nil, fmt.Errorf("%w: %v", ErrNotFound, last)
}

// Close closes the port.
func (d *Device) Close() error { return d.p.Close() }

// drain discards anything the device sent before we spoke.
func (d *Device) drain() {
	d.p.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	io.Copy(io.Discard, d.r)
	d.r.Reset(d.p)
}

func (d *Device) cmd(line string, timeout time.Duration) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := io.WriteString(d.p, line+"\n"); err != nil {
		return "", err
	}
	d.p.SetReadDeadline(time.Now().Add(timeout))
	resp, err := d.r.ReadString('\n')
	if err != nil {
		d.r.Reset(d.p)
		return "", fmt.Errorf("device did not answer %q: %v", strings.Fields(line + " ")[0], err)
	}
	resp = strings.TrimRight(resp, "\r\n")
	if strings.HasPrefix(resp, "ERR") {
		return "", fmt.Errorf("device: %s", resp)
	}
	if resp != "OK" && !strings.HasPrefix(resp, "OK ") {
		return "", fmt.Errorf("device sent an unexpected answer %q", resp)
	}
	return strings.TrimSpace(strings.TrimPrefix(resp, "OK")), nil
}

func fields(s string) map[string]string {
	m := map[string]string{}
	for _, f := range strings.Fields(s) {
		if k, v, ok := strings.Cut(f, "="); ok {
			m[k] = v
		}
	}
	return m
}

func (d *Device) info() error {
	resp, err := d.cmd("INFO", 2*time.Second)
	if err != nil {
		return err
	}
	m := fields(resp)
	d.Pub, err = hex.DecodeString(m["pub"])
	if err != nil || len(d.Pub) != 65 {
		return errors.New("device sent a damaged public key")
	}
	if ID(d.Pub) != d.ID || m["id"] != d.ID {
		return errors.New("device ID does not match its public key")
	}
	d.Counter, _ = strconv.ParseUint(m["counter"], 10, 32)
	d.KeySrc = m["keysrc"]
	return nil
}

// ID is the device ID for a public key: first 8 bytes of SHA-256, hex.
func ID(pub []byte) string {
	h := sha256.Sum256(pub)
	return strings.ToUpper(hex.EncodeToString(h[:8]))
}

// Verify checks a DER ECDSA P-256 signature over SHA-256(msg).
func Verify(pub []byte, msg, sigHex string) error {
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		return fmt.Errorf("device public key: %w", err)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return errors.New("signature is damaged")
	}
	h := sha256.Sum256([]byte(msg))
	if !ecdsa.VerifyASN1(k, h[:], sig) {
		return errors.New("signature does not match")
	}
	return nil
}

// ChallengeMsg is the message signed for a challenge.
func ChallengeMsg(id, nonce string) string { return "PH1|challenge|" + id + "|" + nonce }

// SealMsg is the message signed for a collection seal.
func SealMsg(id string, counter uint64, seal string, t int64, label string) string {
	return fmt.Sprintf("PH1|seal|%s|%d|%s|%d|%s", id, counter, seal, t, label)
}

// Challenge proves the device holds the private key for its public key.
func (d *Device) Challenge() error {
	n := make([]byte, 32)
	rand.Read(n)
	nonce := hex.EncodeToString(n)
	resp, err := d.cmd("CHALLENGE "+nonce, 5*time.Second)
	if err != nil {
		return err
	}
	if err := Verify(d.Pub, ChallengeMsg(d.ID, nonce), fields(resp)["sig"]); err != nil {
		return fmt.Errorf("device failed the genuineness check: %w", err)
	}
	return nil
}

var unsafeText = regexp.MustCompile(`[^ -~]+`)

// Show puts a progress bar (pct 0–100, or -1 for none) and text on the screen.
func (d *Device) Show(pct int, text string) error {
	p := "-"
	if pct >= 0 {
		p = strconv.Itoa(min(pct, 100))
	}
	_, err := d.cmd("SHOW "+p+" "+clip(text, 63), time.Second)
	return err
}

// Done shows the final screen.
func (d *Device) Done(text string) error {
	_, err := d.cmd("DONE "+clip(text, 63), time.Second)
	return err
}

func clip(s string, n int) string {
	s = strings.TrimSpace(unsafeText.ReplaceAllString(s, " "))
	if len(s) > n {
		s = s[:n]
	}
	return s
}

var unsafeLabel = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Label makes a seal label from a PC tag.
func Label(tag string) string {
	l := unsafeLabel.ReplaceAllString(tag, "-")
	if l == "" {
		l = "collection"
	}
	if len(l) > 64 {
		l = l[:64]
	}
	return l
}

// SealRecord is DEVICE-SEAL.json: the device's signature over a collection.
type SealRecord struct {
	Format     string `json:"format"` // "PH1"
	DeviceID   string `json:"device_id"`
	PublicKey  string `json:"public_key"` // hex, uncompressed P-256
	KeySource  string `json:"key_source"`
	Firmware   string `json:"firmware"`
	Counter    uint64 `json:"counter"`
	SealSHA256 string `json:"seal_sha256"` // SHA-256 of SEAL.sha256
	Time       int64  `json:"time"`        // host clock, Unix seconds
	Label      string `json:"label"`
	Signature  string `json:"signature"` // hex DER ECDSA
}

// Seal asks the device to sign a collection's SEAL.sha256 hash.
func (d *Device) Seal(sealSHA, label string) (*SealRecord, error) {
	label = Label(label)
	t := time.Now().Unix()
	resp, err := d.cmd(fmt.Sprintf("SEAL %s %d %s", sealSHA, t, label), 10*time.Second)
	if err != nil {
		return nil, err
	}
	m := fields(resp)
	ctr, err := strconv.ParseUint(m["counter"], 10, 32)
	if err != nil {
		return nil, errors.New("device sent a damaged counter")
	}
	r := &SealRecord{Format: "PH1", DeviceID: d.ID, PublicKey: hex.EncodeToString(d.Pub), KeySource: d.KeySrc, Firmware: d.FW,
		Counter: ctr, SealSHA256: sealSHA, Time: t, Label: label, Signature: m["sig"]}
	if err := r.Verify(); err != nil {
		return nil, err
	}
	d.Counter = ctr
	return r, nil
}

// Verify checks the record's signature and that its ID matches its key.
func (r *SealRecord) Verify() error {
	pub, err := hex.DecodeString(r.PublicKey)
	if err != nil || len(pub) != 65 {
		return errors.New("device public key in the seal is damaged")
	}
	if ID(pub) != r.DeviceID {
		return errors.New("device ID in the seal does not match its key")
	}
	return Verify(pub, SealMsg(r.DeviceID, r.Counter, r.SealSHA256, r.Time, r.Label), r.Signature)
}

// Save writes the record.
func (r *SealRecord) Save(path string) error {
	b, _ := json.MarshalIndent(r, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o444)
}

// LoadSeal reads DEVICE-SEAL.json.
func LoadSeal(path string) (*SealRecord, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r SealRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("device seal is damaged: %w", err)
	}
	return &r, nil
}
