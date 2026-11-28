// Package hive reads Windows registry hive files copied from a disk that was
// not running (boot mode, or a removed disk). It wraps Velocidex regparser
// (Apache-2.0) and returns keys in the same shape as the live registry dump
// the Windows collector writes (live/registry.json), so the analyzer treats
// both the same way.
package hive

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"www.velocidex.com/golang/regparser"
)

// Key is one registry key with its values and (optionally) subkeys.
// The JSON shape matches the live collector's registry dump.
type Key struct {
	Path     string         `json:"path"`
	Modified string         `json:"modified_utc,omitempty"`
	Values   map[string]any `json:"values,omitempty"`
	Subkeys  []*Key         `json:"subkeys,omitempty"`
	Error    string         `json:"error,omitempty"`
}

// Hive is an opened hive file.
type Hive struct {
	reg     *regparser.Registry
	f       *os.File
	tmp     string
	Name    string
	Recover string // note about transaction-log recovery
}

var stdoutMu sync.Mutex

// Open opens a hive. If transaction logs (.LOG1/.LOG2) are given and the
// hive is dirty, their changes are applied to a temporary copy first; the
// original file is never modified.
func Open(path string, logs ...string) (*Hive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h := &Hive{f: f, Name: path}
	var lfs []*os.File
	for _, l := range logs {
		if fi, err := os.Stat(l); err == nil && fi.Size() > 0 {
			if lf, err := os.Open(l); err == nil {
				lfs = append(lfs, lf)
				defer lf.Close()
			}
		}
	}
	if len(lfs) > 0 && dirty(f) {
		// regparser prints progress to stdout; keep it off the screen.
		stdoutMu.Lock()
		old := os.Stdout
		if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
			os.Stdout = null
			defer null.Close()
		}
		f.Seek(0, io.SeekStart)
		rec, err := regparser.RecoverHive(f, lfs...)
		os.Stdout = old
		stdoutMu.Unlock()
		if err == nil {
			h.tmp = rec.Name()
			f.Close()
			h.f = rec
			h.Recover = fmt.Sprintf("hive was not cleanly closed; %d transaction log(s) applied to a temporary copy", len(lfs))
		} else {
			h.Recover = "hive was not cleanly closed; transaction logs could not be applied (" + err.Error() + "); read as found"
		}
	}
	h.reg, err = regparser.NewRegistry(h.f)
	if err != nil {
		h.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return h, nil
}

// dirty reports whether the base block's two sequence numbers differ.
func dirty(f *os.File) bool {
	b := make([]byte, 12)
	if _, err := f.ReadAt(b, 0); err != nil || string(b[:4]) != "regf" {
		return false
	}
	return binary.LittleEndian.Uint32(b[4:8]) != binary.LittleEndian.Uint32(b[8:12])
}

// Close releases the file and removes any temporary recovered copy.
func (h *Hive) Close() {
	if h.f != nil {
		h.f.Close()
	}
	if h.tmp != "" {
		os.Remove(h.tmp)
	}
}

func (h *Hive) open(path string) (nk *regparser.CM_KEY_NODE, err error) {
	defer func() {
		if r := recover(); r != nil { // damaged hive
			nk, err = nil, fmt.Errorf("damaged hive: %v", r)
		}
	}()
	nk = h.reg.OpenKey(path)
	if nk == nil {
		return nil, fmt.Errorf("key not found")
	}
	return nk, nil
}

// Exists reports whether a key exists.
func (h *Hive) Exists(path string) bool { _, err := h.open(path); return err == nil }

// Dump returns key path with its values and depth levels of subkeys.
// label is prepended to the path shown (e.g. `SOFTWARE` or a user SID).
func (h *Hive) Dump(path string, depth int, label string) *Key {
	shown := path
	if label != "" {
		shown = label + `\` + path
	}
	nk, err := h.open(path)
	if err != nil {
		return &Key{Path: shown, Error: err.Error()}
	}
	return dumpNode(nk, shown, depth)
}

func dumpNode(nk *regparser.CM_KEY_NODE, shown string, depth int) (k *Key) {
	k = &Key{Path: shown}
	defer func() {
		if r := recover(); r != nil {
			k.Error = fmt.Sprintf("damaged key: %v", r)
		}
	}()
	k.Modified = filetime(nk)
	for _, v := range nk.Values() {
		if k.Values == nil {
			k.Values = map[string]any{}
		}
		k.Values[v.ValueName()] = convert(v.ValueData())
	}
	if depth > 0 {
		for _, sk := range nk.Subkeys() {
			k.Subkeys = append(k.Subkeys, dumpNode(sk, shown+`\`+sk.Name(), depth-1))
		}
	}
	return k
}

// Subkeys lists the names of a key's subkeys.
func (h *Hive) Subkeys(path string) []string {
	nk, err := h.open(path)
	if err != nil {
		return nil
	}
	var out []string
	func() {
		defer func() { recover() }()
		for _, sk := range nk.Subkeys() {
			out = append(out, sk.Name())
		}
	}()
	return out
}

// Value returns one value (string, []string, uint64 or "hex:…"), or nil.
func (h *Hive) Value(path, name string) any {
	nk, err := h.open(path)
	if err != nil {
		return nil
	}
	var out any
	func() {
		defer func() { recover() }()
		for _, v := range nk.Values() {
			if strings.EqualFold(v.ValueName(), name) {
				out = convert(v.ValueData())
				return
			}
		}
	}()
	return out
}

// String returns a value as text ("" when missing).
func (h *Hive) String(path, name string) string {
	switch v := h.Value(path, name).(type) {
	case string:
		return v
	case []string:
		return strings.Join(v, "; ")
	case uint64:
		return fmt.Sprint(v)
	}
	return ""
}

// Uint returns an integer value.
func (h *Hive) Uint(path, name string) (uint64, bool) {
	v, ok := h.Value(path, name).(uint64)
	return v, ok
}

// Raw returns a binary value's bytes.
func (h *Hive) Raw(path, name string) []byte {
	if s, ok := h.Value(path, name).(string); ok && strings.HasPrefix(s, "hex:") {
		b, _ := hex.DecodeString(s[4:])
		return b
	}
	return nil
}

// ControlSet returns the control set Windows used last ("ControlSet001").
func (h *Hive) ControlSet() string {
	if n, ok := h.Uint("Select", "Current"); ok && n > 0 {
		return fmt.Sprintf("ControlSet%03d", n)
	}
	return "ControlSet001"
}

func filetime(nk *regparser.CM_KEY_NODE) string {
	ft := nk.LastWriteTime()
	if ft == nil || ft.Year() < 1990 || ft.Year() > 2100 {
		return ""
	}
	return ft.UTC().Format(time.RFC3339)
}

// FileTime converts a Windows FILETIME (100 ns since 1601) to time.
func FileTime(ft uint64) time.Time {
	if ft < 116444736000000000 || ft > 2650467743990000000 {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-116444736000000000)*100)
}

func convert(d *regparser.ValueData) any {
	if d == nil {
		return nil
	}
	switch d.Type {
	case regparser.REG_SZ, regparser.REG_EXPAND_SZ:
		return strings.TrimRight(d.String, "\x00")
	case regparser.REG_MULTI_SZ:
		return d.MultiSz
	case regparser.REG_DWORD, regparser.REG_DWORD_BIG_ENDIAN, regparser.REG_QWORD:
		if d.Error == nil {
			return d.Uint64
		}
	}
	b := d.Data
	if len(b) > 4096 {
		b = b[:4096]
	}
	return "hex:" + hex.EncodeToString(b)
}

// UTF16 decodes a little-endian UTF-16 byte string up to the first NUL.
func UTF16(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}
