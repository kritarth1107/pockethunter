package hive

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRealHive(t *testing.T) {
	h, err := Open("../testdata/thirdparty/NTUSER.DAT")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	subs := h.Subkeys("Software")
	if len(subs) == 0 {
		t.Fatal("no subkeys under Software in the sample NTUSER.DAT")
	}
	k := h.Dump(`Software\Microsoft\Windows\CurrentVersion\Explorer`, 1, "S-1-5-21-1")
	if k.Error != "" || len(k.Subkeys) == 0 {
		t.Fatalf("Explorer key: %+v", k)
	}
}

func TestBuilderRoundTrip(t *testing.T) {
	b := NewBuilder(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC))
	b.Set(`ControlSet001\Control\ComputerName\ComputerName`, "ComputerName", "SUSPECT-PC")
	b.Set(`Select`, "Current", uint32(1))
	b.Set(`Software\Big`, "Blob", make([]byte, 9000))
	b.Set(`Software\Multi`, "List", []string{"a", "bb"})
	b.Set(`Software\Multi`, "Q", uint64(1<<40))
	for i := 0; i < 40; i++ {
		b.Key(`Software\Many\K` + string(rune('A'+i%26)) + string(rune('a'+i/26)))
	}
	p := filepath.Join(t.TempDir(), "SYSTEM")
	if err := b.WriteFile(p); err != nil {
		t.Fatal(err)
	}
	h, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if cs := h.ControlSet(); cs != "ControlSet001" {
		t.Fatalf("control set %q", cs)
	}
	if n := h.String(`ControlSet001\Control\ComputerName\ComputerName`, "ComputerName"); n != "SUSPECT-PC" {
		t.Fatalf("computer name %q", n)
	}
	if v, _ := h.Value(`Software\Multi`, "List").([]string); len(v) != 2 || v[1] != "bb" {
		t.Fatalf("multi %v", v)
	}
	if v, _ := h.Uint(`Software\Multi`, "Q"); v != 1<<40 {
		t.Fatalf("qword %d", v)
	}
	if len(h.Raw(`Software\Big`, "Blob")) != 4096 { // dump is capped at 4 KiB
		t.Fatal("big binary value")
	}
	if n := len(h.Subkeys(`Software\Many`)); n != 40 {
		t.Fatalf("subkeys %d", n)
	}
	k := h.Dump(`ControlSet001\Control`, 2, "SYSTEM")
	if k.Modified != "2026-11-20T10:00:00Z" || len(k.Subkeys) != 1 {
		t.Fatalf("dump %+v", k)
	}
	os.Remove(p)
}
