package device

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestWithSimulator runs the protocol against testdata/fakedevice on a pty.
func TestWithSimulator(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("simulator uses a Linux pty")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fakedevice")
	if out, err := exec.Command("go", "build", "-o", bin, "../testdata/fakedevice").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	portFile := filepath.Join(dir, "port")
	cmd := exec.Command(bin, "-key", filepath.Join(dir, "k.pem"), "-port", portFile, "-log", filepath.Join(dir, "log"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var port string
	for i := 0; i < 100 && port == ""; i++ {
		b, _ := os.ReadFile(portFile)
		port = string(b)
		time.Sleep(20 * time.Millisecond)
	}
	d, err := Open(port)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if len(d.ID) != 16 || d.KeySrc != "efuse" || d.FW == "" {
		t.Fatalf("identity %+v", d)
	}
	if err := d.Challenge(); err != nil {
		t.Fatal(err)
	}
	if err := d.Show(42, "Copying 42%\tfiles"); err != nil {
		t.Fatal(err)
	}
	seal := strings.Repeat("ab", 32)
	r1, err := d.Seal(seal, "BOB-LAPTOP_8f2c 1d3e")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := d.Seal(seal, "x")
	if err != nil || r2.Counter != r1.Counter+1 {
		t.Fatalf("counter %d -> %d (%v)", r1.Counter, r2.Counter, err)
	}
	if r1.Label != "BOB-LAPTOP_8f2c-1d3e" {
		t.Fatalf("label %q", r1.Label)
	}
	p := filepath.Join(dir, SealFile)
	r1.Save(p)
	back, err := LoadSeal(p)
	if err != nil || back.Verify() != nil {
		t.Fatalf("saved seal does not verify: %v", err)
	}
	back.SealSHA256 = strings.Repeat("cd", 32)
	if back.Verify() == nil {
		t.Fatal("tampered seal verified")
	}
	if err := d.Done("Remove device"); err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "log"))
	if !strings.Contains(string(log), "SHOW 42 Copying 42% files") {
		t.Fatalf("screen command not sent: %s", log)
	}
}
