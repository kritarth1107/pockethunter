// fakedevice imitates the PocketHunter collector device's control port
// (docs/DEVICE-PROTOCOL.md) on a Linux pseudo-terminal, for tests only.
//
//	fakedevice -key k.pem -pub            print the public key (hex) and exit
//	fakedevice -key k.pem -port p.txt     serve; writes the port path to p.txt
//	fakedevice -key k.pem -socket s.sock  serve over a unix socket (a virtual PC's serial port)
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var (
	keyFile  = flag.String("key", "device-key.pem", "device private key (created if missing)")
	pubOnly  = flag.Bool("pub", false, "print the public key in hex and exit")
	portFile = flag.String("port", "", "write the serial port path here")
	logFile  = flag.String("log", "", "append every command received here")
	keySrc   = flag.String("keysrc", "efuse", "reported key source (efuse or dev)")
	ctrFile  = flag.String("counter", "", "file that keeps the counter (default: key file + .ctr)")
	sockPath = flag.String("socket", "", "connect to this unix socket instead of making a pty")
)

func loadKey() *ecdsa.PrivateKey {
	if b, err := os.ReadFile(*keyFile); err == nil {
		blk, _ := pem.Decode(b)
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			panic(err)
		}
		return k
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(k)
	os.WriteFile(*keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
	return k
}

func pub(k *ecdsa.PrivateKey) []byte {
	b, _ := k.PublicKey.Bytes()
	return b
}

func id(p []byte) string {
	h := sha256.Sum256(p)
	return strings.ToUpper(hex.EncodeToString(h[:8]))
}

func main() {
	flag.Parse()
	k := loadKey()
	if *pubOnly {
		fmt.Println(hex.EncodeToString(pub(k)))
		return
	}
	if *ctrFile == "" {
		*ctrFile = *keyFile + ".ctr"
	}
	var master io.ReadWriter
	if *sockPath != "" {
		for i := 0; ; i++ {
			c, err := net.Dial("unix", *sockPath)
			if err == nil {
				master = c
				break
			}
			if i > 600 {
				panic(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	} else {
		m, slave := openPTY()
		master = m
		if *portFile != "" {
			os.WriteFile(*portFile, []byte(slave), 0o644)
		} else {
			fmt.Println(slave)
		}
	}
	var lg *os.File
	if *logFile != "" {
		lg, _ = os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	}
	r := bufio.NewReader(master)
	for {
		line, err := r.ReadString('\n')
		if err == io.EOF && *sockPath != "" {
			return // the virtual PC switched off
		}
		if err != nil {
			time.Sleep(20 * time.Millisecond) // no client yet
			r.Reset(master)
			continue
		}
		line = strings.TrimRight(line, "\r\n")
		if lg != nil {
			fmt.Fprintln(lg, line)
		}
		fmt.Fprintln(master, handle(k, line))
	}
}

var reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var reLabel = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func handle(k *ecdsa.PrivateKey, line string) string {
	if len(line) > 300 {
		return "ERR toolong"
	}
	cmd, rest, _ := strings.Cut(line, " ")
	p := pub(k)
	did := id(p)
	ctr := func() uint64 {
		b, _ := os.ReadFile(*ctrFile)
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
		return n
	}
	sign := func(msg string) string {
		h := sha256.Sum256([]byte(msg))
		sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
		return hex.EncodeToString(sig)
	}
	switch cmd {
	case "HELLO":
		return "OK POCKETHUNTER 1.0.0-sim " + did
	case "INFO":
		return fmt.Sprintf("OK id=%s pub=%s counter=%d keysrc=%s lun0=8388608 lun1=241664000 lun0rw=0 fw=1.0.0-sim", did, hex.EncodeToString(p), ctr(), *keySrc)
	case "CHALLENGE":
		if !reHex64.MatchString(rest) {
			return "ERR badnonce"
		}
		return "OK sig=" + sign("PH1|challenge|"+did+"|"+rest)
	case "SEAL":
		f := strings.Fields(rest)
		if len(f) != 3 || !reHex64.MatchString(f[0]) || !reLabel.MatchString(f[2]) {
			return "ERR badargs"
		}
		if _, err := strconv.ParseInt(f[1], 10, 64); err != nil {
			return "ERR badtime"
		}
		n := ctr() + 1
		os.WriteFile(*ctrFile, []byte(strconv.FormatUint(n, 10)), 0o644)
		return fmt.Sprintf("OK counter=%d sig=%s", n, sign(fmt.Sprintf("PH1|seal|%s|%d|%s|%s|%s", did, n, f[0], f[1], f[2])))
	case "SHOW", "DONE", "LOCK":
		return "OK"
	case "UNLOCK":
		return "ERR notsupported"
	}
	return "ERR unknown"
}

func openPTY() (*os.File, string) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	var unlock int32
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		panic(e)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		panic(err)
	}
	name := fmt.Sprintf("/dev/pts/%d", n)
	// Keep the slave open ourselves (raw, no echo) so reads never fail with EIO.
	s, err := unix.Open(name, unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		panic(err)
	}
	if t, err := unix.IoctlGetTermios(s, unix.TCGETS); err == nil {
		t.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG | unix.IEXTEN
		t.Iflag &^= unix.ICRNL | unix.IXON
		t.Oflag &^= unix.OPOST
		unix.IoctlSetTermios(s, unix.TCSETS, t)
	}
	return os.NewFile(uintptr(fd), "/dev/ptmx"), name
}
