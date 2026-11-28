// phlicense is the vendor tool for PocketHunter licenses.
//
//	phlicense keygen -dir ~/.config/pockethunter
//	phlicense drive-serial /media/user/PENDRIVE
//	phlicense issue -key private.key -licensee "Bihar Police" -agency "Cyber Cell, Patna" \
//	                -months 36 -drives 1A2B-3C4D,5E6F-7A8B -out pockethunter.lic
//	phlicense verify -pub license/public.key -lic pockethunter.lic [-drive 1A2B-3C4D]
//
// Keep the private key offline and backed up. Anyone holding it can issue
// licenses. The public key goes into license/public.key in the repository.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/collect"
	"github.com/kritarth1107/pockethunter/license"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "issue":
		issue(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	case "drive-serial":
		if len(os.Args) < 3 {
			usage()
		}
		s := collect.DriveSerial(os.Args[2])
		if s == "" {
			die("could not read the volume serial of %s", os.Args[2])
		}
		fmt.Println(s)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  phlicense keygen -dir DIR
  phlicense drive-serial PATH-ON-PENDRIVE
  phlicense issue -key PRIVATE.key -licensee NAME [-agency NAME] [-edition NAME] [-months 36] [-drives SERIAL,...|ANY] [-out FILE]
  phlicense verify [-pub PUBLIC.key] -lic FILE [-drive SERIAL]`)
	os.Exit(2)
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+f+"\n", a...)
	os.Exit(1)
}

func readKey(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		die("%v", err)
	}
	return strings.TrimSpace(string(b))
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("dir", ".", "folder for private.key and public.key")
	fs.Parse(args)
	priv := filepath.Join(*dir, "private.key")
	if _, err := os.Stat(priv); err == nil {
		die("%s already exists; refusing to overwrite a signing key", priv)
	}
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		die("%v", err)
	}
	os.MkdirAll(*dir, 0o700)
	if err := os.WriteFile(priv, []byte(base64.StdEncoding.EncodeToString(sk.Seed())+"\n"), 0o600); err != nil {
		die("%v", err)
	}
	pubPath := filepath.Join(*dir, "public.key")
	os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
	fmt.Println("private key:", priv, "(keep secret, back it up offline)")
	fmt.Println("public key: ", pubPath, "(copy to license/public.key in the repository)")
}

func issue(args []string) {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	key := fs.String("key", "", "private key file")
	licensee := fs.String("licensee", "", "licensee (customer) name")
	agency := fs.String("agency", "", "unit / office")
	edition := fs.String("edition", "Standard", "edition name")
	months := fs.Int("months", 36, "validity in months")
	start := fs.String("start", "", "start date YYYY-MM-DD (default today)")
	drives := fs.String("drives", "", "comma-separated pen drive serials, or ANY")
	notes := fs.String("notes", "", "free text")
	out := fs.String("out", license.FileName, "output file")
	fs.Parse(args)
	if *key == "" || *licensee == "" || *drives == "" {
		die("-key, -licensee and -drives are required")
	}
	from := time.Now()
	if *start != "" {
		t, err := time.Parse("2006-01-02", *start)
		if err != nil {
			die("bad -start: %v", err)
		}
		from = t
	}
	var ds []string
	for _, d := range strings.Split(*drives, ",") {
		if d = strings.TrimSpace(d); d != "" {
			ds = append(ds, strings.ToUpper(d))
		}
	}
	idb := make([]byte, 4)
	rand.Read(idb)
	l := license.License{
		ID:       "PH-" + from.Format("20060102") + "-" + strings.ToUpper(hex.EncodeToString(idb)),
		Product:  "PocketHunter",
		Licensee: *licensee, Agency: *agency, Edition: *edition,
		Issued:  from.Format("2006-01-02"),
		Expires: from.AddDate(0, *months, -1).Format("2006-01-02"),
		Drives:  ds, Notes: *notes,
	}
	f, err := license.Sign(l, readKey(*key))
	if err != nil {
		die("%v", err)
	}
	if err := f.Save(*out); err != nil {
		die("%v", err)
	}
	fmt.Printf("issued %s to %s, valid %s to %s, drives %s -> %s\n", l.ID, l.Licensee, l.Issued, l.Expires, strings.Join(ds, ","), *out)
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fs.String("pub", "", "public key file (default: key built into this program)")
	lic := fs.String("lic", license.FileName, "license file")
	drive := fs.String("drive", "", "pen drive serial to check")
	fs.Parse(args)
	if *pub != "" {
		license.PublicKey = readKey(*pub)
	}
	if !license.Enforced() {
		die("no public key: pass -pub")
	}
	st := license.Check(*lic, *drive, time.Now())
	fmt.Printf("license %s for %s (%s), expires %s (%d days left)\n", st.ID, st.Licensee, st.Agency, st.Expires, st.DaysLeft)
	if !st.OK {
		die("NOT VALID: %s", st.Problem)
	}
	fmt.Println("VALID")
}
