// Collect.exe — the only program on the Pocket Hunter pen drive.
// Run it on the suspect PC: it copies crypto evidence and the PC's identity
// to the pen drive. It asks no questions, installs nothing and analyses
// nothing. Case details are added later in the analyzer.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/collect"
	"github.com/kritarth1107/pockethunter/device"
	"github.com/kritarth1107/pockethunter/license"
)

var (
	color bool
	start = time.Now()
)

func paint(code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func main() {
	root := flag.String("root", "", "system drive root (default: the running Windows system drive); use for a removed disk, e.g. E:\\")
	out := flag.String("out", "", "Cases folder (default: Cases next to this program)")
	noWalk := flag.Bool("nodrivewalk", false, "skip the drive-wide file-name search (faster)")
	maxMB := flag.Int64("maxfile", 100, "largest single file to copy, in MB")
	imgMB := flag.Int64("images", 4096, "total budget for pictures, in MB")
	batch := flag.Bool("batch", false, "do not wait for keys (scripted runs)")
	android := flag.Bool("android", false, "collect from an Android phone connected by USB (needs adb)")
	phoneSerial := flag.String("phone", "", "with -android: serial of the phone to use when several are connected")
	noDeep := flag.Bool("nodeep", false, "Windows: skip full registry hive, event log and SRUM copies (faster, smaller)")
	flag.Parse()

	if !*android && !ensureElevated(*batch) {
		return
	}
	color = enableVT()
	exe, _ := os.Executable()
	in := bufio.NewReader(os.Stdin)
	live := *root == ""
	if live {
		*root = systemRoot()
	}
	// The PocketHunter device: control port (screen, signing) and its
	// evidence drive. Without one, the pen drive itself holds the cases.
	dev, devErr := device.Find()
	media := "pen drive"
	if dev != nil {
		media = "device"
		defer dev.Close()
		dev.Show(-1, "Starting collector")
	}
	if *out == "" {
		*out = filepath.Join(collect.ProgramDir(), "Cases")
		if ev := device.EvidenceDrive(); ev != "" {
			*out = filepath.Join(ev, "Cases")
		}
	}

	fmt.Println(paint("1;37;44", " POCKET HUNTER — evidence collector "+collect.Version+" "))
	fmt.Println(paint("1;31", " DO NOT REMOVE THE "+strings.ToUpper(media)+" until you see  COLLECTION COMPLETE "))
	fmt.Println()
	setTitle("Pocket Hunter — collecting — DO NOT REMOVE")

	penDrive := collect.DriveSerial(collect.ProgramDir())
	lic := license.Check(license.Find(collect.ProgramDir()), penDrive, time.Now())
	dev = device.CheckLicense(&lic, dev, devErr)
	if dev == nil {
		media = "pen drive"
	}
	if license.Enforced() {
		if !lic.OK {
			fmt.Println(paint("1;31", " LICENCE PROBLEM: "+lic.Problem))
			if dev != nil {
				fmt.Println("  Device ID: " + dev.ID)
				dev.Show(-1, "LICENCE PROBLEM - see PC screen")
			} else {
				fmt.Println("  Pen drive serial: " + orDash(penDrive))
			}
			fmt.Println("  Nothing was collected. Contact your PocketHunter supplier with the ID above.")
			setTitle("Pocket Hunter — licence problem")
			pause(in, *batch)
			os.Exit(3)
		}
		fmt.Printf("  Licensed to %s%s — valid until %s\n", lic.Licensee, strings.TrimSuffix(" ("+lic.Agency+")", " ()"), lic.Expires)
		if lic.DaysLeft <= 30 {
			fmt.Println(paint("33", fmt.Sprintf("  Licence expires in %d day(s) — renew soon.", lic.DaysLeft)))
		}
		fmt.Println()
	}
	var phone *collect.ADB
	var sys *collect.SystemInfo
	if *android {
		phone = connectPhone(in, *batch, *phoneSerial)
		if phone == nil {
			pause(in, *batch)
			os.Exit(4)
		}
		fmt.Print("Reading phone details… ")
		sys = collect.IdentifyAndroid(phone)
		live = false
	} else {
		fmt.Print("Reading PC details… ")
		sys = collect.Identify(*root, live)
	}
	fmt.Println("done")
	fmt.Printf("  Computer : %s   %s\n", orDash(sys.ComputerName), strings.TrimSpace(sys.Manufacturer+" "+sys.Model))
	fmt.Printf("  Serial   : %s\n", orDash(sys.SerialNumber))
	fmt.Printf("  System   : %s %s\n", orDash(sys.OSName), sys.OSBuild)
	fmt.Printf("  User     : %s\n", orDash(sys.LoggedOnUser))
	if !isAdmin() && phone == nil {
		fmt.Println(paint("33", "  WARNING: not running as administrator — some evidence will be missed."))
		if runtime.GOOS != "windows" {
			fmt.Println(paint("33", "           Run it with sudo for full access."))
		}
	}
	fmt.Println()

	caseDir := filepath.Join(*out, sys.Tag()+"_"+time.Now().Format("20060102-150405"))
	var extra []string
	for _, d := range collect.FixedDrives(filepath.VolumeName(exe)) {
		if !strings.EqualFold(filepath.VolumeName(d), filepath.VolumeName(*root)) {
			extra = append(extra, d)
		}
	}
	lastStep := 0
	var lastShow time.Time
	devID := ""
	if dev != nil {
		devID = dev.ID
		fmt.Printf("  Device   : %s (firmware %s)\n\n", dev.ID, dev.FW)
	}
	c, err := collect.New(collect.Config{
		Device: devID,
		Root:   *root, ExtraDrives: extra, OutDir: caseDir, System: sys, Live: live, NoDeep: *noDeep, PenDrive: penDrive, License: &lic, Android: phone,
		MaxFile: *maxMB << 20, MaxImages: *imgMB << 20, NoDriveWalk: *noWalk,
		OnProgress: func(p collect.Progress) {
			if p.Step != lastStep {
				if lastStep != 0 {
					fmt.Println()
				}
				lastStep = p.Step
				fmt.Println(paint("1;36", fmt.Sprintf("Step %d of %d: %s", p.Step, p.Steps, p.Phase)))
			}
			render(p)
			if dev != nil && time.Since(lastShow) > 400*time.Millisecond {
				lastShow = time.Now()
				showProgress(dev, p)
			}
		},
	})
	if err != nil {
		fmt.Println(paint("1;31", "Cannot write to the "+media+": "+err.Error()))
		if dev != nil {
			dev.Show(-1, "ERROR: cannot write evidence")
		}
		pause(in, *batch)
		os.Exit(1)
	}
	c.Run()
	if n := len(c.Locked()); n > 0 && !*batch {
		fmt.Println()
		fmt.Println(paint("33", fmt.Sprintf("%d file(s) could not be copied because a program is using them:", n)))
		for i, l := range c.Locked() {
			if i == 8 {
				fmt.Printf("    … and %d more\n", n-8)
				break
			}
			fmt.Println("    " + fit(l, 100))
		}
		fmt.Print("Close the browser/wallet program, then press R and Enter to retry — or just Enter to skip: ")
		if a, _ := in.ReadString('\n'); strings.HasPrefix(strings.ToLower(strings.TrimSpace(a)), "r") {
			lastStep = 0
			c.RetryLocked()
		}
	}
	meta, _ := c.Finish()
	signed := ""
	if dev != nil {
		dev.Show(-1, "Signing the collection")
		if b, err := os.ReadFile(filepath.Join(caseDir, "SEAL.sha256")); err == nil {
			sum := sha256.Sum256(b)
			rec, err := dev.Seal(hex.EncodeToString(sum[:]), sys.Tag())
			if err == nil {
				err = rec.Save(filepath.Join(caseDir, device.SealFile))
			}
			if err != nil {
				signed = paint("1;31", "NOT SIGNED by the device: "+err.Error())
			} else {
				signed = fmt.Sprintf("signed by device %s (its collection no. %d)", rec.DeviceID, rec.Counter)
			}
			collect.SyncDrive(caseDir)
		}
	}
	fmt.Println()
	fmt.Println()
	setTitle("Pocket Hunter — COMPLETE — safe to remove")
	bar := strings.Repeat("=", 66)
	fmt.Println(paint("1;32", bar))
	fmt.Println(paint("1;32", "  COLLECTION COMPLETE — you can now remove the "+media))
	fmt.Println(paint("1;32", bar))
	if dev != nil {
		dev.Done("Remove device")
	}
	if meta != nil {
		fmt.Printf("  Files copied : %d (%.1f MB) in %s\n", meta.FilesCopied, float64(meta.BytesCopied)/(1<<20), time.Since(start).Round(time.Second))
		if len(meta.LockedFiles) > 0 {
			fmt.Printf("  Not copied   : %d locked file(s) — listed in the report\n", len(meta.LockedFiles))
		}
	}
	fmt.Println("  Saved as     : " + filepath.Base(caseDir))
	if signed != "" {
		fmt.Println("  Signature    : " + signed)
	}
	fmt.Println("  Next         : plug the " + media + " into the officer's PC and open Pocket Hunter Analyzer.")
	pause(in, *batch)
}

// connectPhone finds adb and waits for one authorised phone.
func connectPhone(in *bufio.Reader, batch bool, want string) *collect.ADB {
	adb := collect.FindADB()
	if adb == "" {
		fmt.Println(paint("1;31", " ADB NOT FOUND"))
		fmt.Println("  Download \"SDK Platform-Tools\" from https://developer.android.com/tools/releases/platform-tools")
		fmt.Println("  and unzip it to the pen drive, so that the folder  platform-tools  sits next to this program.")
		return nil
	}
	fmt.Println("Phone mode. On the phone: unlock it, turn on Developer options > USB debugging,")
	fmt.Println("connect the USB cable and tap \"Allow\" on the \"Allow USB debugging?\" prompt.")
	for attempt := 0; ; attempt++ {
		ds, err := collect.Devices(adb)
		if err != nil {
			fmt.Println(paint("1;31", " adb failed: "+err.Error()))
			return nil
		}
		var ready []collect.Device
		waiting := ""
		for _, d := range ds {
			switch {
			case want != "" && d.Serial != want:
			case d.State == "device":
				ready = append(ready, d)
			case d.State == "unauthorized":
				waiting = "phone " + d.Serial + " is waiting: tap \"Allow\" on the phone"
			default:
				waiting = "phone " + d.Serial + " is " + d.State
			}
		}
		if len(ready) > 0 {
			d := ready[0]
			if len(ready) > 1 {
				fmt.Println(paint("33", fmt.Sprintf("  %d phones connected; using %s (choose with -phone SERIAL)", len(ready), d.Serial)))
			}
			fmt.Printf("  Connected: %s (%s)\n\n", orDash(d.Model), d.Serial)
			return &collect.ADB{Path: adb, Serial: d.Serial}
		}
		if batch || attempt >= 60 {
			fmt.Println(paint("1;31", " NO AUTHORISED PHONE FOUND") + " " + waiting)
			return nil
		}
		if waiting == "" {
			waiting = "no phone detected yet — check the cable and USB debugging"
		}
		fmt.Printf("\r  waiting… %s   ", waiting)
		time.Sleep(2 * time.Second)
	}
}

// showProgress mirrors the progress on the device's small screen.
func showProgress(dev *device.Device, p collect.Progress) {
	switch p.Step {
	case 3:
		pct := 0
		if p.BytesTotal > 0 {
			pct = int(p.BytesDone * 100 / p.BytesTotal)
		}
		dev.Show(pct, fmt.Sprintf("Copying %d/%d files %s", p.FilesDone, p.FilesTotal, mb(p.BytesDone)))
	case 2:
		dev.Show(-1, fmt.Sprintf("Searching: %d files checked, %d to copy", p.Checked, p.FilesTotal))
	case 4:
		dev.Show(100, "Sealing - do not remove")
	default:
		dev.Show(-1, fmt.Sprintf("Step %d/%d %s", p.Step, p.Steps, p.Phase))
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

var spin = []string{"|", "/", "-", `\`}
var (
	spinI     int
	copyStart time.Time
)

// render redraws the single progress line.
func render(p collect.Progress) {
	w := consoleWidth() - 1
	var line string
	if p.Step == 3 && p.BytesTotal > 0 || p.Step == 3 && p.FilesTotal > 0 {
		pct := 0.0
		if p.BytesTotal > 0 {
			pct = float64(p.BytesDone) / float64(p.BytesTotal)
		} else if p.FilesTotal > 0 {
			pct = float64(p.FilesDone) / float64(p.FilesTotal)
		}
		if pct > 1 {
			pct = 1
		}
		const bw = 24
		fill := int(pct * bw)
		if copyStart.IsZero() {
			copyStart = time.Now()
		}
		eta := ""
		if el := time.Since(copyStart); pct > 0.02 && pct < 1 && el > 3*time.Second {
			left := time.Duration(float64(el) / pct * (1 - pct)).Round(time.Second)
			eta = "  ~" + left.String() + " left"
		}
		line = fmt.Sprintf(" [%s%s] %3.0f%%  %d/%d files  %s/%s%s  ", strings.Repeat("#", fill), strings.Repeat("-", bw-fill),
			pct*100, p.FilesDone, p.FilesTotal, mb(p.BytesDone), mb(p.BytesTotal), eta)
		setTitle(fmt.Sprintf("Pocket Hunter — %.0f%% — DO NOT REMOVE", pct*100))
	} else {
		spinI++
		switch p.Step {
		case 1:
			line = fmt.Sprintf(" %s reading: ", spin[spinI%4])
		case 2:
			line = fmt.Sprintf(" %s checked %d files, %d to copy (%s)  ", spin[spinI%4], p.Checked, p.FilesTotal, mb(p.BytesTotal))
		default:
			line = " writing file list, hashes and seal… "
			p.Current = ""
		}
	}
	cur := p.Current
	room := w - len([]rune(line))
	if room < 10 {
		room = 10
	}
	fmt.Print("\r" + line + paint("90", fit(cur, room)) + strings.Repeat(" ", max(0, room-len([]rune(fit(cur, room))))))
}

func mb(b int64) string {
	if b < 10<<20 {
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	}
	return fmt.Sprintf("%.0f MB", float64(b)/(1<<20))
}

// fit shortens s to n characters, keeping the start and the end.
func fit(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n < 8 {
		return string(r[:n])
	}
	h := (n - 1) / 3
	return string(r[:h]) + "…" + string(r[len(r)-(n-1-h):])
}

func pause(in *bufio.Reader, batch bool) {
	if !batch {
		fmt.Print("\nPress Enter to close this window.")
		in.ReadString('\n')
	}
}
