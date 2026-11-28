//go:build linux

// phboot is the first program (PID 1) of the PocketHunter boot system. The
// suspect PC boots from the PocketHunter device into a small signed Linux;
// the PC's own Windows or Linux never starts. phboot then:
//
//  1. loads the signed drivers for disks, file systems and the device,
//  2. finds the device's evidence drive and control port,
//  3. checks the licence and that the device is genuine,
//  4. marks every internal disk read-only and mounts it read-only,
//  5. runs the normal collector on each system it finds,
//  6. has the device sign each collection, and
//  7. powers the PC off.
//
// Nothing is written to the PC's disks. Progress shows on the PC screen
// and on the device's own screen.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kritarth1107/pockethunter/collect"
	"github.com/kritarth1107/pockethunter/device"
	"github.com/kritarth1107/pockethunter/license"
)

var (
	logBuf  bytes.Buffer
	console io.Writer = os.Stdout
	dev     *device.Device
	params  = map[string]string{}
)

func logf(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	fmt.Fprintf(&logBuf, "%s %s\n", time.Now().UTC().Format("15:04:05"), line)
	fmt.Fprintln(console, line)
}

func screen(pct int, text string) {
	if dev != nil {
		dev.Show(pct, text)
	}
}

func main() {
	if os.Getpid() != 1 {
		fmt.Println("phboot is the start-up program of the PocketHunter boot system; it only runs when a PC boots from the device.")
		os.Exit(2)
	}
	defer func() {
		if r := recover(); r != nil {
			fail(fmt.Sprintf("internal error: %v", r))
		}
	}()
	setup()
	run()
	finish("DONE - remove device", "COLLECTION COMPLETE. You can remove the PocketHunter device. The PC will switch off.")
}

// fail shows an error, keeps it on screen, then powers off.
func fail(msg string) {
	logf("")
	logf("!!! %s", msg)
	screen(-1, "ERROR: "+msg)
	saveLog()
	finish("", "Nothing more will be done. The PC will switch off in 2 minutes; you can also switch it off now.")
}

func finish(deviceText, msg string) {
	unix.Sync()
	if deviceText != "" && dev != nil {
		dev.Done(deviceText)
	}
	logf("")
	logf("%s", msg)
	wait := 8 * time.Second
	if deviceText == "" {
		wait = 2 * time.Minute
	}
	if params["ph.nopoweroff"] != "" {
		select {}
	}
	time.Sleep(wait)
	unix.Sync()
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func setup() {
	for _, d := range []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/mnt"} {
		os.MkdirAll(d, 0o755)
	}
	unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	unix.Mount("sysfs", "/sys", "sysfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	unix.Mount("devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID, "mode=0755")
	unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755")
	unix.Mount("tmpfs", "/tmp", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777")
	unix.Mount("efivarfs", "/sys/firmware/efi/efivars", "efivarfs", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	if c, err := os.OpenFile("/dev/console", os.O_WRONLY, 0); err == nil {
		console = c
	}
	os.Setenv("PH_BOOT", "1")
	os.Setenv("PATH", "/bin")
	os.Setenv("HOME", "/tmp")
	if b, err := os.ReadFile("/proc/cmdline"); err == nil {
		for _, f := range strings.Fields(string(b)) {
			k, v, _ := strings.Cut(f, "=")
			if strings.HasPrefix(k, "ph.") {
				params[k] = v
				if v == "" {
					params[k] = "1"
				}
			}
		}
	}
	logf("POCKET HUNTER boot collector %s", collect.Version)
	logf("Do not remove the device until it shows DONE.")
	logf("")
	logf("Secure Boot: %s", secureBoot())
	n, failed := loadModules("/lib/modules/load.order")
	logf("Drivers loaded: %d%s", n, failed)
}

func secureBoot() string {
	b, err := os.ReadFile("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	switch {
	case err != nil && !exists("/sys/firmware/efi"):
		return "not a UEFI boot (legacy BIOS)"
	case err != nil || len(b) < 5:
		return "unknown"
	case b[4] == 1:
		return "on"
	}
	return "off"
}

// loadModules loads the signed kernel modules listed in dependency order.
func loadModules(list string) (int, string) {
	b, err := os.ReadFile(list)
	if err != nil {
		return 0, " (no driver list)"
	}
	n := 0
	var bad []string
	for _, name := range strings.Fields(string(b)) {
		f, err := os.Open(filepath.Join("/lib/modules", name))
		if err != nil {
			bad = append(bad, name)
			continue
		}
		err = unix.FinitModule(int(f.Fd()), "", 0)
		f.Close()
		if err != nil && err != unix.EEXIST {
			bad = append(bad, strings.TrimSuffix(name, ".ko")+": "+err.Error())
			continue
		}
		n++
	}
	if len(bad) > 0 {
		return n, " (not loaded: " + strings.Join(bad, ", ") + ")"
	}
	return n, ""
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func readSys(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

// disk is a block device with what is known about it.
type disk struct {
	name, vendor, model, serial string
	size                        int64 // bytes
	removable, usb              bool
	parts                       []string
}

func (d disk) String() string {
	s := strings.TrimSpace(d.vendor + " " + d.model)
	if d.serial != "" {
		s += " serial " + d.serial
	}
	return fmt.Sprintf("/dev/%s %s (%s)", d.name, s, human(d.size))
}

func human(b int64) string {
	switch {
	case b >= 1e12:
		return fmt.Sprintf("%.1f TB", float64(b)/1e12)
	case b >= 1e9:
		return fmt.Sprintf("%.0f GB", float64(b)/1e9)
	}
	return fmt.Sprintf("%.0f MB", float64(b)/1e6)
}

func disks() []disk {
	ents, _ := os.ReadDir("/sys/block")
	var out []disk
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, "loop") || strings.HasPrefix(n, "ram") || strings.HasPrefix(n, "zram") || strings.HasPrefix(n, "sr") ||
			strings.HasPrefix(n, "fd") || strings.HasPrefix(n, "dm-") || strings.HasPrefix(n, "md") || strings.HasPrefix(n, "nbd") {
			continue
		}
		base := "/sys/block/" + n
		d := disk{name: n, vendor: readSys(base + "/device/vendor"), model: readSys(base + "/device/model"),
			serial: readSys(base + "/device/serial"), removable: readSys(base+"/removable") == "1"}
		if d.serial == "" {
			d.serial = readSys(base + "/serial")
		}
		var sectors int64
		fmt.Sscan(readSys(base+"/size"), &sectors)
		d.size = sectors * 512
		if real, err := filepath.EvalSymlinks(base); err == nil && strings.Contains(real, "/usb") {
			d.usb = true
		}
		parts, _ := os.ReadDir(base)
		for _, p := range parts {
			if strings.HasPrefix(p.Name(), n) && exists(base+"/"+p.Name()+"/partition") {
				d.parts = append(d.parts, p.Name())
			}
		}
		sort.Strings(d.parts)
		out = append(out, d)
	}
	return out
}

// isDevice reports whether a disk belongs to the PocketHunter device, or is
// a PocketHunter boot stick (an ordinary USB stick with our partitions).
func isDevice(d disk) bool {
	if strings.TrimSpace(d.vendor) == "PocketHn" {
		return true
	}
	return d.usb && len(d.parts) >= 2 && fatLabel("/dev/"+d.parts[0]) == "PH-SYSTEM"
}

// fatLabel reads the volume label from a FAT boot sector.
func fatLabel(dev string) string {
	f, err := os.Open(dev)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 512)
	if _, err := io.ReadFull(f, b); err != nil {
		return ""
	}
	switch {
	case string(b[0x52:0x5A]) == "FAT32   ":
		return strings.TrimSpace(string(b[0x47:0x52]))
	case string(b[0x36:0x3B]) == "FAT16" || string(b[0x36:0x3B]) == "FAT12":
		return strings.TrimSpace(string(b[0x2B:0x36]))
	}
	return ""
}

// deviceParts finds the device's system and evidence partitions: one disk
// "PH Collector" with partitions 1 and 2 (or the older two-LUN layout).
func deviceParts() (sys, ev, desc string) {
	for _, d := range disks() {
		if !isDevice(d) {
			continue
		}
		node := func(i int) string {
			if len(d.parts) > i {
				return "/dev/" + d.parts[i]
			}
			if i == 0 {
				return "/dev/" + d.name
			}
			return ""
		}
		switch strings.TrimSpace(d.model) {
		case "PH System":
			sys = node(0)
		case "PH Evidence":
			ev, desc = node(0), d.String()
		default:
			sys, ev, desc = node(0), node(1), d.String()
		}
	}
	return
}

// waitFor polls until find returns true or the timeout passes.
func waitFor(timeout time.Duration, find func() bool) bool {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if find() {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return find()
}

func run() {
	var sysPart, evPart, evDesc string
	logf("Looking for the PocketHunter device…")
	waitFor(30*time.Second, func() bool {
		sysPart, evPart, evDesc = deviceParts()
		return sysPart != "" && evPart != ""
	})
	if evPart == "" {
		fail("the device's evidence drive was not found (is the device plugged in directly, not through a hub?)")
	}

	// control port: screen and signing
	var devErr error
	waitFor(10*time.Second, func() bool {
		if p := params["ph.ctl"]; p != "" {
			dev, devErr = device.Open(p)
		} else {
			dev, devErr = device.Find()
		}
		return dev != nil
	})
	if dev != nil {
		logf("Device %s connected (firmware %s)", dev.ID, dev.FW)
		screen(-1, "Boot mode: checking licence")
	} else {
		logf("Device control port not found: %v", devErr)
	}

	// licence from the system drive
	lic := license.Status{Enforced: license.Enforced(), Problem: "system drive not readable"}
	if sysPart != "" {
		if mnt := mountAt(sysPart, "/mnt/system", true, "vfat"); mnt != "" {
			lic = license.Check(license.Find(mnt), "", time.Now())
		}
	}
	dev = device.CheckLicense(&lic, dev, devErr)
	if license.Enforced() && !lic.OK {
		fail("LICENCE PROBLEM: " + lic.Problem)
	}
	if lic.OK {
		logf("Licensed to %s, valid until %s", lic.Licensee, lic.Expires)
	}

	evMnt := mountAt(evPart, "/mnt/evidence", false, "exfat", "vfat")
	if evMnt == "" {
		fail("the device's evidence drive could not be opened (it must be formatted exFAT, label " + device.EvidenceLabel + ")")
	}
	logf("Evidence drive: %s on %s", evPart, evDesc)
	time.Sleep(2 * time.Second) // let slower internal disks appear

	// the PC's own disks: read-only, then mount read-only
	var notes, diskInfo []string
	type vol struct{ dev, mnt, fs, kind string }
	var vols []vol
	for _, d := range disks() {
		if isDevice(d) {
			continue
		}
		info := d.String()
		if d.usb {
			info += " [USB]"
		}
		diskInfo = append(diskInfo, info)
		logf("Disk: %s", info)
		parts := d.parts
		if len(parts) == 0 {
			parts = []string{d.name}
		}
		setRO("/dev/" + d.name)
		for _, p := range parts {
			setRO("/dev/" + p)
		}
		for _, p := range parts {
			fs, note := probe("/dev/" + p)
			if note != "" {
				notes = append(notes, fmt.Sprintf("/dev/%s: %s", p, note))
				logf("   %s: %s", p, note)
			}
			if fs == "" {
				continue
			}
			mnt := "/mnt/pc/" + p
			if err := mountRO("/dev/"+p, mnt, fs); err != nil {
				notes = append(notes, fmt.Sprintf("/dev/%s (%s): could not be mounted read-only: %v", p, fs, err))
				logf("   %s: %s not mounted: %v", p, fs, err)
				continue
			}
			kind := "data"
			switch {
			case exists(ciPath(mnt, "Windows", "System32")):
				kind = "windows"
			case exists(mnt+"/etc/os-release") || exists(mnt+"/usr/lib/os-release"):
				kind = "linux"
			case exists(ciPath(mnt, "EFI")) && fs == "vfat" && !exists(ciPath(mnt, "Users")):
				kind = "boot"
			}
			logf("   %s: %s, read-only, %s", p, fs, kind)
			if kind != "boot" {
				vols = append(vols, vol{"/dev/" + p, mnt, fs, kind})
			}
		}
	}
	notes = append(notes, "Collected by the PocketHunter boot system: the PC was started from the device; its disks were set read-only and mounted read-only. Secure Boot: "+secureBoot())
	if len(vols) == 0 {
		fail("no readable disk found in this PC (encrypted, unsupported or no disk) — see the notes above")
	}

	// one collection per installed system; other volumes are searched with it
	var roots []vol
	var extras []string
	for _, v := range vols {
		if v.kind == "windows" || v.kind == "linux" {
			roots = append(roots, v)
		} else {
			extras = append(extras, v.mnt)
		}
	}
	if len(roots) == 0 {
		roots, extras = vols[:1], extras[1:]
	}
	dmi := func(n string) string { return readSys("/sys/class/dmi/id/" + n) }
	for i, r := range roots {
		logf("")
		logf("Collecting %d of %d: %s (%s on %s)", i+1, len(roots), r.kind, r.fs, r.dev)
		sys := collect.Identify(r.mnt, false)
		if v := dmi("sys_vendor"); v != "" {
			sys.Manufacturer, sys.Model = v, strings.TrimSpace(dmi("product_name")+" "+dmi("product_version"))
		}
		if s := dmi("product_serial"); s != "" {
			sys.SerialNumber = s
		}
		sys.Raw["BIOS"] = strings.TrimSpace(dmi("bios_vendor") + " " + dmi("bios_version") + " " + dmi("bios_date"))
		sys.Raw["BoardSerial"] = dmi("board_serial")
		sys.Raw["SystemUUID"] = dmi("product_uuid")
		sys.Disks = diskInfo
		sys.SecureBoot = secureBoot()
		ex := append([]string{}, extras...)
		for _, o := range roots {
			if o.mnt != r.mnt {
				ex = append(ex, o.mnt)
			}
		}
		caseDir := filepath.Join(evMnt, "Cases", sys.Tag()+"_"+time.Now().Format("20060102-150405"))
		devID := ""
		if dev != nil {
			devID = dev.ID
		}
		var last time.Time
		c, err := collect.New(collect.Config{Root: r.mnt, ExtraDrives: ex, OutDir: caseDir, System: sys, Live: false, License: &lic, Device: devID,
			Notes: append(append([]string{}, notes...), "Root volume "+r.dev+" ("+r.fs+")"),
			OnProgress: func(p collect.Progress) {
				if time.Since(last) < 500*time.Millisecond {
					return
				}
				last = time.Now()
				progress(p, i+1, len(roots))
			}})
		if err != nil {
			fail("cannot write to the evidence drive: " + err.Error())
		}
		c.Run()
		meta, _ := c.Finish()
		fmt.Fprintln(console)
		if meta != nil {
			logf("   %d files (%s) saved as %s", meta.FilesCopied, human(meta.BytesCopied), filepath.Base(caseDir))
		}
		if dev != nil {
			if b, err := os.ReadFile(filepath.Join(caseDir, "SEAL.sha256")); err == nil {
				sum := sha256.Sum256(b)
				rec, err := dev.Seal(hex.EncodeToString(sum[:]), sys.Tag())
				if err == nil {
					err = rec.Save(filepath.Join(caseDir, device.SealFile))
				}
				if err != nil {
					logf("   NOT signed by the device: %v", err)
				} else {
					logf("   signed by device %s (collection no. %d)", rec.DeviceID, rec.Counter)
				}
			}
		}
		unix.Sync()
	}
	saveLog()
	for _, v := range vols {
		unix.Unmount(v.mnt, 0)
	}
	unix.Sync()
	unix.Unmount(evMnt, 0)
	unix.Unmount("/mnt/system", 0)
	unix.Sync()
}

func progress(p collect.Progress, n, of int) {
	prefix := ""
	if of > 1 {
		prefix = fmt.Sprintf("[%d/%d] ", n, of)
	}
	switch p.Step {
	case 3:
		pct := 0
		if p.BytesTotal > 0 {
			pct = int(p.BytesDone * 100 / p.BytesTotal)
		}
		fmt.Fprintf(console, "\r%sCopying %3d%%  %d/%d files  %s / %s      ", prefix, pct, p.FilesDone, p.FilesTotal, human(p.BytesDone), human(p.BytesTotal))
		screen(pct, fmt.Sprintf("%sCopying %d/%d files", prefix, p.FilesDone, p.FilesTotal))
	case 2:
		fmt.Fprintf(console, "\r%sSearching: %d files checked, %d to copy      ", prefix, p.Checked, p.FilesTotal)
		screen(-1, fmt.Sprintf("%sSearching %d files, %d to copy", prefix, p.Checked, p.FilesTotal))
	default:
		fmt.Fprintf(console, "\r%sStep %d/%d: %s      ", prefix, p.Step, p.Steps, p.Phase)
		screen(-1, fmt.Sprintf("%sStep %d/%d %s", prefix, p.Step, p.Steps, p.Phase))
	}
}

// saveLog keeps the boot log on the evidence drive (not part of any seal).
func saveLog() {
	if !exists("/mnt/evidence") {
		return
	}
	d := "/mnt/evidence/Cases/boot-logs"
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "boot-"+time.Now().UTC().Format("20060102-150405")+".log"), logBuf.Bytes(), 0o644)
	unix.Sync()
}

// ciPath joins parts matching names without regard to case.
func ciPath(root string, parts ...string) string {
	p := root
	for _, part := range parts {
		next := filepath.Join(p, part)
		if !exists(next) {
			ents, _ := os.ReadDir(p)
			for _, e := range ents {
				if strings.EqualFold(e.Name(), part) {
					next = filepath.Join(p, e.Name())
					break
				}
			}
		}
		p = next
	}
	return p
}

// setRO marks a block device read-only in the kernel (BLKROSET), so no
// driver can write to it, whatever happens later.
func setRO(dev string) {
	f, err := os.OpenFile(dev, os.O_RDONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	one := 1
	unix.IoctlSetPointerInt(int(f.Fd()), unix.BLKROSET, one)
}

// probe identifies the file system on a partition by its signature.
func probe(dev string) (fs, note string) {
	f, err := os.Open(dev)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	b := make([]byte, 0x10100)
	n, _ := io.ReadFull(f, b)
	b = b[:n]
	at := func(off int, sig string) bool { return len(b) >= off+len(sig) && string(b[off:off+len(sig)]) == sig }
	switch {
	case at(3, "-FVE-FS-"):
		return "", "BitLocker-encrypted volume — not readable without its recovery key (use the START-HERE mode on the running, unlocked PC)"
	case at(3, "NTFS    "):
		return "ntfs3", ""
	case at(3, "EXFAT   "):
		return "exfat", ""
	case at(0x52, "FAT32   ") || at(0x36, "FAT16   ") || at(0x36, "FAT12   "):
		return "vfat", ""
	case len(b) > 0x439 && b[0x438] == 0x53 && b[0x439] == 0xEF:
		return "ext4", ""
	case at(0, "XFSB"):
		return "xfs", ""
	case at(0x10040, "_BHRfS_M"):
		return "btrfs", ""
	case at(0, "LUKS\xba\xbe"):
		return "", "LUKS-encrypted volume (Linux disk encryption) — not readable without its passphrase"
	case at(0x218, "LVM2 001"):
		return "", "LVM volume group — not read in this version"
	case at(0xFF6, "SWAPSPACE2") || at(0xFF6, "SWAP-SPACE"):
		return "", "swap space — skipped"
	case at(32, "NXSB"):
		return "", "Apple APFS volume — not supported in boot mode"
	case at(1024, "H+") || at(1024, "HX"):
		return "", "Apple HFS+ volume — not supported in boot mode"
	}
	return "", ""
}

// mountRO mounts a partition read-only without replaying journals.
func mountRO(dev, mnt, fs string) error {
	os.MkdirAll(mnt, 0o755)
	flags := uintptr(unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_NOATIME)
	opts := map[string][]string{
		"ext4":  {"noload"},
		"ntfs3": {"", "force"},
		"xfs":   {"norecovery"},
		"btrfs": {"rescue=nologreplay", ""},
		"vfat":  {"", "utf8"},
		"exfat": {""},
	}[fs]
	if opts == nil {
		opts = []string{""}
	}
	var err error
	for _, o := range opts {
		if err = unix.Mount(dev, mnt, fs, flags, o); err == nil {
			return nil
		}
	}
	return err
}

// mountAt mounts a partition with the first file system type that works.
func mountAt(dev, mnt string, ro bool, types ...string) string {
	os.MkdirAll(mnt, 0o755)
	var flags uintptr = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	if ro {
		flags |= unix.MS_RDONLY
	}
	for _, t := range types {
		if err := unix.Mount(dev, mnt, t, flags, ""); err == nil || err == syscall.EBUSY {
			return mnt
		}
	}
	return ""
}
