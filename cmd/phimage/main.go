// phimage builds the PocketHunter system drive image (the device's
// read-only drive, LUN 0) from the files boot/fetch-ubuntu.sh verified:
//
//	EFI/BOOT/BOOTX64.EFI   Microsoft-signed shim       (Secure Boot)
//	EFI/BOOT/grubx64.efi   Canonical-signed GRUB
//	boot/vmlinuz           Canonical-signed kernel
//	boot/initrd.gz         phboot + the signed drivers it needs
//	START-HERE files       collectors for a running PC (extra mode)
//	pockethunter.lic       the device licence
//
// Outputs:
//
//	-fs FILE    the system partition alone (FAT32, label PH-SYSTEM), written
//	            by the device's update tool to sectors 2048… after UNLOCK
//	-disk FILE  a whole device / USB-stick image: MBR, partition 1 = system
//	            (active, FAT32), partition 2 = evidence (FAT32 PH-EVIDENCE;
//	            reformat as exFAT for real use), size -disk-size MiB
//
// usage: phimage -fetch DIR -init phboot (-fs FILE | -disk FILE) [-stick DIR] [-size 1024] [-cmdline "..."]
package main

import (
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// wanted are the drivers the boot system loads (if not built into the kernel).
var wanted = []string{
	// disks and controllers
	"ahci", "nvme", "vmd", "uas", "usb-storage", "mmc_block", "sdhci-pci", "sdhci-acpi", "rtsx_pci_sdmmc", "ehci-pci", "ohci-pci", "uhci-hcd",
	// file systems
	"ntfs3", "exfat", "btrfs", "xfs", "nls_utf8", "nls_iso8859-1",
	// the device's control port, and a simple display
	"cdc-acm", "simpledrm",
}

func main() {
	fetch := flag.String("fetch", "", "output folder of boot/fetch-ubuntu.sh")
	initBin := flag.String("init", "", "phboot binary (linux/amd64, static)")
	stick := flag.String("stick", "", "folder whose files are copied to the drive root (START-HERE collectors, licence, README)")
	fsOut := flag.String("fs", "", "write the system partition image here")
	diskOut := flag.String("disk", "", "write a whole disk image (MBR + system + evidence) here")
	sizeMB := flag.Int("size", 1024, "system partition size in MiB")
	diskMB := flag.Int("disk-size", 0, "whole disk size in MiB (default: system + 256)")
	cmdline := flag.String("cmdline", "quiet loglevel=3", "extra kernel command line")
	flag.Parse()
	if *fetch == "" || *initBin == "" || *fsOut == "" && *diskOut == "" {
		flag.Usage()
		os.Exit(2)
	}
	kv, err := os.ReadFile(filepath.Join(*fetch, "KVER"))
	must(err)
	kver := strings.TrimSpace(string(kv))
	root := filepath.Join(*fetch, "root")
	work, err := os.MkdirTemp("", "phimage")
	must(err)
	defer os.RemoveAll(work)

	initrd := filepath.Join(work, "initrd.gz")
	mods := buildInitrd(root, kver, *initBin, initrd)
	fmt.Printf("initrd: %d drivers, %s\n", len(mods), size(initrd))

	stage := filepath.Join(work, "fs")
	put := func(src, dst string) {
		b, err := os.ReadFile(src)
		must(err)
		p := filepath.Join(stage, filepath.FromSlash(dst))
		must(os.MkdirAll(filepath.Dir(p), 0o755))
		must(os.WriteFile(p, b, 0o644))
	}
	write := func(data, dst string) {
		p := filepath.Join(stage, filepath.FromSlash(dst))
		must(os.MkdirAll(filepath.Dir(p), 0o755))
		must(os.WriteFile(p, []byte(data), 0o644))
	}
	put(filepath.Join(root, "usr/lib/shim/shimx64.efi.signed.latest"), "EFI/BOOT/BOOTX64.EFI")
	put(filepath.Join(root, "usr/lib/shim/mmx64.efi"), "EFI/BOOT/mmx64.efi")
	put(filepath.Join(root, "usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed"), "EFI/BOOT/grubx64.efi")
	put(filepath.Join(root, "boot/vmlinuz-"+kver), "boot/vmlinuz")
	put(initrd, "boot/initrd.gz")
	cfg := `set timeout=0
set default=0
menuentry "PocketHunter evidence collector" {
	linux /boot/vmlinuz ph.boot=1 panic=60 ` + *cmdline + `
	initrd /boot/initrd.gz
}
`
	for _, p := range []string{"boot/grub/grub.cfg", "EFI/BOOT/grub.cfg", "EFI/ubuntu/grub.cfg"} {
		write(cfg, p)
	}
	write("PocketHunter boot system (Ubuntu "+kver+" signed kernel)\n", ".disk/info")
	if *stick != "" {
		filepath.WalkDir(*stick, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(*stick, p)
				put(p, filepath.ToSlash(rel))
			}
			return nil
		})
	}
	fsImg := *fsOut
	if fsImg == "" {
		fsImg = filepath.Join(work, "system-fs.img")
	}
	makeFAT(root, stage, fsImg, *sizeMB)
	if *fsOut != "" {
		fmt.Printf("system partition: %s (%d MiB, kernel %s)\n", *fsOut, *sizeMB, kver)
	}
	if *diskOut != "" {
		if *diskMB == 0 {
			*diskMB = *sizeMB + 1 + 256
		}
		makeDisk(root, fsImg, *diskOut, *sizeMB, *diskMB)
		fmt.Printf("disk image: %s (%d MiB: system %d MiB + evidence)\n", *diskOut, *diskMB, *sizeMB)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "phimage:", err)
		os.Exit(1)
	}
}

func size(p string) string {
	fi, err := os.Stat(p)
	if err != nil {
		return "?"
	}
	return fmt.Sprintf("%.1f MiB", float64(fi.Size())/(1<<20))
}

func norm(n string) string { return strings.ReplaceAll(n, "-", "_") }

// buildInitrd resolves module dependencies, decompresses the signed modules
// (the signature covers the uncompressed file) and writes a gzip cpio.
func buildInitrd(root, kver, initBin, out string) []string {
	mdir := filepath.Join(root, "lib/modules", kver)
	files := map[string]string{} // normalized name -> path
	filepath.WalkDir(mdir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".ko.zst") {
			files[norm(strings.TrimSuffix(d.Name(), ".ko.zst"))] = p
		}
		return nil
	})
	builtin := map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(mdir, "modules.builtin")); err == nil {
		for _, l := range strings.Fields(string(b)) {
			builtin[norm(strings.TrimSuffix(filepath.Base(l), ".ko"))] = true
		}
	}
	dec, _ := zstd.NewReader(nil)
	data := map[string][]byte{}
	var order []string
	var visit func(n string, stack map[string]bool)
	visit = func(n string, stack map[string]bool) {
		n = norm(n)
		if builtin[n] || data[n] != nil || stack[n] {
			return
		}
		p, ok := files[n]
		if !ok {
			fmt.Fprintf(os.Stderr, "phimage: note: driver %s not in this kernel\n", n)
			return
		}
		raw, err := os.ReadFile(p)
		must(err)
		ko, err := dec.DecodeAll(raw, nil)
		must(err)
		stack[n] = true
		for _, dep := range depends(ko) {
			visit(dep, stack)
		}
		delete(stack, n)
		data[n] = ko
		order = append(order, n)
	}
	for _, w := range wanted {
		visit(w, map[string]bool{})
	}

	var buf bytes.Buffer
	cw := &cpio{w: &buf}
	for _, d := range []string{"dev", "proc", "sys", "run", "tmp", "mnt", "bin", "etc", "lib", "lib/modules"} {
		cw.dir(d)
	}
	cw.node("dev/console", 0o020600, 5, 1)
	cw.node("dev/null", 0o020666, 1, 3)
	ib, err := os.ReadFile(initBin)
	must(err)
	cw.file("init", 0o100755, ib)
	var list []string
	for _, n := range order {
		cw.file("lib/modules/"+n+".ko", 0o100644, data[n])
		list = append(list, n+".ko")
	}
	cw.file("lib/modules/load.order", 0o100644, []byte(strings.Join(list, "\n")+"\n"))
	cw.file("etc/pockethunter-boot", 0o100644, []byte("kernel "+kver+"\nbuilt "+time.Now().UTC().Format(time.RFC3339)+"\n"))
	cw.trailer()

	f, err := os.Create(out)
	must(err)
	gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	gz.Write(buf.Bytes())
	must(gz.Close())
	must(f.Close())
	sort.Strings(list)
	return list
}

// depends reads the "depends=" entry of a module's .modinfo section.
func depends(ko []byte) []string {
	f, err := elf.NewFile(bytes.NewReader(ko))
	if err != nil {
		return nil
	}
	s := f.Section(".modinfo")
	if s == nil {
		return nil
	}
	b, _ := s.Data()
	for _, kv := range bytes.Split(b, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte("depends=")); ok && len(v) > 0 {
			return strings.Split(string(v), ",")
		}
	}
	return nil
}

// cpio writes the "newc" format the kernel unpacks.
type cpio struct {
	w   io.Writer
	ino uint32
}

func (c *cpio) hdr(name string, mode uint32, size int, maj, min uint32) {
	c.ino++
	fmt.Fprintf(c.w, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", c.ino, mode, 0, 0, 1, 0, size, 0, 0, maj, min, len(name)+1, 0)
	io.WriteString(c.w, name+"\x00")
	c.pad(110 + len(name) + 1)
}

func (c *cpio) pad(n int) {
	if r := n % 4; r != 0 {
		c.w.Write(make([]byte, 4-r))
	}
}

func (c *cpio) dir(name string)                         { c.hdr(name, 0o040755, 0, 0, 0) }
func (c *cpio) node(name string, mode, maj, min uint32) { c.hdr(name, mode, 0, maj, min) }
func (c *cpio) file(name string, mode uint32, b []byte) {
	c.hdr(name, mode, len(b), 0, 0)
	c.w.Write(b)
	c.pad(len(b))
}
func (c *cpio) trailer() { c.hdr("TRAILER!!!", 0, 0, 0, 0) }

func tool(root, name string) string {
	for _, d := range []string{"usr/sbin", "sbin", "usr/bin", "bin"} {
		if p := filepath.Join(root, d, name); exists(p) {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	must(fmt.Errorf("tool %s not found", name))
	return ""
}

func run(root, name string, args ...string) {
	cmd := exec.Command(tool(root, name), args...)
	cmd.Env = append(os.Environ(), "MTOOLS_SKIP_CHECK=1", "MTOOLSRC=/dev/null")
	if b, err := cmd.CombinedOutput(); err != nil {
		must(fmt.Errorf("%s %v: %v\n%s", name, args, err, b))
	}
}

// makeFAT writes a FAT32 file system image labelled PH-SYSTEM holding stage/.
// hidden is the partition's start sector (stored in the boot sector).
func makeFAT(root, stage, out string, sizeMB int) {
	f, err := os.Create(out)
	must(err)
	must(f.Truncate(int64(sizeMB) << 20))
	must(f.Close())
	run(root, "mkfs.fat", "-F", "32", "-n", "PH-SYSTEM", "-i", "50480001", "-h", "2048", out)
	var dirs []string
	filepath.WalkDir(stage, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && p != stage {
			rel, _ := filepath.Rel(stage, p)
			dirs = append(dirs, "::/"+filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(dirs)
	if len(dirs) > 0 {
		run(root, "mmd", append([]string{"-i", out}, dirs...)...)
	}
	filepath.WalkDir(stage, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(stage, p)
			run(root, "mcopy", "-i", out, "-o", p, "::/"+filepath.ToSlash(rel))
		}
		return nil
	})
}

// makeDisk writes the device layout (docs/DEVICE-PROTOCOL.md): MBR,
// partition 1 = system (active, 0x0C) from sector 2048, partition 2 =
// evidence (0x07) to the end, formatted FAT32 "PH-EVIDENCE".
func makeDisk(root, fsImg, out string, sysMB, diskMB int) {
	sysSectors := uint32(sysMB) << 11
	total := uint32(diskMB) << 11
	evStart := 2048 + sysSectors
	if total <= evStart+65536 {
		must(fmt.Errorf("disk size too small for a %d MiB system partition", sysMB))
	}
	f, err := os.Create(out)
	must(err)
	must(f.Truncate(int64(total) * 512))
	mbr := make([]byte, 512)
	entry := func(i int, active bool, typ byte, start, n uint32) {
		e := mbr[446+16*i:]
		if active {
			e[0] = 0x80
		}
		e[1], e[2], e[3] = 0xFE, 0xFF, 0xFF // CHS unused: LBA only
		e[4] = typ
		e[5], e[6], e[7] = 0xFE, 0xFF, 0xFF
		binary.LittleEndian.PutUint32(e[8:], start)
		binary.LittleEndian.PutUint32(e[12:], n)
	}
	entry(0, true, 0x0C, 2048, sysSectors)
	entry(1, false, 0x07, evStart, total-evStart)
	binary.LittleEndian.PutUint32(mbr[440:], 0x50480001) // disk signature
	mbr[510], mbr[511] = 0x55, 0xAA
	_, err = f.WriteAt(mbr, 0)
	must(err)
	src, err := os.Open(fsImg)
	must(err)
	_, err = io.Copy(io.NewOffsetWriter(f, 2048*512), src)
	must(err)
	src.Close()
	must(f.Close())
	// evidence partition: format in a separate file, then place it
	ev := out + ".evidence"
	ef, err := os.Create(ev)
	must(err)
	must(ef.Truncate(int64(total-evStart) * 512))
	must(ef.Close())
	run(root, "mkfs.fat", "-F", "32", "-n", "PH-EVIDENCE", "-h", fmt.Sprint(evStart), ev)
	f, err = os.OpenFile(out, os.O_WRONLY, 0)
	must(err)
	src, err = os.Open(ev)
	must(err)
	_, err = io.Copy(io.NewOffsetWriter(f, int64(evStart)*512), src)
	must(err)
	src.Close()
	os.Remove(ev)
	must(f.Close())
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
