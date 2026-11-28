package collect

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// identifyLinux reads identity from files under root (works for the running
// system and for a removed Linux disk). Hardware details (/sys) and command
// output are only used for the running system.
func identifyLinux(s *SystemInfo, root string, live bool) {
	if s.ComputerName == "" {
		s.ComputerName = readTrim(at(root, "/etc/hostname"))
	}
	s.MachineGUID = readTrim(at(root, "/etc/machine-id"))
	if f, err := os.Open(at(root, "/etc/os-release")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch k {
			case "PRETTY_NAME":
				s.OSName = v
			case "VERSION_ID":
				s.OSVersion = v
			}
		}
		f.Close()
	}
	if tz := readTrim(at(root, "/etc/timezone")); tz != "" {
		s.TimeZone = tz + " — " + s.TimeZone
	} else if l, err := os.Readlink(at(root, "/etc/localtime")); err == nil {
		s.TimeZone = strings.TrimPrefix(l, "/usr/share/zoneinfo/") + " — " + s.TimeZone
	}
	// install date: the installer log, else the oldest of a few base files
	for _, p := range []string{"/var/log/installer/syslog", "/var/log/installer", "/etc/machine-id", "/lost+found"} {
		if fi, err := os.Stat(at(root, p)); err == nil {
			s.OSInstallDate = fi.ModTime().Format("2006-01-02 15:04:05") + " (from " + p + ")"
			break
		}
	}
	if f, err := os.Open(at(root, "/etc/passwd")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) >= 7 {
				uid, _ := strconv.Atoi(p[2])
				if uid == 0 || uid >= 1000 && uid < 60000 {
					s.UserProfiles = append(s.UserProfiles, fmt.Sprintf("%s (uid %d, %s, %s)", p[0], uid, p[5], p[6]))
				}
			}
		}
		f.Close()
	}
	if !live || runtime.GOOS != "linux" {
		return
	}
	s.LoggedOnUser = os.Getenv("SUDO_USER")
	if s.LoggedOnUser == "" {
		s.LoggedOnUser = os.Getenv("USER")
	}
	dmi := func(n string) string { return readTrim("/sys/class/dmi/id/" + n) }
	s.Manufacturer = dmi("sys_vendor")
	s.Model = strings.TrimSpace(dmi("product_name") + " " + dmi("product_version"))
	for _, n := range []string{"product_serial", "chassis_serial", "board_serial"} {
		if v := dmi(n); v != "" && !junkSerial.MatchString(v) {
			s.SerialNumber = v
			break
		}
	}
	if s.SerialNumber == "" && os.Geteuid() != 0 {
		s.Errors = append(s.Errors, "serial number needs administrator (sudo)")
	}
	s.Raw["bios"] = map[string]string{"vendor": dmi("bios_vendor"), "version": dmi("bios_version"), "date": dmi("bios_date"),
		"board": dmi("board_vendor") + " " + dmi("board_name"), "product_uuid": dmi("product_uuid")}
	s.OSBuild = "kernel " + readTrim("/proc/sys/kernel/osrelease")
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
				s.CPU = strings.TrimSpace(v)
				break
			}
		}
		f.Close()
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var kb float64
			if n, _ := fmt.Sscanf(sc.Text(), "MemTotal: %f kB", &kb); n == 1 {
				s.RAM = fmt.Sprintf("%.1f GB", kb/(1<<20))
				break
			}
		}
		f.Close()
	}
	if f, err := os.Open("/proc/stat"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var bt int64
			if n, _ := fmt.Sscanf(sc.Text(), "btime %d", &bt); n == 1 {
				s.LastBoot = time.Unix(bt, 0).Format("2006-01-02 15:04:05")
			}
		}
		f.Close()
	}
	if out, err := exec.Command("lsblk", "-dno", "NAME,MODEL,SERIAL,SIZE,TRAN,TYPE").Output(); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.Contains(l, " disk") && !strings.HasPrefix(l, "loop") {
				s.Disks = append(s.Disks, strings.Join(strings.Fields(strings.TrimSuffix(strings.TrimSpace(l), "disk")), " "))
			}
		}
	}
	if out, err := exec.Command("lsblk", "-lno", "NAME,FSTYPE,SIZE,UUID,MOUNTPOINT").Output(); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(l); len(f) >= 3 && !strings.HasPrefix(f[0], "loop") && f[1] != "" {
				s.Volumes = append(s.Volumes, strings.Join(f, " "))
			}
		}
	}
	if out, err := exec.Command("lspci").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(l, "VGA") || strings.Contains(l, "3D controller") || strings.Contains(l, "Display controller") {
				s.GPUs = append(s.GPUs, strings.TrimSpace(l))
			}
		}
	}
	if out, err := exec.Command("lsblk", "-lno", "NAME,FSTYPE,MOUNTPOINT").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(l, "crypto_LUKS") {
				s.Encryption = append(s.Encryption, "LUKS encrypted: "+strings.TrimSpace(l))
			}
		}
	}
	if len(s.Encryption) == 0 {
		s.Encryption = []string{"no LUKS volume seen"}
	}
	if out, err := exec.Command("mokutil", "--sb-state").CombinedOutput(); err == nil {
		s.SecureBoot = strings.TrimSpace(string(out))
	}
	if _, err := os.Stat("/sys/class/tpm/tpm0"); err == nil {
		s.TPM = "present (" + readTrim("/sys/class/tpm/tpm0/tpm_version_major") + ")"
	}
	for _, av := range []string{"clamscan", "sophos", "esets", "mdatp", "falcon-sensor"} {
		if _, err := exec.LookPath(av); err == nil {
			s.Antivirus = append(s.Antivirus, av)
		}
	}
	if d := readTrim("/proc/sys/kernel/domainname"); d != "" && d != "(none)" {
		s.Domain = d
	}
	_ = filepath.Join
}
