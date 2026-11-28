package collect

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/hive"
)

// ci joins path parts, matching each part without regard to case (Windows
// names on a disk read by Linux keep their original case, which varies).
func ci(root string, parts ...string) string {
	p := root
	for _, part := range parts {
		next := filepath.Join(p, part)
		if _, err := os.Lstat(next); err != nil {
			if ents, err := os.ReadDir(p); err == nil {
				for _, e := range ents {
					if strings.EqualFold(e.Name(), part) {
						next = filepath.Join(p, e.Name())
						break
					}
				}
			}
		}
		p = next
	}
	return p
}

func openHive(p string) *hive.Hive {
	h, err := hive.Open(p, p+".LOG1", p+".LOG2")
	if err != nil {
		return nil
	}
	return h
}

// identifyOfflineWindows reads the PC's identity from the registry hives of
// a Windows disk that is not running (boot mode or a removed disk).
func identifyOfflineWindows(s *SystemInfo, root string) {
	cfg := ci(root, "Windows", "System32", "config")
	sys := openHive(filepath.Join(cfg, "SYSTEM"))
	soft := openHive(filepath.Join(cfg, "SOFTWARE"))
	if sys == nil && soft == nil {
		s.Errors = append(s.Errors, "offline Windows disk: registry hives not readable, so the computer name is unknown")
		return
	}
	if sys != nil {
		defer sys.Close()
		cs := sys.ControlSet()
		s.ComputerName = sys.String(cs+`\Control\ComputerName\ComputerName`, "ComputerName")
		s.Domain = sys.String(cs+`\Services\Tcpip\Parameters`, "Domain")
		s.Manufacturer = sys.String(cs+`\Control\SystemInformation`, "SystemManufacturer")
		s.Model = sys.String(cs+`\Control\SystemInformation`, "SystemProductName")
		if s.Manufacturer == "" {
			s.Manufacturer = sys.String(`HardwareConfig\Current`, "SystemManufacturer")
			s.Model = sys.String(`HardwareConfig\Current`, "SystemProductName")
		}
		s.Raw["BIOSVersion"] = sys.String(cs+`\Control\SystemInformation`, "BIOSVersion")
		tz := sys.String(cs+`\Control\TimeZoneInformation`, "TimeZoneKeyName")
		if tz == "" {
			tz = sys.String(cs+`\Control\TimeZoneInformation`, "StandardName")
		}
		if bias, ok := sys.Uint(cs+`\Control\TimeZoneInformation`, "ActiveTimeBias"); ok {
			off := -int(int32(uint32(bias))) * 60 // Bias: UTC = local + bias (minutes)
			s.PCTZOffsetSeconds = &off
			s.TimeZone = fmt.Sprintf("%s (UTC%+.1f, from the PC's registry)", tz, float64(off)/3600)
		} else if tz != "" {
			s.TimeZone = tz + " (from the PC's registry)"
		}
		if v, ok := sys.Uint(cs+`\Control\TimeZoneInformation`, "RealTimeIsUniversal"); ok && v == 1 {
			s.Raw["RealTimeIsUniversal"] = true
		}
		if b := sys.Raw(cs+`\Control\Windows`, "ShutdownTime"); len(b) == 8 {
			if t := hive.FileTime(binary.LittleEndian.Uint64(b)); !t.IsZero() {
				s.Raw["LastShutdownUTC"] = t.UTC().Format(time.RFC3339)
				s.LastBoot = "last shut down " + t.UTC().Format("2006-01-02 15:04:05") + " UTC"
			}
		}
		for _, g := range sys.Subkeys(cs + `\Services\Tcpip\Parameters\Interfaces`) {
			k := cs + `\Services\Tcpip\Parameters\Interfaces\` + g
			var ips []string
			for _, n := range []string{"DhcpIPAddress", "IPAddress"} {
				if v := sys.String(k, n); v != "" && v != "0.0.0.0" {
					ips = append(ips, v+" ("+n+")")
				}
			}
			if gw := sys.String(k, "DhcpDefaultGateway"); gw != "" {
				ips = append(ips, "gateway "+gw)
			}
			if len(ips) > 0 {
				s.Network = append(s.Network, NetAdapter{Name: g + " (last settings saved in registry)", IPs: ips})
			}
		}
	}
	if soft != nil {
		defer soft.Close()
		cv := `Microsoft\Windows NT\CurrentVersion`
		s.OSName = soft.String(cv, "ProductName")
		if d := soft.String(cv, "DisplayVersion"); d != "" {
			s.OSVersion = d
		}
		s.OSBuild = soft.String(cv, "CurrentBuild")
		if ubr, ok := soft.Uint(cv, "UBR"); ok {
			s.OSBuild += fmt.Sprintf(".%d", ubr)
		}
		if b, _ := strconv.Atoi(soft.String(cv, "CurrentBuild")); b >= 22000 && strings.Contains(s.OSName, "Windows 10") {
			s.OSName = strings.Replace(s.OSName, "Windows 10", "Windows 11", 1) // Windows 11 still says 10 here
		}
		if n, ok := soft.Uint(cv, "InstallDate"); ok && n > 0 {
			s.OSInstallDate = time.Unix(int64(n), 0).UTC().Format("2006-01-02 15:04:05") + " UTC"
		}
		s.RegisteredUser = soft.String(cv, "RegisteredOwner")
		s.MachineGUID = soft.String(`Microsoft\Cryptography`, "MachineGuid")
		for _, sid := range soft.Subkeys(cv + `\ProfileList`) {
			if strings.HasPrefix(sid, "S-1-5-21") {
				s.LocalAccounts = append(s.LocalAccounts, sid+" "+soft.String(cv+`\ProfileList\`+sid, "ProfileImagePath"))
			}
		}
	}
	s.Raw["IdentitySource"] = "registry hives on the disk (the PC was not running Windows)"
}
