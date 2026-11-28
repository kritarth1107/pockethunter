package collect

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// SystemInfo identifies the PC. It is saved as system.json and inside
// case.json so the analyzer can tag every collection with its computer.
type SystemInfo struct {
	ComputerName   string
	Domain         string
	LoggedOnUser   string
	Manufacturer   string
	Model          string
	SerialNumber   string // BIOS / chassis serial
	MachineGUID    string // unique per Windows installation
	OSName         string
	OSVersion      string
	OSBuild        string
	OSInstallDate  string
	LastBoot       string
	RegisteredUser string
	CPU            string
	RAM            string
	TimeZone       string
	CollectedAt    string // PC clock, local time
	CollectedUTC   string
	Network        []NetAdapter
	Disks          []string
	Volumes        []string
	UserProfiles   []string
	GPUs           []string // several GPUs suggest a mining rig
	Antivirus      []string
	Encryption     []string // BitLocker / LUKS status
	SecureBoot     string
	TPM            string
	LocalAccounts  []string
	// Offline disks: the suspect PC's own time zone (from its registry or
	// /etc), used instead of the collector's clock zone in reports.
	PCTZOffsetSeconds *int           `json:",omitempty"`
	BootMode          bool           `json:",omitempty"` // collected by the PocketHunter boot system
	Raw               map[string]any `json:",omitempty"` // full WMI/registry output
	Errors            []string       `json:",omitempty"`
}

type NetAdapter struct {
	Name string
	MAC  string
	IPs  []string
}

// Identify gathers the PC's identity. root is the system drive root; live
// means root is the running system (network, logged-on user, WMI, commands).
func Identify(root string, live bool) *SystemInfo {
	s := &SystemInfo{Raw: map[string]any{}}
	now := time.Now()
	tz, off := now.Zone()
	s.TimeZone = fmt.Sprintf("%s (UTC%+.1f)", tz, float64(off)/3600)
	s.CollectedAt = now.Format("2006-01-02 15:04:05")
	s.CollectedUTC = now.UTC().Format(time.RFC3339)
	if live {
		s.ComputerName, _ = os.Hostname()
		if ifs, err := net.Interfaces(); err == nil {
			for _, i := range ifs {
				if i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) == 0 || virtualNIC(i.Name) {
					continue
				}
				a := NetAdapter{Name: i.Name, MAC: strings.ToUpper(i.HardwareAddr.String())}
				if addrs, err := i.Addrs(); err == nil {
					for _, ad := range addrs {
						a.IPs = append(a.IPs, ad.String())
					}
				}
				s.Network = append(s.Network, a)
			}
		}
	}
	if Layout(root) == "linux" {
		identifyLinux(s, root, live)
		return s
	}
	if ents, err := os.ReadDir(filepath.Join(root, "Users")); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				s.UserProfiles = append(s.UserProfiles, e.Name())
			}
		}
	}
	if live {
		identifyPlatform(s)
	} else {
		identifyOfflineWindows(s, root)
		bootClock(s)
	}
	return s
}

// bootClock fixes the collection time in boot mode. The mini-system reads
// the PC's hardware clock as UTC, but Windows keeps that clock in local
// time unless RealTimeIsUniversal is set.
func bootClock(s *SystemInfo) {
	if os.Getenv("PH_BOOT") == "" {
		return
	}
	s.BootMode = true
	now := time.Now().UTC()
	if s.PCTZOffsetSeconds != nil && s.Raw["RealTimeIsUniversal"] == nil {
		s.CollectedAt = now.Format("2006-01-02 15:04:05") + " (PC hardware clock, Windows local time)"
		s.CollectedUTC = now.Add(-time.Duration(*s.PCTZOffsetSeconds) * time.Second).Format(time.RFC3339)
	} else {
		s.CollectedAt = now.Format("2006-01-02 15:04:05") + " (PC hardware clock, read as UTC)"
		s.CollectedUTC = now.Format(time.RFC3339)
	}
}

func virtualNIC(n string) bool {
	for _, p := range []string{"veth", "docker", "br-", "virbr", "vmnet", "vboxnet", "tun", "tap", "zt", "tailscale", "wg"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

var junkSerial = regexp.MustCompile(`(?i)^(to be filled.*|default string|system serial number|none|n/a|0+|123456789|chassis serial number|not specified|oem)$`)

var reSafe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// Tag is a short, file-name-safe label: COMPUTERNAME_SERIAL (or the start
// of the Windows MachineGuid when the PC has no real serial number).
func (s *SystemInfo) Tag() string {
	name := reSafe.ReplaceAllString(s.ComputerName, "-")
	if name == "" {
		name = "UNKNOWN-PC"
	}
	id := strings.TrimSpace(s.SerialNumber)
	if id == "" || junkSerial.MatchString(id) {
		id = strings.Trim(s.MachineGUID, "{}")
		if len(id) > 8 {
			id = id[:8]
		}
	}
	id = reSafe.ReplaceAllString(id, "-")
	if id == "" {
		return name
	}
	return name + "_" + id
}
