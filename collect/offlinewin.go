package collect

import (
	"os"
	"path/filepath"
	"strings"
)

// offlineLogs are the event logs copied from a Windows disk that is not
// running. On a running PC the same logs are read with wevtutil.
var offlineLogs = []string{
	"Security.evtx", "System.evtx", "Application.evtx",
	"Microsoft-Windows-PowerShell%4Operational.evtx", "Windows PowerShell.evtx",
	"Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
	"Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
	"Microsoft-Windows-Windows Defender%4Operational.evtx",
	"Microsoft-Windows-Bits-Client%4Operational.evtx",
	"Microsoft-Windows-Kernel-PnP%4Configuration.evtx",
	"Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx",
	"Microsoft-Windows-TaskScheduler%4Operational.evtx",
	"Microsoft-Windows-Partition%4Diagnostic.evtx",
	"Microsoft-Windows-Ntfs%4Operational.evtx",
}

const bigLimit = 2 << 30 // registry hives and logs: up to 2 GB each

// offlineWindows copies the raw files behind what live mode reads through
// Windows commands: registry hives (with their transaction logs), event
// logs, Wi-Fi profiles, SRUM and Amcache. The analyzer parses them.
func (c *Collector) offlineWindows(users []string) {
	root := c.cfg.Root
	hive := func(p string) {
		c.copyLimit(p, "registry-hive", bigLimit)
		for _, ext := range []string{".LOG1", ".LOG2", ".LOG"} {
			c.copyLimit(ci(filepath.Dir(p), filepath.Base(p)+ext), "registry-hive", bigLimit)
		}
	}
	cfg := ci(root, "Windows", "System32", "config")
	for _, n := range []string{"SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"} {
		hive(ci(cfg, n))
	}
	for _, u := range users {
		hive(ci(u, "NTUSER.DAT"))
		hive(ci(u, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat"))
	}
	hive(ci(root, "Windows", "AppCompat", "Programs", "Amcache.hve"))
	c.copyLimit(ci(root, "Windows", "System32", "sru", "SRUDB.dat"), "system-db", bigLimit)

	logs := ci(root, "Windows", "System32", "winevt", "Logs")
	n := 0
	for _, l := range offlineLogs {
		p := ci(logs, l)
		if exists(p) {
			c.copyLimit(p, "event-log", bigLimit)
			n++
		}
	}
	ifaces, _ := filepath.Glob(filepath.Join(ci(root, "ProgramData", "Microsoft", "Wlansvc", "Profiles", "Interfaces"), "*", "*.xml"))
	for _, p := range ifaces {
		c.Copy(p, "wifi-profile")
	}
	// BitLocker recovery keys are sometimes saved as text files by users.
	for _, u := range users {
		for _, d := range []string{"Desktop", "Documents", "Downloads"} {
			m, _ := filepath.Glob(filepath.Join(u, d, "BitLocker Recovery Key*.txt"))
			for _, p := range m {
				c.Copy(p, "bitlocker-key-file")
			}
		}
	}
	c.logf("offline Windows: hives, %d event logs, %d Wi-Fi profiles planned", n, len(ifaces))
	c.liveNotes = append(c.liveNotes, "Windows was not running: registry hives and event logs were copied as files and are read by the analyzer. "+
		"Running programs, network connections, DNS cache and clipboard exist only on a running PC and were not available.")
	if _, err := os.Stat(cfg); err != nil {
		c.liveNotes = append(c.liveNotes, "Windows\\System32\\config not found: "+strings.TrimSpace(err.Error()))
	}
}
