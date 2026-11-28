//go:build linux

package collect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Standard Ubuntu tools only; missing tools are noted, nothing is installed.
var linuxLive = []struct {
	file string
	cmd  []string
}{
	{"processes.txt", []string{"ps", "-eo", "user,pid,ppid,lstart,etime,pcpu,pmem,args", "--no-headers", "-ww"}},
	{"sockets.txt", []string{"ss", "-tunapH"}},
	{"dns_cache.txt", []string{"resolvectl", "show-cache"}},
	{"ip_addr.txt", []string{"ip", "addr"}},
	{"ip_route.txt", []string{"ip", "route"}},
	{"packages_dpkg.tsv", []string{"dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\t${Maintainer}\n"}},
	{"packages_snap.txt", []string{"snap", "list"}},
	{"packages_flatpak.txt", []string{"flatpak", "list", "--columns=application,version,origin"}},
	{"services.txt", []string{"systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain"}},
	{"timers.txt", []string{"systemctl", "list-timers", "--all", "--no-pager"}},
	{"journal.txt", []string{"journalctl", "--no-pager", "-o", "short-iso", "-n", "100000"}},
	{"journal_kernel.txt", []string{"journalctl", "--no-pager", "-o", "short-iso", "-k", "-b", "all", "-n", "100000", "--grep", "usb|idVendor"}},
	{"logins_last.txt", []string{"last", "-F", "-w"}},
	{"who.txt", []string{"who", "-a"}},
	{"usb_now.txt", []string{"lsusb"}},
	{"disks.txt", []string{"lsblk", "-o", "NAME,MODEL,SERIAL,SIZE,TYPE,FSTYPE,UUID,MOUNTPOINT"}},
	{"mounts.txt", []string{"findmnt", "-l"}},
	{"uname.txt", []string{"uname", "-a"}},
	{"arp_neighbours.txt", []string{"ip", "neigh"}},
	{"network_profiles.txt", []string{"nmcli", "-f", "NAME,UUID,TYPE,DEVICE,TIMESTAMP-REAL,AUTOCONNECT", "connection", "show"}},
	{"wifi_nearby.txt", []string{"nmcli", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY,IN-USE", "device", "wifi", "list"}},
	{"docker_containers.txt", []string{"docker", "ps", "-a", "--no-trunc"}},
	{"docker_images.txt", []string{"docker", "images", "--no-trunc"}},
	{"hardware_pci.txt", []string{"lspci", "-nn"}},
	{"hostnamectl.txt", []string{"hostnamectl"}},
	{"timedatectl.txt", []string{"timedatectl"}},
	{"login_sessions.txt", []string{"loginctl", "list-sessions", "--no-pager"}},
	{"lastlog.txt", []string{"lastlog"}},
	{"firewall_ufw.txt", []string{"ufw", "status", "verbose"}},
	{"sudo_group.txt", []string{"getent", "group", "sudo", "wheel", "adm"}},
	{"secure_boot.txt", []string{"mokutil", "--sb-state"}},
	{"opt_folders.txt", []string{"ls", "-la", "--time-style=full-iso", "/opt"}},
	{"journal_ssh.txt", []string{"journalctl", "--no-pager", "-o", "short-iso", "-u", "ssh", "-u", "sshd", "-n", "5000"}},
}

func run(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=")
	return cmd.Output()
}

func (c *Collector) collectLive() {
	dir := filepath.Join(c.cfg.OutDir, "live")
	os.MkdirAll(dir, 0o755)

	if txt := clipboardLinux(); txt != "" {
		c.saveLive(dir, "clipboard.txt", "clipboard", []byte(txt))
	} else {
		c.liveNotes = append(c.liveNotes, "clipboard: not readable (no desktop session, or xclip/wl-paste not installed)")
	}
	for _, lc := range linuxLive {
		c.tick("running " + strings.Join(lc.cmd, " "))
		if _, err := exec.LookPath(lc.cmd[0]); err != nil {
			c.liveNotes = append(c.liveNotes, lc.file+": "+lc.cmd[0]+" not available")
			continue
		}
		out, err := run(lc.cmd[0], lc.cmd[1:]...)
		if err != nil && len(out) == 0 {
			c.liveNotes = append(c.liveNotes, lc.file+": "+err.Error())
			continue
		}
		c.saveLive(dir, lc.file, "command: "+strings.Join(lc.cmd, " "), out)
	}
	// Per-user crontabs (needs root for other users).
	var all strings.Builder
	for _, home := range c.linuxUsers() {
		u := filepath.Base(home)
		if out, err := run("crontab", "-l", "-u", u); err == nil && len(out) > 0 {
			all.WriteString("### user " + u + "\n")
			all.Write(out)
		}
	}
	if all.Len() > 0 {
		c.saveLive(dir, "crontabs.txt", "command: crontab -l -u <each user>", []byte(all.String()))
	}
}

// clipboardLinux reads the desktop clipboard of the logged-in user, if any.
func clipboardLinux() string {
	try := [][]string{{"wl-paste", "-n"}, {"xclip", "-o", "-selection", "clipboard"}, {"xsel", "-ob"}}
	for _, t := range try {
		if _, err := exec.LookPath(t[0]); err != nil {
			continue
		}
		cmd := exec.Command(t[0], t[1:]...)
		if u := os.Getenv("SUDO_USER"); u != "" && os.Geteuid() == 0 {
			// run as the desktop user so the display session is reachable
			cmd = exec.Command("sudo", append([]string{"-u", u, "--preserve-env=DISPLAY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR", t[0]}, t[1:]...)...)
		}
		done := make(chan []byte, 1)
		go func() { b, _ := cmd.Output(); done <- b }()
		select {
		case b := <-done:
			if len(b) > 0 {
				return string(b)
			}
		case <-time.After(3 * time.Second):
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
		}
	}
	return ""
}

func identifyPlatform(s *SystemInfo) {}
