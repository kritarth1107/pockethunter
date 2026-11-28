// fakeadb imitates the adb commands PocketHunter uses, answering from a
// simulated phone folder (FAKEADB_ROOT, made by mkfixture). For tests only.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var root = os.Getenv("FAKEADB_ROOT")

func file(name string) string {
	b, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		return ""
	}
	return string(b)
}

func main() {
	args := os.Args[1:]
	if len(args) >= 2 && args[0] == "-s" {
		args = args[2:]
	}
	if len(args) == 0 {
		os.Exit(1)
	}
	switch args[0] {
	case "devices":
		fmt.Print("List of devices attached\nFAKEPIXEL123    device usb:1-1 product:panther model:Pixel_7 device:panther transport_id:1\n\n")
	case "shell":
		fmt.Print(shell(strings.Join(args[1:], " ")))
	case "exec-out":
		cmd := strings.Join(args[1:], " ")
		if !strings.HasPrefix(cmd, "cat '") {
			os.Exit(1)
		}
		p := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(cmd, "cat '"), "'"), `'\''`, "'")
		b, err := os.ReadFile(filepath.Join(root, "sdcard", strings.TrimPrefix(p, "/sdcard/")))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Stdout.Write(b)
	default:
		os.Exit(1)
	}
}

func shell(cmd string) string {
	fixed := map[string]string{
		"getprop":                                      file("props.txt"),
		"settings get global device_name":              "Alice's Pixel\n",
		"settings get secure android_id":               "a1b2c3d4e5f60718\n",
		"am get-current-user":                          "0\n",
		"pm list users":                                "Users:\n\tUserInfo{0:Alice:c13} running\n",
		"cat /proc/uptime":                             "86400.00 100.00\n",
		"cat /proc/meminfo":                            "MemTotal:        7841208 kB\n",
		"df -h /data":                                  "Filesystem Size Used Avail Use% Mounted on\n/dev/block/dm-50 110G 61G 49G 56% /data\n",
		"pm list packages -f -i -U":                    file("packages.txt"),
		"dumpsys package packages":                     file("packages_dump.txt"),
		"dumpsys account":                              file("accounts.txt"),
		"dumpsys usagestats":                           file("usagestats.txt"),
		"dumpsys notification --noredact":              file("notifications.txt"),
		"dumpsys wifi":                                 file("wifi.txt"),
		"logcat -d -v time":                            file("logcat.txt"),
		"content query --uri content://sms":            file("sms.txt"),
		"content query --uri content://call_log/calls": "Error while accessing provider:call_log\njava.lang.SecurityException: Permission Denial: opening provider\n",
		"content query --uri content://com.android.contacts/data/phones": "Error while accessing provider:com.android.contacts\njava.lang.SecurityException: Permission Denial\n",
		"settings list global":   "device_name=Alice's Pixel\nadb_enabled=1\n",
		"settings list secure":   "android_id=a1b2c3d4e5f60718\n",
		"ps -A -o USER,PID,NAME": "USER PID NAME\nu0_a234 4242 com.binance.dev\n",
		"date; uptime":           "Sun Nov 29 01:30:00 IST 2026\n up 1 day\n",
	}
	if v, ok := fixed[cmd]; ok {
		return v
	}
	if strings.HasPrefix(cmd, "date '+") {
		return "2026-11-29 01:30:00 IST\n"
	}
	if strings.HasPrefix(cmd, "find /sdcard/") {
		var b strings.Builder
		base := filepath.Join(root, "sdcard")
		filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == "data" && filepath.Base(filepath.Dir(p)) == "Android" {
					return filepath.SkipDir // like: find -not -path '*/Android/data/*'
				}
				return nil
			}
			fi, _ := d.Info()
			rel, _ := filepath.Rel(base, p)
			fmt.Fprintf(&b, "%d|%d|/sdcard/%s\n", fi.Size(), fi.ModTime().Unix(), filepath.ToSlash(rel))
			return nil
		})
		return b.String()
	}
	return ""
}
