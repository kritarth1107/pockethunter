package collect

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kritarth1107/pockethunter/targets"
)

// Layout tells whether root holds a Windows or a Linux system.
func Layout(root string) string {
	switch {
	case exists(filepath.Join(root, "Windows", "System32")) || exists(filepath.Join(root, "Users")) && !exists(filepath.Join(root, "etc")):
		return "windows"
	case exists(filepath.Join(root, "etc", "os-release")) || exists(filepath.Join(root, "home")):
		return "linux"
	}
	return "windows"
}

// at maps an absolute Linux path onto root (root is "/" on a live system,
// or the mount point of a removed disk).
func at(root, abs string) string { return filepath.Join(root, filepath.FromSlash(abs)) }

func (c *Collector) linuxUsers() []string {
	var out []string
	ents, _ := os.ReadDir(at(c.cfg.Root, "/home"))
	for _, e := range ents {
		if e.IsDir() && e.Name() != "lost+found" {
			out = append(out, at(c.cfg.Root, "/home/"+e.Name()))
		}
	}
	if exists(at(c.cfg.Root, "/root")) {
		out = append(out, at(c.cfg.Root, "/root"))
	}
	sort.Strings(out)
	return out
}

func (c *Collector) runLinux() {
	for cat, globs := range targets.LinuxSystemFiles {
		for _, g := range globs {
			m, _ := filepath.Glob(at(c.cfg.Root, g))
			for _, p := range m {
				c.Copy(p, cat)
			}
		}
	}
	users := c.linuxUsers()
	c.logf("user profiles: %s", strings.Join(baseNames(users), ", "))
	for _, home := range users {
		for _, w := range targets.LinuxWallets {
			d := filepath.Join(home, filepath.FromSlash(w.Path))
			if exists(d) {
				c.logf("wallet data: %s (%s)", w.Name, filepath.Base(home))
				c.CopyDir(d, "wallet:"+w.Name)
			}
		}
		c.linuxBrowsers(home)
		for cat, files := range targets.LinuxUserFiles {
			for _, f := range files {
				c.Copy(filepath.Join(home, filepath.FromSlash(f)), cat)
			}
		}
		for cat, dirs := range targets.LinuxUserDirs {
			for _, d := range dirs {
				c.CopyDir(filepath.Join(home, filepath.FromSlash(d)), cat)
			}
		}
		// Trash = Linux recycle bin
		c.CopyTrash(filepath.Join(home, ".local", "share", "Trash"))
	}
	c.collectApps(users)
	for _, home := range users {
		for _, f := range []string{".config/gtk-3.0/bookmarks", ".local/share/zeitgeist/activity.sqlite"} {
			c.Copy(filepath.Join(home, filepath.FromSlash(f)), "recent-files")
		}
		c.userDocs(home, xdgDirs(home)...)
	}
	for _, g := range []string{"/etc/sudoers", "/etc/sudoers.d/*"} {
		m, _ := filepath.Glob(at(c.cfg.Root, g))
		for _, p := range m {
			c.Copy(p, "system-config")
		}
	}
	if !c.cfg.NoDriveWalk {
		c.fullWalk(c.cfg.Root)
	}
}

// CopyTrash copies deleted documents/pictures and the .trashinfo records
// (original path and deletion time).
func (c *Collector) CopyTrash(trash string) {
	c.sweep(trash, "recycle-bin")
}

func (c *Collector) linuxBrowsers(home string) {
	for _, b := range append(append([]targets.Browser{}, targets.LinuxChromium...), targets.LinuxChromiumMore...) {
		udd := filepath.Join(home, filepath.FromSlash(b.Path))
		if !exists(udd) {
			continue
		}
		var profiles []string
		if b.Single {
			profiles = []string{udd}
		} else {
			ents, _ := os.ReadDir(udd)
			for _, e := range ents {
				if e.IsDir() && exists(filepath.Join(udd, e.Name(), "Preferences")) && e.Name() != "System Profile" {
					profiles = append(profiles, filepath.Join(udd, e.Name()))
				}
			}
		}
		for _, p := range profiles {
			c.logf("browser: %s / %s (%s)", b.Name, filepath.Base(p), filepath.Base(home))
			c.chromiumProfile(p, "browser:"+b.Name)
		}
	}
	for _, r := range append(append([]string{}, targets.LinuxFirefoxRoots...), targets.LinuxFirefoxMore...) {
		profs, _ := filepath.Glob(filepath.Join(home, filepath.FromSlash(r), "*"))
		for _, p := range profs {
			if !exists(filepath.Join(p, "prefs.js")) && !exists(filepath.Join(p, "places.sqlite")) {
				continue
			}
			c.logf("browser: %s / %s (%s)", firefoxName(r), filepath.Base(p), filepath.Base(home))
			c.firefoxProfile(p, firefoxName(r))
		}
	}
}

// xdgDirs reads the user's (possibly translated) Desktop/Documents/… folders.
func xdgDirs(home string) []string {
	dirs := map[string]bool{}
	for _, d := range []string{"Desktop", "Documents", "Downloads", "Pictures"} {
		dirs[filepath.Join(home, d)] = true
	}
	if f, err := os.Open(filepath.Join(home, ".config", "user-dirs.dirs")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := sc.Text()
			for _, k := range []string{"XDG_DESKTOP_DIR", "XDG_DOCUMENTS_DIR", "XDG_DOWNLOAD_DIR", "XDG_PICTURES_DIR"} {
				if strings.HasPrefix(l, k+"=") {
					v := strings.Trim(strings.TrimPrefix(l, k+"="), `"`)
					v = strings.Replace(v, "$HOME", home, 1)
					dirs[v] = true
				}
			}
		}
		f.Close()
	}
	var out []string
	for d := range dirs {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
