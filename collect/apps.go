package collect

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/kritarth1107/pockethunter/targets"
)

// collectApps copies data of messaging, mail, remote-access, VPN, password
// manager, cloud, developer-credential, mining and extra wallet programs.
func (c *Collector) collectApps(users []string) {
	for _, app := range targets.Apps {
		paths := app.Win
		if c.layout == "linux" {
			paths = app.Lin
		}
		if len(paths) == 0 {
			continue
		}
		cat := "app:" + app.Category + ":" + app.Name
		budget := app.MaxBytes
		if budget == 0 {
			budget = 300 << 20
		}
		skip := map[string]bool{}
		for _, s := range app.Skip {
			skip[strings.ToLower(s)] = true
		}
		// user-scoped paths once per user, system paths once per PC
		for _, u := range users {
			left := budget
			for _, pat := range paths {
				if p, ok := c.resolve(pat, u); ok {
					c.planApp(p, cat, skip, &left)
				}
			}
		}
		left := budget
		for _, pat := range paths {
			if p, ok := c.resolve(pat, ""); ok {
				c.planApp(p, cat, skip, &left)
			}
		}
	}
}

// resolve turns an App path into a real path. With user == "" only
// system-wide paths resolve; with a user only per-user paths resolve.
func (c *Collector) resolve(pat, user string) (string, bool) {
	if c.layout == "linux" {
		switch {
		case strings.HasPrefix(pat, "~/") && user != "":
			return filepath.Join(user, filepath.FromSlash(pat[2:])), true
		case strings.HasPrefix(pat, "/") && user == "":
			return at(c.cfg.Root, pat), true
		}
		return "", false
	}
	userTok := map[string]string{"%ROAMING%": "Roaming", "%LOCAL%": "Local", "%HOME%": "Home"}
	sysTok := map[string]string{"%PROGRAMDATA%": "ProgramData", "%PF%": "Program Files", "%PF86%": "Program Files (x86)", "%ROOT%": ""}
	tok, rest, _ := strings.Cut(pat, `\`)
	if b, ok := userTok[tok]; ok && user != "" {
		return filepath.Join(base(user, b), winPath(rest)), true
	}
	if d, ok := sysTok[tok]; ok && user == "" {
		return filepath.Join(c.cfg.Root, d, winPath(rest)), true
	}
	return "", false
}

func (c *Collector) planApp(pattern, cat string, skip map[string]bool, left *int64) {
	matches, _ := filepath.Glob(pattern)
	for _, m := range matches {
		fi, err := os.Stat(m)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			c.planBudget(m, cat, fi.Size(), left)
			continue
		}
		c.logf("app data: %s (%s)", cat, m)
		filepath.WalkDir(m, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != m && (skip[strings.ToLower(d.Name())] || targets.SkipDirs[strings.ToLower(d.Name())] || c.excluded(p)) {
					return filepath.SkipDir
				}
				return nil
			}
			if info, err := d.Info(); err == nil && d.Type().IsRegular() {
				c.planBudget(p, cat, info.Size(), left)
			}
			return nil
		})
	}
}

func (c *Collector) planBudget(p, cat string, size int64, left *int64) {
	if c.planned[p] {
		return
	}
	if size > *left {
		c.skipped["app data budget full"]++
		return
	}
	*left -= size
	c.Copy(p, cat)
}

// windowsExtras copies jump lists, startup items, Start-menu shortcuts,
// scheduled-task definitions and Defender logs.
func (c *Collector) windowsExtras(users []string) {
	for _, u := range users {
		roam := base(u, "Roaming")
		for _, g := range []string{`Microsoft\Windows\Recent\AutomaticDestinations\*`, `Microsoft\Windows\Recent\CustomDestinations\*`} {
			m, _ := filepath.Glob(filepath.Join(roam, winPath(g)))
			for _, p := range m {
				c.Copy(p, "jumplist")
			}
		}
		c.CopyDir(filepath.Join(roam, winPath(`Microsoft\Windows\Start Menu\Programs\Startup`)), "autostart")
		c.copyLnks(filepath.Join(roam, winPath(`Microsoft\Windows\Start Menu\Programs`)))
	}
	pd := filepath.Join(c.cfg.Root, "ProgramData")
	c.CopyDir(filepath.Join(pd, winPath(`Microsoft\Windows\Start Menu\Programs\StartUp`)), "autostart")
	c.copyLnks(filepath.Join(pd, winPath(`Microsoft\Windows\Start Menu\Programs`)))
	c.CopyDir(filepath.Join(c.cfg.Root, "Windows", "System32", "Tasks"), "scheduled-task")
	m, _ := filepath.Glob(filepath.Join(pd, winPath(`Microsoft\Windows Defender\Support\MPLog-*.log`)))
	for _, p := range m {
		c.Copy(p, "av-log")
	}
}

// copyLnks copies Start-menu shortcuts (they show installed and portable apps).
func (c *Collector) copyLnks(dir string) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".lnk") {
			c.Copy(p, "start-menu")
		}
		return nil
	})
}
