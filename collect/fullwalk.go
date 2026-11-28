package collect

import (
	"encoding/csv"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/targets"
)

// fullWalk searches a whole drive. For every file outside operating-system
// and program folders it:
//   - lists programs/installers (not copied) with their download origin,
//   - copies wallet-named files and miner configuration,
//   - copies documents and pictures in data folders (not app internals),
//   - reads text-like files and copies those holding a checksum-valid
//     address, key or seed phrase (the full-disk "content search").
func (c *Collector) fullWalk(root string) {
	start := time.Now()
	inProj := map[string]bool{}
	appArea := map[string]bool{}
	miner := map[string]bool{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		parent := filepath.Dir(p)
		if d.IsDir() {
			if p == root {
				return nil
			}
			if c.skipDir(root, p, d.Name()) {
				return filepath.SkipDir
			}
			lname := strings.ToLower(d.Name())
			proj := inProj[parent]
			if !proj {
				for _, m := range projectMarkers {
					if exists(filepath.Join(p, m)) {
						proj = true
						break
					}
				}
			}
			inProj[p] = proj
			// application data: AppData (Windows) and dot-folders (Linux)
			appArea[p] = appArea[parent] || lname == "appdata" || lname == "programdata" ||
				(strings.HasPrefix(d.Name(), ".") && c.layout == "linux") || isSystemData(root, p, c.layout)
			isMiner := miner[parent]
			for _, m := range targets.MinerNames {
				if strings.Contains(lname, m) {
					isMiner = true
				}
			}
			miner[p] = isMiner
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		c.prog.Checked++
		c.tick(p)
		name := d.Name()
		lname := strings.ToLower(name)
		ext := strings.ToLower(filepath.Ext(name))
		info, err := d.Info()
		if err != nil {
			return nil
		}
		size := info.Size()

		if targets.ProgramExts[ext] {
			c.inventory = append(c.inventory, []string{p, ext, itoa(size), info.ModTime().UTC().Format(time.RFC3339)})
			c.noteOrigin(p)
		}
		if strings.Contains(strings.ToLower(p), `$recycle.bin`) {
			if targets.DocExts[ext] || targets.ImageExts[ext] || strings.HasPrefix(name, "$I") {
				c.Copy(p, "recycle-bin")
				return nil
			}
		}
		personal := !appArea[parent] && !inProj[parent]
		if targets.NameHit(name, size, personal) {
			c.Copy(p, "named-file")
			c.noteOrigin(p)
			return nil
		}
		if miner[parent] && size <= 1<<20 && (targets.ScanExts[ext] || ext == "") {
			c.Copy(p, "mining-config")
			return nil
		}
		if personal {
			switch {
			case targets.PersonalDocExts[ext] && !targets.ScanExts[ext],
				targets.ArchiveExts[ext] && size <= 10<<20:
				c.Copy(p, "disk-file:document")
				c.noteOrigin(p)
				return nil
			case targets.ImageExts[ext] && size >= 30<<10:
				c.Copy(p, "disk-file:image")
				return nil
			}
		}
		// content search
		limit := int64(5 << 20)
		if targets.BinaryScanExts[ext] {
			limit = 20 << 20
		}
		if c.planned[p] || size == 0 || size > limit || !(targets.ScanExts[ext] || ext == "" && !strings.HasPrefix(lname, ".")) {
			return nil
		}
		if c.contentHit(p) {
			cat := "content-hit"
			if inProj[parent] {
				cat = "content-hit:project"
			}
			c.Copy(p, cat)
			c.noteOrigin(p)
		}
		return nil
	})
	c.logf("search %s: %d files checked in %s", root, c.prog.Checked, time.Since(start).Round(time.Second))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// contentHit reads a file and checks it for crypto evidence.
func (c *Collector) contentHit(p string) bool {
	f, err := openShared(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 20<<20))
	if err != nil || len(b) == 0 {
		return false
	}
	c.searched++
	text := string(b)
	if strings.IndexByte(text, 0) >= 0 {
		text = detect.Strings(b)
	}
	return detect.HasCrypto(text)
}

// skipDir decides which folders the full-disk search never enters.
func (c *Collector) skipDir(root, p, name string) bool {
	lname := strings.ToLower(name)
	if c.excluded(p) || targets.SkipDirs[lname] || targets.LinuxWalkSkipNames[name] ||
		strings.HasSuffix(lname, ".dist-info") || strings.HasSuffix(lname, ".egg-info") {
		return true
	}
	if c.layout == "linux" {
		rel := "/" + strings.TrimLeft(filepath.ToSlash(strings.TrimPrefix(p, filepath.Clean(root))), "/")
		return targets.LinuxWalkSkipTop[rel] || strings.HasSuffix(rel, "/go/pkg/mod")
	}
	if walkSkip[lname] {
		return true
	}
	// Inside AppData skip Microsoft's own caches and the browser caches.
	if strings.Contains(strings.ToLower(p), "appdata") {
		switch lname {
		case "microsoft", "temp", "crashdumps", "d3dscache", "packages", "nvidia", "nvidia corporation", "squirreltemp":
			return true
		}
	}
	return false
}

// isSystemData marks Linux system folders whose documents are not personal
// data (only named files and content hits are taken there).
func isSystemData(root, p, layout string) bool {
	if layout != "linux" {
		return false
	}
	rel := "/" + strings.TrimLeft(filepath.ToSlash(strings.TrimPrefix(p, filepath.Clean(root))), "/")
	for _, s := range []string{"/etc", "/var", "/opt", "/root/.", "/srv/www"} {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return false
}

// noteOrigin records where a downloaded file came from (Windows
// Zone.Identifier stream, or the Linux browser download attribute).
func (c *Collector) noteOrigin(p string) {
	if c.originSeen[p] {
		return
	}
	c.originSeen[p] = true
	if zone, host, ref := readOrigin(p); host != "" || ref != "" {
		c.origins = append(c.origins, []string{p, zone, host, ref})
	}
}

// saveLists writes the program inventory and download origins.
func (c *Collector) saveLists() {
	dir := filepath.Join(c.cfg.OutDir, "live")
	os.MkdirAll(dir, 0o755)
	write := func(name, source string, header []string, rows [][]string) {
		var sb strings.Builder
		w := csv.NewWriter(&sb)
		w.Write(header)
		w.WriteAll(rows)
		w.Flush()
		c.saveLive(dir, name, source, []byte(sb.String()))
	}
	write("program_files.csv", "program files found during the disk search (not copied)", []string{"path", "type", "size", "modified_utc"}, c.inventory)
	write("download_origins.csv", "download origin of files (Zone.Identifier / xdg.origin.url)", []string{"path", "zone", "source_url", "referrer_url"}, c.origins)
}
