package analyze

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
	"github.com/kritarth1107/pockethunter/targets"
)

func chromeTime(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	return time.Unix(us/1e6-11644473600, (us%1e6)*1000)
}

func unixMicro(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	return time.UnixMicro(us)
}

func domainOf(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(p.Hostname()), "www.")
}

// profileOf returns the browser profile folder name from a source path.
func profileOf(src string) string {
	parts := strings.FieldsFunc(src, func(r rune) bool { return r == '/' || r == '\\' })
	roots := map[string]bool{"User Data": true, "Profiles": true, "google-chrome": true, "google-chrome-beta": true,
		"chromium": true, "Brave-Browser": true, "microsoft-edge": true, "vivaldi": true, "yandex-browser": true, "firefox": true}
	for i := len(parts) - 1; i >= 0; i-- { // last match: snap paths repeat "firefox"
		s := parts[i]
		if roots[s] && i+1 < len(parts) {
			return parts[i+1]
		}
		if (strings.HasPrefix(s, "Opera") && strings.HasSuffix(s, "Stable")) || (s == "opera" && i > 0 && parts[i-1] == ".config") {
			return "Default"
		}
	}
	return ""
}

// openDB copies a SQLite file plus its journal/WAL to the temp folder.
func (a *Analyzer) openDB(r ManRow) (*sql.DB, func()) {
	src := a.path(r.Stored)
	tmp, err := os.MkdirTemp(a.work, "db-")
	if err != nil {
		return nil, func() {}
	}
	name := filepath.Base(src)
	for _, suf := range []string{"", "-wal", "-journal"} {
		if b, err := os.ReadFile(src + suf); err == nil {
			os.WriteFile(filepath.Join(tmp, name+suf), b, 0o644)
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(tmp, name))
	if err != nil {
		a.errf("%s: %v", r.Source, err)
		return nil, func() {}
	}
	return db, func() { db.Close() }
}

func (a *Analyzer) query(db *sql.DB, src, q string, fn func(vals []any)) {
	rows, err := db.Query(q)
	if err != nil {
		a.errf("%s: %v", src, err)
		return
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	vals := make([]any, len(cols))
	ptr := make([]any, len(cols))
	for i := range vals {
		ptr[i] = &vals[i]
	}
	for rows.Next() {
		if rows.Scan(ptr...) == nil {
			fn(vals)
		}
	}
}

func s(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func i64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	}
	return 0
}

var reExtDir = regexp.MustCompile(`(?:Local Extension Settings|Sync Extension Settings)[/\\]([a-p]{32})|IndexedDB[/\\]chrome-extension_([a-p]{32})_`)

func (a *Analyzer) browsers() {
	// Pass 1: extension manifests, so storage can be labelled.
	for _, r := range a.rows {
		if r.Status != "OK" || !strings.HasPrefix(r.Category, "browser:") || filepath.Base(r.Stored) != "manifest.json" {
			continue
		}
		a.extManifest(r)
	}
	for _, r := range a.rows {
		if r.Status != "OK" || !strings.HasPrefix(r.Category, "browser:") {
			continue
		}
		br := strings.TrimPrefix(r.Category, "browser:")
		base := filepath.Base(r.Source)
		if i := strings.LastIndexAny(r.Source, `/\`); i >= 0 {
			base = r.Source[i+1:]
		}
		prof, user := profileOf(r.Source), userOf(r.Source)
		if a.browserExtra(r, br, prof, user, base) {
			continue
		}
		switch {
		case base == "History":
			a.chromeHistory(r, br, prof, user)
		case base == "Login Data" || base == "Login Data For Account":
			a.chromeLogins(r, br, prof, user)
		case base == "Web Data":
			a.chromeAutofill(r, br, prof, user)
		case base == "Cookies":
			a.chromeCookies(r, br)
		case base == "Bookmarks":
			a.chromeBookmarks(r, br, prof, user)
		case base == "Shortcuts":
			a.chromeShortcuts(r, br, prof, user)
		case base == "Preferences" || base == "Secure Preferences":
			b := a.read(r)
			if strings.Contains(string(b), `"brave":`) && strings.Contains(string(b), "wallet") {
				a.scan(string(b), r.Source, "Brave built-in wallet settings", user, true)
			}
		case base == "places.sqlite":
			a.firefoxPlaces(r, prof, user)
		case base == "cookies.sqlite":
			a.firefoxCookies(r)
		case base == "formhistory.sqlite":
			a.firefoxForms(r, prof, user)
		case base == "extensions.json":
			a.firefoxExtensions(r, prof, user)
		case base == "logins.json":
			a.firefoxLogins(r, prof, user)
		}
		// LevelDB folders: extension storage and site Local Storage.
		dir := filepath.Dir(a.path(r.Stored))
		if !a.doneDir[dir] && isLevelDB(dir) {
			a.doneDir[dir] = true
			a.browserLevelDB(dir, r, br, prof, user)
		}
		if strings.Contains(r.Source, "moz-extension") && !a.doneDir[r.Stored] {
			a.doneDir[r.Stored] = true
			data := a.read(r)
			var t string
			if strings.HasSuffix(r.Source, ".sqlite") {
				t = a.sqliteText(r.Source, data)
			} else {
				t = detect.Strings(data)
			}
			a.scan(t, r.Source, "Firefox extension storage", user, true)
		}
	}
}

func (a *Analyzer) extManifest(r ManRow) {
	var m struct {
		Name, Version, Description string
		DefaultLocale              string `json:"default_locale"`
	}
	b := a.read(r)
	if json.Unmarshal(b, &m) != nil {
		return
	}
	dir := filepath.Dir(a.path(r.Stored))
	resolve := func(v string) string {
		if !strings.HasPrefix(v, "__MSG_") {
			return v
		}
		key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(v, "__MSG_"), "__"))
		for _, loc := range []string{"en", "en_US", "en_GB"} {
			mb, err := os.ReadFile(filepath.Join(dir, "_locales", loc, "messages.json"))
			if err != nil {
				continue
			}
			var msgs map[string]struct{ Message string }
			json.Unmarshal(mb, &msgs)
			for k, v := range msgs {
				if strings.ToLower(k) == key {
					return v.Message
				}
			}
		}
		return v
	}
	name, desc := resolve(m.Name), resolve(m.Description)
	parts := strings.FieldsFunc(r.Source, func(c rune) bool { return c == '/' || c == '\\' })
	id := ""
	for i, p := range parts {
		if p == "Extensions" && i+1 < len(parts) {
			id = parts[i+1]
		}
	}
	known, isKnown := targets.WalletExtensions[id]
	kw := detect.MatchKeyword(name + " " + desc)
	wallet := isKnown || kw != ""
	a.extName[id] = name
	a.extWal[id] = wallet
	if !wallet {
		return
	}
	note := "matched '" + kw + "' in name/description"
	if isKnown {
		note = "known wallet ID (" + known + ")"
	}
	br := strings.TrimPrefix(r.Category, "browser:")
	a.add(TWallets, "Browser extension", name, userOf(r.Source), br+" / "+profileOf(r.Source), id, m.Version, "", "", note)
}

func (a *Analyzer) browserLevelDB(dir string, r ManRow, br, prof, user string) {
	t, keys, note := a.levelDBText(dir)
	if note != "" {
		a.errf("%s: %s", filepath.Dir(r.Source), note)
	}
	if m := reExtDir.FindStringSubmatch(r.Source); m != nil {
		id := m[1] + m[2]
		name := a.extName[id]
		if name == "" {
			name = targets.WalletExtensions[id]
		}
		if name == "" {
			name = "extension " + id
		}
		wallet := a.extWal[id] || targets.WalletExtensions[id] != ""
		n := a.scan(t, filepath.Dir(r.Source), "Browser extension: "+name, user, wallet)
		// attach counts to the wallet row
		for _, row := range a.Tables[TWallets].Rows {
			if row[4] == id && row[2] == user && strings.HasSuffix(row[3], "/ "+prof) {
				row[6] = "yes"
				row[7] = fmt.Sprint(atoi(row[7]) + n)
				if strings.Contains(t, `"vault"`) || strings.Contains(t, `\"vault\"`) {
					if !strings.Contains(row[8], "vault") {
						row[8] += "; encrypted vault present (seed recoverable with the wallet password)"
					}
				}
			}
		}
		return
	}
	if strings.Contains(r.Source, "Platform Notifications") {
		for _, line := range strings.Split(t, "\n") {
			if kw := detect.MatchKeyword(line); kw != "" && len(line) < 400 {
				a.add(TBrowser, "Web notification received", br, prof, user, "", strings.TrimSpace(line), "", kw)
			}
		}
	}
	// Site Local Storage: keys start with "_<origin>\x00".
	if strings.Contains(r.Source, "Local Storage") {
		seen := map[string]bool{}
		for _, k := range keys {
			if !strings.HasPrefix(k, "_") {
				continue
			}
			origin := k[1:]
			if i := strings.IndexByte(origin, 0); i >= 0 {
				origin = origin[:i]
			}
			d := domainOf(origin)
			if d == "" || seen[d] || detect.MatchKeyword(d) == "" {
				continue
			}
			seen[d] = true
			s := a.site(d)
			s.Storage = true
			s.Browsers[br] = true
		}
		a.scan(t, filepath.Dir(r.Source), "Website local storage ("+br+")", user, false)
		return
	}
	a.scan(t, filepath.Dir(r.Source), "Browser data ("+br+")", user, false)
}

func atoi(s string) int {
	n := 0
	fmt.Sscan(s, &n)
	return n
}

func (a *Analyzer) chromeHistory(r ManRow, br, prof, user string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	var all strings.Builder
	a.query(db, r.Source, `SELECT url, title, visit_count, last_visit_time FROM urls`, func(v []any) {
		u, title := s(v[0]), s(v[1])
		all.WriteString(u + " " + title + "\n")
		kw := detect.MatchKeyword(u + " " + title)
		if kw == "" {
			return
		}
		t := chromeTime(i64(v[3]))
		a.add(TBrowser, "History", br, prof, user, a.fmtT(t), u, title+fmt.Sprintf(" (visits: %d)", i64(v[2])), kw)
		if d := domainOf(u); d != "" && detect.MatchKeyword(d) != "" {
			st := a.site(d)
			st.Visits += int(i64(v[2]))
			if t.After(st.LastVisit) {
				st.LastVisit = t
			}
			st.Browsers[br] = true
		}
	})
	a.scan(all.String(), r.Source, "Browser history ("+br+")", user, false)
	a.query(db, r.Source, `SELECT target_path, tab_url, start_time, total_bytes FROM downloads`, func(v []any) {
		p, u := s(v[0]), s(v[1])
		kw := detect.MatchKeyword(p + " " + u)
		if kw == "" {
			return
		}
		a.add(TBrowser, "Download", br, prof, user, a.fmtT(chromeTime(i64(v[2]))), u, p, kw)
		if d := domainOf(u); d != "" && detect.MatchKeyword(d) != "" {
			a.site(d).Downloads++
		}
	})
}

func (a *Analyzer) chromeLogins(r ManRow, br, prof, user string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	a.query(db, r.Source, `SELECT origin_url, username_value, date_created, times_used FROM logins`, func(v []any) {
		u, name := s(v[0]), s(v[1])
		kw := detect.MatchKeyword(u)
		if kw == "" {
			return
		}
		a.add(TBrowser, "Saved login", br, prof, user, a.fmtT(chromeTime(i64(v[2]))), u, "username: "+name+" (password stored encrypted)", kw)
		if d := domainOf(u); d != "" {
			st := a.site(d)
			if name != "" {
				st.Logins[name] = true
			}
			st.Browsers[br] = true
		}
	})
}

func (a *Analyzer) chromeAutofill(r ManRow, br, prof, user string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	var all strings.Builder
	a.query(db, r.Source, `SELECT name, value, count, date_last_used FROM autofill`, func(v []any) {
		n, val := s(v[0]), s(v[1])
		all.WriteString(val + "\n")
		if kw := detect.MatchKeyword(n + " " + val); kw != "" {
			a.add(TBrowser, "Form entry", br, prof, user, a.fmtT(time.Unix(i64(v[3]), 0)), n, val, kw)
		}
	})
	a.scan(all.String(), r.Source, "Browser form entries ("+br+")", user, false)
}

func (a *Analyzer) chromeCookies(r ManRow, br string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	a.query(db, r.Source, `SELECT host_key, last_access_utc FROM cookies`, func(v []any) {
		d := strings.TrimPrefix(s(v[0]), ".")
		if detect.MatchKeyword(d) == "" {
			return
		}
		st := a.site(d)
		st.Cookies++
		st.Browsers[br] = true
		if t := chromeTime(i64(v[1])); t.After(st.LastVisit) {
			st.LastVisit = t
		}
	})
}

func (a *Analyzer) chromeBookmarks(r ManRow, br, prof, user string) {
	var root map[string]any
	if json.Unmarshal(a.read(r), &root) != nil {
		return
	}
	var walk func(n any)
	walk = func(n any) {
		m, ok := n.(map[string]any)
		if !ok {
			return
		}
		if m["type"] == "url" {
			u, name := s(m["url"]), s(m["name"])
			if kw := detect.MatchKeyword(u + " " + name); kw != "" {
				var us int64
				fmt.Sscan(s(m["date_added"]), &us)
				a.add(TBrowser, "Bookmark", br, prof, user, a.fmtT(chromeTime(us)), u, name, kw)
				if d := domainOf(u); d != "" {
					a.site(d).Bookmarks++
				}
			}
			a.scan(u, r.Source, "Bookmark ("+br+")", user, false)
		}
		if ch, ok := m["children"].([]any); ok {
			for _, c := range ch {
				walk(c)
			}
		}
		for _, k := range []string{"roots", "bookmark_bar", "other", "synced"} {
			if c, ok := m[k]; ok {
				walk(c)
			}
		}
	}
	walk(root)
}

func (a *Analyzer) chromeShortcuts(r ManRow, br, prof, user string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	a.query(db, r.Source, `SELECT text, url, last_access_time FROM omni_box_shortcuts`, func(v []any) {
		if kw := detect.MatchKeyword(s(v[0]) + " " + s(v[1])); kw != "" {
			a.add(TBrowser, "Typed in address bar", br, prof, user, a.fmtT(chromeTime(i64(v[2]))), s(v[1]), s(v[0]), kw)
		}
	})
}

// ---- Firefox

func (a *Analyzer) firefoxPlaces(r ManRow, prof, user string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	var all strings.Builder
	a.query(db, r.Source, `SELECT url, title, visit_count, last_visit_date FROM moz_places`, func(v []any) {
		u, title := s(v[0]), s(v[1])
		all.WriteString(u + " " + title + "\n")
		kw := detect.MatchKeyword(u + " " + title)
		if kw == "" {
			return
		}
		t := unixMicro(i64(v[3]))
		a.add(TBrowser, "History", "Firefox", prof, user, a.fmtT(t), u, title+fmt.Sprintf(" (visits: %d)", i64(v[2])), kw)
		if d := domainOf(u); d != "" && detect.MatchKeyword(d) != "" {
			st := a.site(d)
			st.Visits += int(i64(v[2]))
			if t.After(st.LastVisit) {
				st.LastVisit = t
			}
			st.Browsers["Firefox"] = true
		}
	})
	a.scan(all.String(), r.Source, "Browser history (Firefox)", user, false)
	a.query(db, r.Source, `SELECT b.title, p.url, b.dateAdded FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id`, func(v []any) {
		if kw := detect.MatchKeyword(s(v[0]) + " " + s(v[1])); kw != "" {
			a.add(TBrowser, "Bookmark", "Firefox", prof, user, a.fmtT(unixMicro(i64(v[2]))), s(v[1]), s(v[0]), kw)
			if d := domainOf(s(v[1])); d != "" {
				a.site(d).Bookmarks++
			}
		}
	})
}

func (a *Analyzer) firefoxCookies(r ManRow) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	a.query(db, r.Source, `SELECT host, lastAccessed FROM moz_cookies`, func(v []any) {
		d := strings.TrimPrefix(s(v[0]), ".")
		if detect.MatchKeyword(d) == "" {
			return
		}
		st := a.site(d)
		st.Cookies++
		st.Browsers["Firefox"] = true
		if t := unixMicro(i64(v[1])); t.After(st.LastVisit) {
			st.LastVisit = t
		}
	})
}

func (a *Analyzer) firefoxForms(r ManRow, prof, user string) {
	db, done := a.openDB(r)
	if db == nil {
		return
	}
	defer done()
	var all strings.Builder
	a.query(db, r.Source, `SELECT fieldname, value, lastUsed FROM moz_formhistory`, func(v []any) {
		all.WriteString(s(v[1]) + "\n")
		if kw := detect.MatchKeyword(s(v[0]) + " " + s(v[1])); kw != "" {
			a.add(TBrowser, "Form entry", "Firefox", prof, user, a.fmtT(unixMicro(i64(v[2]))), s(v[0]), s(v[1]), kw)
		}
	})
	a.scan(all.String(), r.Source, "Browser form entries (Firefox)", user, false)
}

func (a *Analyzer) firefoxExtensions(r ManRow, prof, user string) {
	var x struct {
		Addons []struct {
			ID, Version, Type string
			Active            bool
			DefaultLocale     struct{ Name, Description string } `json:"defaultLocale"`
		} `json:"addons"`
	}
	if json.Unmarshal(a.read(r), &x) != nil {
		return
	}
	for _, ad := range x.Addons {
		if ad.Type != "extension" {
			continue
		}
		known, isKnown := targets.FirefoxWalletExtensions[ad.ID]
		kw := detect.MatchKeyword(ad.DefaultLocale.Name + " " + ad.DefaultLocale.Description)
		if !isKnown && kw == "" {
			continue
		}
		note := "matched '" + kw + "'"
		if isKnown {
			note = "known wallet ID (" + known + ")"
		}
		if !ad.Active {
			note += "; disabled"
		}
		a.add(TWallets, "Browser extension", ad.DefaultLocale.Name, user, "Firefox / "+prof, ad.ID, ad.Version, "", "", note)
	}
}

func (a *Analyzer) firefoxLogins(r ManRow, prof, user string) {
	var x struct {
		Logins []struct {
			Hostname    string
			TimeCreated int64 `json:"timeCreated"`
		} `json:"logins"`
	}
	if json.Unmarshal(a.read(r), &x) != nil {
		return
	}
	for _, l := range x.Logins {
		if kw := detect.MatchKeyword(l.Hostname); kw != "" {
			a.add(TBrowser, "Saved login", "Firefox", prof, user, a.fmtT(time.UnixMilli(l.TimeCreated)), l.Hostname, "username and password stored encrypted", kw)
			if d := domainOf(l.Hostname); d != "" {
				a.site(d).Logins["(encrypted username)"] = true
			}
		}
	}
}
