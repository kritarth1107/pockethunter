package analyze

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/bodgit/sevenzip"
	"github.com/golang/snappy"
	"github.com/ledongthuc/pdf"
	"github.com/nwaples/rardecode/v2"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/comparer"
	"github.com/syndtr/goleveldb/leveldb/opt"
	_ "modernc.org/sqlite"

	"github.com/kritarth1107/pockethunter/detect"
)

const maxRead = 120 << 20

var textExts = map[string]bool{}

func init() {
	for _, e := range strings.Fields("txt md rtf py js ts html htm css c cpp h java sh bat ps1 php json yaml yml toml xml ini env cfg conf csv tsv log rep tex svg xmp eml asc pem cache") {
		textExts["."+e] = true
	}
}

var reTags = regexp.MustCompile(`<[^>]*>`)

// extractBytes turns any supported file into searchable text. depth limits
// archive nesting. The returned note describes problems (e.g. encrypted).
func (a *Analyzer) extractBytes(name string, data []byte, depth int) (string, string) {
	ext := strings.ToLower(filepath.Ext(name))
	defer func() { recover() }()
	switch {
	case textExts[ext] || ext == "":
		return decodeText(data), ""
	case ext == ".docx" || ext == ".xlsx" || ext == ".xlsm" || ext == ".pptx" || ext == ".odt" || ext == ".ods" || ext == ".odp":
		return officeText(data)
	case ext == ".zip":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return detect.Strings(data), "zip could not be opened"
		}
		var sb strings.Builder
		var note string
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || f.UncompressedSize64 > maxRead {
				continue
			}
			if f.Flags&1 == 1 {
				note = "password-protected zip (file names only)"
				fmt.Fprintf(&sb, "[zip entry] %s\n", f.Name)
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(rc, maxRead))
			rc.Close()
			fmt.Fprintf(&sb, "[zip entry] %s\n", f.Name)
			if depth < 2 {
				t, _ := a.extractBytes(f.Name, b, depth+1)
				sb.WriteString(t)
				sb.WriteByte('\n')
			}
		}
		return sb.String(), note
	case ext == ".7z":
		r, err := sevenzip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return "", "7z could not be opened (possibly password-protected)"
		}
		var sb strings.Builder
		for _, f := range r.File {
			fmt.Fprintf(&sb, "[7z entry] %s\n", f.Name)
			if f.FileInfo().IsDir() || depth >= 2 {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(rc, maxRead))
			rc.Close()
			t, _ := a.extractBytes(f.Name, b, depth+1)
			sb.WriteString(t)
		}
		return sb.String(), ""
	case ext == ".rar":
		r, err := rardecode.NewReader(bytes.NewReader(data))
		if err != nil {
			return "", "rar could not be opened"
		}
		var sb strings.Builder
		for {
			h, err := r.Next()
			if err != nil {
				break
			}
			fmt.Fprintf(&sb, "[rar entry] %s\n", h.Name)
			if h.IsDir || depth >= 2 {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(r, maxRead))
			t, _ := a.extractBytes(h.Name, b, depth+1)
			sb.WriteString(t)
		}
		return sb.String(), ""
	case ext == ".gz" || ext == ".tgz" || ext == ".tar":
		var rd io.Reader = bytes.NewReader(data)
		if ext != ".tar" {
			gz, err := gzip.NewReader(rd)
			if err != nil {
				return "", "gzip could not be opened"
			}
			rd = gz
		}
		raw, _ := io.ReadAll(io.LimitReader(rd, maxRead))
		tr := tar.NewReader(bytes.NewReader(raw))
		var sb strings.Builder
		ok := false
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			ok = true
			fmt.Fprintf(&sb, "[tar entry] %s\n", h.Name)
			if h.Typeflag == tar.TypeReg && depth < 2 {
				b, _ := io.ReadAll(io.LimitReader(tr, maxRead))
				t, _ := a.extractBytes(h.Name, b, depth+1)
				sb.WriteString(t)
			}
		}
		if !ok { // plain .gz of a single file
			return decodeText(raw), ""
		}
		return sb.String(), ""
	case ext == ".pdf":
		r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
		if err == nil {
			if pr, err := r.GetPlainText(); err == nil {
				b, _ := io.ReadAll(io.LimitReader(pr, maxRead))
				note := ""
				if len(strings.TrimSpace(string(b))) < 50 {
					note = "scanned PDF (no text layer)"
				}
				// metadata and annotations live in the raw stream too
				return string(b) + "\n" + detect.Strings(data), note
			}
		}
		return detect.Strings(data), "PDF text layer not readable (encrypted or scanned image); raw strings searched"
	case ext == ".db" || ext == ".sqlite" || ext == ".sqlite3":
		if bytes.HasPrefix(data, []byte("SQLite format 3")) {
			return a.sqliteText(name, data), ""
		}
		return detect.Strings(data), ""
	}
	return detect.Strings(data), ""
}

func decodeText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return string(utf16.Decode(u))
	}
	if bytes.IndexByte(b, 0) >= 0 { // binary or UTF-16 without BOM
		return detect.Strings(b)
	}
	return string(b)
}

func officeText(data []byte) (string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// encrypted Office files are OLE containers, not zips
		return detect.Strings(data), "document is password-protected or damaged; raw strings searched"
	}
	var sb strings.Builder
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".xml") || f.UncompressedSize64 > maxRead {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		sb.WriteString(reTags.ReplaceAllString(string(b), " "))
		sb.WriteByte('\n')
	}
	return sb.String(), ""
}

// sqliteText dumps every text-like column of every table.
func (a *Analyzer) sqliteText(name string, data []byte) string {
	tmp, err := os.CreateTemp(a.work, "db-*.sqlite")
	if err != nil {
		return ""
	}
	tmp.Write(data)
	tmp.Close()
	db, err := sql.Open("sqlite", tmp.Name())
	if err != nil {
		return detect.Strings(data)
	}
	defer db.Close()
	var sb strings.Builder
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return detect.Strings(data)
	}
	var tables []string
	for rows.Next() {
		var t string
		rows.Scan(&t)
		tables = append(tables, t)
	}
	rows.Close()
	for _, t := range tables {
		r, err := db.Query(fmt.Sprintf(`SELECT * FROM "%s" LIMIT 200000`, strings.ReplaceAll(t, `"`, `""`)))
		if err != nil {
			continue
		}
		cols, _ := r.Columns()
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for r.Next() {
			r.Scan(ptrs...)
			for _, v := range vals {
				switch x := v.(type) {
				case string:
					sb.WriteString(x)
					sb.WriteByte('\n')
				case []byte:
					if d, err := snappy.Decode(nil, x); err == nil && len(d) > 0 {
						x = d
					}
					sb.WriteString(detect.Strings(x))
				}
			}
			if sb.Len() > maxRead {
				break
			}
		}
		r.Close()
	}
	return sb.String()
}

// ---- LevelDB (browser extension storage, Local Storage, Electron wallets)

type idbComparer struct{}

func (idbComparer) Compare(a, b []byte) int           { return comparer.DefaultComparer.Compare(a, b) }
func (idbComparer) Name() string                      { return "idb_cmp1" }
func (idbComparer) Separator(dst, a, b []byte) []byte { return nil }
func (idbComparer) Successor(dst, b []byte) []byte    { return nil }

// levelDBText reads a LevelDB folder (from the evidence copy, via a temp
// copy so the evidence is never touched) and returns keys and values as
// text. Falls back to raw strings of the files.
func (a *Analyzer) levelDBText(dir string) (text string, keys []string, note string) {
	tmp, err := os.MkdirTemp(a.work, "ldb-")
	if err != nil {
		return "", nil, err.Error()
	}
	ents, _ := os.ReadDir(dir)
	var raw strings.Builder
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		os.WriteFile(filepath.Join(tmp, e.Name()), b, 0o644)
		if strings.HasSuffix(e.Name(), ".log") || strings.HasSuffix(e.Name(), ".ldb") {
			raw.WriteString(detect.Strings(b))
		}
	}
	open := func(o *opt.Options) (*leveldb.DB, error) { return leveldb.OpenFile(tmp, o) }
	db, err := open(&opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil && strings.Contains(err.Error(), "comparer") {
		db, err = open(&opt.Options{ReadOnly: true, ErrorIfMissing: true, Comparer: idbComparer{}})
	}
	if err != nil {
		return raw.String(), nil, "LevelDB not opened (" + err.Error() + "); raw strings searched"
	}
	defer db.Close()
	var sb strings.Builder
	it := db.NewIterator(nil, nil)
	for it.Next() {
		k := it.Key()
		keys = append(keys, string(k))
		sb.WriteString(detect.Strings(k))
		v := it.Value()
		sb.WriteString(detect.Strings(v))
		if len(v) > 0 && (v[0] == 1 || v[0] == 0) && !bytes.ContainsRune(v[1:], 0) {
			sb.Write(v[1:])
			sb.WriteByte('\n')
		}
		if sb.Len() > maxRead {
			break
		}
	}
	it.Release()
	// The raw .log text catches records not yet compacted or deleted.
	return sb.String() + "\n" + raw.String(), keys, ""
}
