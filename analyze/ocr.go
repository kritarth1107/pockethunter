package analyze

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kritarth1107/pockethunter/detect"
)

// FindTesseract locates the Tesseract OCR program: explicit path, the
// PH_TESSERACT variable, an "ocr" folder next to the analyzer, PATH, then
// the usual Windows install folders.
func FindTesseract(explicit string) string {
	cands := []string{explicit, os.Getenv("PH_TESSERACT")}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		cands = append(cands, filepath.Join(dir, "ocr", "tesseract.exe"), filepath.Join(dir, "ocr", "tesseract"))
	}
	if p, err := exec.LookPath("tesseract"); err == nil {
		cands = append(cands, p)
	}
	if runtime.GOOS == "windows" {
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			if v := os.Getenv(env); v != "" {
				cands = append(cands, filepath.Join(v, "Tesseract-OCR", "tesseract.exe"), filepath.Join(v, "Programs", "Tesseract-OCR", "tesseract.exe"))
			}
		}
	}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

func ocrVersion(engine string) string {
	out, err := exec.Command(engine, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
}

type ocrItem struct {
	r    ManRow
	path string // image file to read
}

// queueScannedPDF extracts the JPEG page images of a scanned PDF so OCR can
// read them.
func (a *Analyzer) queueScannedPDF(r ManRow, data []byte) {
	n := 0
	for i := 0; i+3 < len(data) && n < 50; i++ {
		if data[i] != 0xFF || data[i+1] != 0xD8 || data[i+2] != 0xFF {
			continue
		}
		end := bytes.Index(data[i:], []byte{0xFF, 0xD9})
		if end < 0 {
			break
		}
		img := data[i : i+end+2]
		i += end + 1
		if len(img) < 15<<10 { // skip logos and icons
			continue
		}
		f, err := os.CreateTemp(a.work, "pdfpage-*.jpg")
		if err != nil {
			return
		}
		f.Write(img)
		f.Close()
		a.ocrQueue = append(a.ocrQueue, ocrItem{r: r, path: f.Name()})
		n++
	}
}

type ocrResult struct {
	r    ManRow
	text string
	err  error
}

// runOCR reads text in every collected picture (in parallel) and searches
// it for seed phrases, keys and addresses.
func (a *Analyzer) runOCR() {
	if len(a.ocrQueue) == 0 {
		return
	}
	if a.OCROff {
		a.ocrNote = fmt.Sprintf("OCR switched off: text inside %d picture(s) was not read.", len(a.ocrQueue))
		return
	}
	engine := FindTesseract(a.OCRPath)
	if engine == "" {
		a.ocrNote = fmt.Sprintf("OCR not available: install Tesseract OCR to read text inside %d picture(s) (photos of seed phrases).", len(a.ocrQueue))
		return
	}
	queue := a.ocrQueue
	max := a.OCRMax
	if max <= 0 {
		max = 5000
	}
	skipped := 0
	if len(queue) > max {
		skipped = len(queue) - max
		queue = queue[:max]
	}
	a.logf("  reading text in %d picture(s) with OCR…", len(queue))
	workers := runtime.NumCPU()
	if workers > 8 {
		workers = 8
	}
	jobs := make(chan ocrItem)
	results := make(chan ocrResult)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				t, err := ocrImage(engine, it.path)
				results <- ocrResult{it.r, t, err}
			}
		}()
	}
	go func() {
		for _, it := range queue {
			jobs <- it
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	read, failed, withText := 0, 0, 0
	for res := range results {
		if res.err != nil {
			failed++
			continue
		}
		read++
		text := strings.TrimSpace(res.text)
		if len(text) < 8 {
			continue
		}
		withText++
		user := userOf(res.r.Source)
		n := a.scanFindings(detect.ScanOCR(text), res.r.Source, "Photo text (OCR)", user)
		kw := detect.MatchKeyword(text)
		if n > 0 || kw != "" {
			a.add(TFiles, res.r.Source, "text in picture (OCR): "+shorten(strings.Join(strings.Fields(text), " "), 160), fmt.Sprint(n), res.r.Size, a.fmtS(res.r.Modified), res.r.SHA256)
		}
	}
	a.ocrNote = fmt.Sprintf("OCR (%s): %d picture(s) read, %d with text, %d failed", ocrVersion(engine), read, withText, failed)
	if skipped > 0 {
		a.ocrNote += fmt.Sprintf(", %d not read (limit %d; use -ocrmax)", skipped, max)
	}
}

// ocrImage runs Tesseract on one picture.
func ocrImage(engine, path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine, path, "stdout", "-l", "eng", "--psm", "3")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return "", err
	}
	return string(out), nil
}

// scanFindings records detector results that were produced elsewhere.
func (a *Analyzer) scanFindings(fs []detect.Finding, source, module, user string) int {
	for _, f := range fs {
		if f.Type == "Seed-phrase keyword" || strings.HasPrefix(f.Type, "BIP39 wordlist") {
			continue
		}
		a.Occ = append(a.Occ, Occ{f, source, module, user})
	}
	return len(fs)
}
