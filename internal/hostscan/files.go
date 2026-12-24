package hostscan

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	maxDepth   = 10
	maxSmall   = 1 << 20 // config and manifest files larger than this are skipped
	minProgram = 5 << 20 // ARTEX embeds its web console, so it is larger than this
)

// skipDirs are never entered: large, irrelevant or owned by the system.
var skipDirs = []string{"node_modules", ".git", ".cache", ".Trash", "Library", "Photos Library.photoslibrary", "proc", "sys", "AppData", "$Recycle.Bin", "Windows"}

// walk is the state of one file search. Folders are read in parallel, so that
// a slow one, such as a network share, does not hold up the rest.
type walk struct {
	wg    sync.WaitGroup
	slots chan struct{}

	mu              sync.Mutex
	folders, denied int
	active          map[string]bool // folders being read now
}

func (s *scanner) checkFiles(ctx context.Context) {
	w := &walk{slots: make(chan struct{}, 8), active: make(map[string]bool)}
	for _, root := range s.sys.roots {
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			s.folder(ctx, root, 0, w)
		}()
	}
	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	// A read can hang for good, so the time limit does not wait for it.
	select {
	case <-done:
	case <-ctx.Done():
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	status, note := "ok", fmt.Sprintf("%d folders", w.folders)
	if w.denied > 0 {
		status, note = "partial", note+fmt.Sprintf("; %d could not be read", w.denied)
	}
	if ctx.Err() != nil {
		status, note = "partial", note+"; stopped at the time limit"
		var slow []string
		for dir := range w.active {
			slow = append(slow, dir)
		}
		if slices.Sort(slow); len(slow) > 0 {
			note += " while reading " + strings.Join(slow[:min(len(slow), 3)], ", ")
		}
	}
	s.check("files", status, note)
}

func (w *walk) begin(dir string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.active[dir] = true
}

func (w *walk) end(dir string, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.active, dir)
	if err == nil {
		w.folders++
	} else if !os.IsNotExist(err) {
		w.denied++
	}
}

func (s *scanner) folder(ctx context.Context, dir string, depth int, w *walk) {
	if ctx.Err() != nil {
		return
	}
	w.begin(dir)
	entries, err := s.readFolder(dir)
	w.end(dir, err)
	if depth >= maxDepth {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || slices.Contains(skipDirs, e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		select {
		case w.slots <- struct{}{}:
			w.wg.Add(1)
			go func() {
				defer w.wg.Done()
				defer func() { <-w.slots }()
				s.folder(ctx, path, depth+1, w)
			}()
		default:
			s.folder(ctx, path, depth+1, w)
		}
	}
}

// readFolder checks one folder and the files in it.
func (s *scanner) readFolder(dir string) ([]fs.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make(map[string]fs.DirEntry, len(entries))
	for _, e := range entries {
		names[e.Name()] = e
	}
	s.folderSigns(dir, names)
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		switch {
		case e.IsDir():
			for _, prefix := range s.ind["AX-5008"].Values {
				if strings.HasPrefix(e.Name(), prefix) {
					s.add("AX-5008", path, "folder name")
				}
			}
		case e.Type().IsRegular():
			s.file(path, e)
		}
	}
	return entries, nil
}

// folderSigns looks at what sits side by side in one folder.
func (s *scanner) folderSigns(dir string, names map[string]fs.DirEntry) {
	if names["_ca"] != nil || names["_index"] != nil {
		s.trafficStore(dir)
	}
	skills := 0
	for _, name := range s.ind["AX-5006"].Values {
		if e := names[name]; e != nil && e.IsDir() {
			skills++
		}
	}
	if skills >= 4 {
		s.add("AX-5006", dir, fmt.Sprintf("%d bundled skill names", skills))
	}
	// 32 characters, and base64 of 32 bytes with or without its newline.
	jwt, secret := size(names["jwt.key"]), size(names["secret.key"])
	if jwt == 32 && (secret == 44 || secret == 45) {
		s.add("AX-5007", dir, "jwt.key and secret.key present, not read")
	}
}

func size(e fs.DirEntry) int64 {
	if e == nil || !e.Type().IsRegular() {
		return -1
	}
	info, err := e.Info()
	if err != nil {
		return -1
	}
	return info.Size()
}

func (s *scanner) trafficStore(dir string) {
	v := s.ind["AX-5003"].Values
	ca, index := filepath.Join(dir, filepath.FromSlash(v[0])), filepath.Join(dir, filepath.FromSlash(v[1]))
	_, caErr := os.Lstat(ca) // holds a private key: existence only
	_, indexErr := os.Lstat(index)
	switch {
	case caErr == nil && indexErr == nil:
		s.add("AX-5003", dir, "recording proxy CA beside the traffic index")
	case indexErr == nil && hasArtexTables(index):
		s.add("AX-5003", dir, "traffic index with ARTEX tables")
	}
}

// hasArtexTables looks for table names in the schema at the start of a SQLite file.
func hasArtexTables(path string) bool {
	head := readHead(path, 256<<10)
	return bytes.HasPrefix(head, []byte("SQLite format 3\x00")) &&
		bytes.Contains(head, []byte("exchange_rewrites")) && bytes.Contains(head, []byte("raw_tcp_streams"))
}

var moduleLine = regexp.MustCompile(`(?m)^module\s+"?([^\s"]+)`)

// file looks at one file on its own.
func (s *scanner) file(path string, e fs.DirEntry) {
	name := e.Name()
	named := s.matches("AX-5002", name)
	info, err := e.Info()
	if err != nil || offline(info) {
		return
	}
	program := info.Size() >= minProgram && (info.Mode()&0o111 != 0 || strings.EqualFold(filepath.Ext(name), ".exe"))
	if (named || program) && s.artexModule(path) {
		s.add("AX-5001", path, "built from "+s.ind["AX-5001"].Values[0])
		return
	}
	if named {
		s.add("AX-5002", path, "file name")
		return
	}
	if info.Size() > maxSmall {
		return
	}
	switch name {
	case "go.mod":
		if m := moduleLine.FindSubmatch(readHead(path, 4<<10)); m != nil && string(m[1]) == s.ind["AX-5004"].Values[0] {
			s.add("AX-5004", filepath.Dir(path), "go.mod names the ARTEX module")
		}
	case "config.json":
		var keys map[string]json.RawMessage
		if json.Unmarshal(readHead(path, maxSmall), &keys) != nil {
			return
		}
		for _, k := range s.ind["AX-5005"].Values {
			if _, ok := keys[k]; !ok {
				return
			}
		}
		s.add("AX-5005", path, "ARTEX setting names, values not shown")
	case "manifest.json":
		s.manifest(path)
	}
}

func (s *scanner) manifest(path string) {
	var m struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(readHead(path, maxSmall), &m) == nil && m.Name == s.ind["AX-5010"].Values[0] {
		s.add("AX-5010", filepath.Dir(path), "extension name; any stored token was not read")
	}
}

// artexModule reports whether a program was built from the ARTEX module.
func (s *scanner) artexModule(path string) bool {
	if known, ok := s.modules.Load(path); ok {
		return known.(bool)
	}
	want := s.ind["AX-5001"].Values[0]
	info, err := buildinfo.ReadFile(path)
	is := err == nil && (info.Main.Path == want || strings.HasPrefix(info.Path, want+"/"))
	s.modules.Store(path, is)
	return is
}

func (s *scanner) checkUnits() {
	name, description := s.ind["AX-5009"].Values[0], s.ind["AX-5009"].Values[1]
	for _, dir := range s.sys.units {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if filepath.Ext(e.Name()) != ".service" {
				continue
			}
			path := filepath.Join(dir, e.Name())
			if e.Name() == name || bytes.Contains(readHead(path, 64<<10), []byte(description)) {
				s.add("AX-5009", path, "systemd unit")
			}
		}
	}
	s.check("services", "ok", "")
}

// checkBrowsers finds the extension in Chromium-based browsers. An extension
// loaded from a folder is only named in the profile's preferences, from which
// nothing but extension paths is used.
func (s *scanner) checkBrowsers() {
	profiles := 0
	for _, data := range s.sys.browsers {
		packed, _ := filepath.Glob(filepath.Join(data, "*", "Extensions", "*", "*", "manifest.json"))
		for _, path := range packed {
			s.manifest(path)
		}
		for _, file := range []string{"Preferences", "Secure Preferences"} {
			found, _ := filepath.Glob(filepath.Join(data, "*", file))
			for _, path := range found {
				profiles++
				var prefs struct {
					Extensions struct {
						Settings map[string]struct {
							Path string `json:"path"`
						} `json:"settings"`
					} `json:"extensions"`
				}
				if json.Unmarshal(readHead(path, 64<<20), &prefs) != nil {
					continue
				}
				for _, ext := range prefs.Extensions.Settings {
					if filepath.IsAbs(ext.Path) {
						s.manifest(filepath.Join(ext.Path, "manifest.json"))
					}
				}
			}
		}
	}
	if profiles == 0 {
		s.check("browser extensions", "skipped", "no Chromium-based browser profile found")
		return
	}
	s.check("browser extensions", "ok", "")
}

// readHead returns up to n bytes from the start of a regular file.
func readHead(path string, n int64) []byte {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, n))
	return data
}
