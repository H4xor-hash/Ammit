package hostscan

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
)

// homes returns every home folder that exists, starting with this user's.
func homes() []string {
	var list []string
	if h, err := os.UserHomeDir(); err == nil {
		list = append(list, h)
	}
	pattern := map[string]string{"linux": "/home/*", "darwin": "/Users/*", "windows": `C:\Users\*`}[runtime.GOOS]
	found, _ := filepath.Glob(pattern)
	if runtime.GOOS == "linux" {
		found = append(found, "/root")
	}
	for _, h := range found {
		if info, err := os.Lstat(h); err == nil && info.IsDir() && !slices.Contains(list, h) {
			list = append(list, h)
		}
	}
	return list
}

// defaultRoots returns the folders searched when none is named.
func defaultRoots() []string {
	var places []string
	switch runtime.GOOS {
	case "windows":
		places = []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramData"), `C:\opt`, `C:\artex`, `C:\tools`}
	case "darwin":
		places = []string{"/opt", "/usr/local", "/Applications", "/private/tmp"}
	default:
		places = []string{"/opt", "/srv", "/app", "/usr/local", "/var/lib", "/tmp", "/var/tmp"}
	}
	list := homes()
	for _, p := range append(places, os.TempDir()) {
		if _, err := os.Stat(p); err == nil && !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	return list
}

func browserFolders() []string {
	var base []string
	switch runtime.GOOS {
	case "windows":
		base = []string{`AppData\Local\Google\Chrome\User Data`, `AppData\Local\Microsoft\Edge\User Data`, `AppData\Local\BraveSoftware\Brave-Browser\User Data`, `AppData\Local\Chromium\User Data`}
	case "darwin":
		base = []string{"Library/Application Support/Google/Chrome", "Library/Application Support/Microsoft Edge", "Library/Application Support/BraveSoftware/Brave-Browser", "Library/Application Support/Chromium"}
	default:
		base = []string{".config/google-chrome", ".config/microsoft-edge", ".config/BraveSoftware/Brave-Browser", ".config/chromium"}
	}
	var list []string
	for _, h := range homes() {
		for _, b := range base {
			list = append(list, filepath.Join(h, b))
		}
	}
	return list
}
