package hostscan

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func offline(fs.FileInfo) bool { return false }

func listProcesses(context.Context) ([]process, error) {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var list []process
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", d.Name())
		comm, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil {
			continue // ended meanwhile
		}
		args, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		if len(args) == 0 {
			continue // kernel thread
		}
		p := process{pid: pid, name: strings.TrimSpace(string(comm)), args: strings.ReplaceAll(strings.TrimRight(string(args), "\x00"), "\x00", " ")}
		// The link still opens a program whose file was deleted, or that lives in a container.
		if _, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
			p.exe = filepath.Join(dir, "exe")
		}
		env, _ := os.ReadFile(filepath.Join(dir, "environ"))
		p.env = strings.Split(string(env), "\x00")
		list = append(list, p)
	}
	return list, nil
}
