//go:build !linux && !windows

package hostscan

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
)

// listProcesses asks ps twice, because names and arguments can both hold
// spaces and so cannot share a line.
func listProcesses(ctx context.Context) ([]process, error) {
	names, err := runCommand(ctx, "ps", "-axww", "-o", "pid=,comm=")
	if err != nil {
		return nil, err
	}
	args, err := runCommand(ctx, "ps", "-axww", "-o", "pid=,args=")
	if err != nil {
		return nil, err
	}
	byPID := make(map[int]string)
	for _, line := range strings.Split(string(args), "\n") {
		if pid, rest, ok := pidLine(line); ok {
			byPID[pid] = rest
		}
	}
	var list []process
	for _, line := range strings.Split(string(names), "\n") {
		if pid, path, ok := pidLine(line); ok {
			p := process{pid: pid, name: filepath.Base(path), args: byPID[pid], exe: path}
			list = append(list, p)
		}
	}
	return list, nil
}

func pidLine(line string) (int, string, bool) {
	number, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
	pid, err := strconv.Atoi(number)
	return pid, strings.TrimSpace(rest), ok && err == nil
}
