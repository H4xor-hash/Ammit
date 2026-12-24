package hostscan

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"syscall"
)

// offline reports a file whose content is only in the cloud, such as a
// OneDrive placeholder. Opening it would download it.
func offline(info fs.FileInfo) bool {
	const recallOnData, offlineFile = 0x400000, 0x1000
	st, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && st.FileAttributes&(recallOnData|offlineFile) != 0
}

func listProcesses(ctx context.Context) ([]process, error) {
	out, err := runCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"[Console]::OutputEncoding=[Text.Encoding]::UTF8; ConvertTo-Json -Compress @(Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine)")
	if err != nil {
		return nil, err
	}
	var rows []struct {
		ProcessID      int    `json:"ProcessId"`
		Name           string `json:"Name"`
		ExecutablePath string `json:"ExecutablePath"`
		CommandLine    string `json:"CommandLine"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("reading the process list: %w", err)
	}
	list := make([]process, 0, len(rows))
	for _, r := range rows {
		list = append(list, process{pid: r.ProcessID, name: r.Name, exe: r.ExecutablePath, args: r.CommandLine})
	}
	return list, nil
}
