package hostscan

import (
	"io/fs"
	"syscall"
)

// offline reports a file whose content is only in the cloud. Opening it would
// download it.
func offline(info fs.FileInfo) bool {
	const dataless = 0x40000000 // SF_DATALESS in sys/stat.h
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Flags&dataless != 0
}
