//go:build !linux && !windows && !darwin

package hostscan

import "io/fs"

func offline(fs.FileInfo) bool { return false }
