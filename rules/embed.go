// Package rules embeds the detection content shipped with the binary.
package rules

import "embed"

// FS holds the indicator files, the single source of truth for detections.
//
//go:embed indicators/*.yaml host/*.yaml
var FS embed.FS
