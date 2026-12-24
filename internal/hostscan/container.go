package hostscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
)

// checkContainers asks Docker and Podman, when installed, what they hold. It
// never starts either of them.
func (s *scanner) checkContainers(ctx context.Context) {
	for _, engine := range []string{"docker", "podman"} {
		// Each command prints one tab-separated line per item.
		out, err := s.sys.run(ctx, engine, "ps", "-a", "--no-trunc", "--format", "{{json .Names}}\t{{json .Image}}")
		if err != nil {
			s.check("containers ("+engine+")", "skipped", short(err))
			continue
		}
		status, note := "ok", ""
		for _, f := range rows(out) {
			if len(f) == 2 {
				if s.matches("AX-5017", f[1]) {
					s.add("AX-5017", engine+" container "+f[0], "image "+f[1])
				}
				if s.matches("AX-5018", f[0]) {
					s.add("AX-5018", engine+" container "+f[0], "container name")
				}
			}
		}
		label := s.ind["AX-5016"].Values[0]
		for _, kind := range []string{"container", "image"} {
			args := []string{kind, "ls", "--filter", "label=" + label, "--format", "{{json .ID}}"}
			if kind == "container" {
				args = append(args, "-a")
			}
			if out, err = s.sys.run(ctx, engine, args...); err != nil {
				status, note = "partial", short(err)
				continue
			}
			for _, f := range rows(out) {
				s.add("AX-5016", engine+" "+kind+" "+f[0], "label "+label)
			}
		}
		if out, err = s.sys.run(ctx, engine, "image", "ls", "--format", "{{json .Repository}}\t{{json .Tag}}"); err != nil {
			status, note = "partial", short(err)
		}
		for _, f := range rows(out) {
			if name := strings.Join(f, ":"); s.matches("AX-5017", name) {
				s.add("AX-5017", engine+" image "+name, "image name")
			}
		}
		if out, err = s.sys.run(ctx, engine, "volume", "ls", "--format", "{{json .Name}}"); err != nil {
			status, note = "partial", short(err)
		}
		for _, f := range rows(out) {
			if s.matches("AX-5018", f[0]) {
				s.add("AX-5018", engine+" volume "+f[0], "volume name")
			}
		}
		s.check("containers ("+engine+")", status, note)
	}
}

// rows splits tab-separated JSON strings. Podman prints names as a list, of
// which the first is used.
func rows(out []byte) [][]string {
	var list [][]string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var row []string
		for _, cell := range strings.Split(sc.Text(), "\t") {
			var v any
			if json.Unmarshal([]byte(cell), &v) != nil {
				v = cell
			}
			if items, ok := v.([]any); ok && len(items) > 0 {
				v = items[0]
			}
			text, _ := v.(string)
			row = append(row, text)
		}
		list = append(list, row)
	}
	return list
}
