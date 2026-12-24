package output

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/hostscan"
)

// WriteReport emits one scan report. The ocsf, ecs and cef formats describe
// detections, so a report without findings writes nothing in them.
func (w *Writer) WriteReport(r *hostscan.Report) error {
	if w.format != "json" && w.format != "text" && len(r.Findings) == 0 {
		return nil
	}
	var v any
	switch w.format {
	case "text":
		_, err := w.w.Write([]byte(reportText(r)))
		return err
	case "cef":
		_, err := w.w.Write([]byte(reportCEF(r, w.version) + "\n"))
		return err
	case "ocsf":
		v = reportOCSF(r, w.version)
	case "ecs":
		v = reportECS(r, w.version)
	default:
		v = r
	}
	enc := json.NewEncoder(w.w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func reportText(r *hostscan.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", clean(r.Title()))
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  [%s] %s  %s\n", strings.ToUpper(string(f.Level)), f.ID, f.Title)
		fmt.Fprintf(&b, "      %s\n      %s\n", clean(f.Target), clean(f.Detail))
	}
	b.WriteString("Checks:\n")
	for _, c := range r.Checks {
		line := fmt.Sprintf("  %-8s %s", c.Status, c.Name)
		if c.Note != "" {
			line += ": " + c.Note
		}
		fmt.Fprintln(&b, clean(line))
	}
	b.WriteString("\n")
	return b.String()
}

// reportSeverity is lower than the confidence: an install is not an attack.
func reportSeverity(l hostscan.Level) (severity, confidence string) {
	switch l {
	case hostscan.Confirmed:
		return "high", "high"
	case hostscan.Probable:
		return "medium", "medium"
	}
	return "low", "low"
}

func reportOCSF(r *hostscan.Report, version string) object {
	severity, confidence := reportSeverity(r.Verdict)
	ids := map[string]int{"low": 2, "medium": 3, "high": 4}
	var rules []string
	var evidences []object
	for _, f := range r.Findings {
		if !slices.Contains(rules, f.ID) {
			rules = append(rules, f.ID)
		}
		evidences = append(evidences, object{"data": f})
	}
	doc := object{
		"category_uid": 2, "category_name": "Findings",
		"class_uid": 2004, "class_name": "Detection Finding",
		"activity_id": 1, "activity_name": "Create",
		"type_uid": 200401, "type_name": "Detection Finding: Create",
		"time":        r.Time.UnixMilli(),
		"severity_id": ids[severity], "severity": strings.ToUpper(severity[:1]) + severity[1:],
		"confidence_id": ids[confidence] - 1, "confidence": strings.ToUpper(confidence[:1]) + confidence[1:],
		"status_id": 1, "status": "New",
		"is_alert": r.Verdict.Rank() >= hostscan.Probable.Rank(),
		"message":  r.Title(),
		"metadata": object{
			"version": OCSFVersion,
			"product": object{"name": "Ammit", "vendor_name": "Ammit", "version": version},
		},
		"finding_info": object{
			"uid": r.ID, "title": r.Title(), "types": []string{"artex-" + r.Kind + "-" + string(r.Verdict)},
			"analytic": object{"type_id": 1, "type": "Rule", "name": "ammit", "uid": strings.Join(rules, ",")},
		},
		"evidences": evidences,
		"unmapped":  object{"verdict": r.Verdict},
	}
	if r.Kind == "host" {
		doc["device"] = object{"hostname": r.Host, "type_id": 0, "type": "Unknown"}
	} else {
		doc["resources"] = []object{{"name": r.Host}}
	}
	return doc
}

func reportECS(r *hostscan.Report, version string) object {
	severity, _ := reportSeverity(r.Verdict)
	var ids, names []string
	for _, f := range r.Findings {
		if !slices.Contains(ids, f.ID) {
			ids, names = append(ids, f.ID), append(names, f.Title)
		}
	}
	doc := object{
		"@timestamp": r.Time.UTC().Format(time.RFC3339Nano),
		"ecs":        object{"version": ECSVersion},
		"message":    r.Title(),
		"event": object{
			"id": r.ID, "kind": "alert", "category": []string{"malware"}, "type": []string{"info"},
			"module": "ammit", "dataset": "ammit.scan",
			"severity": map[string]int{"low": 21, "medium": 47, "high": 73}[severity],
		},
		"observer": object{"product": "Ammit", "type": "scanner", "version": version},
		"rule":     object{"id": ids, "name": names},
		"ammit":    object{"scan": r},
	}
	if r.Kind == "host" {
		doc["host"] = object{"name": r.Host, "os": object{"type": strings.Replace(r.OS, "darwin", "macos", 1)}}
	} else {
		doc["server"] = object{"address": r.Host}
	}
	return doc
}
