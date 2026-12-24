// Package output writes alerts in the formats other systems read.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/alert"
)

// Schema versions the machine formats follow.
const (
	OCSFVersion = "1.5.0"
	ECSVersion  = "8.17.0"
)

// Formats lists the accepted output format names.
var Formats = []string{"text", "json", "ocsf", "ecs", "cef"}

// Writer writes alerts one at a time.
type Writer struct {
	w       io.Writer
	format  string
	version string
}

// New returns a writer. version is the product version to report.
func New(w io.Writer, format, version string) (*Writer, error) {
	if !slices.Contains(Formats, format) {
		return nil, fmt.Errorf("unknown output format %q (want one of %s)", format, strings.Join(Formats, ", "))
	}
	return &Writer{w: w, format: format, version: version}, nil
}

// Write emits one alert: a JSON object on its own line, or a text block.
func (w *Writer) Write(a *alert.Alert) error {
	var v any
	switch w.format {
	case "text":
		_, err := io.WriteString(w.w, text(a))
		return err
	case "cef":
		_, err := io.WriteString(w.w, cef(a, w.version)+"\n")
		return err
	case "ocsf":
		v = ocsf(a, w.version)
	case "ecs":
		v = ecs(a, w.version)
	default:
		v = a
	}
	enc := json.NewEncoder(w.w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func text(a *alert.Alert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s\n", strings.ToUpper(a.Severity), clean(a.Title()))
	fmt.Fprintf(&b, "  attribution %s, score %d, confidence %s, %d matching requests\n", a.Attribution, a.Score, a.Confidence, a.Events)
	if !a.FirstSeen.IsZero() {
		fmt.Fprintf(&b, "  from %s to %s\n", a.FirstSeen.UTC().Format(time.RFC3339), a.LastSeen.UTC().Format(time.RFC3339))
	}
	for _, r := range a.Rules {
		fmt.Fprintf(&b, "  %s  %s (%d)\n", r.ID, r.Title, r.Count)
		if len(r.Samples) > 0 {
			s := r.Samples[0]
			switch {
			case s.SSHClient != "":
				fmt.Fprintf(&b, "           e.g. SSH client %s\n", clean(s.SSHClient))
			case s.Program != "":
				fmt.Fprintf(&b, "           e.g. program %s\n", clean(s.Program))
			default:
				fmt.Fprintf(&b, "           e.g. %s  UA: %s\n", clean(strings.TrimSpace(s.Method+" "+s.URI)), clean(s.UserAgent))
			}
		}
	}
	b.WriteString("\n")
	return b.String()
}

// clean makes client-controlled text safe for a terminal and bounds its length.
func clean(s string) string {
	q := fmt.Sprintf("%+q", s)
	q = q[1 : len(q)-1]
	q = strings.ReplaceAll(q, `\"`, `"`)
	if len(q) > 160 {
		q = q[:160] + "..."
	}
	return q
}

type object = map[string]any

func ocsf(a *alert.Alert, version string) object {
	severity := map[string]int{"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	confidence := map[string]int{"low": 1, "medium": 2, "high": 3}
	title := func(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

	endpoint := object{"ip": a.SrcIP}
	if a.Host != "" {
		endpoint = object{"hostname": a.Host}
	} else if _, err := netip.ParseAddr(a.SrcIP); err != nil {
		endpoint = object{"name": a.SrcIP}
	}
	var attacks, evidences []object
	for _, t := range a.Techniques() {
		attack := object{"tactic": object{"uid": t.TacticID, "name": t.TacticName}}
		if parent, _, sub := strings.Cut(t.ID, "."); sub {
			attack["technique"] = object{"uid": parent}
			attack["sub_technique"] = object{"uid": t.ID, "name": t.Name}
		} else {
			attack["technique"] = object{"uid": t.ID, "name": t.Name}
		}
		attacks = append(attacks, attack)
	}
	var ids []string
	for _, r := range a.Rules {
		ids = append(ids, r.ID)
		for _, s := range r.Samples {
			request := object{}
			set(request, "http_method", s.Method)
			set(request, "user_agent", s.UserAgent)
			if s.URI != "" {
				url := object{"url_string": s.URI}
				set(url, "hostname", s.Host)
				request["url"] = url
			}
			evidence := object{
				"src_endpoint": endpoint,
				"data":         object{"rule_id": r.ID, "rule_title": r.Title, "time": s.Time.UTC().Format(time.RFC3339Nano), "source": s.Source},
			}
			if len(request) > 0 {
				evidence["http_request"] = request
			}
			if s.Program != "" {
				evidence["process"] = object{"name": s.Program}
			}
			if s.Status != 0 {
				evidence["http_response"] = object{"code": s.Status}
			}
			evidences = append(evidences, evidence)
		}
	}
	info := object{
		"uid": a.ID, "title": a.Title(), "types": []string{a.Attribution},
		"first_seen_time": a.FirstSeen.UnixMilli(), "last_seen_time": a.LastSeen.UnixMilli(),
		"analytic": object{"type_id": 1, "type": "Rule", "name": "ammit", "uid": strings.Join(ids, ",")},
	}
	if len(attacks) > 0 {
		info["attacks"] = attacks
	}
	return object{
		"category_uid": 2, "category_name": "Findings",
		"class_uid": 2004, "class_name": "Detection Finding",
		"activity_id": 1, "activity_name": "Create",
		"type_uid": 200401, "type_name": "Detection Finding: Create",
		"time":        a.LastSeen.UnixMilli(),
		"severity_id": severity[a.Severity], "severity": title(a.Severity),
		"confidence_id": confidence[a.Confidence], "confidence": title(a.Confidence),
		"status_id": 1, "status": "New",
		"is_alert": true,
		"message":  a.Title(),
		"metadata": object{
			"version": OCSFVersion,
			"product": object{"name": "Ammit", "vendor_name": "Ammit", "version": version},
		},
		"finding_info": info,
		"evidences":    evidences,
		"unmapped":     object{"score": a.Score, "attribution": a.Attribution, "matching_requests": a.Events},
	}
}

func ecs(a *alert.Alert, version string) object {
	severity := map[string]int{"informational": 1, "low": 21, "medium": 47, "high": 73, "critical": 99}
	source := object{"address": a.SrcIP}
	if _, err := netip.ParseAddr(a.SrcIP); err == nil {
		source["ip"] = a.SrcIP
	}
	var ids, names, agents []string
	for _, r := range a.Rules {
		ids = append(ids, r.ID)
		names = append(names, r.Title)
		for _, s := range r.Samples {
			if s.UserAgent != "" && !slices.Contains(agents, s.UserAgent) {
				agents = append(agents, s.UserAgent)
			}
		}
	}
	doc := object{
		"@timestamp": a.LastSeen.UTC().Format(time.RFC3339Nano),
		"ecs":        object{"version": ECSVersion},
		"message":    a.Title(),
		"event": object{
			"id": a.ID, "kind": "alert", "category": []string{"intrusion_detection"}, "type": []string{"info"},
			"module": "ammit", "dataset": "ammit.alert",
			"severity": severity[a.Severity], "risk_score": a.Score,
			"start": a.FirstSeen.UTC().Format(time.RFC3339Nano), "end": a.LastSeen.UTC().Format(time.RFC3339Nano),
		},
		"observer": object{"product": "Ammit", "type": "ids", "version": version},
		"rule":     object{"id": ids, "name": names},
		"ammit":    a,
	}
	if a.Host != "" {
		doc["host"] = object{"name": a.Host}
	} else {
		doc["source"] = source
	}
	if len(agents) > 0 {
		doc["user_agent"] = object{"original": agents}
	}
	if techniques := a.Techniques(); len(techniques) > 0 {
		var tid, tname, sid, sname, tacticID, tacticName []string
		add := func(list *[]string, v string) {
			if !slices.Contains(*list, v) {
				*list = append(*list, v)
			}
		}
		for _, t := range techniques {
			parent, _, sub := strings.Cut(t.ID, ".")
			add(&tid, parent)
			if sub {
				add(&sid, t.ID)
				add(&sname, t.Name)
			} else {
				add(&tname, t.Name)
			}
			add(&tacticID, t.TacticID)
			add(&tacticName, t.TacticName)
		}
		technique := object{"id": tid}
		if len(tname) > 0 {
			technique["name"] = tname
		}
		if len(sid) > 0 {
			technique["subtechnique"] = object{"id": sid, "name": sname}
		}
		doc["threat"] = object{
			"framework": "MITRE ATT&CK", "technique": technique,
			"tactic": object{"id": tacticID, "name": tacticName},
		}
	}
	return doc
}

func set(o object, key, value string) {
	if value != "" {
		o[key] = value
	}
}
