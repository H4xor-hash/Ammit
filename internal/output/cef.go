package output

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/hostscan"
)

var cefSeverity = map[string]int{"informational": 1, "low": 3, "medium": 6, "high": 8, "critical": 10}

func cefLine(version, id, name string, severity int, fields [][2]string) string {
	header := strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\n", " ", "\r", " ")
	escape := strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`)
	printable := func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|Ammit|Ammit|%s|%s|%s|%d|", header.Replace(version), header.Replace(id), header.Replace(name), severity)
	sep := ""
	for _, f := range fields {
		if f[1] != "" {
			b.WriteString(sep + f[0] + "=" + strings.Map(printable, escape.Replace(f[1])))
			sep = " "
		}
	}
	return b.String()
}

func millis(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return strconv.FormatInt(t.UnixMilli(), 10)
}

func cef(a *alert.Alert, version string) string {
	best, ids := alert.RuleMatch{}, []string{}
	for _, r := range a.Rules {
		ids = append(ids, r.ID)
		if r.Score > best.Score {
			best = r
		}
	}
	fields := [][2]string{{"externalId", a.ID}}
	switch _, err := netip.ParseAddr(a.SrcIP); {
	case a.Host != "":
		fields = append(fields, [2]string{"dhost", a.Host})
	case err == nil:
		fields = append(fields, [2]string{"src", a.SrcIP})
	default:
		fields = append(fields, [2]string{"shost", a.SrcIP})
	}
	fields = append(fields, [][2]string{
		{"start", millis(a.FirstSeen)}, {"end", millis(a.LastSeen)},
		{"cnt", strconv.Itoa(a.Events)},
		{"cs1Label", "attribution"}, {"cs1", a.Attribution},
		{"cs2Label", "rules"}, {"cs2", strings.Join(ids, ",")},
		{"cn1Label", "score"}, {"cn1", strconv.Itoa(a.Score)},
	}...)
	if len(best.Samples) > 0 {
		s := best.Samples[0]
		fields = append(fields, [][2]string{{"requestMethod", s.Method}, {"request", s.URI}, {"requestClientApplication", s.UserAgent}, {"sproc", s.Program}}...)
	}
	return cefLine(version, best.ID, a.Title(), cefSeverity[a.Severity], fields)
}

func reportCEF(r *hostscan.Report, version string) string {
	severity, _ := reportSeverity(r.Verdict)
	var ids []string
	for _, f := range r.Findings {
		ids = append(ids, f.ID)
	}
	return cefLine(version, r.Findings[0].ID, r.Title(), cefSeverity[severity], [][2]string{
		{"externalId", r.ID}, {"dhost", r.Host}, {"rt", millis(r.Time)},
		{"cs1Label", "verdict"}, {"cs1", string(r.Verdict)}, {"cs2Label", "findings"}, {"cs2", strings.Join(ids, ",")},
		{"filePath", r.Findings[0].Target},
	})
}
