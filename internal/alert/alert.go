// Package alert defines the finding that detections produce and outputs write.
package alert

import "time"

// Alert is one scored finding about one source address, or about one computer
// when it comes from process logs.
type Alert struct {
	ID          string      `json:"id"`
	SrcIP       string      `json:"src_ip,omitempty"`
	Host        string      `json:"host,omitempty"`
	Attribution string      `json:"attribution"`
	Score       int         `json:"score"`
	Severity    string      `json:"severity"`
	Confidence  string      `json:"confidence"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
	Events      int         `json:"events"`
	Rules       []RuleMatch `json:"rules"`
	// Closed is set in live mode on the last version of an alert, when the
	// client has gone quiet.
	Closed bool `json:"-"`
	// Repeat marks a version with newer numbers but no new rule.
	Repeat bool `json:"-"`
}

// Attributions lists the levels, weakest first.
var Attributions = []string{"automated-tooling", "artex-likely", "artex-confirmed"}

// RuleMatch is one rule's contribution to an alert.
type RuleMatch struct {
	ID        string      `json:"id"`
	Title     string      `json:"title"`
	Tier      int         `json:"tier"`
	Score     int         `json:"score"`
	Count     int         `json:"count"`
	FirstSeen time.Time   `json:"first_seen"`
	LastSeen  time.Time   `json:"last_seen"`
	Attack    []Technique `json:"attack,omitempty"`
	Samples   []Sample    `json:"samples"`
}

// Technique is a MITRE ATT&CK reference.
type Technique struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TacticID   string `json:"tactic_id"`
	TacticName string `json:"tactic_name"`
}

// Sample is one request or record that matched a rule. All of it is client-controlled.
type Sample struct {
	Time      time.Time `json:"time"`
	Source    string    `json:"source,omitempty"`
	Method    string    `json:"method,omitempty"`
	Host      string    `json:"host,omitempty"`
	URI       string    `json:"uri,omitempty"`
	Status    int       `json:"status,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	SSHClient string    `json:"ssh_client,omitempty"`
	Program   string    `json:"program,omitempty"` // arguments are left out on purpose
}

// Title is a one-line summary that states no more than the evidence supports.
func (a *Alert) Title() string {
	where := "from " + a.SrcIP
	if a.SrcIP == "" {
		where = "on " + a.Host
	}
	switch a.Attribution {
	case "artex-confirmed":
		return "ARTEX activity " + where
	case "artex-likely":
		return "Likely ARTEX activity " + where
	}
	return "Automated attack tooling " + where
}

// Techniques returns the distinct ATT&CK techniques across all rules.
func (a *Alert) Techniques() []Technique {
	var out []Technique
	seen := make(map[string]bool)
	for _, r := range a.Rules {
		for _, t := range r.Attack {
			if key := t.TacticID + t.ID; !seen[key] {
				seen[key] = true
				out = append(out, t)
			}
		}
	}
	return out
}
