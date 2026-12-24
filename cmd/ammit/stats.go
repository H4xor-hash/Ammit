package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/detect"
)

// table counts clients for "replay -stats". A client is counted once, however
// many sessions it had.
type table struct {
	minScore int
	clients  map[string]bool
	levels   map[string]map[string]bool // attribution -> clients with an alert
	matched  map[string]map[string]bool // rule -> clients it matched
	alerted  map[string]map[string]bool // rule -> clients it matched in an alert
}

func newTable(minScore int) *table {
	return &table{minScore, map[string]bool{}, map[string]map[string]bool{}, map[string]map[string]bool{}, map[string]map[string]bool{}}
}

func (t *table) add(a *alert.Alert) {
	client := a.SrcIP
	if client == "" {
		client = a.Host
	}
	put := func(m map[string]map[string]bool, key string) {
		if m[key] == nil {
			m[key] = map[string]bool{}
		}
		m[key][client] = true
	}
	if a.Score >= t.minScore {
		put(t.levels, a.Attribution)
	}
	for _, r := range a.Rules {
		put(t.matched, r.ID)
		if a.Score >= t.minScore {
			put(t.alerted, r.ID)
		}
	}
}

func (t *table) print(w io.Writer, rules []*detect.Rule) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	share := func(n int) string {
		if len(t.clients) == 0 {
			return "-"
		}
		return fmt.Sprintf("%.2f%%", 100*float64(n)/float64(len(t.clients)))
	}
	fmt.Fprintf(tw, "Clients\t%d\n\nALERTS AT SCORE %d\tCLIENTS\tSHARE\n", len(t.clients), t.minScore)
	for _, level := range []detect.Attribution{detect.ArtexConfirmed, detect.ArtexLikely, detect.AutomatedTooling} {
		n := len(t.levels[string(level)])
		fmt.Fprintf(tw, "%s\t%d\t%s\n", level, n, share(n))
	}
	fmt.Fprint(tw, "\nRULE\tMATCHED\tSHARE\tIN ALERTS\tTITLE\n")
	for _, r := range rules {
		if n := len(t.matched[r.ID]); n > 0 {
			fmt.Fprintf(tw, "%s\t%d\t%s\t%d\t%s\n", r.ID, n, share(n), len(t.alerted[r.ID]), r.Title)
		}
	}
	return tw.Flush()
}
