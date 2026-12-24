package respond

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/store"
)

// fakeRun records commands instead of running them. No test touches a real firewall.
type fakeRun struct {
	calls []string
	fail  bool
	err   error // for commands that remove
}

func (f *fakeRun) run(_ context.Context, stdin, name string, args ...string) error {
	f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")+"\n"+stdin))
	if f.fail {
		return errors.New("not permitted")
	}
	if slices.ContainsFunc(args, func(a string) bool { return a == "-D" || a == "delete" }) {
		return f.err
	}
	return nil
}

func manager(t *testing.T, change func(*config.Response)) (*Manager, *fakeRun, *store.Store) {
	t.Helper()
	cfg := config.Default().Response
	cfg.Enabled, cfg.DryRun = true, false
	if change != nil {
		change(&cfg)
	}
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeRun{}
	m, err := newManager(context.Background(), cfg, nil, st, t.Logf, iptables{fake.run})
	if err != nil {
		t.Fatal(err)
	}
	return m, fake, st
}

func TestBlockExpiresAndReverts(t *testing.T) {
	ctx := context.Background()
	m, fake, st := manager(t, nil)
	now := time.Now()
	m.now = func() time.Time { return now }
	a, err := m.Block(ctx, Request{IP: "::ffff:192.0.2.1", Actor: "api"})
	if err != nil || a.State != "active" || a.IP != "192.0.2.1" {
		t.Fatalf("%+v, %v", a, err)
	}
	const rule = " PREROUTING -s 192.0.2.1 -m comment --comment ammit -j DROP"
	now = now.Add(59 * time.Minute)
	m.Expire(ctx)
	if len(fake.calls) != 1 || fake.calls[0] != "iptables -w -t raw -I"+rule {
		t.Fatalf("calls = %q", fake.calls)
	}
	now = now.Add(time.Minute)
	fake.fail = true
	m.Expire(ctx) // a failed revert is tried again
	fake.fail = false
	m.Expire(ctx) // too early to try again
	now = now.Add(time.Second)
	m.Expire(ctx)
	m.Expire(ctx)
	if len(fake.calls) != 3 || fake.calls[2] != "iptables -w -t raw -D"+rule {
		t.Errorf("calls = %q", fake.calls)
	}
	if got := st.Actions(1, nil)[0]; got.State != "reverted" || got.Ended == nil || got.Error != "" {
		t.Errorf("action = %+v", got)
	}

	b, _ := m.Block(ctx, Request{IP: "2001:db8::1"})
	if got, err := m.Revert(ctx, b.ID, "api"); err != nil || got.State != "reverted" {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := m.Revert(ctx, "none", "api"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown action: %v", err)
	}
	m.Block(ctx, Request{IP: "192.0.2.9"})
	m.Block(ctx, Request{IP: "192.0.2.9"}) // replaces the first
	m.Close(ctx)
	if left := st.Actions(-1, active); len(left) != 0 {
		t.Errorf("still active after close: %+v", left)
	}
	adds, removes := 0, 0
	for _, c := range fake.calls {
		adds += strings.Count(c, " -I ")
		removes += strings.Count(c, " -D ")
	}
	if adds != 4 || removes != 5 { // one removal failed on purpose
		t.Errorf("%d rules added and %d removed: %q", adds, removes, fake.calls)
	}
}

func TestRefusals(t *testing.T) {
	m, fake, st := manager(t, func(c *config.Response) {
		c.NeverBlock = []config.Prefix{{Prefix: netip.MustParsePrefix("198.51.100.0/24")}}
	})
	for _, r := range []Request{
		{IP: "127.0.0.1"}, {IP: "::1"}, {IP: "0.0.0.0"}, {IP: "224.0.0.1"}, {IP: "169.254.1.1"}, {IP: "198.51.100.7"},
		{IP: "::ffff:198.51.100.7"}, {IP: "192.0.2.0/24"}, {IP: "x; reboot"}, {IP: "fe80::1%en0"},
		{IP: "192.0.2.1", Duration: time.Second}, {IP: "192.0.2.1", Duration: 48 * time.Hour}, {IP: "192.0.2.1", Via: "nowhere"},
	} {
		if _, err := m.Block(context.Background(), r); !errors.Is(err, ErrRefused) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if len(fake.calls) != 0 || len(st.AuditTrail(100)) != 13 {
		t.Errorf("calls %q, %d audit entries", fake.calls, len(st.AuditTrail(100)))
	}
	off, _, _ := manager(t, func(c *config.Response) { c.Enabled = false })
	if _, err := off.Block(context.Background(), Request{IP: "192.0.2.1"}); !errors.Is(err, ErrDisabled) {
		t.Errorf("switched off: %v", err)
	}
}

func TestDryRunAndFailure(t *testing.T) {
	m, fake, st := manager(t, func(c *config.Response) { c.DryRun = true })
	a, err := m.Block(context.Background(), Request{IP: "192.0.2.1"})
	if err != nil || !a.DryRun || len(fake.calls) != 0 || st.AuditTrail(1)[0].Event != "block (dry run)" {
		t.Errorf("%+v, %v, calls %q", a, err, fake.calls)
	}
	m, fake, _ = manager(t, nil)
	fake.fail = true
	if a, err := m.Block(context.Background(), Request{IP: "192.0.2.1"}); err == nil || a.State != "failed" {
		t.Errorf("%+v, %v", a, err)
	}
}

func TestAutomatic(t *testing.T) {
	m, fake, _ := manager(t, func(c *config.Response) { c.Automatic.Enabled = true })
	for _, a := range []alert.Alert{
		{SrcIP: "192.0.2.1", Attribution: "artex-likely"}, {SrcIP: "192.0.2.2", Attribution: "artex-confirmed"},
		{SrcIP: "192.0.2.2", Attribution: "artex-confirmed"}, {Host: "web1", Attribution: "artex-confirmed"},
		{SrcIP: "192.0.2.3", Attribution: "artex-confirmed", Closed: true},
	} {
		m.Automatic(context.Background(), &a)
	}
	if len(fake.calls) != 1 || !strings.Contains(fake.calls[0], "192.0.2.2") {
		t.Errorf("calls = %q", fake.calls)
	}
}

func TestWebhookResponse(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(data))
	}))
	defer server.Close()
	m, fake, _ := manager(t, func(c *config.Response) { c.Webhooks = []config.Webhook{{Name: "edge", URL: server.URL}} })
	if _, err := m.Block(context.Background(), Request{IP: "192.0.2.1", Via: "edge"}); err != nil {
		t.Fatal(err)
	}
	m.Close(context.Background())
	if len(bodies) != 2 || !strings.Contains(bodies[0], `"action":"block"`) || !strings.Contains(bodies[1], `"action":"unblock"`) || len(fake.calls) != 0 {
		t.Errorf("bodies %q, calls %q", bodies, fake.calls)
	}
}

// The commands follow each firewall's documentation.
func TestFirewallCommands(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	all := func(string) bool { return true }
	for _, tt := range []struct {
		goos string
		has  func(string) bool
		want string // the block and unblock commands
	}{
		{"linux", all, "nft add element inet ammit blocked4 { 192.0.2.1 timeout 3600s }|nft delete element inet ammit blocked4 { 192.0.2.1 }"},
		{"darwin", all, "pfctl -q -a com.apple/ammit -t ammit -T add 192.0.2.1|pfctl -q -a com.apple/ammit -t ammit -T delete 192.0.2.1"},
		{"windows", all, "netsh advfirewall firewall add rule name=ammit 192.0.2.1 dir=in action=block remoteip=192.0.2.1|netsh advfirewall firewall delete rule name=ammit 192.0.2.1"},
	} {
		fake := &fakeRun{}
		fw, err := newFirewall(fake.run, tt.goos, tt.has)
		if err != nil {
			t.Fatal(err)
		}
		fw.block(context.Background(), ip, time.Hour)
		fw.unblock(context.Background(), ip)
		if got := strings.Join(fake.calls, "|"); got != tt.want {
			t.Errorf("%s: %q", tt.goos, got)
		}
	}
	if _, err := newFirewall(nil, "linux", func(string) bool { return false }); err == nil {
		t.Error("a system without firewall tools was accepted")
	}
}

func TestRuleRemovedByHand(t *testing.T) {
	m, fake, _ := manager(t, nil)
	fake.err = errors.New("iptables: exit status 1: iptables: Bad rule (does a matching rule exist in that chain?).")
	m.Block(context.Background(), Request{IP: "192.0.2.1"})
	if a, err := m.Block(context.Background(), Request{IP: "192.0.2.1"}); err != nil || a.State != "active" {
		t.Errorf("%+v, %v", a, err)
	}
}

// The local firewall is only touched for a block that uses it.
func TestSetupIsLate(t *testing.T) {
	m, fake, _ := manager(t, nil)
	m.fw = pf{fake.run}
	if len(fake.calls) != 0 {
		t.Errorf("calls before the first block: %q", fake.calls)
	}
	m.Block(context.Background(), Request{IP: "192.0.2.1"})
	m.Block(context.Background(), Request{IP: "192.0.2.2"})
	if n := strings.Count(strings.Join(fake.calls, "\n"), "-E"); n != 1 || len(fake.calls) != 4 {
		t.Errorf("calls = %q", fake.calls)
	}
}

func TestAutomaticLimit(t *testing.T) {
	m, _, st := manager(t, func(c *config.Response) { c.Automatic.Enabled = true })
	for i := range maxAutomatic + 50 {
		m.Automatic(context.Background(), &alert.Alert{SrcIP: fmt.Sprintf("2001:db8::%x", i+1), Attribution: "artex-confirmed"})
	}
	if n := len(st.Actions(-1, active)); n != maxAutomatic {
		t.Errorf("%d blocks", n)
	}
	m.Close(context.Background())
	if n := len(st.Actions(-1, active)); n != 0 {
		t.Errorf("%d blocks left", n)
	}
}

func TestSlowWebhooksEndTogether(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); strings.Contains(string(body), "unblock") {
			time.Sleep(200 * time.Millisecond)
		}
	}))
	defer server.Close()
	m, _, st := manager(t, func(c *config.Response) { c.Webhooks = []config.Webhook{{Name: "edge", URL: server.URL}} })
	for i := range 16 {
		m.Block(context.Background(), Request{IP: fmt.Sprintf("192.0.2.%d", i+1), Via: "edge"})
	}
	begin := time.Now()
	m.Close(context.Background())
	if took := time.Since(begin); took > 2*time.Second || len(st.Actions(-1, active)) != 0 {
		t.Errorf("took %s, %d left", took, len(st.Actions(-1, active)))
	}
}
