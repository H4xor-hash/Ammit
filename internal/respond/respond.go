// Package respond blocks client addresses for a limited time, through the
// local firewall or a webhook. It is off by default, starts in dry-run mode
// and records everything it does.
package respond

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/notify"
	"github.com/H4xor-hash/Ammit/internal/store"
)

// Firewall is the name of the local firewall as a way to block.
const Firewall = "firewall"

// Errors a caller can tell apart.
var (
	ErrDisabled = errors.New("response actions are switched off; set response.enabled")
	ErrRefused  = errors.New("refused")
)

// Request asks for a block.
type Request struct {
	IP       string
	Via      string        // default Firewall
	Duration time.Duration // default from the config
	Reason   string
	AlertID  string
	Actor    string // for the audit trail
}

// Manager carries out blocks and ends them on time.
type Manager struct {
	cfg   config.Response
	never []netip.Prefix
	store *store.Store
	log   func(string, ...any)
	posts map[string]func(context.Context, notify.Message) error
	fw    firewall
	now   func() time.Time

	mu    sync.Mutex // one change at a time
	ready bool       // the firewall is set up

	retryMu sync.Mutex
	retry   map[string]retry // failed unblocks, by action

	full bool // said that no more automatic blocks are made
}

type retry struct {
	at   time.Time
	wait time.Duration
}

// maxAutomatic is how many addresses can be blocked automatically at a time. A
// client with many addresses must not fill the firewall.
const maxAutomatic = 1000

// New prepares the ways to block. protected adds to response.never_block.
func New(ctx context.Context, cfg config.Response, protected []netip.Prefix, st *store.Store, log func(string, ...any)) (*Manager, error) {
	fw, err := systemFirewall()
	if err != nil {
		log("response: blocking through the firewall is not possible: %v", err)
	}
	return newManager(ctx, cfg, protected, st, log, fw)
}

func newManager(ctx context.Context, cfg config.Response, protected []netip.Prefix, st *store.Store, log func(string, ...any), fw firewall) (*Manager, error) {
	m := &Manager{cfg: cfg, store: st, log: log, fw: fw, now: time.Now, posts: make(map[string]func(context.Context, notify.Message) error), retry: make(map[string]retry)}
	m.never = slices.Concat(config.Prefixes(cfg.NeverBlock), protected)
	for _, w := range cfg.Webhooks {
		var err error
		if m.posts[w.Name], err = notify.Poster(w); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// own tells whether the address belongs to this computer. Addresses change, so
// it looks each time.
func own(ip netip.Addr) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		if !ok {
			return false
		}
		mine, _ := netip.AddrFromSlice(n.IP)
		return mine.Unmap() == ip
	}), err
}

// check returns the address, or why it must not be blocked.
func (m *Manager) check(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" {
		return ip, fmt.Errorf("%w: %q is not an IP address", ErrRefused, text)
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ip, fmt.Errorf("%w: %s is a special address", ErrRefused, ip)
	}
	for _, p := range m.never {
		if p.Contains(ip) {
			return ip, fmt.Errorf("%w: %s is on the never-block list (%s)", ErrRefused, ip, p)
		}
	}
	if mine, err := own(ip); mine || err != nil {
		return ip, fmt.Errorf("%w: %s belongs to this computer, or that could not be checked", ErrRefused, ip)
	}
	return ip, nil
}

func active(a *store.Action) bool { return a.State == "active" }

// Block blocks an address, or extends the block it already has.
func (m *Manager) Block(ctx context.Context, r Request) (*store.Action, error) {
	if !m.cfg.Enabled {
		return nil, ErrDisabled
	}
	if r.Via == "" {
		r.Via = Firewall
	}
	if r.Duration == 0 {
		r.Duration = m.cfg.Duration
	}
	ip, err := m.check(r.IP)
	if err == nil && (r.Duration < time.Minute || r.Duration > m.cfg.MaxDuration) {
		err = fmt.Errorf("%w: the duration must be from 1m to %s", ErrRefused, m.cfg.MaxDuration)
	}
	if err == nil && r.Via != Firewall && m.posts[r.Via] == nil {
		err = fmt.Errorf("%w: no response webhook called %q", ErrRefused, r.Via)
	}
	if err != nil {
		m.record(r.Actor, "block refused", r.IP, err.Error())
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	a := store.Action{
		ID: rand.Text(), Type: "block_ip", IP: ip.String(), Via: r.Via, State: "active", DryRun: m.cfg.DryRun,
		Reason: r.Reason, AlertID: r.AlertID, Created: now, Expires: now.Add(r.Duration),
	}
	// Replace an earlier block, so that one address never has two.
	for _, old := range m.store.Actions(-1, func(o *store.Action) bool { return active(o) && o.IP == a.IP && o.Via == a.Via }) {
		if err := m.end(ctx, *old, r.Actor, "replaced by a new block"); err != nil {
			return nil, err
		}
	}
	if err := m.apply(ctx, a, true); err != nil {
		a.State, a.Error, a.Ended = "failed", err.Error(), &now
	}
	if err := m.store.PutAction(a); err != nil {
		m.log("response: %v", err)
	}
	m.record(r.Actor, label("block", a), a.IP, fmt.Sprintf("action %s via %s until %s %s", a.ID, a.Via, a.Expires.Format(time.RFC3339), a.Error))
	if a.State == "failed" {
		return &a, errors.New(a.Error)
	}
	return &a, nil
}

func label(what string, a store.Action) string {
	if a.State == "failed" {
		what += " failed"
	}
	if a.DryRun {
		what += " (dry run)"
	}
	return what
}

// apply starts or ends a block. A dry run stops short of doing it.
func (m *Manager) apply(ctx context.Context, a store.Action, start bool) error {
	if a.DryRun {
		return nil
	}
	if a.Via != Firewall {
		event := map[bool]string{true: "block", false: "unblock"}[start]
		body, err := json.Marshal(map[string]any{"action": event, "ip": a.IP, "action_id": a.ID, "alert_id": a.AlertID, "reason": a.Reason, "expires": a.Expires})
		if err != nil {
			return err
		}
		post := m.posts[a.Via]
		if post == nil {
			return fmt.Errorf("no response webhook called %q any more", a.Via)
		}
		return post(ctx, notify.Message{Event: "action", Body: body})
	}
	if m.fw == nil {
		return errors.New("no supported firewall on this computer")
	}
	ip, err := netip.ParseAddr(a.IP)
	if err != nil {
		return err
	}
	if start {
		// Set up at the first block, and again when a block fails, because
		// someone may have removed the table meanwhile.
		if m.ready {
			if m.fw.block(ctx, ip, a.Expires.Sub(m.now())) == nil {
				return nil
			}
		}
		if err := m.fw.setup(ctx); err != nil {
			return err
		}
		m.ready = true
		return m.fw.block(ctx, ip, a.Expires.Sub(m.now()))
	}
	return m.fw.unblock(ctx, ip)
}

// end reverts one action. When that fails the action stays active, so it is
// tried again, less and less often.
func (m *Manager) end(ctx context.Context, a store.Action, actor, why string) error {
	err := m.apply(ctx, a, false)
	m.retryMu.Lock()
	if err != nil {
		r := m.retry[a.ID]
		r.wait = min(max(2*r.wait, time.Second), 5*time.Minute)
		r.at = m.now().Add(r.wait)
		m.retry[a.ID] = r
	} else {
		delete(m.retry, a.ID)
	}
	m.retryMu.Unlock()
	if err != nil {
		if a.Error != err.Error() {
			a.Error = err.Error()
			m.store.PutAction(a)
			m.record(actor, "unblock failed", a.IP, "action "+a.ID+": "+a.Error)
			m.log("response: could not unblock %s, will try again: %v", a.IP, err)
		}
		return fmt.Errorf("could not unblock %s: %w", a.IP, err)
	}
	now := m.now().UTC()
	a.State, a.Ended, a.Error = "reverted", &now, ""
	if err := m.store.PutAction(a); err != nil {
		m.log("response: %v", err)
	}
	m.record(actor, label("unblock", a), a.IP, "action "+a.ID+": "+why)
	return nil
}

// Revert ends a block early.
func (m *Manager) Revert(ctx context.Context, id, actor string) (*store.Action, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	found := m.store.Actions(1, func(a *store.Action) bool { return a.ID == id })
	if len(found) == 0 {
		return nil, store.ErrNotFound
	}
	if !active(found[0]) {
		return found[0], nil
	}
	if err := m.end(ctx, *found[0], actor, "on request"); err != nil {
		return nil, err
	}
	return m.store.Actions(1, func(a *store.Action) bool { return a.ID == id })[0], nil
}

// Expire ends the blocks whose time is over.
func (m *Manager) Expire(ctx context.Context) {
	now := m.now()
	m.finish(ctx, "time is over", func(a *store.Action) bool {
		m.retryMu.Lock()
		defer m.retryMu.Unlock()
		return active(a) && !now.Before(a.Expires) && !now.Before(m.retry[a.ID].at)
	})
}

// Close ends every block, because nothing would end them later. What ctx leaves
// no time for stays active in the store, and ends after the next start.
func (m *Manager) Close(ctx context.Context) {
	m.finish(ctx, "the program is stopping", active)
}

func (m *Manager) finish(ctx context.Context, why string, which func(*store.Action) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var calls sync.WaitGroup
	defer calls.Wait()
	slots := make(chan struct{}, 16)
	for _, a := range m.store.Actions(-1, which) {
		if a.Via == Firewall || a.DryRun {
			m.end(ctx, *a, "system", why)
			continue
		}
		slots <- struct{}{} // one webhook that does not answer must not hold up the others
		calls.Go(func() {
			m.end(ctx, *a, "system", why)
			<-slots
		})
	}
}

// Automatic blocks the client of an alert when the config says so. A client
// that is already blocked is left alone.
func (m *Manager) Automatic(ctx context.Context, a *alert.Alert) {
	auto := m.cfg.Automatic
	if !auto.Enabled || a.Closed || a.SrcIP == "" ||
		slices.Index(alert.Attributions, a.Attribution) < slices.Index(alert.Attributions, auto.MinAttribution) {
		return
	}
	if len(m.store.Actions(1, func(o *store.Action) bool { return active(o) && o.IP == a.SrcIP && o.Via == auto.Via })) > 0 {
		return
	}
	if _, err := m.check(a.SrcIP); err != nil && a.Repeat {
		return // recorded the first time
	}
	if n := len(m.store.Actions(maxAutomatic, active)); n >= maxAutomatic {
		if !m.full {
			m.log("response: %d addresses are blocked, so no more are blocked automatically for now", n)
		}
		m.full = true
		return
	}
	m.full = false
	if _, err := m.Block(ctx, Request{IP: a.SrcIP, Via: auto.Via, Reason: a.Title(), AlertID: a.ID, Actor: "automatic"}); err != nil {
		m.log("response: %s was not blocked: %v", a.SrcIP, err)
	}
}

func (m *Manager) record(actor, event, target, detail string) {
	if err := m.store.Record(actor, event, target, detail); err != nil {
		m.log("audit trail: %v", err)
	}
}
