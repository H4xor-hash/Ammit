package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// runner runs a program with text on its standard input.
type runner func(ctx context.Context, stdin, name string, args ...string) error

func runProgram(ctx context.Context, stdin, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), "LC_ALL=C") // gone reads the messages
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// firewall drops traffic from an address. Every rule it makes is in a table,
// anchor or name of its own, so that other rules stay as they are.
type firewall interface {
	name() string
	setup(context.Context) error
	block(context.Context, netip.Addr, time.Duration) error
	unblock(context.Context, netip.Addr) error
}

// gone turns the error of removing something that is not there into success. A
// restart or the operator can have removed it.
func gone(err error, messages ...string) error {
	for _, m := range messages {
		if err != nil && strings.Contains(err.Error(), m) {
			return nil
		}
	}
	return err
}

// newFirewall picks the one this system has.
func newFirewall(run runner, goos string, has func(program string) bool) (firewall, error) {
	switch goos {
	case "linux":
		if has("nft") {
			return nftables{run}, nil
		}
		if has("iptables") {
			return iptables{run}, nil
		}
		return nil, errors.New("neither nft nor iptables is installed")
	case "darwin":
		return pf{run}, nil
	case "windows":
		return windowsFirewall{run}, nil
	}
	return nil, fmt.Errorf("no supported firewall on %s", goos)
}

func systemFirewall() (firewall, error) {
	return newFirewall(runProgram, runtime.GOOS, func(program string) bool {
		_, err := exec.LookPath(program)
		return err == nil
	})
}

func family(ip netip.Addr) string {
	if ip.Is4() {
		return "4"
	}
	return "6"
}

// nftables keeps addresses in sets whose entries end by themselves. The hook
// is before routing, so it also covers published container ports.
type nftables struct{ run runner }

func (nftables) name() string { return "nftables" }

func (f nftables) setup(ctx context.Context) error {
	return f.run(ctx, `add table inet ammit
add set inet ammit blocked4 { type ipv4_addr; flags timeout; }
add set inet ammit blocked6 { type ipv6_addr; flags timeout; }
add chain inet ammit incoming { type filter hook prerouting priority -300; policy accept; }
flush chain inet ammit incoming
add rule inet ammit incoming ip saddr @blocked4 drop
add rule inet ammit incoming ip6 saddr @blocked6 drop
`, "nft", "-f", "-")
}

func (f nftables) block(ctx context.Context, ip netip.Addr, d time.Duration) error {
	return f.run(ctx, "", "nft", "add", "element", "inet", "ammit", "blocked"+family(ip),
		fmt.Sprintf("{ %s timeout %ds }", ip, int(d.Seconds())))
}

func (f nftables) unblock(ctx context.Context, ip netip.Addr) error {
	return gone(f.run(ctx, "", "nft", "delete", "element", "inet", "ammit", "blocked"+family(ip), fmt.Sprintf("{ %s }", ip)),
		"No such file or directory")
}

type iptables struct{ run runner }

func (iptables) name() string { return "iptables" }

func (iptables) setup(context.Context) error { return nil }

func (f iptables) rule(ctx context.Context, op string, ip netip.Addr) error {
	program := "iptables"
	if ip.Is6() {
		program = "ip6tables"
	}
	return f.run(ctx, "", program, "-w", "-t", "raw", op, "PREROUTING", "-s", ip.String(),
		"-m", "comment", "--comment", "ammit", "-j", "DROP")
}

func (f iptables) block(ctx context.Context, ip netip.Addr, _ time.Duration) error {
	return f.rule(ctx, "-I", ip)
}

func (f iptables) unblock(ctx context.Context, ip netip.Addr) error {
	return gone(f.rule(ctx, "-D", ip), "Bad rule", "does a matching rule exist")
}

// pf uses an anchor that the configuration shipped with macOS already calls.
type pf struct{ run runner }

const pfAnchor = "com.apple/ammit"

func (pf) name() string { return "pf" }

func (f pf) setup(ctx context.Context) error {
	if err := f.run(ctx, "table <ammit> persist\nblock drop in quick from <ammit> to any\n", "pfctl", "-q", "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}
	return f.run(ctx, "", "pfctl", "-q", "-E")
}

func (f pf) block(ctx context.Context, ip netip.Addr, _ time.Duration) error {
	return f.run(ctx, "", "pfctl", "-q", "-a", pfAnchor, "-t", "ammit", "-T", "add", ip.String())
}

func (f pf) unblock(ctx context.Context, ip netip.Addr) error {
	return gone(f.run(ctx, "", "pfctl", "-q", "-a", pfAnchor, "-t", "ammit", "-T", "delete", ip.String()), "Table does not exist")
}

type windowsFirewall struct{ run runner }

func (windowsFirewall) name() string { return "Windows Firewall" }

func (windowsFirewall) setup(context.Context) error { return nil }

func (f windowsFirewall) block(ctx context.Context, ip netip.Addr, _ time.Duration) error {
	return f.run(ctx, "", "netsh", "advfirewall", "firewall", "add", "rule", "name=ammit "+ip.String(), "dir=in", "action=block", "remoteip="+ip.String())
}

func (f windowsFirewall) unblock(ctx context.Context, ip netip.Addr) error {
	rule := "name=ammit " + ip.String()
	err := f.run(ctx, "", "netsh", "advfirewall", "firewall", "delete", "rule", rule)
	// Messages are translated on Windows, so ask whether the rule is there.
	if err != nil && ctx.Err() == nil && f.run(ctx, "", "netsh", "advfirewall", "firewall", "show", "rule", rule) != nil {
		return nil
	}
	return err
}
