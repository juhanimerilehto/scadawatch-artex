package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// DeniedError is returned by DialContext when the frozen set refuses a target.
type DeniedError struct {
	Decision Decision
}

func (e *DeniedError) Error() string { return "scope: " + e.Decision.String() }

// IsDenied reports whether err is a scope denial.
func IsDenied(err error) bool {
	var d *DeniedError
	return errors.As(err, &d)
}

func denied(target, host, reason string) error {
	return &DeniedError{Decision: Decision{Target: target, Host: host, Reason: reason}}
}

// DialContext returns a dial function for http.Transport and similar users.
// The gate must already be frozen. In-set addresses and declared hostnames are
// dialed with no per-dial allow/deny rule check and no DNS re-pin: a declared
// name always uses the addresses recorded at Freeze. Anything not in the set
// is refused.
func (g *Gate) DialContext(base *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("scope: %w", err)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("scope: bad port %q", portStr)
		}
		if g.frozen == nil {
			return nil, fmt.Errorf("scope: not frozen (call Freeze with declared targets first)")
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			if !g.frozen.Contains(ip) {
				return nil, denied(host, ip.String(), "not in the frozen set")
			}
			addrs = []netip.Addr{ip}
		} else {
			norm, err := normalizeHost(host)
			if err != nil {
				return nil, denied(host, host, err.Error())
			}
			pinned, ok := g.frozen.Host(norm)
			if !ok {
				return nil, denied(host, norm, "not declared in the frozen set")
			}
			addrs = pinned
		}
		var lastErr error
		for _, a := range addrs {
			if !familyOK(network, a) {
				continue
			}
			conn, err := base.DialContext(ctx, network, netip.AddrPortFrom(a, uint16(port)).String())
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("scope: no suitable %s address for %s", network, host)
		}
		return nil, lastErr
	}
}

func familyOK(network string, a netip.Addr) bool {
	switch network {
	case "tcp4", "udp4":
		return a.Is4()
	case "tcp6", "udp6":
		return a.Is6()
	default:
		return true
	}
}
