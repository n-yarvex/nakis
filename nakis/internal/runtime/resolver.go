package runtime

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/n-yarvex/nakis/internal/doh"
)

type lookup interface {
	Lookup(ctx context.Context, host string) ([]netip.Addr, error)
}

type systemLookup struct{}

func (systemLookup) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.WithZone("").Unmap()}, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for i := range ips {
		ips[i] = ips[i].WithZone("").Unmap()
	}
	return ips, nil
}

func newLookup(servers []string) lookup {
	if len(servers) == 0 {
		return systemLookup{}
	}
	return doh.New(servers)
}

func namesOf(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			out = append(out, a.String())
		}
	}
	return out
}

func Interleave(ips []string) []string {
	var v4, v6 []string
	for _, ip := range ips {
		if strings.IndexByte(ip, ':') >= 0 {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	out := make([]string, 0, len(ips))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}
