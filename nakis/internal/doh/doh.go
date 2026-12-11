package doh

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var Servers = []string{
	"https://223.5.5.5/dns-query",
	"https://1.12.12.12/dns-query",
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
}

const (
	queryStagger = 400 * time.Millisecond
	queryTimeout = 5 * time.Second
	dialStagger  = 250 * time.Millisecond
	minTTL       = time.Minute
	maxTTL       = time.Hour
	failTTL      = 5 * time.Second
	maxCache     = 4096
	padBlock     = 128
)

var errNoAddr = errors.New("doh: no address")

type Resolver struct {
	servers []string
	hc      *http.Client
	best    atomic.Int32

	mu    sync.Mutex
	cache map[string]*entry
}

type entry struct {
	done    chan struct{}
	ips     []netip.Addr
	err     error
	expires time.Time
}

func New(servers []string) *Resolver {
	if len(servers) == 0 {
		servers = Servers
	}
	t := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 1, IdleConnTimeout: 2 * time.Minute,
		TLSHandshakeTimeout: queryTimeout}
	return &Resolver{servers: servers, hc: &http.Client{Transport: t, Timeout: queryTimeout},
		cache: make(map[string]*entry)}
}

func (r *Resolver) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if r == nil || !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") {
		return system(ctx, host)
	}
	r.mu.Lock()
	e := r.cache[host]
	if e == nil || closed(e.done) && time.Now().After(e.expires) {
		e = &entry{done: make(chan struct{})}
		r.store(host, e)
		r.mu.Unlock()
		e.ips, e.err, e.expires = r.resolve(host)
		close(e.done)
	} else {
		r.mu.Unlock()
	}
	select {
	case <-e.done:
		return e.ips, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Resolver) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	clear(r.cache)
	r.mu.Unlock()
}

func closed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (r *Resolver) store(host string, e *entry) {
	if len(r.cache) >= maxCache {
		now := time.Now()
		for h, v := range r.cache {
			if closed(v.done) && now.After(v.expires) {
				delete(r.cache, h)
			}
		}
		for h := range r.cache {
			if len(r.cache) < maxCache/2 {
				break
			}
			delete(r.cache, h)
		}
	}
	r.cache[host] = e
}

func system(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	for i, ip := range ips {
		ips[i] = ip.Unmap()
	}
	return ips, err
}

func (r *Resolver) resolve(host string) ([]netip.Addr, error, time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*queryTimeout)
	defer cancel()
	type answer struct {
		ips []netip.Addr
		ttl time.Duration
	}
	best := int(r.best.Load())
	a, err := first(ctx, len(r.servers), queryStagger, func(ctx context.Context, i int) (answer, error) {
		s := (best + i) % len(r.servers)
		ips, ttl, err := r.query(ctx, s, host)
		if err != nil {
			return answer{}, err
		}
		r.best.Store(int32(s))
		return answer{ips, ttl}, nil
	}, nil)
	if err != nil {
		ips, err := system(ctx, host)
		return ips, err, time.Now().Add(failTTL)
	}
	if len(a.ips) == 0 {
		return nil, errNoAddr, time.Now().Add(failTTL)
	}
	return a.ips, nil, time.Now().Add(min(max(a.ttl, minTTL), maxTTL))
}

func (r *Resolver) query(ctx context.Context, s int, host string) ([]netip.Addr, time.Duration, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}

	pad := (padBlock - (12+len(host)+2+4+11+4)%padBlock) % padBlock
	var opt dnsmessage.ResourceHeader
	opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAdditionals()
	b.OPTResource(opt, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, pad)}}})
	msg, err := b.Finish()
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		r.servers[s]+"?dns="+base64.RawURLEncoding.EncodeToString(msg), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, errors.New("doh: " + resp.Status)
	}
	var p dnsmessage.Parser
	h, err := p.Start(body)
	if err != nil {
		return nil, 0, err
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return nil, 0, errors.New("doh: " + h.RCode.String())
	}
	p.SkipAllQuestions()
	var ips []netip.Addr
	ttl := maxTTL
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if rh.Type != dnsmessage.TypeA {
			p.SkipAnswer()
			continue
		}
		a, err := p.AResource()
		if err != nil {
			break
		}
		ips = append(ips, netip.AddrFrom4(a.A))
		ttl = min(ttl, time.Duration(rh.TTL)*time.Second)
	}
	return ips, ttl, nil
}

const KeepAlive = 5 * time.Minute

func (r *Resolver) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := r.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{KeepAlive: KeepAlive}
	return first(ctx, len(ips), dialStagger, func(ctx context.Context, i int) (net.Conn, error) {
		return d.DialContext(ctx, network, net.JoinHostPort(ips[i].String(), port))
	}, func(c net.Conn) { c.Close() })
}
