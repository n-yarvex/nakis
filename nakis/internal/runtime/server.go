package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/enc"
	"github.com/n-yarvex/nakis/internal/mux"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/secure"
	"github.com/n-yarvex/nakis/internal/ws"
)

type Lair struct {
	cfg      config.ServerConfig
	guard    *protocol.Guard
	skewNote atomic.Bool
	turnNote atomic.Bool
	turned   atomic.Int64
	slots    chan struct{}
	streams  chan struct{}
	logger   *slog.Logger
	resolver lookup
	tlsCfg   *tls.Config
	enc      *enc.Server
	muxCfg   mux.Config

	mu      sync.Mutex
	conns   map[net.Conn]*connMark
	closing bool
	wg      sync.WaitGroup
}

type connMark struct{ busy atomic.Bool }

func NewLair(cfg config.ServerConfig, logger *slog.Logger) (*Lair, error) {
	id, err := protocol.ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	l := &Lair{
		cfg:      cfg,
		guard:    protocol.NewGuard(id),
		slots:    make(chan struct{}, cfg.MaxConns),
		streams:  make(chan struct{}, cfg.MaxConns),
		logger:   logger,
		resolver: newLookup(cfg.DNS),
		muxCfg:   cfg.Mux.Native(),
		conns:    map[net.Conn]*connMark{},
	}
	l.enc, err = enc.ServerFor(id)
	if err != nil {
		return nil, err
	}
	if cfg.TLS {
		l.tlsCfg, err = secure.TLSServerConfig(secure.ServerOptions{
			CertFile: cfg.TLSCert,
			KeyFile:  cfg.TLSKey,
			ECHKeys:  cfg.ECHKeys,
		})
		if err != nil {
			return nil, err
		}
	}
	for _, addr := range cfg.DNS {
		logger.Info("looking up target names through " + addr)
	}
	logger.Info("server ready",
		"listen", cfg.Listen,
		"tls", cfg.TLS,
		"enc", true,
		"ech_keys", len(cfg.ECHKeys),
		"ws_path", cfg.WS.Path,
		"send_pack", cfg.SendPack,
		"send_tail", cfg.SendTail,
		"send_quiet", cfg.SendQuiet,
		"merge_pack", cfg.MergePack,
		"max_queue", cfg.MaxQueue,
	)
	return l, nil
}

func (l *Lair) warnCongestion(err error) {
	l.logger.Warn("couldn't switch the congestion control, carrying on with the system default", "wanted", l.cfg.Congestion, "err", err)
}

func (l *Lair) ListenAndServe(ctx context.Context) error {
	lc := net.ListenConfig{Control: protocol.Congestion(l.cfg.Congestion, l.warnCongestion)}
	ln, err := lc.Listen(ctx, "tcp", l.cfg.Listen)
	if err != nil {
		return err
	}
	return l.Serve(ctx, ln)
}

func (l *Lair) track(c net.Conn, busy bool) (*connMark, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing {
		return nil, false
	}
	m := &connMark{}
	m.busy.Store(busy)
	l.conns[c] = m
	return m, true
}

func (l *Lair) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

func (l *Lair) markOf(c net.Conn) *connMark {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := l.conns[c]; m != nil {
		return m
	}
	return &connMark{}
}

func (l *Lair) Serve(ctx context.Context, ln net.Listener) error {
	l.logger.Info("listening for tunnels", "addr", ln.Addr().String())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	defer l.drainAll()

	var pause acceptPause
	var lastWarn time.Time
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !pause.wait(ctx, err) {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			if time.Since(lastWarn) > 10*time.Second {
				lastWarn = time.Now()
				l.logger.Warn("accept is failing, will keep trying with a growing pause", "err", err)
			}
			continue
		}
		pause.reset()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(l.cfg.Keepalive.D())
		}
		select {
		case l.slots <- struct{}{}:
		default:
			l.logger.Warn(fmt.Sprintf("already at the limit of %d connections, dropping new ones until some finish", l.cfg.MaxConns))
			_ = conn.Close()
			continue
		}
		if _, ok := l.track(conn, false); !ok {
			<-l.slots
			_ = conn.Close()
			continue
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer l.untrack(conn)
			defer func() { <-l.slots }()
			l.handleConn(ctx, conn)
		}()
	}
}

const forceWait = 5 * time.Second

func (l *Lair) closeConns(onlyIdle bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !onlyIdle {
		l.closing = true
	}
	for c, m := range l.conns {
		if !onlyIdle || !m.busy.Load() {
			_ = c.Close()
		}
	}
}

func (l *Lair) drainAll() {
	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()
	l.closeConns(true)
	select {
	case <-done:
		return
	case <-time.After(l.cfg.ShutdownTimeout.D()):
		l.logger.Warn("some sessions were still running when the shutdown wait ran out; closing them")
	}
	l.closeConns(false)
	select {
	case <-done:
	case <-time.After(forceWait):
		l.logger.Error("some connections did not stop even after being closed; giving up on them and exiting")
	}
}

type buffered struct {
	net.Conn
	r io.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

func (l *Lair) welcome(ctx context.Context, raw net.Conn) (*protocol.Tunnel, error) {
	_ = raw.SetReadDeadline(time.Now().Add(l.cfg.HandshakeTimeout.D()))
	defer raw.SetReadDeadline(time.Time{})
	br := bufio.NewReaderSize(raw, 16<<10)
	head, err := br.Peek(4)
	if err != nil {
		return nil, err
	}
	bc := &buffered{Conn: raw, r: br}
	if head[0] == 0x16 {
		if l.tlsCfg == nil {
			return nil, errors.New("tls is off on this server")
		}
		tc := tls.Server(bc, l.tlsCfg)
		hctx, cancel := context.WithTimeout(ctx, l.cfg.HandshakeTimeout.D())
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		state := tc.ConnectionState()
		bind, err := state.ExportKeyingMaterial("nakis/bind", nil, 32)
		if err != nil {
			return nil, err
		}
		tbr := bufio.NewReaderSize(tc, 16<<10)
		inner := &buffered{Conn: tc, r: tbr}
		return l.wrap(ctx, inner, tbr, bind)
	}
	if bytes.HasPrefix(head, []byte("NENC")) {
		_, _ = br.Discard(4)
		sc, err := l.enc.Handshake(bc)
		if err != nil {
			return nil, fmt.Errorf("enc: %w", err)
		}
		return protocol.WrapTunnel(sc, nil), nil
	}
	return l.wrap(ctx, bc, br, nil)
}

func (l *Lair) wrap(ctx context.Context, conn net.Conn, br *bufio.Reader, bind []byte) (*protocol.Tunnel, error) {
	head, err := br.Peek(4)
	if err == nil && bytes.HasPrefix(head, []byte("GET ")) {
		wc, err := ws.Accept(conn, br, l.cfg.WS.Path)
		if err != nil {
			return nil, err
		}
		mc := protocol.WrapTunnel(wc, nil)
		mc.Bind = bind
		return mc, nil
	}
	mc := protocol.WrapTunnel(&buffered{Conn: conn, r: br}, nil)
	mc.Bind = bind
	return mc, nil
}

var errTurnedAway = errors.New("turned away")

func (l *Lair) admit(mc *protocol.Tunnel) error {
	frame, _, err := mc.ReadFirst(l.cfg.IdleTimeout.D(), min(l.cfg.HandshakeTimeout.D(), firstBody))
	if err != nil {
		return err
	}
	if frame == nil {
		l.refuse(mc, errors.New("not a nakis frame"))
		l.quietClose(mc)
		return errTurnedAway
	}
	var verdict error
	if len(frame) < protocol.ProofSize {
		verdict = protocol.ErrBadMac
	} else {
		verdict = l.guard.Accept(frame[:protocol.ProofSize], mc.Bind)
	}
	if verdict != nil {
		protocol.PutBuf(frame)
		l.refuse(mc, verdict)
		l.quietClose(mc)
		return errTurnedAway
	}
	if len(frame) == protocol.ProofSize {
		protocol.PutBuf(frame)
		return nil
	}
	mc.Unread(frame, protocol.ProofSize)
	return nil
}

func (l *Lair) refuse(mc *protocol.Tunnel, err error) {
	remote := mc.RemoteAddr().String()
	l.turned.Add(1)
	if l.turnNote.CompareAndSwap(false, true) {
		time.AfterFunc(time.Minute, func() {
			n := l.turned.Swap(0)
			l.turnNote.Store(false)
			l.logger.Warn(fmt.Sprintf("turned away %d connection(s) in the last minute that didn't present a valid proof; if one of them is yours, check the uuid and the clock", n))
		})
	}
	var stale *protocol.StaleError
	if errors.As(err, &stale) && l.skewNote.CompareAndSwap(false, true) {
		l.logger.Warn(fmt.Sprintf("a client's clock is %v away from mine; the allowed gap is %v", stale.Skew.Round(time.Second), protocol.ProofWindow), "remote", remote)
		time.AfterFunc(10*time.Second, func() { l.skewNote.Store(false) })
		return
	}
	l.logger.Debug("proof refused", "remote", remote, "err", err)
}

func (l *Lair) handleConn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	mark := l.markOf(raw)
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error("handleConn panic", "remote", raw.RemoteAddr().String(), "err", r)
		}
	}()

	mc, err := l.welcome(ctx, raw)
	if err != nil {
		l.logger.Debug("handshake failed", "remote", raw.RemoteAddr().String(), "err", err)
		return
	}
	defer mc.Close()
	if err := l.admit(mc); err != nil {
		return
	}

	for {
		_ = raw.SetReadDeadline(time.Now().Add(l.cfg.IdleTimeout.D()))
		again, err := l.serveOne(ctx, mc, mark)
		mark.busy.Store(false)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, protocol.ErrNap) && ctx.Err() == nil {
				l.logger.Debug("nakis request ended", "remote", raw.RemoteAddr().String(), "err", err)
			}
			return
		}
		if !again {
			l.logger.Debug("tunnel not reusable, closing", "remote", raw.RemoteAddr().String())
			return
		}
	}
}

func readN(mc *protocol.Tunnel, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(mc, buf)
	return buf, err
}

func (l *Lair) serveOne(ctx context.Context, mc *protocol.Tunnel, mark *connMark) (bool, error) {
	version, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	mark.busy.Store(true)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if version != protocol.HelloVersion {
		return false, fmt.Errorf("nakis: invalid protocol version 0x%x", version)
	}
	cmd, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	if cmd != protocol.CmdHug {
		return false, fmt.Errorf("nakis: unknown command 0x%x", cmd)
	}

	idLen, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	if idLen > 0 {
		if _, err := readN(mc, int(idLen)); err != nil {
			return false, err
		}
	}
	hostLen, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	if hostLen == 0 {
		return false, errors.New("nakis: connect host empty")
	}
	host, err := readN(mc, int(hostLen))
	if err != nil {
		return false, err
	}
	pb, err := readN(mc, 2)
	if err != nil {
		return false, err
	}
	_ = mc.SetReadDeadline(time.Time{})

	if string(host) == nudpHost {
		return l.nudp(ctx, mc), nil
	}
	target := net.JoinHostPort(string(host), strconv.Itoa(int(binary.BigEndian.Uint16(pb))))
	return l.hug(ctx, mc, target), nil
}

func (l *Lair) hug(ctx context.Context, mc *protocol.Tunnel, target string) bool {
	l.logger.Debug("nakis tcp", "remote", mc.RemoteAddr().String(), "target", target)

	up, err := l.dialTarget(ctx, target)
	if err != nil {
		l.logger.Warn("couldn't connect to a target for a client", "reason", oopsText(err))
		l.logger.Debug("target connect failed", "target", target, "err", err)
		_ = mc.Send(nil, protocol.OopsBytes(errnoOf(err), oopsText(err)))
		return false
	}
	defer up.Close()
	if _, ok := l.track(up, true); !ok {
		return false
	}
	defer l.untrack(up)

	_, port, _ := net.SplitHostPort(target)
	return newNest(l, mc, up, protocol.TLSLike(port)).run()
}

func oopsText(err error) string {
	var dns *net.DNSError
	var errno syscall.Errno
	var ne net.Error
	switch {
	case errors.Is(err, errPrivate):
		return "target not allowed"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "name not found"
	case errors.As(err, &dns):
		return "name lookup failed"
	case errors.As(err, &errno):
		switch errno {
		case syscall.ECONNREFUSED:
			return "connection refused"
		case syscall.ENETUNREACH, syscall.EHOSTUNREACH:
			return "unreachable"
		case syscall.ETIMEDOUT:
			return "timed out"
		}
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	}
	return "connect failed"
}

func errnoOf(err error) byte {
	var e syscall.Errno
	if errors.As(err, &e) {
		return byte(e)
	}
	return 0
}

var errPrivate = errors.New("target address is private; set allow_private to permit it")

var blockedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",
		"fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func isPrivate(host string) bool {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	return blockedAddr(addr)
}

func blockedAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if addr.Is6() && nat64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, p := range blockedNets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

const (
	dialWidth   = 4
	dialStagger = 120 * time.Millisecond
)

func (l *Lair) dialer() *net.Dialer {
	cc := protocol.Congestion(l.cfg.Congestion, l.warnCongestion)
	return &net.Dialer{
		Timeout:   l.cfg.DialTimeout.D(),
		KeepAlive: l.cfg.Keepalive.D(),
		Control: func(network, address string, rc syscall.RawConn) error {
			if !l.cfg.AllowPrivate {
				if host, _, err := net.SplitHostPort(address); err == nil && isPrivate(host) {
					return errPrivate
				}
			}
			if cc != nil {
				return cc(network, address, rc)
			}
			return nil
		},
	}
}

func (l *Lair) addresses(ctx context.Context, host string) ([]string, error) {
	ips, err := l.resolver.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	list := namesOf(ips)
	if len(list) == 0 {
		return nil, errors.New("no usable address")
	}
	list = Interleave(list)
	if len(list) > dialWidth {
		list = list[:dialWidth]
	}
	return list, nil
}

func (l *Lair) dialTarget(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(host, '%') {
		return nil, errors.New("target address must not carry a zone")
	}
	ips, err := l.addresses(ctx, host)
	if err != nil {
		return nil, err
	}
	d := l.dialer()
	if len(ips) == 1 {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0], port))
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		c   net.Conn
		err error
	}
	out := make(chan result, len(ips))
	for i, ip := range ips {
		go func() {
			if i > 0 {
				t := time.NewTimer(time.Duration(i) * dialStagger)
				defer t.Stop()
				select {
				case <-t.C:
				case <-raceCtx.Done():
					out <- result{err: raceCtx.Err()}
					return
				}
			}
			c, err := d.DialContext(raceCtx, "tcp", net.JoinHostPort(ip, port))
			out <- result{c, err}
		}()
	}
	var last error
	for i := range ips {
		r := <-out
		if r.err == nil {
			cancel()
			go func(left int) {
				for ; left > 0; left-- {
					if x := <-out; x.c != nil {
						_ = x.c.Close()
					}
				}
			}(len(ips) - i - 1)
			return r.c, nil
		}
		last = r.err
	}
	return nil, last
}

const serverDrain = 5 * time.Second

type nest struct {
	srv    *Lair
	tun    *protocol.Tunnel
	target net.Conn

	mu     sync.Mutex
	cond   *sync.Cond
	box    *protocol.Box
	closed bool
	eof    bool

	gate *protocol.Gate

	wMu     sync.Mutex
	greeted bool

	napSeen      atomic.Bool
	napSent      atomic.Bool
	broken       atomic.Bool
	feedWG       sync.WaitGroup
	gatherFinish chan struct{}
	half         time.Duration
}

func newNest(srv *Lair, tun *protocol.Tunnel, target net.Conn, inner bool) *nest {
	cfg := srv.cfg
	n := &nest{
		srv:          srv,
		tun:          tun,
		target:       target,
		box:          protocol.NewBox(cfg.MergePack, 0),
		gatherFinish: make(chan struct{}),
		half:         cfg.HalfCloseTimeout.D(),
	}
	n.cond = sync.NewCond(&n.mu)
	n.gate = protocol.NewGate(protocol.GateOptions{
		Pack:  cfg.SendPack,
		Tail:  cfg.SendTail,
		Quiet: cfg.SendQuiet,
		Head:  protocol.Headroom,
		Plan:  protocol.PersonaPlan(false, inner, 0),
		Pad:   true,
		Fill:  protocol.PersonaFill,
	}, n.write)
	return n
}

func (n *nest) write(wire []byte, pad int) error {
	n.wMu.Lock()
	defer n.wMu.Unlock()
	if n.greeted {
		return n.fail(n.tun.SendWirePad(wire, pad))
	}
	n.greeted = true
	pre := protocol.GetBuf(len(wire) + 1)
	pre[protocol.Headroom] = protocol.RespCozy
	copy(pre[protocol.Headroom+1:], wire[protocol.Headroom:])
	err := n.tun.SendWirePad(pre, pad)
	protocol.PutBuf(pre)
	return n.fail(err)
}

func (n *nest) fail(err error) error {
	if err != nil {
		n.broken.Store(true)
	}
	return err
}

func (n *nest) sendNap() error {
	n.wMu.Lock()
	defer n.wMu.Unlock()
	if !n.greeted {
		n.greeted = true
		if err := n.tun.Send(nil, protocol.CozyByte); err != nil {
			return err
		}
	}
	return n.tun.Nap()
}

func (n *nest) stop() {
	n.mu.Lock()
	n.closed = true
	n.box.Drain()
	n.cond.Broadcast()
	n.mu.Unlock()
	_ = n.target.Close()
}

func (n *nest) deposit(p []byte) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for n.box.Size() >= n.srv.cfg.MaxQueue && !n.closed {
		n.cond.Wait()
	}
	if n.closed {
		return false
	}
	n.box.Sprinkle(p)
	n.cond.Broadcast()
	return true
}

func (n *nest) gather() {
	defer close(n.gatherFinish)
	for {
		if n.napSent.Load() {
			_ = n.tun.SetReadDeadline(time.Now().Add(n.half))
		}
		p, err := n.tun.ReadFrame()
		if err != nil {
			if errors.Is(err, protocol.ErrNap) {
				n.napSeen.Store(true)
				_ = n.target.SetReadDeadline(time.Now().Add(n.half))
			} else {
				n.broken.Store(true)
			}
			n.mu.Lock()
			n.eof = true
			n.cond.Broadcast()
			n.mu.Unlock()
			return
		}
		if !n.deposit(p) {
			protocol.PutBuf(p)
		}
	}
}

func (n *nest) feed() {
	defer n.feedWG.Done()
	for {
		n.mu.Lock()
		for n.box.Empty() && !n.eof && !n.closed {
			n.cond.Wait()
		}
		if n.closed {
			n.mu.Unlock()
			return
		}
		if n.box.Empty() {
			n.mu.Unlock()
			if n.broken.Load() {
				n.stop()
			} else {
				protocol.CloseWrite(n.target)
			}
			return
		}
		d, merged := n.box.Bundle(nil)
		n.cond.Broadcast()
		n.mu.Unlock()

		_, err := n.target.Write(d)
		if !merged {
			protocol.PutBuf(d)
		}
		if err != nil {
			n.srv.logger.Debug("target write failed", "err", err)
			n.stop()
			return
		}
	}
}

func (n *nest) mill() (clean bool) {
	wire := protocol.GetBuf(protocol.Headroom + config.PackCap)
	defer protocol.PutBuf(wire)
	half := config.PackCap >> 1
	defer func() {
		n.gate.Flush()
		n.gate.Close()
	}()

	for {
		if n.napSeen.Load() {
			_ = n.target.SetReadDeadline(time.Now().Add(n.half))
		}
		k, err := n.target.Read(wire[protocol.Headroom:])
		if k > 0 {
			if k >= half {
				n.gate.Flush()
				if n.write(wire[:protocol.Headroom+k], 0) != nil {
					return
				}
			} else {
				n.gate.Feed(wire[protocol.Headroom : protocol.Headroom+k])
			}
			if n.broken.Load() {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return !n.broken.Load()
			}
			if !errors.Is(err, net.ErrClosed) {
				n.srv.logger.Debug("target read ended", "err", err)
			}
			return false
		}
	}
}

func (n *nest) run() bool {
	if lead := n.tun.TakePending(); lead != nil {
		n.box.Sprinkle(lead)
	}
	n.feedWG.Add(1)
	go n.feed()
	go n.gather()

	if !n.mill() {
		n.stop()
		n.feedWG.Wait()
		n.dispose()
		if n.broken.Load() || n.sendNap() != nil {
			return false
		}
		n.napSent.Store(true)
		_ = n.tun.SetReadDeadline(time.Now().Add(serverDrain))
		<-n.gatherFinish
		return n.finish()
	}

	if n.sendNap() != nil {
		n.stop()
		n.feedWG.Wait()
		n.dispose()
		return false
	}
	n.napSent.Store(true)
	_ = n.tun.SetReadDeadline(time.Now().Add(n.half))
	<-n.gatherFinish
	guard := time.AfterFunc(n.half, n.stop)
	n.feedWG.Wait()
	guard.Stop()
	n.stop()
	n.dispose()
	return n.finish()
}

func (n *nest) dispose() {
	n.mu.Lock()
	n.box.Dispose()
	n.mu.Unlock()
}

func (n *nest) finish() bool {
	if n.broken.Load() || !n.napSeen.Load() {
		return false
	}
	_ = n.tun.SetReadDeadline(time.Time{})
	return true
}

const (
	firstBody = 3 * time.Second
	drainWait = time.Second
	drainMax  = 4096
)

func (l *Lair) quietClose(mc *protocol.Tunnel) {
	_ = mc.Conn.SetReadDeadline(time.Now().Add(drainWait))
	_, _ = io.CopyN(io.Discard, mc.Reader(), drainMax)
}
