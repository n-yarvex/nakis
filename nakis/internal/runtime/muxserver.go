package runtime

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/n-yarvex/nakis/internal/mux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

func (l *Lair) nudp(ctx context.Context, mc *protocol.Tunnel) bool {
	l.logger.Debug("nakis nudp", "remote", mc.RemoteAddr().String())
	if err := sendWithPad(mc, protocol.CozyByte); err != nil {
		return false
	}
	sess := mux.Server(mc, l.muxCfg)
	defer sess.Close()
	l.serveMux(ctx, sess)
	return false
}

func (l *Lair) serveMux(ctx context.Context, sess *mux.Session) {
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		go l.serveMuxStream(ctx, st)
	}
}

func (l *Lair) serveMuxStream(ctx context.Context, st *mux.Stream) {
	select {
	case l.streams <- struct{}{}:
		defer func() { <-l.streams }()
	default:
		_ = st.Close()
		return
	}
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error("mux stream panic", "err", r)
			_ = st.Close()
		}
	}()
	a, err := parseStreamAddr(st.Addr())
	if err != nil {
		l.logger.Debug("mux stream bad address", "err", err)
		_ = st.Close()
		return
	}
	switch st.Kind() {
	case mux.KindStream:
		l.serveMuxTCP(ctx, st, a)
	case mux.KindDatagram:
		l.serveMuxUDP(ctx, st, a)
	default:
		_ = st.Close()
	}
}

func (l *Lair) serveMuxTCP(ctx context.Context, st *mux.Stream, a udpAddr) {
	target := net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
	up, err := l.dialTarget(ctx, target)
	if err != nil {
		l.logger.Warn("couldn't connect to a target for a mux stream", "reason", oopsText(err))
		_ = st.Close()
		return
	}
	defer up.Close()
	defer st.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, st)
		protocol.CloseWrite(up)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(st, up)
		_ = st.CloseWrite()
		done <- struct{}{}
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(l.cfg.HalfCloseTimeout.D()):
			i = 2
		}
	}
	_ = up.Close()
	_ = st.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func (l *Lair) resolveOne(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.WithZone("").Unmap(), nil
	}
	ips, err := l.resolver.Lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	var pick netip.Addr
	for _, ip := range ips {
		ip = ip.WithZone("").Unmap()
		if !ip.IsValid() {
			continue
		}
		if !l.cfg.AllowPrivate && blockedAddr(ip) {
			continue
		}
		if ip.Is4() {
			return ip, nil
		}
		if !pick.IsValid() {
			pick = ip
		}
	}
	if !pick.IsValid() {
		return netip.Addr{}, errors.New("no usable address")
	}
	return pick, nil
}

func (l *Lair) serveMuxUDP(ctx context.Context, st *mux.Stream, a udpAddr) {
	if !l.cfg.UDP {
		_ = st.Close()
		return
	}
	ip, err := l.resolveOne(ctx, a.host)
	if err != nil {
		_ = st.Close()
		return
	}
	if !l.cfg.AllowPrivate && blockedAddr(ip) {
		_ = st.Close()
		return
	}
	network := "udp6"
	if ip.Is4() {
		network = "udp4"
	}
	pc, err := net.ListenUDP(network, &net.UDPAddr{})
	if err != nil {
			_ = st.Close()
		return
	}
	defer pc.Close()
	defer st.Close()

	remote := net.IP(ip.AsSlice())
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	defer close(done)

	go func() {
		buf := make([]byte, 0xFFFF)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !from.IP.Equal(remote) {
				continue
			}
			out := make([]byte, 2+n)
			binary.BigEndian.PutUint16(out, uint16(from.Port))
			copy(out[2:], buf[:n])
			if err := st.WriteDatagram(out); err != nil {
				return
			}
			last.Store(time.Now().UnixNano())
		}
	}()

	go func() {
		t := time.NewTicker(udpTick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = st.Close()
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > l.cfg.UDPIdleTimeout.D() {
					_ = st.Close()
					return
				}
			}
		}
	}()

	dst := &net.UDPAddr{IP: remote}
	for {
		p, err := st.ReadDatagram()
		if err != nil {
			break
		}
		if len(p) < 2 {
			continue
		}
		port := binary.BigEndian.Uint16(p[:2])
		if port == 0 {
			continue
		}
		dst.Port = int(port)
		if _, err := pc.WriteToUDP(p[2:], dst); err != nil {
			continue
		}
		last.Store(time.Now().UnixNano())
	}
}
