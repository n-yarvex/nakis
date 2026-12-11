package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/n-yarvex/nakis/internal/mux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const (
	nudpHost    = "nudp.nakis.arpa"
	udpPadMax   = 400
	udpTick     = 10 * time.Second
	udpFlowCap  = 512
)

var errMangled = errors.New("nakis: malformed udp record")

type udpAddr struct {
	host string
	port uint16
}

func (a udpAddr) appendTo(b []byte) ([]byte, error) {
	if ip, err := netip.ParseAddr(a.host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			v := ip.As4()
			b = append(b, 1)
			b = append(b, v[:]...)
		} else {
			v := ip.As16()
			b = append(b, 4)
			b = append(b, v[:]...)
		}
	} else {
		if len(a.host) == 0 || len(a.host) > 255 {
			return nil, errMangled
		}
		b = append(b, 3, byte(len(a.host)))
		b = append(b, a.host...)
	}
	return binary.BigEndian.AppendUint16(b, a.port), nil
}

func readAddr(r io.Reader, atyp byte) (udpAddr, error) {
	var a udpAddr
	switch atyp {
	case 1, 4:
		raw := make([]byte, map[byte]int{1: 4, 4: 16}[atyp])
		if _, err := io.ReadFull(r, raw); err != nil {
			return a, err
		}
		ip, _ := netip.AddrFromSlice(raw)
		a.host = ip.String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return a, err
		}
		if n[0] == 0 {
			return a, errMangled
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return a, err
		}
		a.host = string(name)
	default:
		return a, errMangled
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return a, err
	}
	a.port = binary.BigEndian.Uint16(pb[:])
	return a, nil
}

func encodeAddr(host string, port uint16) ([]byte, error) {
	return udpAddr{host: host, port: port}.appendTo(nil)
}

func parseStreamAddr(b []byte) (udpAddr, error) {
	if len(b) < 2 {
		return udpAddr{}, errMangled
	}
	r := bytes.NewReader(b[1:])
	a, err := readAddr(r, b[0])
	if err != nil {
		return a, err
	}
	if r.Len() != 0 {
		return a, errMangled
	}
	return a, nil
}

func socksUDPHead(a udpAddr) ([]byte, error) {
	return a.appendTo([]byte{0, 0, 0})
}

func parseSocksUDP(p []byte) (udpAddr, []byte, bool) {
	var a udpAddr
	if len(p) < 4 || p[2] != 0 {
		return a, nil, false
	}
	r := bytes.NewReader(p[4:])
	a, err := readAddr(r, p[3])
	if err != nil {
		return a, nil, false
	}
	return a, p[len(p)-r.Len():], true
}

func randBelow(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func sendWithPad(mc *protocol.Tunnel, payload []byte) error {
	wire := protocol.GetBuf(protocol.Headroom + len(payload))
	defer protocol.PutBuf(wire)
	copy(wire[protocol.Headroom:], payload)
	return mc.SendWirePad(wire, 4+randBelow(udpPadMax))
}

type socksReq struct {
	cmd  byte
	host string
	port uint16
}

var replyFail = []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}

func socksBound(ip net.IP, port int) []byte {
	var b []byte
	if v4 := ip.To4(); v4 != nil {
		b = append([]byte{5, 0, 0, 1}, v4...)
	} else {
		b = append([]byte{5, 0, 0, 4}, ip.To16()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

type udpFlow struct {
	host string
	st   *mux.Stream
	last atomic.Int64
}

type udpAssoc struct {
	k      *Kitten
	ctx    context.Context
	app    net.Conn
	relay  *net.UDPConn
	sess   *mux.Session
	remote *net.TCPAddr
	want   uint16
	peer   atomic.Pointer[net.UDPAddr]

	mu    sync.Mutex
	flows map[string]*udpFlow
}

func (k *Kitten) handleUDP(ctx context.Context, app net.Conn, ref *sessionRef, req socksReq) {
	sess, err := k.udpMux.session(ctx)
	if err != nil {
		if ctx.Err() == nil {
			k.logger.Warn("couldn't open a udp mux", "err", err)
		}
		_, _ = app.Write(replyFail)
		return
	}
	local, lok := app.LocalAddr().(*net.TCPAddr)
	remote, rok := app.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok {
		_, _ = app.Write(replyFail)
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		k.logger.Warn("couldn't open the udp relay socket", "err", err)
		_, _ = app.Write(replyFail)
		return
	}
	defer relay.Close()

	k.mu.Lock()
	k.used++
	k.mu.Unlock()

	a := &udpAssoc{
		k:      k,
		ctx:    ctx,
		app:    app,
		relay:  relay,
		sess:   sess,
		remote: remote,
		flows:  map[string]*udpFlow{},
	}
	if ref.bind(a) {
		if ip, perr := netip.ParseAddr(req.host); perr == nil && !ip.IsUnspecified() {
			a.want = req.port
		}
		_ = app.SetWriteDeadline(time.Now().Add(k.cfg.HandshakeTimeout.D()))
		_, err = app.Write(socksBound(local.IP, relay.LocalAddr().(*net.UDPAddr).Port))
		_ = app.SetWriteDeadline(time.Time{})
		if err == nil {
			a.run(ctx)
		}
	}
	_ = a.Close()
}

func (a *udpAssoc) run(ctx context.Context) {
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		a.up()
	}()
	ctlDone := make(chan struct{})
	go func() {
		defer close(ctlDone)
		_, _ = io.Copy(io.Discard, a.app)
	}()
	select {
	case <-ctlDone:
	case <-ctx.Done():
	case <-a.sess.Done():
	}
	_ = a.relay.Close()
	a.closeFlows()
	<-upDone
}

func (a *udpAssoc) Close() error {
	a.closeFlows()
	return nil
}

func (a *udpAssoc) closeFlows() {
	a.mu.Lock()
	flows := make([]*udpFlow, 0, len(a.flows))
	for _, f := range a.flows {
		flows = append(flows, f)
	}
	a.flows = map[string]*udpFlow{}
	a.mu.Unlock()
	for _, f := range flows {
		_ = f.st.Close()
	}
}

func (a *udpAssoc) up() {
	buf := make([]byte, 0xFFFF+300)
	for {
		n, from, err := a.relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !from.IP.Equal(a.remote.IP) {
			continue
		}
		cur := a.peer.Load()
		if cur == nil {
			if a.want != 0 && uint16(from.Port) != a.want {
				continue
			}
			if !a.peer.CompareAndSwap(nil, from) {
				continue
			}
			cur = a.peer.Load()
		}
		if cur.Port != from.Port {
			continue
		}
		dst, data, ok := parseSocksUDP(buf[:n])
		if !ok || dst.port == 0 || dst.host == nudpHost {
			continue
		}
		a.send(dst, data)
	}
}

func (a *udpAssoc) send(dst udpAddr, data []byte) {
	f, err := a.flow(dst.host)
	if err != nil {
		return
	}
	p := protocol.GetBuf(2 + len(data))
	binary.BigEndian.PutUint16(p, dst.port)
	copy(p[2:], data)
	err = f.st.WriteDatagram(p)
	protocol.PutBuf(p)
	if err != nil {
		a.drop(f)
		return
	}
	f.last.Store(time.Now().UnixNano())
}

func (a *udpAssoc) flow(host string) (*udpFlow, error) {
	key := strings.ToLower(host)
	a.mu.Lock()
	defer a.mu.Unlock()
	if f := a.flows[key]; f != nil {
		return f, nil
	}
	if len(a.flows) >= udpFlowCap {
		var old *udpFlow
		for _, f := range a.flows {
			if old == nil || f.last.Load() < old.last.Load() {
				old = f
			}
		}
		if old != nil {
			delete(a.flows, strings.ToLower(old.host))
			_ = old.st.Close()
		}
	}
	st, err := a.k.udpMux.open(a.ctx, mux.KindDatagram, host, 0)
	if err != nil {
		return nil, err
	}
	f := &udpFlow{host: host, st: st}
	f.last.Store(time.Now().UnixNano())
	a.flows[key] = f
	go a.read(f)
	return f, nil
}

func (a *udpAssoc) read(f *udpFlow) {
	for {
		p, err := f.st.ReadDatagram()
		if err != nil {
			a.drop(f)
			return
		}
		if len(p) < 2 {
			continue
		}
		port := binary.BigEndian.Uint16(p[:2])
		peer := a.peer.Load()
		if peer == nil {
			continue
		}
		head, err := socksUDPHead(udpAddr{host: f.host, port: port})
		if err != nil {
			continue
		}
		out := append(head, p[2:]...)
		if _, err := a.relay.WriteToUDP(out, peer); err != nil {
			return
		}
		f.last.Store(time.Now().UnixNano())
	}
}

func (a *udpAssoc) drop(f *udpFlow) {
	a.mu.Lock()
	if a.flows[strings.ToLower(f.host)] == f {
		delete(a.flows, strings.ToLower(f.host))
	}
	a.mu.Unlock()
	_ = f.st.Close()
}
