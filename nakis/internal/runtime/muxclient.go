package runtime

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/n-yarvex/nakis/internal/mux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

type muxLink struct {
	k *Kitten

	mu   sync.Mutex
	sess *mux.Session
}

func newMuxLink(k *Kitten) *muxLink {
	return &muxLink{k: k}
}

func gone(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (m *muxLink) connect(ctx context.Context) (*mux.Session, error) {
	tun, err := m.k.scout.dialOne(ctx)
	if err != nil {
		return nil, err
	}
	hello, err := protocol.HelloBytes(nudpHost, 0)
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	first := append(protocol.MakeProof(m.k.scout.id, tun.Bind), hello...)
	if err := tun.Send(nil, first); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := tun.ReadReply(); err != nil {
		_ = tun.Close()
		return nil, err
	}
	return mux.Client(tun, m.k.cfg.Mux.Native()), nil
}

func (m *muxLink) session(ctx context.Context) (*mux.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sess != nil && !gone(m.sess.Done()) {
		return m.sess, nil
	}
	m.sess = nil
	sess, err := m.connect(ctx)
	if err != nil {
		return nil, err
	}
	m.sess = sess
	return sess, nil
}

func (m *muxLink) drop(sess *mux.Session) {
	m.mu.Lock()
	if m.sess == sess {
		m.sess = nil
	}
	m.mu.Unlock()
	_ = sess.Close()
}

func (m *muxLink) open(ctx context.Context, kind byte, host string, port uint16) (*mux.Stream, error) {
	addr, err := encodeAddr(host, port)
	if err != nil {
		return nil, err
	}
	var last error
	for range 2 {
		sess, err := m.session(ctx)
		if err != nil {
			return nil, err
		}
		st, err := sess.Open(kind, addr)
		if err == nil {
			return st, nil
		}
		last = err
		m.drop(sess)
		if ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("mux: no session")
	}
	return nil, last
}

func (m *muxLink) close() {
	m.mu.Lock()
	if m.sess != nil {
		_ = m.sess.Close()
	}
	m.sess = nil
	m.mu.Unlock()
}

func (k *Kitten) serveMuxTCP(ctx context.Context, app net.Conn, ref *sessionRef, host string, port uint16, target string) {
	st, err := k.mainMux.open(ctx, mux.KindStream, host, port)
	if err != nil {
		if ctx.Err() == nil {
			k.logger.Warn("couldn't reach "+target+" through the mux", "err", err)
		}
		return
	}
	if !ref.bind(st) {
		_ = st.Close()
		return
	}
	if _, err := app.Write(replyOK); err != nil {
		_ = st.Close()
		return
	}
	pipeMux(app, st)
}

func pipeMux(app net.Conn, st *mux.Stream) {
	defer st.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(st, app)
		_ = st.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(app, st)
		protocol.CloseWrite(app)
	}()
	wg.Wait()
}

