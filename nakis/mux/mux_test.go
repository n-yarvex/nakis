package mux

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func pair(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, b := net.Pipe()
	cfg := Config{InitialWindow: 64 << 10, MaxWindow: 1 << 20, BatchSize: 16 << 10, DgramQueue: 16 << 10, AcceptBacklog: 16, DgramBacklog: 16, TickMin: time.Second, ProbeAfter: time.Second, SilentPing: 5 * time.Second, PongTimeout: 5 * time.Second, RetireAfter: time.Minute}
	return Client(a, cfg), Server(b, cfg)
}

func TestStreamEcho(t *testing.T) {
	c, s := pair(t)
	defer c.Close()
	defer s.Close()
	done := make(chan error, 1)
	go func() {
		st, err := s.Accept()
		if err != nil {
			done <- err
			return
		}
		_, err = io.Copy(st, st)
		st.Close()
		done <- err
	}()
	st, err := c.Open(KindStream, []byte{1, 127, 0, 0, 1, 0, 80})
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("nakis-mux-"), 20000)
	go func() {
		_, _ = st.Write(msg)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %d want %d", len(got), len(msg))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDatagramEcho(t *testing.T) {
	c, s := pair(t)
	defer c.Close()
	defer s.Close()
	go func() {
		st, err := s.Accept()
		if err != nil {
			return
		}
		for {
			p, err := st.ReadDatagram()
			if err != nil {
				return
			}
			if err := st.WriteDatagram(p); err != nil {
				return
			}
		}
	}()
	st, err := c.Open(KindDatagram, []byte{1, 127, 0, 0, 1, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		p := make([]byte, 1+i)
		_, _ = rand.Read(p)
		if err := st.WriteDatagram(p); err != nil {
			t.Fatal(err)
		}
		q, err := st.ReadDatagram()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p, q) {
			t.Fatalf("datagram %d mismatch", i)
		}
	}
}

func TestWindowCredit(t *testing.T) {
	c, s := pair(t)
	defer c.Close()
	defer s.Close()
	go func() {
		st, err := s.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, st)
		st.Close()
	}()
	st, err := c.Open(KindStream, []byte{1, 127, 0, 0, 1, 0, 80})
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, 2<<20)
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}
