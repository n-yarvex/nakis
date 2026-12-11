package enc

import (
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestHandshakeAndStream(t *testing.T) {
	psk := make([]byte, 16)
	_, _ = rand.Read(psk)
	client, _ := ClientFor(psk)
	server, _ := ServerFor(psk)
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		sc, err := server.Handshake(b)
		if err != nil {
			done <- err
			return
		}
		_, err = io.Copy(sc, sc)
		done <- err
	}()
	sc, err := client.Handshake(a)
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, 70000)
	_, _ = rand.Read(msg)
	werr := make(chan error, 1)
	go func() {
		_, err := sc.Write(msg)
		werr <- err
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(msg) {
		t.Fatal("payload mismatch")
	}
	if err := <-werr; err != nil {
		t.Fatal(err)
	}
	_ = sc.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func TestWrongKey(t *testing.T) {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	other := append([]byte(nil), id...)
	other[0] ^= 0xff
	client, _ := ClientFor(id)
	server, _ := ServerFor(other)
	a, b := net.Pipe()
	go func() {
		_, _ = server.Handshake(b)
		_ = b.Close()
	}()
	if _, err := client.Handshake(a); err == nil {
		t.Fatal("wrong key was accepted")
	}
}
