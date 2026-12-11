package enc

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestHandshakeAndStream(t *testing.T) {
	uuid := make([]byte, 16)
	_, _ = rand.Read(uuid)
	client, err := ClientFor(uuid)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ServerFor(uuid)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		sc, _, err := server.Handshake(b)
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
	msg := bytes.Repeat([]byte("encrypted-nakis-"), 5000)
	werr := make(chan error, 1)
	go func() {
		_, err := sc.Write(msg)
		werr <- err
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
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
		_, _, _ = server.Handshake(b)
		_ = b.Close()
	}()
	sc, err := client.Handshake(a)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sc.Write([]byte("hello"))
	_, err = io.ReadAll(sc)
	if err == nil {
		t.Fatal("wrong key was accepted")
	}
}
