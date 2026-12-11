package ws

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestEcho(t *testing.T) {
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		br := bufio.NewReader(b)
		sc, err := Accept(b, br, "/nakis")
		if err != nil {
			done <- err
			return
		}
		_, err = io.Copy(sc, sc)
		done <- err
	}()
	cc, err := Dial(a, "example.com", "/nakis")
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("websocket-nakis-"), 4000)
	go func() {
		_, _ = cc.Write(msg)
	}()
	got := make([]byte, len(msg))
	_ = cc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(cc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("payload mismatch")
	}
	_ = cc.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}
