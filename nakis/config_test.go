package main

import (
	"testing"
	"time"
)

const testUUID = "6c1c4a52-3b8e-4d9a-9a52-0d4f5f0f7a11"

func TestLinkRoundTrip(t *testing.T) {
	c := DefaultClient()
	c.UUID = testUUID
	c.Server = "example.com:443"
	c.Transport = TransNUDP
	c.Security = SecEnc
	c.WS = WSConfig{Path: "/x", Host: "cdn.example.com"}
	c.Mux.Window = 128 << 10
	c.Mux.Batch = 32 << 10
	c.Mux.Keepalive = Span(7 * time.Second)
	c.Mux.PongTimeout = Span(20 * time.Second)
	if err := c.Tidy(); err != nil {
		t.Fatal(err)
	}
	link, err := FormatLink(c, "one")
	if err != nil {
		t.Fatal(err)
	}
	n, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	got := n.Config
	if got.Transport != TransNUDP || got.Security != SecEnc {
		t.Fatalf("transport/security: %q %q", got.Transport, got.Security)
	}
	if got.WS != c.WS {
		t.Fatalf("ws: %+v", got.WS)
	}
	if got.Mux.Window != c.Mux.Window || got.Mux.Batch != c.Mux.Batch || got.Mux.Keepalive != c.Mux.Keepalive || got.Mux.PongTimeout != c.Mux.PongTimeout {
		t.Fatalf("mux: %+v", got.Mux)
	}
	if got.TLS {
		t.Fatal("enc link turned tls on")
	}
	if n.Name != "one" {
		t.Fatalf("name %q", n.Name)
	}
}

func TestEncNeedsNUDP(t *testing.T) {
	c := DefaultClient()
	c.UUID = testUUID
	c.Server = "example.com:443"
	c.Transport = TransTCP
	c.Security = SecEnc
	if err := c.Tidy(); err == nil {
		t.Fatal("enc over tcp was accepted")
	}
}

func TestMuxDefaults(t *testing.T) {
	m := DefaultMux()
	n := m.native()
	if n.InitialWindow != 256<<10 || n.MaxWindow != 16<<20 || n.BatchSize != 64<<10 {
		t.Fatalf("bad defaults: %+v", n)
	}
}
