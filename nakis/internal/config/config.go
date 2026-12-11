package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/n-yarvex/nakis/internal/mux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const (
	FrameCap   = protocol.FrameCap
	PackCap    = protocol.PackCap
	ShapeCap   = protocol.ShapeCap
	ShapeSlots = protocol.ShapeSlots
)

const (
	TransTCP  = "tcp"
	TransWS   = "ws"
	TransNUDP = "nudp"
)

const (
	SecTLS = "tls"
	SecEnc = "enc"
)

type Span time.Duration

func (s Span) D() time.Duration { return time.Duration(s) }

func (s *Span) UnmarshalJSON(b []byte) error {
	var raw string
	if err := json.Unmarshal(b, &raw); err != nil {
		return errors.New("duration must be a string such as \"5s\"")
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return err
	}
	*s = Span(v)
	return nil
}

func (s Span) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(s).String())
}

type ECHKey struct {
	Config string `json:"config"`
	Key    string `json:"key"`
	Retry  bool   `json:"retry"`
}

type WSConfig struct {
	Path string `json:"path"`
	Host string `json:"host"`
}

type MuxConfig struct {
	Window        int  `json:"window"`
	MaxWindow     int  `json:"max_window"`
	Batch         int  `json:"batch"`
	DgramQueue    int  `json:"datagram_queue"`
	AcceptBacklog int  `json:"accept_backlog"`
	DgramBacklog  int  `json:"datagram_backlog"`
	Keepalive     Span `json:"keepalive"`
	ProbeAfter    Span `json:"probe_after"`
	SilentPing    Span `json:"silent_ping"`
	PongTimeout   Span `json:"pong_timeout"`
	RetireAfter   Span `json:"retire_after"`
}

func DefaultMux() MuxConfig {
	return MuxConfig{
		Window:        256 << 10,
		MaxWindow:     16 << 20,
		Batch:         64 << 10,
		DgramQueue:    64 << 10,
		AcceptBacklog: 256,
		DgramBacklog:  128,
		Keepalive:     Span(10 * time.Second),
		ProbeAfter:    Span(10 * time.Second),
		SilentPing:    Span(2 * time.Minute),
		PongTimeout:   Span(30 * time.Second),
		RetireAfter:   Span(time.Minute),
	}
}

func (m MuxConfig) Native() mux.Config {
	return mux.Config{
		InitialWindow: m.Window,
		MaxWindow:     m.MaxWindow,
		BatchSize:     m.Batch,
		DgramQueue:    m.DgramQueue,
		AcceptBacklog: m.AcceptBacklog,
		DgramBacklog:  m.DgramBacklog,
		TickMin:       m.Keepalive.D(),
		ProbeAfter:    m.ProbeAfter.D(),
		SilentPing:    m.SilentPing.D(),
		PongTimeout:   m.PongTimeout.D(),
		RetireAfter:   m.RetireAfter.D(),
	}
}

func (m *MuxConfig) tidy() {
	d := DefaultMux()
	if m.Window < 16<<10 {
		m.Window = d.Window
	}
	if m.MaxWindow < m.Window {
		m.MaxWindow = max(d.MaxWindow, m.Window)
	}
	if m.Batch < 4<<10 {
		m.Batch = d.Batch
	}
	if m.DgramQueue < 4<<10 {
		m.DgramQueue = d.DgramQueue
	}
	if m.AcceptBacklog < 1 {
		m.AcceptBacklog = d.AcceptBacklog
	}
	if m.DgramBacklog < 1 {
		m.DgramBacklog = d.DgramBacklog
	}
	positive(&m.Keepalive, d.Keepalive.D())
	positive(&m.ProbeAfter, d.ProbeAfter.D())
	positive(&m.SilentPing, d.SilentPing.D())
	positive(&m.PongTimeout, d.PongTimeout.D())
	positive(&m.RetireAfter, d.RetireAfter.D())
	m.Window = min(m.Window, 1<<30)
	m.MaxWindow = min(m.MaxWindow, 4<<30)
	m.Batch = min(m.Batch, 1<<20)
	m.DgramQueue = min(m.DgramQueue, 16<<20)
	m.AcceptBacklog = min(m.AcceptBacklog, 1<<16)
	m.DgramBacklog = min(m.DgramBacklog, 1<<16)
}

type ClientConfig struct {
	Listen           string    `json:"listen"`
	Server           string    `json:"server"`
	UUID             string    `json:"uuid"`
	Transport        string    `json:"transport"`
	Security         string    `json:"security"`
	WS               WSConfig  `json:"ws"`
	Mux              MuxConfig `json:"mux"`
	DNS              []string  `json:"dns"`
	RaceCount        int       `json:"race_count"`
	DialTimeout      Span      `json:"dial_timeout"`
	HandshakeTimeout Span      `json:"handshake_timeout"`
	PoolLo           int       `json:"pool_lo"`
	PoolHi           int       `json:"pool_hi"`
	PoolMaxAge       Span      `json:"pool_max_age"`
	PoolMaxUses      int       `json:"pool_max_uses"`
	Keepalive        Span      `json:"keepalive"`
	LogLevel         string    `json:"log_level"`
	Congestion       string    `json:"congestion"`
	SendPack         int       `json:"send_pack"`
	SendTail         int       `json:"send_tail"`
	SendQuiet        int       `json:"send_quiet"`
	ShapeUp          [][2]int  `json:"shape_up"`
	ShapeWait        Span      `json:"shape_wait"`
	HalfCloseTimeout Span      `json:"half_close_timeout"`
	TLS              bool      `json:"tls"`
	SNI              string    `json:"sni"`
	TLSPins          []string  `json:"tls_pins"`
	ECHConfig        string    `json:"ech_config"`

	NoWarm bool
}

type ServerConfig struct {
	Listen           string    `json:"listen"`
	UUID             string    `json:"uuid"`
	WS               WSConfig  `json:"ws"`
	Mux              MuxConfig `json:"mux"`
	DNS              []string  `json:"dns"`
	DialTimeout      Span      `json:"dial_timeout"`
	HandshakeTimeout Span      `json:"handshake_timeout"`
	IdleTimeout      Span      `json:"idle_timeout"`
	ShutdownTimeout  Span      `json:"shutdown_timeout"`
	HalfCloseTimeout Span      `json:"half_close_timeout"`
	UDP              bool      `json:"udp"`
	UDPIdleTimeout   Span      `json:"udp_idle_timeout"`
	Congestion       string    `json:"congestion"`
	SendPack         int       `json:"send_pack"`
	SendTail         int       `json:"send_tail"`
	SendQuiet        int       `json:"send_quiet"`
	MergePack        int       `json:"merge_pack"`
	MaxQueue         int       `json:"max_queue"`
	MaxConns         int       `json:"max_conns"`
	AllowPrivate     bool      `json:"allow_private"`
	Keepalive        Span      `json:"keepalive"`
	LogLevel         string    `json:"log_level"`
	TLS              bool      `json:"tls"`
	TLSCert          string    `json:"tls_cert"`
	TLSKey           string    `json:"tls_key"`
	ECHKeys          []ECHKey  `json:"ech_keys"`
}

func DefaultClient() ClientConfig {
	return ClientConfig{
		Listen:           "127.0.0.1:1080",
		Transport:        TransTCP,
		Security:         SecTLS,
		WS:               WSConfig{Path: "/nakis"},
		Mux:              DefaultMux(),
		RaceCount:        3,
		DialTimeout:      Span(8 * time.Second),
		HandshakeTimeout: Span(10 * time.Second),
		PoolLo:           2,
		PoolHi:           32,
		PoolMaxAge:       Span(45 * time.Second),
		PoolMaxUses:      8,
		Keepalive:        Span(15 * time.Second),
		LogLevel:         "info",
		SendPack:         20 * 1024,
		SendTail:         512,
		SendQuiet:        4,
		ShapeWait:        Span(20 * time.Millisecond),
		HalfCloseTimeout: Span(120 * time.Second),
		TLS:              true,
	}
}

func DefaultServer() ServerConfig {
	return ServerConfig{
		Listen:           "0.0.0.0:8443",
		WS:               WSConfig{Path: "/nakis"},
		Mux:              DefaultMux(),
		DialTimeout:      Span(5 * time.Second),
		HandshakeTimeout: Span(10 * time.Second),
		IdleTimeout:      Span(120 * time.Second),
		ShutdownTimeout:  Span(20 * time.Second),
		HalfCloseTimeout: Span(120 * time.Second),
		UDP:              true,
		UDPIdleTimeout:   Span(300 * time.Second),
		Keepalive:        Span(15 * time.Second),
		LogLevel:         "info",
		MaxConns:         4096,
		SendPack:         32 * 1024,
		SendTail:         512,
		SendQuiet:        4,
		MergePack:        20 * 1024,
		MaxQueue:         4 * 1024 * 1024,
		TLS:              true,
	}
}

func decode(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("parse json: %w", err)
	}
	return nil
}

func LoadClient(path string) (ClientConfig, error) {
	cfg := DefaultClient()
	if err := decode(path, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Tidy()
}

func LoadServer(path string) (ServerConfig, error) {
	cfg := DefaultServer()
	if err := decode(path, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Tidy()
}

func clamp(v, lo, hi int) int { return min(max(v, lo), hi) }

func positive(v *Span, fallback time.Duration) {
	if *v <= 0 {
		*v = Span(fallback)
	}
}

func FixListen(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	i := strings.LastIndex(addr, ":")
	if i <= 0 {
		return addr
	}
	host, port := addr[:i], addr[i+1:]
	if port == "" || net.ParseIP(host) == nil {
		return addr
	}
	return net.JoinHostPort(host, port)
}

func normHost(h string) (string, error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", errors.New("host is empty")
	}
	if strings.ContainsRune(h, '%') {
		return "", fmt.Errorf("host %q must not carry a zone", h)
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.String(), nil
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 || h[0] == '.' || strings.Contains(h, "..") {
		return "", fmt.Errorf("host %q is not a valid name", h)
	}
	for _, r := range h {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune(`/\?#@,[]:"'<>`, r) {
			return "", fmt.Errorf("host %q is not a valid name", h)
		}
	}
	return strings.ToLower(h), nil
}

func normServer(s string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("server %q: %w", s, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n < 1 {
		return "", fmt.Errorf("server %q: port must be 1-65535", s)
	}
	if strings.ContainsRune(host, '%') {
		a, perr := netip.ParseAddr(host)
		if perr != nil || a.Zone() == "" {
			return "", fmt.Errorf("server %q: bad address", s)
		}
		host = a.String()
	} else if host, err = normHost(host); err != nil {
		return "", fmt.Errorf("server %q: %w", s, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(n))), nil
}

func normServers(list string) (string, error) {
	var out []string
	seen := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		if strings.TrimSpace(item) == "" {
			continue
		}
		s, err := normServer(item)
		if err != nil {
			return "", err
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "", errors.New("server is required")
	}
	return strings.Join(out, ","), nil
}

func tidyWS(w *WSConfig) error {
	if w.Path == "" {
		w.Path = "/nakis"
	}
	if !strings.HasPrefix(w.Path, "/") || strings.ContainsAny(w.Path, " \t\r\n?#") {
		return fmt.Errorf("ws.path %q must be a clean absolute path", w.Path)
	}
	if w.Host != "" {
		h, err := normHost(w.Host)
		if err != nil {
			return fmt.Errorf("ws.host: %w", err)
		}
		w.Host = h
	}
	return nil
}

func tidyDNS(list []string) ([]string, error) {
	var out []string
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("dns %q: give an https:// DoH endpoint", raw)
		}
		out = append(out, raw)
	}
	return out, nil
}

func (c *ClientConfig) Tidy() error {
	if c.Server == "" {
		return errors.New("server is required")
	}
	if _, err := protocol.ParseUUID(c.UUID); err != nil {
		return fmt.Errorf("uuid: %w", err)
	}
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport == "" {
		c.Transport = TransTCP
	}
	switch c.Transport {
	case TransTCP, TransWS, TransNUDP:
	default:
		return fmt.Errorf("transport %q: want tcp, ws or nudp", c.Transport)
	}
	c.Security = strings.ToLower(strings.TrimSpace(c.Security))
	if c.Security == "" {
		c.Security = SecTLS
	}
	switch c.Security {
	case SecTLS:
	case SecEnc:
		if c.Transport != TransNUDP {
			return errors.New("security enc only works with transport nudp")
		}
	default:
		return fmt.Errorf("security %q: want tls or enc", c.Security)
	}
	if c.Security == SecEnc {
		c.TLS = false
	}
	if c.Transport == TransNUDP && c.Security == SecTLS && !c.TLS {
		return errors.New("nudp with security tls needs \"tls\": true")
	}
	servers, err := normServers(c.Server)
	if err != nil {
		return err
	}
	c.Server = servers
	if c.SNI != "" {
		if c.SNI, err = normHost(c.SNI); err != nil {
			return fmt.Errorf("sni: %w", err)
		}
	}
	if err := tidyWS(&c.WS); err != nil {
		return err
	}
	if c.Transport == TransWS && c.TLS && c.WS.Host == "" && c.SNI != "" {
		c.WS.Host = c.SNI
	}
	c.Mux.tidy()
	if c.DNS, err = tidyDNS(c.DNS); err != nil {
		return err
	}
	c.Listen = FixListen(c.Listen)
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if !c.TLS && c.Security != SecEnc && (c.ECHConfig != "" || len(c.TLSPins) > 0) {
		return errors.New("ech_config / tls_pins need \"tls\": true")
	}
	if c.TLS && c.SNI == "" && len(c.TLSPins) == 0 {
		return errors.New("tls needs \"sni\" or \"tls_pins\"")
	}
	if c.ECHConfig != "" && c.SNI == "" {
		return errors.New("ech needs \"sni\", the real server name hidden inside the encrypted hello")
	}
	if _, err := ParseLevel(c.LogLevel); err != nil {
		return err
	}
	if err := checkShape(c.ShapeUp); err != nil {
		return err
	}
	c.RaceCount = clamp(c.RaceCount, 2, 12)
	c.PoolLo = clamp(c.PoolLo, 1, 1024)
	c.PoolHi = clamp(c.PoolHi, c.PoolLo+1, 4096)
	c.PoolMaxUses = clamp(c.PoolMaxUses, 0, 100)
	c.SendPack = clamp(c.SendPack, 1024, PackCap)
	c.SendTail = clamp(c.SendTail, 0, c.SendPack-1)
	c.SendQuiet = clamp(c.SendQuiet, 0, 64)
	positive(&c.DialTimeout, 8*time.Second)
	positive(&c.HandshakeTimeout, 10*time.Second)
	positive(&c.PoolMaxAge, 15*time.Second)
	positive(&c.Keepalive, 15*time.Second)
	positive(&c.ShapeWait, 20*time.Millisecond)
	positive(&c.HalfCloseTimeout, 120*time.Second)
	return nil
}

func checkShape(plan [][2]int) error {
	if len(plan) > ShapeSlots {
		return fmt.Errorf("shape_up takes at most %d ranges", ShapeSlots)
	}
	for i, r := range plan {
		if r[0] < 1 || r[1] < r[0] || r[1] > ShapeCap {
			return fmt.Errorf("shape_up[%d]: need 1 <= min <= max <= %d", i, ShapeCap)
		}
	}
	return nil
}

func (s *ServerConfig) Tidy() error {
	if _, err := protocol.ParseUUID(s.UUID); err != nil {
		return fmt.Errorf("uuid: %w", err)
	}
	s.Listen = FixListen(s.Listen)
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, err := ParseLevel(s.LogLevel); err != nil {
		return err
	}
	if s.TLS && (s.TLSCert == "" || s.TLSKey == "") {
		return errors.New("tls needs tls_cert and tls_key (make them with: nakis cert)")
	}
	if !s.TLS && len(s.ECHKeys) > 0 {
		return errors.New("ech_keys need \"tls\": true")
	}
	var err error
	if err = tidyWS(&s.WS); err != nil {
		return err
	}
	s.Mux.tidy()
	if s.DNS, err = tidyDNS(s.DNS); err != nil {
		return err
	}
	s.SendPack = clamp(s.SendPack, 1024, PackCap)
	s.SendTail = clamp(s.SendTail, 0, s.SendPack-1)
	s.SendQuiet = clamp(s.SendQuiet, 0, 64)
	s.MergePack = clamp(s.MergePack, 1024, FrameCap)
	s.MaxQueue = clamp(s.MaxQueue, 64*1024, 256*1024*1024)
	positive(&s.DialTimeout, 5*time.Second)
	positive(&s.HandshakeTimeout, 10*time.Second)
	positive(&s.IdleTimeout, 120*time.Second)
	positive(&s.ShutdownTimeout, 20*time.Second)
	positive(&s.HalfCloseTimeout, 120*time.Second)
	positive(&s.UDPIdleTimeout, 300*time.Second)
	positive(&s.Keepalive, 15*time.Second)
	s.MaxConns = clamp(s.MaxConns, 1, 1<<20)
	return nil
}

func ParseLevel(name string) (slog.Level, error) {
	var l slog.Level
	if name == "" {
		return slog.LevelInfo, nil
	}
	if err := l.UnmarshalText([]byte(name)); err != nil {
		return l, fmt.Errorf("log_level %q: want debug, info, warn or error", name)
	}
	return l, nil
}

func NormHost(h string) (string, error) { return normHost(h) }

func NormServers(list string) (string, error) { return normServers(list) }
