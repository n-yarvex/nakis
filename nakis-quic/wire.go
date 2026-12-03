package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"sync"

	"github.com/quic-go/quic-go"
)

const (
	helloVersion byte = 1
	cmdHug       byte = 1
	cmdPounce    byte = 2
	cmdWhisker   byte = 3
	cmdRole      byte = 4

	respCozy byte = 0
	respOops byte = 2

	quietCode quic.ApplicationErrorCode = 0x100
	byeCode   quic.ApplicationErrorCode = 0x101

	bufMax = 1 << 20

	roleBoth byte = 0
	roleUp   byte = 1
	roleDown byte = 2

	atypIPv4   byte = 1
	atypDomain byte = 3
	atypIPv6   byte = 4
	atypIndex  byte = 5

	addrDictCap = 256
)

const (
	oopsOther byte = iota
	oopsRefused
	oopsUnreachable
	oopsTimeout
	oopsName
	oopsDenied
	oopsBusy
)

var (
	errMangled = errors.New("nakis-quic: malformed frame")
	errProto   = errors.New("nakis-quic: protocol error")
	errBadIdx  = errors.New("nakis-quic: unknown address index")
)

var tiers [21]sync.Pool

func init() {
	for i := range tiers {
		size := 1 << i
		tiers[i].New = func() any { return make([]byte, size) }
	}
}

func getBuf(n int) []byte {
	if n <= 0 {
		return nil
	}
	if n > bufMax {
		return make([]byte, n)
	}
	return tiers[bits.Len(uint(n-1))].Get().([]byte)[:n]
}

func putBuf(b []byte) {
	c := cap(b)
	if c == 0 || c > bufMax || c&(c-1) != 0 {
		return
	}
	tiers[bits.Len(uint(c))-1].Put(b[:c])
}

type PeerError struct {
	Code byte
	Msg  string
}

func (e *PeerError) Error() string {
	return fmt.Sprintf("the server said no (code %d): %s", e.Code, e.Msg)
}

type target struct {
	host string
	port uint16
}

func (t target) String() string {
	return fmt.Sprintf("%s:%d", t.host, t.port)
}

func (t target) key() string {
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], t.port)
	return t.host + "\x00" + string(pb[:])
}


type AddrDict struct {
	mu    sync.Mutex
	table []target          
	index map[string]uint16 
	limit int
}

func NewAddrDict(limit int) *AddrDict {
	if limit <= 0 {
		limit = addrDictCap
	}
	return &AddrDict{
		table: make([]target, 0, limit),
		index: make(map[string]uint16, limit),
		limit: limit,
	}
}


func (d *AddrDict) learn(t target) (idx uint16, ok, fresh bool) {
	if d == nil {
		return 0, false, false
	}
	k := t.key()
	d.mu.Lock()
	defer d.mu.Unlock()
	if i, exists := d.index[k]; exists {
		return i, true, false
	}
	if len(d.table) >= d.limit {
		return 0, false, false
	}
	idx = uint16(len(d.table))
	d.table = append(d.table, t)
	d.index[k] = idx
	return idx, true, true
}

func (d *AddrDict) lookup(idx uint16) (target, bool) {
	if d == nil {
		return target{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if int(idx) >= len(d.table) {
		return target{}, false
	}
	return d.table[idx], true
}


func (d *AddrDict) Len() int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.table)
}


type AddrTables struct {
	Out *AddrDict 
	In  *AddrDict 
}

func NewAddrTables(limit int) *AddrTables {
	return &AddrTables{
		Out: NewAddrDict(limit),
		In:  NewAddrDict(limit),
	}
}


func (t target) appendTo(b []byte) ([]byte, error) {
	if ip, err := netip.ParseAddr(t.host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			v := ip.As4()
			b = append(b, atypIPv4)
			b = append(b, v[:]...)
		} else {
			v := ip.As16()
			b = append(b, atypIPv6)
			b = append(b, v[:]...)
		}
	} else {
		if len(t.host) == 0 || len(t.host) > 255 {
			return nil, errMangled
		}
		b = append(b, atypDomain, byte(len(t.host)))
		b = append(b, t.host...)
	}
	return binary.BigEndian.AppendUint16(b, t.port), nil
}


func (t target) appendToDict(b []byte, out *AddrDict) ([]byte, error) {
	if out != nil {
		if idx, ok, fresh := out.learn(t); ok && !fresh {
			b = append(b, atypIndex)
			return binary.BigEndian.AppendUint16(b, idx), nil
		}
	}
	
	return t.appendTo(b)
}

func readTarget(r io.Reader) (target, error) {
	return readTargetDict(r, nil)
}


func readTargetDict(r io.Reader, in *AddrDict) (target, error) {
	var t target
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return t, err
	}
	switch atyp[0] {
	case atypIPv4, atypIPv6:
		raw := make([]byte, 4)
		if atyp[0] == atypIPv6 {
			raw = make([]byte, 16)
		}
		if _, err := io.ReadFull(r, raw); err != nil {
			return t, err
		}
		ip, ok := netip.AddrFromSlice(raw)
		if !ok {
			return t, errMangled
		}
		t.host = ip.String()
	case atypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return t, err
		}
		if n[0] == 0 {
			return t, errMangled
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return t, err
		}
		t.host = string(name)
	case atypIndex:
		var id [2]byte
		if _, err := io.ReadFull(r, id[:]); err != nil {
			return t, err
		}
		idx := binary.BigEndian.Uint16(id[:])
		var ok bool
		t, ok = in.lookup(idx)
		if !ok {
			return t, errBadIdx
		}
		return t, nil
	default:
		return t, errMangled
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return t, err
	}
	t.port = binary.BigEndian.Uint16(pb[:])
	
	if in != nil {
		in.learn(t)
	}
	return t, nil
}

func splitTarget(p []byte) (target, []byte, bool) {
	return splitTargetDict(p, nil)
}

func splitTargetDict(p []byte, in *AddrDict) (target, []byte, bool) {
	var t target
	if len(p) < 1 {
		return t, nil, false
	}
	var n int
	switch p[0] {
	case atypIPv4:
		n = 1 + 4
	case atypIPv6:
		n = 1 + 16
	case atypDomain:
		if len(p) < 2 || p[1] == 0 {
			return t, nil, false
		}
		n = 2 + int(p[1])
	case atypIndex:
		if len(p) < 3 {
			return t, nil, false
		}
		idx := binary.BigEndian.Uint16(p[1:3])
		var ok bool
		t, ok = in.lookup(idx)
		if !ok {
			return t, nil, false
		}
		return t, p[3:], true
	default:
		return t, nil, false
	}
	if len(p) < n+2 {
		return t, nil, false
	}
	switch p[0] {
	case atypIPv4, atypIPv6:
		ip, ok := netip.AddrFromSlice(p[1:n])
		if !ok {
			return t, nil, false
		}
		t.host = ip.String()
	default:
		t.host = string(p[2:n])
	}
	t.port = binary.BigEndian.Uint16(p[n : n+2])
	if in != nil {
		in.learn(t)
	}
	return t, p[n+2:], true
}

func helloBytes(cmd byte, t target) ([]byte, error) {
	b := []byte{helloVersion, cmd}
	if cmd != cmdHug {
		return b, nil
	}
	
	
	return t.appendTo(b)
}

func readHello(r io.Reader) (byte, target, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, target{}, err
	}
	if h[0] != helloVersion {
		return 0, target{}, errProto
	}
	switch h[1] {
	case cmdHug:
		t, err := readTarget(r)
		return h[1], t, err
	case cmdPounce, cmdWhisker, cmdRole:
		return h[1], target{}, nil
	}
	return 0, target{}, errProto
}

func roleBytes(role byte, tok []byte) []byte {
	if len(tok) > 64 {
		tok = tok[:64]
	}
	b := []byte{helloVersion, cmdRole, role, byte(len(tok))}
	return append(b, tok...)
}

func readRole(r io.Reader) (role byte, tok []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	if h[0] != helloVersion || h[1] != cmdRole {
		err = errProto
		return
	}
	var rb [2]byte
	if _, err = io.ReadFull(r, rb[:]); err != nil {
		return
	}
	role = rb[0]
	n := int(rb[1])
	if n > 0 {
		tok = make([]byte, n)
		_, err = io.ReadFull(r, tok)
	}
	return
}

func oopsBytes(code byte, msg string) []byte {
	if len(msg) > 200 {
		msg = msg[:200]
	}
	b := []byte{respOops, code, byte(len(msg))}
	return append(b, msg...)
}

func cozyBytes(id uint16, withID bool) []byte {
	if !withID {
		return []byte{respCozy}
	}
	return []byte{respCozy, byte(id >> 8), byte(id)}
}

func readReply(r io.Reader, withID bool) (uint16, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	switch b[0] {
	case respCozy:
		if !withID {
			return 0, nil
		}
		var id [2]byte
		if _, err := io.ReadFull(r, id[:]); err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint16(id[:]), nil
	case respOops:
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return 0, err
		}
		msg := make([]byte, h[1])
		if _, err := io.ReadFull(r, msg); err != nil {
			return 0, err
		}
		return 0, &PeerError{Code: h[0], Msg: string(msg)}
	}
	return 0, errProto
}

func appendDatagram(b []byte, id uint16, t target, data []byte) ([]byte, error) {
	return appendDatagramDict(b, id, t, data, nil)
}

func appendDatagramDict(b []byte, id uint16, t target, data []byte, out *AddrDict) ([]byte, error) {
	b = binary.BigEndian.AppendUint16(b, id)
	var err error
	if out != nil {
		b, err = t.appendToDict(b, out)
	} else {
		b, err = t.appendTo(b)
	}
	if err != nil {
		return nil, err
	}
	return append(b, data...), nil
}

func parseDatagram(p []byte) (uint16, target, []byte, bool) {
	return parseDatagramDict(p, nil)
}

func parseDatagramDict(p []byte, in *AddrDict) (uint16, target, []byte, bool) {
	if len(p) < 2 {
		return 0, target{}, nil, false
	}
	t, rest, ok := splitTargetDict(p[2:], in)
	return binary.BigEndian.Uint16(p), t, rest, ok
}

func appendRecord(b []byte, t target, data []byte) ([]byte, error) {
	return appendRecordDict(b, t, data, nil)
}

func appendRecordDict(b []byte, t target, data []byte, out *AddrDict) ([]byte, error) {
	at := len(b)
	b = append(b, 0, 0)
	var err error
	if out != nil {
		b, err = t.appendToDict(b, out)
	} else {
		b, err = t.appendTo(b)
	}
	if err != nil {
		return nil, err
	}
	b = append(b, data...)
	n := len(b) - at - 2
	if n > 0xFFFF {
		return nil, errMangled
	}
	binary.BigEndian.PutUint16(b[at:], uint16(n))
	return b, nil
}

func readRecord(r io.Reader, buf []byte) (target, []byte, error) {
	return readRecordDict(r, buf, nil)
}

func readRecordDict(r io.Reader, buf []byte, in *AddrDict) (target, []byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return target{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n > len(buf) || n < 0 {
		return target{}, nil, errMangled
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return target{}, nil, err
	}
	t, rest, ok := splitTargetDict(buf[:n], in)
	if !ok {
		
		if len(buf) >= 1 && buf[0] == atypIndex {
			return t, nil, errBadIdx
		}
		return t, nil, errMangled
	}
	return t, rest, nil
}
