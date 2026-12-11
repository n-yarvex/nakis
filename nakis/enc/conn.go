package enc

import (
	"net"
	"sync"

	"github.com/n-yarvex/nakis/enc/sudoku"
)

const writeChunk = 32 << 10

type Conn struct {
	net.Conn

	OnHello func(error)

	enc *sudoku.PackedEncoder
	dec *sudoku.PackedDecoder

	wmu sync.Mutex
	out []byte

	hello func() error
	in    []byte
	part  [5]byte
	have  int
	extra []byte
}

func newConn(c net.Conn, enc *sudoku.PackedEncoder) *Conn {
	return &Conn{Conn: c, enc: enc}
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n := 0
	for {
		k := min(len(p)-n, writeChunk)
		if k == len(p) {
			c.out = c.enc.AppendBlurred(c.out, p)
		} else {
			c.out = c.enc.Append(c.out, p[n:n+k])
		}
		if len(c.out) > 0 {
			if _, err := c.Conn.Write(c.out); err != nil {
				return n, err
			}
		}
		c.out = c.out[:0]
		if n += k; n == len(p) {
			return n, nil
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.hello != nil {
		err := c.hello()
		c.hello = nil
		if c.OnHello != nil {
			c.OnHello(err)
		}
		if err != nil {
			return 0, err
		}
	}
	if len(c.extra) > 0 {
		n := copy(p, c.extra)
		c.extra = c.extra[n:]
		return n, nil
	}
	if len(p) < 64 {
		var b [64]byte
		n, err := c.Read(b[:])
		k := copy(p, b[:n])
		c.extra = append(c.extra[:0], b[k:n]...)
		return k, err
	}
	for {

		h := copy(p, c.part[:c.have])
		var n int
		var err error
		if len(c.in) > 0 {
			n = copy(p[h:], c.in)
			c.in = c.in[n:]
		} else {
			n, err = c.Conn.Read(p[h:])
		}
		whole := (h + n) / 5 * 5
		m, derr := c.dec.Decode(p, p[:whole])
		if derr != nil {
			return m, derr
		}
		c.have = copy(c.part[:], p[whole:h+n])
		if m > 0 || err != nil {
			return m, err
		}
	}
}
