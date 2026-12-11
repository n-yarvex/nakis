package sudoku

import (
	"encoding/binary"
	"errors"
	"slices"
)

var errDatagram = errors.New("sudoku: bad datagram")

type Datagrams struct {
	grid   [288]uint16
	byteOf [289]int16
	base   int
	sel    [256]int
	layout Layout
}

func NewDatagrams(k Keys, d Dir, l Layout) *Datagrams {
	dg := &Datagrams{grid: k.mapping(d, "tsudoku datagram"), layout: l}
	for i := range dg.byteOf {
		dg.byteOf[i] = -1
	}
	for b, g := range dg.grid[:256] {
		dg.byteOf[g] = int16(b)
	}
	ts := k.templates(d, "tsudoku datagram")
	dg.base = ts.next()
	for i := range dg.sel {
		dg.sel[i] = ts.next()
	}
	return dg
}

type DatagramEncoder struct {
	d  *Datagrams
	r  rng
	pd padder
}

func (d *Datagrams) NewEncoder(paddingRate float64) *DatagramEncoder {
	e := &DatagramEncoder{d: d}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	return e
}

func (e *DatagramEncoder) Append(dst, p []byte) []byte {
	d, r, pd, l := e.d, e.r, e.pd, e.d.layout
	var x uint64
	r, x = r.next()
	t := d.sel[byte(x)]
	proj, grid, pads := l.symbols(t), &d.grid, l.nonGrid(t)

	n := 7 + len(p) + int(int64(len(p))*pd.rate>>16)
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]
	acc, m := uint64(l.symbols(d.base)[grid[byte(x)]]), 1

	for {

		k := min(pd.gap(), len(p))
		pd = pd.passed(k)
		q := p[:k]
		p = p[k:]
		for ; m != 0 && len(q) > 0; q = q[1:] {
			acc |= uint64(proj[grid[q[0]]]) << (10 * m)
			if m++; m == 4 {
				if l != Dense {
					acc = base93(acc)
				}
				binary.LittleEndian.PutUint64(buf[w:], acc)
				w += 5
				acc, m = 0, 0
			}
		}
		for ; len(q) >= 4; q = q[4:] {
			g := groupVia(grid, proj, q)
			if l != Dense {
				g = base93(g)
			}
			binary.LittleEndian.PutUint64(buf[w:], g)
			w += 5
		}
		for _, b := range q {
			acc |= uint64(proj[grid[b]]) << (10 * m)
			m++
		}
		if len(p) == 0 && m == 0 {
			break
		}

		r, x = r.next()
		pd = pd.spent(x)
		var s uint16
		if i := int((x & 0xffffffff) * uint64(len(pads)+32) >> 32); i < len(pads) {
			s = pads[i]
		} else {
			s = proj[grid[256+i-len(pads)]]
		}
		acc |= uint64(s) << (10 * m)
		if m++; m == 4 {
			if l != Dense {
				acc = base93(acc)
			}
			binary.LittleEndian.PutUint64(buf[w:], acc)
			w += 5
			acc, m = 0, 0
		}
	}
	e.r, e.pd = r, pd
	return dst[:w]
}

func (d *Datagrams) Decode(dst, src []byte) (int, error) {
	if len(src) == 0 || len(src)%5 != 0 {
		return 0, errDatagram
	}
	l, ok := d.layout, true
	var s0, s1, s2, s3 uint64
	if l == Dense {
		x := le40(src)
		s0, s1, s2, s3 = x, x>>10, x>>20, x>>30
	} else {
		s0, s1, s2, s3, ok = ranks(number(src))
	}
	sel := d.byteOf[l.grids(d.base)[s0&1023]]
	if !ok || sel < 0 {
		return 0, errDatagram
	}
	tab, byteOf := l.grids(d.sel[sel]), &d.byteOf

	j := 0
	for _, s := range [3]uint64{s1, s2, s3} {
		v := byteOf[tab[s&1023]]
		dst[j] = byte(v)
		j += 1 + int(v>>15)
	}
	if l != Dense {
		return d.decodeLow(dst, src[5:], j, tab)
	}

	for src = src[5:]; len(src) >= 5; src = src[5:] {
		x := le40(src)
		o := dst[j : j+4 : j+4]
		v := byteOf[tab[x&1023]]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = byteOf[tab[x>>10&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[x>>20&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[x>>30&1023]]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
	}
	return j, nil
}

func (d *Datagrams) decodeLow(dst, src []byte, j int, tab *[1024]uint16) (int, error) {
	byteOf := &d.byteOf
	for ; len(src) >= 5; src = src[5:] {
		s0, s1, s2, s3, ok := ranks(number(src))
		if !ok {
			return 0, errDatagram
		}
		o := dst[j : j+4 : j+4]
		v := byteOf[tab[s0&1023]]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = byteOf[tab[s1&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[s2&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[s3&1023]]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
	}
	return j, nil
}
