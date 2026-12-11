package sudoku

import (
	"encoding/binary"
	"math/bits"
)

type Layout uint8

const (
	Dense Layout = iota
	LowEntropy
)

var Alphabet [93]byte

var (
	digit [256]uint8
	pairs [93 * 93]uint16
)

func init() {
	n := 0
	for b := range digit {
		digit[b] = 0xFF
		if b&0x90 == 0 || b&0xF8 == 0x10 || b&0xF8 == 0x80 || 0x30 <= b && b <= 0x3C {
			Alphabet[n], digit[b] = byte(b), uint8(n)
			n++
		}
	}
	for i := range pairs {
		pairs[i] = uint16(Alphabet[i/93]) | uint16(Alphabet[i%93])<<8
	}
}

var (
	rankOf [32][288]uint16
	ranked [32][1024]uint16
)

func (l Layout) symbols(t int) *[288]uint16 {
	if l == Dense {
		return &projected[t]
	}
	return &rankOf[t]
}

func (l Layout) grids(t int) *[1024]uint16 {
	if l == Dense {
		return &gridOf[t]
	}
	return &ranked[t]
}

func (l Layout) nonGrid(t int) []uint16 {
	if l == Dense {
		return nonGrid[t][:]
	}
	return nil
}

func (l Layout) encode(buf, p []byte, sym *[256]uint16) int {
	w := 0
	if l == Dense {
		for ; len(p) >= 4; p = p[4:] {
			binary.LittleEndian.PutUint64(buf[w:], group(sym, p))
			w += 5
		}
	} else {
		for ; len(p) >= 4; p = p[4:] {
			binary.LittleEndian.PutUint64(buf[w:], base93(group(sym, p)))
			w += 5
		}
	}
	return w
}

func group(sym *[256]uint16, p []byte) uint64 {
	p = p[:4]
	return uint64(sym[p[0]]) | uint64(sym[p[1]])<<10 | uint64(sym[p[2]])<<20 | uint64(sym[p[3]])<<30
}

func groupVia(grid, sym *[288]uint16, p []byte) uint64 {
	p = p[:4]
	return uint64(sym[grid[p[0]]]) | uint64(sym[grid[p[1]]])<<10 |
		uint64(sym[grid[p[2]]])<<20 | uint64(sym[grid[p[3]]])<<30
}

func (l Layout) pack(buf []byte, sym []uint16) int {
	w := 0
	if l == Dense {
		for ; len(sym) >= 4; sym = sym[4:] {
			binary.LittleEndian.PutUint64(buf[w:], groupOf(sym))
			w += 5
		}
	} else {
		for ; len(sym) >= 4; sym = sym[4:] {
			binary.LittleEndian.PutUint64(buf[w:], base93(groupOf(sym)))
			w += 5
		}
	}
	return w
}

func groupOf(sym []uint16) uint64 {
	sym = sym[:4]
	return uint64(sym[0]) | uint64(sym[1])<<10 | uint64(sym[2])<<20 | uint64(sym[3])<<30
}

func le40(b []byte) uint64 {
	return uint64(binary.LittleEndian.Uint32(b)) | uint64(b[4])<<32
}

const (
	inv93p3  = (1<<64-1)/(93*93*93) + 1
	inv288p3 = (1<<64-1)/(288*288*288) + 1
)

func base93(g uint64) uint64 {
	v := ((g&1023)*288+g>>10&1023)*(288*288) + (g>>20&1023)*288 + g>>30
	d01, f := bits.Mul64(v, inv93p3)
	d2, f := bits.Mul64(f, 93)
	d34, _ := bits.Mul64(f, 93*93)
	return uint64(pairs[d01]) | uint64(Alphabet[d2])<<16 | uint64(pairs[d34])<<24
}

func number(b []byte) (v uint64, digits uint8) {
	b = b[:5]
	d0, d1, d2, d3, d4 := digit[b[0]], digit[b[1]], digit[b[2]], digit[b[3]], digit[b[4]]
	return (uint64(d0)*93+uint64(d1))*(93*93*93) + uint64((uint32(d2)*93+uint32(d3))*93+uint32(d4)),
		d0 | d1 | d2 | d3 | d4
}

func ranks(v uint64, digits uint8) (r0, r1, r2, r3 uint64, ok bool) {
	r0, f := bits.Mul64(v, inv288p3)
	r1, f = bits.Mul64(f, 288)
	r2, f = bits.Mul64(f, 288)
	r3, _ = bits.Mul64(f, 288)
	return r0, r1, r2, r3, digits < 0x80 && r0 < 288
}
