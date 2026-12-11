package sudoku

import (
	"errors"
	"math/bits"
	"slices"
)

var ErrASCII = errors.New("sudoku: malformed ASCII stream")

type hintSet struct {
	hint [64]byte
	pad  [32]byte
	of   [256]byte
}

const (
	isPad   = 64
	notHint = 0xFF
)

var hintSets [2]hintSet

func init() {
	for l := range hintSets {
		h := &hintSets[l]
		for i := range 64 {
			cell, v := byte(i>>2), byte(i&3)
			if l == int(Dense) {
				h.hint[i] = 0x40 | v<<4 | cell
				h.pad[i&31] = 0x20 | byte(i&31)
			} else {
				h.hint[i] = v<<5 | cell
				h.pad[i&31] = 0x10<<(3*(i>>3&1)) | byte(i&7)
			}
		}
		for b := range h.of {
			h.of[b] = notHint
		}
		for i, b := range h.hint {
			h.of[b] = byte(i)
		}
		for _, b := range h.pad {
			h.of[b] = isPad
		}
	}
	d := &hintSets[Dense]
	d.hint[63], d.of['\n'] = '\n', 63
}

func LayoutOf(b byte) Layout {
	if hintSets[Dense].of[b] != notHint {
		return Dense
	}
	return LowEntropy
}

type gridSet [5]uint64

var (
	hintGrids [64]gridSet

	puzzles     []uint32
	puzzleStart [289]uint32
)

const puzzleCount = 25728

func init() {
	for g, grid := range Grids {
		for c, v := range grid {
			hintGrids[c<<2|int(v)][g>>6] |= 1 << (g & 63)
		}
	}

	quads := make(map[Grid][]uint16, 12)
	puzzles = make([]uint32, 0, puzzleCount)
	for g, grid := range Grids {
		var name [4]uint8
		for i, v := range grid[:4] {
			name[v] = uint8(i)
		}
		var key Grid
		for c, v := range grid {
			key[c] = name[v]
		}
		qs, ok := quads[key]
		if !ok {
			qs = quadsOf(&grid)
			quads[key] = qs
		}
		puzzleStart[g] = uint32(len(puzzles))
		for _, q := range qs {
			var p uint32
			for i := range 4 {
				c := uint8(q >> (4 * i) & 15)
				p |= uint32(c<<2|grid[c]) << (8 * i)
			}
			puzzles = append(puzzles, p)
		}
	}
	puzzleStart[288] = uint32(len(puzzles))
}

func quadsOf(grid *Grid) (qs []uint16) {
	for a := uint8(0); a < 16; a++ {
		for b := a + 1; b < 16; b++ {
			for c := b + 1; c < 16; c++ {
				for d := c + 1; d < 16; d++ {
					s := hintGrids[a<<2|grid[a]]
					for _, x := range [3]uint8{b, c, d} {
						s = s.and(&hintGrids[x<<2|grid[x]])
					}
					if s.count() == 1 {
						qs = append(qs, uint16(a)|uint16(b)<<4|uint16(c)<<8|uint16(d)<<12)
					}
				}
			}
		}
	}
	return qs
}

func (s gridSet) and(t *gridSet) gridSet {
	for i := range s {
		s[i] &= t[i]
	}
	return s
}

func (s *gridSet) count() int {
	n := 0
	for _, w := range s {
		n += bits.OnesCount64(w)
	}
	return n
}

type ASCII struct {
	grid   [256]uint16
	byteOf [288]int16
}

func NewASCII(key []byte, label string) *ASCII {
	a := new(ASCII)
	for i := range a.byteOf {
		a.byteOf[i] = -1
	}
	for b, g := range NewStream(key, label).Perm(288)[:256] {
		a.grid[b] = uint16(g)
		a.byteOf[g] = int16(b)
	}
	return a
}

type ASCIIEncoder struct {
	a    *ASCII
	h    *hintSet
	lead bool
	r    rng
	pad  padder
}

func (a *ASCII) NewEncoder(l Layout, paddingRate float64) *ASCIIEncoder {
	e := &ASCIIEncoder{a: a, h: &hintSets[l], lead: l == LowEntropy}
	var x uint64
	e.r, x = newRNG().next()
	e.pad = newPadder(paddingRate, x)
	return e
}

func (e *ASCIIEncoder) Append(dst, p []byte) []byte {
	w := len(dst)
	for _, b := range p {
		g := e.a.grid[b]
		var x uint64
		e.r, x = e.r.next()
		lo, hi := puzzleStart[g], puzzleStart[g+1]
		q := puzzles[lo+uint32(below(x, int(hi-lo)))]
		h := [4]byte{e.h.hint[q&63], e.h.hint[q>>8&63], e.h.hint[q>>16&63], e.h.hint[q>>24&63]}
		for i := 3; i > 0; i-- {
			j := int(x&0xff) % (i + 1)
			x >>= 8
			h[i], h[j] = h[j], h[i]
		}
		for _, c := range h {
			for e.pad.gap() == 0 {
				var x uint64
				e.r, x = e.r.next()
				e.pad = e.pad.spent(x)
				dst = append(dst, e.h.pad[x&31])
			}
			e.pad = e.pad.passed(1)
			dst = append(dst, c)
		}
	}
	if e.lead && len(dst) > w {
		e.lead = false
		if LayoutOf(dst[w]) == Dense {
			var x uint64
			e.r, x = e.r.next()
			dst = slices.Insert(dst, w, e.h.pad[x&31])
		}
	}
	return dst
}

type ASCIIDecoder struct {
	a    *ASCII
	of   *[256]byte
	set  gridSet
	hint int
}

func (a *ASCII) NewDecoder(l Layout) *ASCIIDecoder {
	return &ASCIIDecoder{a: a, of: &hintSets[l].of}
}

func (d *ASCIIDecoder) Decode(dst, src []byte) (n, used int, err error) {
	for used < len(src) && n < len(dst) {
		c := d.of[src[used]]
		used++
		if c == isPad {
			continue
		}
		if c == notHint {
			return n, used, ErrASCII
		}
		h := &hintGrids[c&63]
		if d.hint == 0 {
			d.set = *h
		} else {
			d.set = d.set.and(h)
		}
		if d.hint++; d.hint < 4 {
			continue
		}
		d.hint = 0
		g := -1
		for i, w := range d.set {
			if w != 0 {
				if g >= 0 || w&(w-1) != 0 {
					return n, used, ErrASCII
				}
				g = i<<6 | bits.TrailingZeros64(w)
			}
		}
		if g < 0 || d.a.byteOf[g] < 0 {
			return n, used, ErrASCII
		}
		dst[n] = byte(d.a.byteOf[g])
		n++
	}
	return n, used, nil
}
