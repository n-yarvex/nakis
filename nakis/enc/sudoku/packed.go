package sudoku

import (
	"errors"
	"slices"
)

const EpochSymbols = 1 << 14

var Templates = [32][5]uint8{
	{0, 1, 4, 10, 15}, {0, 1, 4, 11, 14}, {0, 1, 5, 10, 15}, {0, 1, 5, 11, 14},
	{0, 4, 5, 10, 15}, {0, 4, 5, 11, 14}, {0, 5, 10, 11, 14}, {0, 5, 10, 11, 15},
	{0, 5, 10, 14, 15}, {0, 5, 11, 14, 15}, {1, 4, 5, 10, 15}, {1, 4, 5, 11, 14},
	{1, 4, 10, 11, 14}, {1, 4, 10, 11, 15}, {1, 4, 10, 14, 15}, {1, 4, 11, 14, 15},
	{2, 3, 6, 8, 13}, {2, 3, 6, 9, 12}, {2, 3, 7, 8, 13}, {2, 3, 7, 9, 12},
	{2, 6, 7, 8, 13}, {2, 6, 7, 9, 12}, {2, 7, 8, 9, 12}, {2, 7, 8, 9, 13},
	{2, 7, 8, 12, 13}, {2, 7, 9, 12, 13}, {3, 6, 7, 8, 13}, {3, 6, 7, 9, 12},
	{3, 6, 8, 9, 12}, {3, 6, 8, 9, 13}, {3, 6, 8, 12, 13}, {3, 6, 9, 12, 13},
}

func universalTemplates() (ts [][5]uint8) {
	var c [5]uint8
	var pick func(k int, from uint8)
	pick = func(k int, from uint8) {
		if k == 5 {
			var seen [1024]bool
			n := 0
			for i := range Grids {
				w := project(&Grids[i], &c)
				if !seen[w] {
					seen[w] = true
					n++
				}
			}
			if n == len(Grids) {
				ts = append(ts, c)
			}
			return
		}
		for x := from; x < 16; x++ {
			c[k] = x
			pick(k+1, x+1)
		}
	}
	pick(0, 0)
	return ts
}

func project(g *Grid, t *[5]uint8) uint16 {
	return uint16(g[t[0]]) | uint16(g[t[1]])<<2 | uint16(g[t[2]])<<4 |
		uint16(g[t[3]])<<6 | uint16(g[t[4]])<<8
}

var (
	projected [32][288]uint16
	nonGrid   [32][736]uint16
	gridOf    [32][1024]uint16
)

func init() {
	for t := range Templates {
		for w := range gridOf[t] {
			gridOf[t][w], ranked[t][w] = 288, 288
		}
		for g := range Grids {
			w := project(&Grids[g], &Templates[t])
			projected[t][g] = w
			gridOf[t][w] = uint16(g)
		}
		n, r := 0, uint16(0)
		for w, g := range gridOf[t] {
			if g == 288 {
				nonGrid[t][n] = uint16(w)
				n++
			} else {
				rankOf[t][g], ranked[t][r] = r, g
				r++
			}
		}
	}
}

type Dir uint8

const (
	Up Dir = iota
	Down
)

type Keys struct{ Up, Down []byte }

func (k Keys) of(d Dir) []byte {
	if d == Up {
		return k.Up
	}
	return k.Down
}

func (k Keys) mapping(d Dir, label string) (grid [288]uint16) {
	for i, g := range NewStream(k.of(d), label+[...]string{" up", " down"}[d]).Perm(288) {
		grid[i] = uint16(g)
	}
	return grid
}

type templates struct {
	s   *Stream
	dir Dir
}

func (t templates) next() int {
	up := t.s.Intn(32)
	down := (up + 1 + t.s.Intn(31)) % 32
	if t.dir == Up {
		return up
	}
	return down
}

func (k Keys) templates(d Dir, label string) templates {
	return templates{NewStream(k.Up, label+" templates"), d}
}

type PackedEncoder struct {
	grid   [288]uint16
	ts     templates
	layout Layout
	enc    [256]uint16
	pool   [768]uint16
	pads   int
	left   int
	r      rng
	pd     padder
}

func NewPackedEncoder(k Keys, d Dir, l Layout, paddingRate float64) *PackedEncoder {
	e := &PackedEncoder{grid: k.mapping(d, "tsudoku packed"), ts: k.templates(d, "tsudoku packed"), layout: l}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	e.rotate()
	return e
}

func (e *PackedEncoder) rotate() {
	t := e.ts.next()
	sym := e.layout.symbols(t)
	for b, g := range e.grid[:256] {
		e.enc[b] = sym[g]
	}
	n := copy(e.pool[:], e.layout.nonGrid(t))
	for i, g := range e.grid[256:] {
		e.pool[n+i] = sym[g]
	}
	e.pads = n + 32
	e.left = EpochSymbols
}

func (e *PackedEncoder) Append(dst, p []byte) []byte { return e.append(dst, p, 0) }

func (e *PackedEncoder) AppendBlurred(dst, p []byte) []byte {
	if len(p) == 0 {
		return dst
	}
	var x uint64
	e.r, x = e.r.next()
	return e.append(dst, p, int(x>>56))
}

func (e *PackedEncoder) append(dst, p []byte, tail int) []byte {

	n := len(p) + tail + int(int64(len(p))*e.pd.rate>>16) + 6
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]
	for e.pd.rate == 0 && len(p) >= 4 {
		k := min(len(p), e.left) &^ 3
		w += e.layout.encode(buf[w:], p[:k], &e.enc)
		p = p[k:]
		if e.left -= k; e.left == 0 {
			e.rotate()
		}
	}
	var sym [chunk]uint16
	pd, r, enc, l := e.pd, e.r, &e.enc, e.layout
	for len(p) > 0 || tail > 0 {

		limit := min(chunk, e.left)
		var before [chunk]uint8
		n, m, at := 0, 0, 0
		for {
			n = min(len(p), limit-m)
			k := at + min(pd.gap(), n-at)
			if k >= n && !(n == len(p) && ((n+m)%4 != 0 || tail > 0 && n+m < limit)) {
				break
			}
			if k == n {
				tail--
			}
			pd, at = pd.passed(k-at), k
			var x uint64
			r, x = r.next()
			pd = pd.spent(x)

			sym[(k+m)&(chunk-1)] = e.pool[(x&0xffffffff)*uint64(e.pads)>>32]
			before[k&(chunk-1)]++
			m++
		}
		pd = pd.passed(n - at)
		shift := 0
		for j, b := range p[:n] {
			shift += int(before[j&(chunk-1)])
			sym[(j+shift)&(chunk-1)] = enc[b]
		}
		p = p[n:]
		w += l.pack(buf[w:], sym[:n+m])
		if e.left -= n + m; e.left == 0 {
			e.rotate()
		}
	}
	e.pd, e.r = pd, r
	return dst[:w]
}

const chunk = 256

var ErrGroup = errors.New("sudoku: malformed group")

type PackedDecoder struct {
	grid   [288]uint16
	ts     templates
	layout Layout
	dec    [1024]int16
	left   int
}

func NewPackedDecoder(k Keys, d Dir, l Layout) *PackedDecoder {
	dc := &PackedDecoder{grid: k.mapping(d, "tsudoku packed"), ts: k.templates(d, "tsudoku packed"), layout: l}
	dc.rotate()
	return dc
}

func (d *PackedDecoder) rotate() {
	t := d.ts.next()
	for i := range d.dec {
		d.dec[i] = -1
	}
	sym := d.layout.symbols(t)
	for b, g := range d.grid[:256] {
		d.dec[sym[g]] = int16(b)
	}
	d.left = EpochSymbols
}

func (d *PackedDecoder) Decode(dst, src []byte) (int, error) {

	if d.layout == Dense {
		return d.decodeDense(dst, src), nil
	}
	return d.decodeLow(dst, src)
}

func (d *PackedDecoder) decodeDense(dst, src []byte) int {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		x := le40(src)
		o := dst[j : j+4 : j+4]

		v := dec[x&1023]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = dec[x>>10&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[x>>20&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[x>>30&1023]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
		if left -= 4; left == 0 {
			d.rotate()
			left = EpochSymbols
		}
	}
	d.left = left
	return j
}

func (d *PackedDecoder) decodeLow(dst, src []byte) (int, error) {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		s0, s1, s2, s3, ok := ranks(number(src))
		if !ok {
			d.left = left
			return j, ErrGroup
		}
		o := dst[j : j+4 : j+4]
		v := dec[s0&1023]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = dec[s1&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[s2&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[s3&1023]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
		if left -= 4; left == 0 {
			d.rotate()
			left = EpochSymbols
		}
	}
	d.left = left
	return j, nil
}
