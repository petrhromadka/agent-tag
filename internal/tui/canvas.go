package tui

import (
	"strconv"
	"strings"
)

// Cell is one character cell of the canvas. A wide character takes its cell
// and sets the next one to R == 0, which is never drawn.
type Cell struct {
	R  rune
	St Style
}

// Canvas is the screen as a grid of styled cells. The view draws onto a
// canvas; a terminal turns it into escape sequences, a test into text.
type Canvas struct {
	W, H  int
	cells []Cell
}

// NewCanvas returns a blank canvas of w by h cells.
func NewCanvas(w, h int) *Canvas {
	if w < 1 {
		w = 1
	}
	if h < 1 {
		h = 1
	}
	c := &Canvas{W: w, H: h, cells: make([]Cell, w*h)}
	c.Fill(0, 0, w, h, Plain())
	return c
}

// Fill blanks a rectangle with the style.
func (c *Canvas) Fill(x, y, w, h int, st Style) {
	for yy := y; yy < y+h; yy++ {
		for xx := x; xx < x+w; xx++ {
			if c.in(xx, yy) {
				c.cells[yy*c.W+xx] = Cell{R: ' ', St: st}
			}
		}
	}
}

func (c *Canvas) in(x, y int) bool { return x >= 0 && y >= 0 && x < c.W && y < c.H }

// At returns the cell at x, y (a blank one outside the canvas).
func (c *Canvas) At(x, y int) Cell {
	if !c.in(x, y) {
		return Cell{R: ' ', St: Plain()}
	}
	return c.cells[y*c.W+x]
}

// Put draws s from x, y in the style, clipped at the canvas edge, and
// returns the x after its last cell. Control characters are not drawn.
func (c *Canvas) Put(x, y int, s string, st Style) int {
	for _, r := range s {
		w := RuneWidth(r)
		if w == 0 {
			continue
		}
		if c.in(x, y) && (w == 1 || c.in(x+1, y)) {
			c.cells[y*c.W+x] = Cell{R: r, St: st}
			if w == 2 {
				c.cells[y*c.W+x+1] = Cell{R: 0, St: st}
			}
		}
		x += w
	}
	return x
}

// Restyle sets the style of a run of cells, keeping their text.
func (c *Canvas) Restyle(x, y, w int, f func(Style) Style) {
	for xx := x; xx < x+w; xx++ {
		if c.in(xx, y) {
			cell := c.cells[y*c.W+xx]
			cell.St = f(cell.St)
			c.cells[y*c.W+xx] = cell
		}
	}
}

// Row returns the text of row y without styles, trailing blanks removed.
func (c *Canvas) Row(y int) string {
	var b strings.Builder
	for x := 0; x < c.W; x++ {
		if r := c.At(x, y).R; r != 0 {
			b.WriteRune(r)
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// String returns the canvas as plain text, one line per row, trailing
// blanks and empty rows at the end removed: a screenshot without styles.
func (c *Canvas) String() string {
	rows := make([]string, c.H)
	for y := range rows {
		rows[y] = c.Row(y)
	}
	n := len(rows)
	for n > 0 && rows[n-1] == "" {
		n--
	}
	return strings.Join(rows[:n], "\n") + "\n"
}

// rowEqual reports whether row y of c and o are identical.
func (c *Canvas) rowEqual(o *Canvas, y int) bool {
	if o == nil || o.W != c.W || o.H != c.H {
		return false
	}
	a, b := c.cells[y*c.W:(y+1)*c.W], o.cells[y*c.W:(y+1)*c.W]
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ANSI returns the escape sequences that turn what prev shows (nil: an
// unknown screen, redraw everything) into this canvas, row by row: a row
// that did not change is not written, so a refresh that changes one
// number rewrites one line and nothing flickers. A style is switched only
// where it changes; every row ends in the default style.
func (c *Canvas) ANSI(prev *Canvas) []byte {
	var b strings.Builder
	for y := 0; y < c.H; y++ {
		if c.rowEqual(prev, y) {
			continue
		}
		b.WriteString("\x1b[" + strconv.Itoa(y+1) + ";1H")
		cur := Style{FG: -2} // matches no style: the first cell sets its own
		for x := 0; x < c.W; x++ {
			cell := c.cells[y*c.W+x]
			if cell.R == 0 {
				continue
			}
			if cell.St != cur {
				b.WriteString(cell.St.sgr())
				cur = cell.St
			}
			b.WriteRune(cell.R)
		}
		b.WriteString("\x1b[0m")
	}
	return []byte(b.String())
}
