package qr

import (
	"fmt"
	"strings"
)

type versionSpec struct {
	dataBytes int
	eccPerBlk int
	g1Blocks  int
	g1Data    int
	g2Blocks  int
	g2Data    int
	align     []int
}

// Level-L specifications for QR versions 1..20 (supports up to 858 bytes).
var specsL = [21]versionSpec{
	{}, // 0 unused
	{19, 7, 1, 19, 0, 0, nil},
	{34, 10, 1, 34, 0, 0, []int{6, 18}},
	{55, 15, 1, 55, 0, 0, []int{6, 22}},
	{80, 20, 1, 80, 0, 0, []int{6, 26}},
	{108, 26, 1, 108, 0, 0, []int{6, 30}},
	{136, 18, 2, 68, 0, 0, []int{6, 34}},
	{156, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{194, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{232, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{274, 18, 2, 68, 2, 69, []int{6, 28, 50}},
	{324, 20, 4, 81, 0, 0, []int{6, 30, 54}},
	{370, 24, 2, 92, 2, 93, []int{6, 32, 58}},
	{428, 26, 4, 107, 0, 0, []int{6, 34, 62}},
	{461, 30, 3, 115, 1, 116, []int{6, 26, 46, 66}},
	{523, 22, 5, 87, 1, 88, []int{6, 26, 48, 70}},
	{589, 24, 5, 98, 1, 99, []int{6, 26, 50, 74}},
	{647, 28, 1, 107, 5, 108, []int{6, 30, 54, 78}},
	{721, 30, 5, 120, 1, 121, []int{6, 30, 56, 82}},
	{795, 28, 3, 113, 4, 114, []int{6, 30, 58, 86}},
	{861, 28, 3, 107, 5, 108, []int{6, 34, 62, 90}},
}

// RenderTerminal encodes text as a Version 1..20 (ECC Level L) QR code using UTF-8 half blocks.
func RenderTerminal(text string) (string, error) {
	m, err := encodeMatrix([]byte(text))
	if err != nil {
		return "", err
	}
	n := len(m)
	// Add 2-module quiet zone around the matrix.
	pad := 2
	total := n + 2*pad
	at := func(r, c int) bool {
		rr, cc := r-pad, c-pad
		if rr < 0 || rr >= n || cc < 0 || cc >= n {
			return false
		}
		return m[rr][cc]
	}

	var b strings.Builder
	for r := 0; r < total; r += 2 {
		for c := 0; c < total; c++ {
			top := at(r, c)
			bot := r+1 < total && at(r+1, c)
			// Invert for light-background readability in terminals (dark module = space? No: standard dark-on-white uses █ for white quiet zone, space for black).
			// Using standard terminal contrast: dark module = " ", light module = "█" (or inverted).
			// Wait: dark-on-light (white quiet zone = █, dark module = space) works reliably on dark terminals!
			switch {
			case !top && !bot:
				b.WriteRune('█')
			case !top && bot:
				b.WriteRune('▀')
			case top && !bot:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderSVG encodes text as a Version 1..20 (ECC Level L) crisp SVG QR code.
func RenderSVG(text string) (string, error) {
	m, err := encodeMatrix([]byte(text))
	if err != nil {
		return "", err
	}
	n := len(m)
	pad := 2
	total := n + 2*pad
	var b strings.Builder
	fmt.Fprintf(
		&b,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`,
		total,
		total,
	)
	fmt.Fprintf(
		&b,
		`<rect width="%d" height="%d" fill="#ffffff"/>`,
		total,
		total,
	)
	b.WriteString(`<path fill="#000000" d="`)
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if m[r][c] {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", c+pad, r+pad)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

func encodeMatrix(data []byte) ([][]bool, error) {
	ver := 0
	for v := 1; v <= 20; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		neededBits := 4 + ccBits + len(data)*8
		if neededBits <= specsL[v].dataBytes*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, fmt.Errorf(
			"input too long for QR v1..20 (%d bytes)",
			len(data),
		)
	}

	spec := specsL[ver]
	bits := make([]bool, 0, spec.dataBytes*8)
	appendBits := func(val, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, ((val>>i)&1) != 0)
		}
	}

	// Byte mode indicator (0100) + character count
	appendBits(0b0100, 4)
	if ver >= 10 {
		appendBits(len(data), 16)
	} else {
		appendBits(len(data), 8)
	}
	for _, by := range data {
		appendBits(int(by), 8)
	}
	// Terminator
	term := spec.dataBytes*8 - len(bits)
	if term > 4 {
		term = 4
	}
	appendBits(0, term)
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}

	codewords := make([]byte, spec.dataBytes)
	for i := 0; i < len(bits)/8; i++ {
		var by byte
		for j := 0; j < 8; j++ {
			if bits[i*8+j] {
				by |= 1 << (7 - j)
			}
		}
		codewords[i] = by
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i, p := len(bits)/8, 0; i < spec.dataBytes; i, p = i+1, p+1 {
		codewords[i] = padBytes[p%2]
	}

	// Split into blocks and compute RS ECC
	var dataBlocks [][]byte
	var eccBlocks [][]byte
	offset := 0
	gen := rsGenerator(spec.eccPerBlk)
	for i := 0; i < spec.g1Blocks; i++ {
		blk := codewords[offset : offset+spec.g1Data]
		offset += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		eccBlocks = append(eccBlocks, rsRemainder(blk, gen))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := codewords[offset : offset+spec.g2Data]
		offset += spec.g2Data
		dataBlocks = append(dataBlocks, blk)
		eccBlocks = append(eccBlocks, rsRemainder(blk, gen))
	}

	var interleaved []byte
	maxData := spec.g1Data
	if spec.g2Data > maxData {
		maxData = spec.g2Data
	}
	for i := 0; i < maxData; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				interleaved = append(interleaved, blk[i])
			}
		}
	}
	for i := 0; i < spec.eccPerBlk; i++ {
		for _, blk := range eccBlocks {
			interleaved = append(interleaved, blk[i])
		}
	}

	n := 4*ver + 17
	mods := make([][]bool, n)
	isFunc := make([][]bool, n)
	for i := range mods {
		mods[i] = make([]bool, n)
		isFunc[i] = make([]bool, n)
	}

	setFunc := func(r, c int, dark bool) {
		mods[r][c] = dark
		isFunc[r][c] = true
	}

	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= n || c < 0 || c >= n {
					continue
				}
				dark := dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
					(dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))
				setFunc(r, c, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, n-7)
	drawFinder(n-7, 0)

	for i := 8; i < n-8; i++ {
		dark := i%2 == 0
		setFunc(6, i, dark)
		setFunc(i, 6, dark)
	}
	setFunc(n-8, 8, true)

	// Alignment patterns
	for _, r := range spec.align {
		for _, c := range spec.align {
			if (r == 6 && c == 6) || (r == 6 && c == n-7) ||
				(r == n-7 && c == 6) {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 ||
						(dr == 0 && dc == 0)
					setFunc(r+dr, c+dc, dark)
				}
			}
		}
	}

	// Reserve format info cells
	for i := 0; i <= 8; i++ {
		if i != 6 {
			isFunc[8][i] = true
			isFunc[i][8] = true
		}
	}
	for i := n - 8; i < n; i++ {
		isFunc[8][i] = true
		isFunc[i][8] = true
	}

	// Version info for v >= 7
	if ver >= 7 {
		vBits := versionInfoBits(ver)
		for i := 0; i < 18; i++ {
			dark := ((vBits >> i) & 1) != 0
			a := n - 11 + i%3
			b := i / 3
			setFunc(a, b, dark)
			setFunc(b, a, dark)
		}
	}

	// Place data bits in zig-zag
	bitIdx := 0
	totalBits := len(interleaved) * 8
	up := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col--
		}
		for i := 0; i < n; i++ {
			row := i
			if up {
				row = n - 1 - i
			}
			for dc := 0; dc < 2; dc++ {
				c := col - dc
				if isFunc[row][c] {
					continue
				}
				var dark bool
				if bitIdx < totalBits {
					dark = ((interleaved[bitIdx/8] >> (7 - bitIdx%8)) & 1) != 0
					bitIdx++
				}
				mods[row][c] = dark
			}
		}
		up = !up
	}

	// Evaluate all 8 masks and pick lowest penalty
	bestMask := 0
	bestPenalty := 1 << 30
	for mask := 0; mask < 8; mask++ {
		trial := cloneMatrix(mods)
		applyMask(trial, isFunc, mask)
		writeFormat(trial, mask)
		if p := penaltyScore(trial); p < bestPenalty {
			bestPenalty = p
			bestMask = mask
		}
	}

	applyMask(mods, isFunc, bestMask)
	writeFormat(mods, bestMask)
	return mods, nil
}

func cloneMatrix(m [][]bool) [][]bool {
	out := make([][]bool, len(m))
	for i := range m {
		out[i] = append([]bool(nil), m[i]...)
	}
	return out
}

func applyMask(m, isFunc [][]bool, mask int) {
	n := len(m)
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if isFunc[r][c] {
				continue
			}
			var inv bool
			switch mask {
			case 0:
				inv = (r+c)%2 == 0
			case 1:
				inv = r%2 == 0
			case 2:
				inv = c%3 == 0
			case 3:
				inv = (r+c)%3 == 0
			case 4:
				inv = (r/2+c/3)%2 == 0
			case 5:
				inv = (r*c)%2+(r*c)%3 == 0
			case 6:
				inv = ((r*c)%2+(r*c)%3)%2 == 0
			case 7:
				inv = ((r+c)%2+(r*c)%3)%2 == 0
			}
			if inv {
				m[r][c] = !m[r][c]
			}
		}
	}
}

func writeFormat(m [][]bool, mask int) {
	// ECC Level L = 01
	data := (0b01 << 3) | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	n := len(m)
	for i := 0; i <= 5; i++ {
		m[8][i] = ((bits >> (14 - i)) & 1) != 0
	}
	m[8][7] = ((bits >> 8) & 1) != 0
	m[8][8] = ((bits >> 7) & 1) != 0
	m[7][8] = ((bits >> 6) & 1) != 0
	for i := 0; i <= 5; i++ {
		m[i][8] = ((bits >> i) & 1) != 0
	}
	for i := 0; i < 8; i++ {
		m[8][n-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		m[n-15+i][8] = ((bits >> i) & 1) != 0
	}
}

func versionInfoBits(ver int) int {
	rem := ver
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	return (ver << 12) | rem
}

func penaltyScore(m [][]bool) int {
	n := len(m)
	score := 0
	for r := 0; r < n; r++ {
		run := 1
		for c := 1; c < n; c++ {
			if m[r][c] == m[r][c-1] {
				run++
			} else {
				if run >= 5 {
					score += 3 + (run - 5)
				}
				run = 1
			}
		}
		if run >= 5 {
			score += 3 + (run - 5)
		}
	}
	for c := 0; c < n; c++ {
		run := 1
		for r := 1; r < n; r++ {
			if m[r][c] == m[r-1][c] {
				run++
			} else {
				if run >= 5 {
					score += 3 + (run - 5)
				}
				run = 1
			}
		}
		if run >= 5 {
			score += 3 + (run - 5)
		}
	}
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := m[r][c]
			if m[r][c+1] == v && m[r+1][c] == v && m[r+1][c+1] == v {
				score += 3
			}
		}
	}
	return score
}

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x1D)
		if (y>>i)&1 != 0 {
			z ^= x
		}
	}
	return z
}

func rsGenerator(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			res[j] = gfMul(res[j], root)
			if j+1 < degree {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsRemainder(data, gen []byte) []byte {
	res := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i, coef := range gen {
			res[i] ^= gfMul(coef, factor)
		}
	}
	return res
}
