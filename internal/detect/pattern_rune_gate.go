package detect

import (
	"regexp/syntax"
	"strings"
	"unicode"
)

// runeGate は 1 ルールのパターンのうち、行に対して正規表現を実行する必要があるものを、行に含まれる文字から
// 絞り込むための索引。パターンごとに「どのマッチ文字列にも、この集合の文字が少なくとも 1 つ含まれる」という
// 文字の集合（必須文字）を正規表現の構文木から静的に導き、文字 → パターンのビット集合の逆引きにしておく。
// 行の文字を 1 回なめてビット集合の和を取れば、必須文字を 1 つも含まないパターン（＝絶対にマッチしない
// パターン）が分かるので、その正規表現の実行を省ける。
//
// 氏名のルール（person-name-role-label）は、公開文書の確認で見つけた表記を 1 つずつパターンとして足してきた結果
// 270 本を超え、日本語の行ごとにその全部を実行していた（2026-12-18 に公開文書 5,316 件・50MB の走査で 1 モード
// あたり CPU 時間 30 分超。その 9 割がこのルールの正規表現）。大半のパターンは「代表」「理事」「先生」のような
// 手がかりの語を必ず含むので、その語の文字が行に無ければ実行しなくてよい。
//
// 導出は patternGate と同じく常に保守側に倒す: 必須文字を導けない構文（文字クラスが大きい、0 回の繰り返し、
// 任意の 1 文字など）は「保証なし」とし、そのパターンは常に実行する。したがって省かれるのは「実行しても絶対に
// マッチしない」パターンだけで、検出結果は変わらない（pattern_rune_gate_test.go で、各パターンの構文木から
// 作ったマッチする文字列を使って確かめる）。
type runeGate struct {
	// words はビット集合の語数（パターン数を 64 で割って切り上げ）。
	words int
	// always は必須文字を導けなかったパターンのビット集合（常に実行する）。
	always []uint64
	// byRune は文字 → その文字を必須文字に持つパターンのビット集合。
	byRune map[rune][]uint64
	// literals はパターンごとの必須リテラル（2 文字以上の文字列の集合。どのマッチ文字列にも、このうち少なくとも
	// 1 つが部分文字列として含まれる）。導けないパターンは nil。必須文字の 1 字（「長」「会」など）は日本語の行に
	// よく現れて絞り切れないので、文字の索引を通ったパターンだけ、さらに「部長」「代表」のような語で確かめる。
	literals [][]string
}

// runeGateMinPatterns は索引を作るルールのパターン数の下限。パターンの少ないルールでは、行の文字をなめる
// コストのほうが省ける正規表現のコストより大きくなりうるので、索引を作らない。
const runeGateMinPatterns = 16

// runeGateMaxClass は必須文字として扱う文字クラスの大きさの上限。これより大きいクラスは保証なしにする。
const runeGateMaxClass = 64

// newRuneGate は patterns（正規表現のソース文字列）から索引を作る。パターンが少ない、または 1 本も
// 必須文字を導けないときは nil（索引なし＝全パターンを実行）。
func newRuneGate(patterns []string) *runeGate {
	if len(patterns) < runeGateMinPatterns {
		return nil
	}
	g := &runeGate{words: (len(patterns) + 63) / 64, byRune: map[rune][]uint64{}}
	g.always = make([]uint64, g.words)
	g.literals = make([][]string, len(patterns))
	gated := 0
	for pi, src := range patterns {
		g.literals[pi] = requiredLiteralsForPattern(src)
		if g.literals[pi] != nil {
			gated++
		}
		set := requiredRunesForPattern(src)
		if set == nil {
			g.always[pi/64] |= 1 << (pi % 64)
			continue
		}
		gated++
		for r := range set {
			bits := g.byRune[r]
			if bits == nil {
				bits = make([]uint64, g.words)
				g.byRune[r] = bits
			}
			bits[pi/64] |= 1 << (pi % 64)
		}
	}
	if gated == 0 {
		return nil
	}
	return g
}

// candidates は norm（正規化済みの行）に対して実行する必要があるパターンのビット集合を buf に作って返す。
func (g *runeGate) candidates(norm string, buf []uint64) []uint64 {
	if cap(buf) < g.words {
		buf = make([]uint64, g.words)
	}
	buf = buf[:g.words]
	copy(buf, g.always)
	for _, r := range norm {
		if bits, ok := g.byRune[r]; ok {
			for i, b := range bits {
				buf[i] |= b
			}
		}
	}
	return buf
}

// literalSkips は、パターン pi の必須リテラルが norm に 1 つも含まれず、正規表現の実行を省いてよいかを返す。
func (g *runeGate) literalSkips(pi int, norm string) bool {
	lits := g.literals[pi]
	if lits == nil {
		return false
	}
	for _, l := range lits {
		if strings.Contains(norm, l) {
			return false
		}
	}
	return true
}

// runeGateMaxLiterals は 1 パターンの必須リテラルの数の上限。これより多いパターンは保証なしにする。
const runeGateMaxLiterals = 96

// requiredLiteralsForPattern は正規表現のソースから必須リテラル（2 文字以上）の集合を導く。導けなければ nil。
func requiredLiteralsForPattern(src string) []string {
	re, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil
	}
	return requiredLiterals(re)
}

// requiredLiterals は構文木のノード re について、「re のどのマッチ文字列にも、集合の文字列が少なくとも 1 つ
// 部分文字列として含まれる」ような 2 文字以上の文字列の集合を返す。保証できないときは nil。
func requiredLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		// 大文字小文字を区別しないリテラルは、書かれたとおりの文字列が含まれるとは限らない。
		if len(re.Rune) < 2 || re.Flags&syntax.FoldCase != 0 {
			return nil
		}
		return []string{string(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return requiredLiterals(re.Sub[0])
		}
		return nil
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return requiredLiterals(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		// 連接は、どの子の必須リテラルもマッチに含まれる。数の少ない（行をよく絞れる）子を選ぶ。
		var best []string
		for _, sub := range re.Sub {
			if lits := requiredLiterals(sub); lits != nil && (best == nil || len(lits) < len(best)) {
				best = lits
			}
		}
		return best
	case syntax.OpAlternate:
		// 選択は、すべての枝の必須リテラルの和。1 本でも保証できない枝があれば保証なし。
		var out []string
		for _, sub := range re.Sub {
			lits := requiredLiterals(sub)
			if lits == nil {
				return nil
			}
			out = append(out, lits...)
			if len(out) > runeGateMaxLiterals {
				return nil
			}
		}
		return out
	}
	return nil
}

// requiredRunesForPattern は正規表現のソースから必須文字の集合を導く。導けなければ nil。
func requiredRunesForPattern(src string) map[rune]struct{} {
	re, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil
	}
	return requiredRunes(re)
}

// requiredRunes は構文木のノード re について、「re のどのマッチ文字列にも、集合の文字が少なくとも 1 つ含まれる」
// ような集合を返す。保証できないときは nil。
func requiredRunes(re *syntax.Regexp) map[rune]struct{} {
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil
		}
		// リテラルの文字はどれもマッチに必ず含まれるので、行に現れにくい文字を 1 つ選ぶ。
		best := re.Rune[0]
		for _, r := range re.Rune[1:] {
			if runeCommonness(r) < runeCommonness(best) {
				best = r
			}
		}
		set := map[rune]struct{}{best: {}}
		if re.Flags&syntax.FoldCase != 0 {
			// 大文字小文字を区別しないリテラルは、同じ文字の大文字・小文字のどれにもマッチする。
			for f := unicode.SimpleFold(best); f != best; f = unicode.SimpleFold(f) {
				set[f] = struct{}{}
			}
		}
		return set
	case syntax.OpCharClass:
		n := 0
		for i := 0; i+1 < len(re.Rune); i += 2 {
			n += int(re.Rune[i+1]-re.Rune[i]) + 1
			if n > runeGateMaxClass {
				return nil
			}
		}
		if n == 0 {
			return nil
		}
		set := make(map[rune]struct{}, n)
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				set[r] = struct{}{}
			}
		}
		return set
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return requiredRunes(re.Sub[0])
		}
		return nil
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return requiredRunes(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		// 連接は、どの子の必須文字もマッチに含まれる。行を最もよく絞れる（ありふれていない）子を選ぶ。
		var best map[rune]struct{}
		bestScore := 0
		for _, sub := range re.Sub {
			set := requiredRunes(sub)
			if set == nil {
				continue
			}
			if score := setCommonness(set); best == nil || score < bestScore {
				best, bestScore = set, score
			}
		}
		return best
	case syntax.OpAlternate:
		// 選択は、すべての枝の必須文字の和。1 本でも保証できない枝があれば保証なし。
		out := map[rune]struct{}{}
		for _, sub := range re.Sub {
			set := requiredRunes(sub)
			if set == nil {
				return nil
			}
			for r := range set {
				out[r] = struct{}{}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	// 空マッチ・行頭行末・語境界・任意の 1 文字・0 回を許す繰り返し・未知の Op: 保証なし。
	return nil
}

// runeCommonness は文字が行にどれくらい現れやすいかの目安（大きいほどありふれている）。必須文字の選び方を
// 変えるだけで、健全性には関係しない（どれを選んでも「必ず含まれる」ことは変わらない）。
func runeCommonness(r rune) int {
	switch {
	case r >= 0x4E00 && r <= 0x9FFF: // 漢字
		return 1
	case r >= 0x30A1 && r <= 0x30FA: // カタカナ
		return 4
	case r >= 0x3041 && r <= 0x3096: // ひらがな
		return 30
	}
	return 60 // ASCII・空白・記号
}

func setCommonness(set map[rune]struct{}) int {
	n := 0
	for r := range set {
		n += runeCommonness(r)
	}
	return n
}
