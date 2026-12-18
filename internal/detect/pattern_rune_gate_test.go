package detect

import (
	"math/rand"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/baneido/jp-pii-detector/internal/config"
	"github.com/baneido/jp-pii-detector/internal/normalize"
)

// genMatch は構文木 re にマッチする文字列を乱数で 1 つ作る（行頭行末・語境界は空文字列として扱うので、作った
// 文字列が実際にはマッチしないこともある。呼び出し側は正規表現で確かめてから使う）。
func genMatch(rnd *rand.Rand, re *syntax.Regexp, sb *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			sb.WriteRune(r)
		}
	case syntax.OpCharClass:
		if len(re.Rune) < 2 {
			return
		}
		i := rnd.Intn(len(re.Rune)/2) * 2
		lo, hi := re.Rune[i], re.Rune[i+1]
		if hi-lo > 40 {
			hi = lo + 40
		}
		sb.WriteRune(lo + rune(rnd.Intn(int(hi-lo)+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		sb.WriteRune([]rune("あア亜a1 ・")[rnd.Intn(7)])
	case syntax.OpCapture:
		genMatch(rnd, re.Sub[0], sb)
	case syntax.OpStar:
		for n := rnd.Intn(3); n > 0; n-- {
			genMatch(rnd, re.Sub[0], sb)
		}
	case syntax.OpPlus:
		for n := 1 + rnd.Intn(2); n > 0; n-- {
			genMatch(rnd, re.Sub[0], sb)
		}
	case syntax.OpQuest:
		if rnd.Intn(2) == 0 {
			genMatch(rnd, re.Sub[0], sb)
		}
	case syntax.OpRepeat:
		n := re.Min
		if re.Max < 0 || re.Max > re.Min {
			n += rnd.Intn(2)
		}
		for ; n > 0; n-- {
			genMatch(rnd, re.Sub[0], sb)
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			genMatch(rnd, sub, sb)
		}
	case syntax.OpAlternate:
		genMatch(rnd, re.Sub[rnd.Intn(len(re.Sub))], sb)
	}
}

// TestRuneGateSoundness は、runeGate が「マッチするパターン」を候補から外さないことを確かめる。組み込みルール
// （高再現率・名簿を含む）の全パターンについて、構文木からマッチする文字列を乱数で作り、前後に無関係な文字を
// 足した行で、正規表現がマッチするのに候補のビットが立っていないものが 1 つも無いことを見る。
func TestRuneGateSoundness(t *testing.T) {
	cfg := config.Default()
	cfg.SetHighRecall(true)
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rnd := rand.New(rand.NewSource(20261218))
	gatedRules, checked, skippedSomewhere := 0, 0, 0
	for ri := range d.rules {
		rg := d.runeGates[ri]
		if rg == nil {
			continue
		}
		gatedRules++
		for pi := range d.rules[ri].Patterns {
			re := d.rules[ri].Patterns[pi].Re
			tree, err := syntax.Parse(re.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			for n := 0; n < 40; n++ {
				var sb strings.Builder
				genMatch(rnd, tree, &sb)
				for _, line := range []string{sb.String(), "記 " + sb.String() + " 。"} {
					norm := normalize.Line(line)
					if !re.MatchString(norm) {
						continue
					}
					checked++
					cand := rg.candidates(norm, nil)
					if cand[pi/64]&(1<<(pi%64)) == 0 || rg.literalSkips(pi, norm) {
						t.Fatalf("runeGate がマッチする行のパターンを外した: rule=%s pattern=%q\n  line=%q", d.rules[ri].ID, re.String(), norm)
					}
				}
			}
		}
		// 手がかりの語を含まない行では、実際にパターンが外れていること（索引が空回りしていないこと）。
		cand := rg.candidates("本日は晴天なり", nil)
		for pi := range d.rules[ri].Patterns {
			if cand[pi/64]&(1<<(pi%64)) == 0 || rg.literalSkips(pi, "本日は晴天なり") {
				skippedSomewhere++
			}
		}
	}
	if gatedRules == 0 || checked == 0 || skippedSomewhere == 0 {
		t.Fatalf("検証が空回りしている: gatedRules=%d checked=%d skipped=%d", gatedRules, checked, skippedSomewhere)
	}
	t.Logf("索引のあるルール %d、確かめたマッチ %d 件、無関係な行で外れたパターン %d 本", gatedRules, checked, skippedSomewhere)
}

// TestRequiredRunes は必須文字の導出の基本形を確かめる。
func TestRequiredRunes(t *testing.T) {
	has := func(src string, want ...rune) {
		t.Helper()
		set := requiredRunesForPattern(src)
		if len(want) == 0 {
			if set != nil {
				t.Errorf("%q: 保証なしのはずが %v", src, set)
			}
			return
		}
		if len(set) != len(want) {
			t.Errorf("%q: got %v, want %q", src, set, want)
			return
		}
		for _, r := range want {
			if _, ok := set[r]; !ok {
				t.Errorf("%q: %q が無い（%v）", src, r, set)
			}
		}
	}
	has(`代表・([一-龥]{2,4})さん`, '代')        // リテラルの漢字
	has(`(?:理事|監事)[ ]{2,}\S+`, '理', '監') // 選択は和
	has(`(?:理事|\S+)長`, '長')              // 保証できない枝のある選択は使わず、連接の別の子を使う
	has(`[一-龥]{2,4}`)                    // 大きい文字クラスは保証なし
	has(`(?:様)?[一-龥]+`)                  // 0 回を許す繰り返しは保証なし
	has(`(?i)tel:\d+`, 't', 'T')         // 大文字小文字を区別しないリテラル
	has(`^$`)                            // 空マッチ
}
