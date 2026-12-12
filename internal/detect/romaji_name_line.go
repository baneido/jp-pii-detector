package detect

import (
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanRomajiNameLines は、行全体が「<姓> <名>YAMADA Taro」「<姓> <名> Taro Yamada」のように空白区切りの氏名と
// そのローマ字表記 2 語だけからなる行の氏名を拾う（既定モード。person-name）。
//
// 2026-12-12 に公開文書 1,812 件の人手確認で実測した見逃し: 研究機関・大学の職員や研究者の一覧は、氏名の行に
// ラベルも職名も無く、ローマ字表記だけが続く（Web の 4 文書で 48 行。全モードで 0 件、モデル版だけが拾って
// いた）。研究者・職員の氏名は生存する個人を識別でき、個人情報に当たる。
//
// 氏名のルールの事前フィルタの語（名・担当・教授 など）が行に無いので、行単位のパターンとしてではなく
// ここで当てる。行末が英字の行だけを見るので、ほとんどの行は正規表現に入らない。すでに同じ範囲に氏名の
// 検出がある行、ignore マーカーのある行、allowlist の値は足さない。
func (d *Detector) scanRomajiNameLines(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var out []Finding
	for i, line := range lines {
		if !endsWithASCIILetter(line) {
			continue
		}
		norm := normalize.Line(line)
		m := rule.RomajiNameLineRe.FindStringSubmatchIndex(norm)
		if m == nil || m[2] < 0 {
			continue
		}
		entity := norm[m[2]:m[3]]
		if !rule.ValidRomajiLineName(entity) || d.allowlisted(entity) || d.lineIgnored(line) {
			continue
		}
		rs := utf8.RuneCountInString(norm[:m[2]])
		re := rs + utf8.RuneCountInString(entity)
		if re > utf8.RuneCountInString(line) {
			continue
		}
		overlap := false
		for _, e := range existing {
			if e.Line == i+1 && e.start < re && rs < e.end {
				overlap = true
				break
			}
		}
		if !overlap {
			out = append(out, d.sectionNameFinding(file, lines, i, rs, re))
		}
	}
	return out
}

// endsWithASCIILetter は行末（空白・CR を除く）が ASCII の英字かを返す。
func endsWithASCIILetter(line string) bool {
	for i := len(line) - 1; i >= 0; i-- {
		c := line[i]
		if c == ' ' || c == '\r' || c == '\t' {
			continue
		}
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	return false
}
