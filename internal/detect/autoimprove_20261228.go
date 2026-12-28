package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// lineupMinNames は番号つきの行の並びを選手一覧とみなすのに要る、辞書に通る氏名の数。
const lineupMinNames = 3

// scanNumberedLineups は、「<背番号> <氏名>」だけの行が続く選手一覧から氏名を拾う（既定モード。person-name）。
//
// 2026-12-28 に公開文書の人手確認で実測した見逃し: 試合の記録の「GK / 1 <氏名> / DF / 4 <氏名> / 7 <氏名>」は、行に手がかりが
// 番号しか無く、全モードで 0 件だった。選手の氏名は公表されていても生存する個人を識別でき、個人情報に当たる。
//
// 番号つきの行は順位表・手順・目次にも多いので、続きの中に姓・名とも一般語でない 4 字以上の氏名が 3 つ以上あり、漢字だけの項目の
// 6 割以上が辞書に通るときだけ、通った項目を報告する。「GK」「▼ベンチメンバー」のような行は、続きを切らない。
func (d *Detector) scanNumberedLineups(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found, run []nameSpan
	kanjiItems, strict := 0, 0
	flush := func() {
		if strict >= lineupMinNames && len(run)*10 >= kanjiItems*6 {
			found = append(found, run...)
		}
		run, kanjiItems, strict = nil, 0, 0
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > 120 {
			flush()
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		m := rule.NumberedNameLineRe.FindStringSubmatchIndex(norm)
		if m == nil {
			if !rule.LineupMarker(norm) {
				flush()
			}
			continue
		}
		v := norm[m[4]:m[5]]
		if strings.IndexFunc(v, func(r rune) bool { return r != ' ' && !isKanjiRune(r) }) >= 0 {
			continue // カタカナの登録名など。列は切らない
		}
		kanjiItems++
		if utf8.RuneCountInString(v) > 7 {
			continue
		}
		ok, s := rule.ValidLineupName(v)
		if ok {
			run = append(run, nameSpan{i, m[4], m[5]})
		}
		if ok && s {
			strict++
		}
	}
	flush()
	return d.nameSpanFindings(file, lines, found, existing)
}
