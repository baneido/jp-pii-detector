package detect

import (
	"strings"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanTitleNames は、肩書き・敬称の直前の氏名（「<氏名>代表の」「<氏名>九段」、2 字・かな混じりの氏名）と、ラベル・職業の直後の氏名
// （「撮影 <氏名> 照明 <氏名>」「デザイナー<氏名>独自の」）を拾う（既定モード。person-name）。
func (d *Detector) scanTitleNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found []nameSpan
	history, filled := 0, 0
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		filled++
		if rule.HistoryLine(norm) {
			history++
		}
		if rule.HistoryOrStoryLine(norm) {
			continue
		}
		// 役職だけの行の前後の、氏名だけの行。
		if s, e, ok := rule.NameLineByTitle(adjacentCueLine(lines, i, -1), norm, adjacentCueLine(lines, i, 1)); ok {
			found = append(found, nameSpan{i, s, e})
			continue
		}
		for _, s := range append(rule.SuffixedNames(norm), rule.PrefixedNames(norm)...) {
			found = append(found, nameSpan{i, s[0], s[1]})
		}
	}
	if historyFile20270101(history, filled) {
		return nil // 歴史の話のファイル。歴史上の人物と区別できない。
	}
	return d.nameSpanFindings(file, lines, dedupSpans(found), existing)
}
