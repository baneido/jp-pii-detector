package detect

import (
	"strings"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanMarkedPositionNames は、題名の先頭・短い見出し・見出しの括弧の中・配役の括弧・ローマ字の隣の氏名を拾う（既定モード。
// person-name）。歴史の話・作品の筋の紹介のファイルでは、強い手がかりだけを使う。
func (d *Detector) scanMarkedPositionNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	story := false
	var topic rule.StoryCounter
	for _, line := range lines {
		if !isASCII(line) && topic.Add(normalize.Line(strings.TrimRight(line, "\r"))) {
			story = true
			break
		}
	}
	var found []nameSpan
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		// 氏名だけの行は、隣の行に肩書き・書き手の見出しがあるときだけ採る。
		if s, e, ok := rule.NeighborCuedName(norm); ok && (rule.RoleNextLine(adjacentCueLine(lines, i, 1)) || rule.AuthorPrevLine(adjacentCueLine(lines, i, -1))) {
			found = append(found, nameSpan{i, s, e})
			continue
		}
		for _, c := range rule.MarkedPositionNames(norm, story) {
			found = append(found, nameSpan{i, c[0], c[1]})
		}
	}
	return d.nameSpanFindings(file, lines, dedupSpans(found), existing)
}
