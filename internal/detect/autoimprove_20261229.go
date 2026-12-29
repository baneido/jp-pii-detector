package detect

import (
	"strings"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanUncuedStrictNames は、手がかりの無い氏名のうち、姓・名とも辞書にあって一般語でないものを拾う（既定モード。person-name）。
func (d *Detector) scanUncuedStrictNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var found []nameSpan
	var topic rule.TopicCounter
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		if topic.Add(norm) {
			return nil // 歴史の話か、作品の筋の紹介のファイル
		}
		// 記事の署名: 氏名だけの行の次の行が、日付だけか、編集部・編集長の行。
		if s, e, ok := rule.BylineName(norm); ok {
			if next := adjacentCueLine(lines, i, 1); rule.BylineDateLineRe.MatchString(next) || rule.BylineEditorLineRe.MatchString(next) {
				found = append(found, nameSpan{i, s, e})
			}
			continue
		}
		for _, t := range rule.StrictNameTokens(norm) {
			found = append(found, nameSpan{i, t[0], t[1]})
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// squadMinRows は、表を選手の一覧とみなすのに要る、学年かポジションのセルと氏名のセルがそろう行の数。
const squadMinRows = 3

// scanSquadTables は、「<背番号>⇥<姓> <名>⇥高1⇥MF⇥…」の行が並ぶ選手の一覧の表から氏名を拾う（既定モード。person-name）。
func (d *Detector) scanSquadTables(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found []nameSpan
	rows := 0
	for i, line := range lines {
		if strings.Count(line, "\t") < 2 {
			continue
		}
		norm := normalize.Line(line)
		cells := strings.Split(norm, "\t")
		squad := false
		for _, c := range cells {
			if rule.SquadCellRe.MatchString(c) {
				squad = true
				break
			}
		}
		if !squad {
			continue
		}
		off, hit := 0, false
		for _, c := range cells {
			start := off
			off += len(c) + 1
			m := rule.TabRowNameCellRe.FindStringSubmatchIndex(c)
			if m == nil || !rule.ValidTabRowName(c[m[2]:m[3]]) {
				continue
			}
			found = append(found, nameSpan{i, start + m[2], start + m[3]})
			hit = true
		}
		if hit {
			rows++
		}
	}
	if rows < squadMinRows {
		return nil
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

// scanDenseNameRows は、空白だけで並ぶ氏名の列のうち、3 字の氏名・名がかなの氏名が混じる長い列（「<氏名> <氏名> <氏名> …」）を拾う
// （既定モード。person-name）。scanSpacedNameRows は 4 字以上の漢字の氏名だけを数えるので、短い氏名の多い列を落としていた。
func (d *Detector) scanDenseNameRows(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	const minNames = 5
	var found []nameSpan
	for i, line := range lines {
		if len(line) < 50 || len(line) > nameListMaxLineBytes || !strings.ContainsAny(line, " 　") || strings.Contains(line, "\t") {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		var names []nameSpan
		items, pos := 0, 0
		for _, f := range strings.Fields(norm) {
			s := pos + strings.Index(norm[pos:], f)
			pos = s + len(f)
			items++
			if rule.ValidUnspacedListName(f) {
				names = append(names, nameSpan{i, s, pos})
			}
		}
		if len(names) >= minNames && len(names)*10 >= items*7 && !rule.HistoricalNameLine(norm) {
			found = append(found, names...)
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}
