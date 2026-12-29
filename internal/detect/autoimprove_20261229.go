package detect

import (
	"strings"
	"unicode/utf8"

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
		if s, e, ok := rule.BracketedNameLine(norm); ok {
			found = append(found, nameSpan{i, s, e})
			continue
		}
		// 記事の署名など: 氏名だけの行の次の行が、日付だけ・編集部・ローマ字の氏名の行か、前の行が順位・賞だけの見出し。
		if s, e, ok := rule.BylineName(norm); ok {
			if next := adjacentCueLine(lines, i, 1); rule.BylineDateLineRe.MatchString(next) || rule.BylineEditorLineRe.MatchString(next) ||
				adjacentReadingCue(next) || rule.AwardHeadLineRe.MatchString(adjacentCueLine(lines, i, -1)) {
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
		strict := 0
		for _, n := range names {
			if utf8.RuneCountInString(norm[n.start:n.end]) >= 4 {
				strict++
			}
		}
		// 商品名・社名が混じるタグの列でも、4 字以上の氏名が 6 つ以上並べば、その氏名は拾う（3 字の項目は採らない）。
		if len(names)*10 < items*7 && strict >= minNames+1 && items <= strict*5 {
			kept := names[:0]
			for _, n := range names {
				if v := norm[n.start:n.end]; utf8.RuneCountInString(v) >= 4 && (rule.ValidStrictName(v) || !isKanjiOnly(v)) {
					kept = append(kept, n)
				}
			}
			if !rule.HistoricalNameLine(norm) {
				found = append(found, kept...)
			}
			continue
		}
		if len(names) >= minNames && len(names)*10 >= items*7 && !rule.HistoricalNameLine(norm) {
			found = append(found, names...)
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

func isKanjiOnly(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !isKanjiRune(r) }) < 0
}

// 表の列・行の並びを氏名とみなすのに要る、氏名の数と割合（10 分率）。
const (
	nameColumnMinCells = 4
	nameColumnMinTenth = 7
	parenRosterMinRows = 3
)

// scanTabNameColumns は、同じ数のセルの行が続くタブ区切りの表で、大半のセルが氏名である列の氏名を拾う（既定モード。
// person-name）。見出しの言葉によらず、列の中身だけで判定する。
func (d *Detector) scanTabNameColumns(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found []nameSpan
	for i := 0; i < len(lines); {
		n := strings.Count(lines[i], "\t")
		if n < 2 {
			i++
			continue
		}
		j := i
		for j < len(lines) && strings.Count(lines[j], "\t") == n {
			j++
		}
		if j-i >= nameColumnMinCells {
			found = append(found, tabNameColumns(lines, i, j, n+1)...)
		}
		i = j
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

func tabNameColumns(lines []string, from, to, cols int) []nameSpan {
	names := make([][]nameSpan, cols)
	filled := make([]int, cols)
	for i := from; i < to; i++ {
		norm := normalize.Line(strings.TrimRight(lines[i], "\r"))
		if rule.HistoricalNameLine(norm) {
			return nil
		}
		off := 0
		for c, cell := range strings.Split(norm, "\t") {
			start := off
			off += len(cell) + 1
			v := strings.TrimSpace(cell)
			if v == "" || c >= cols {
				continue
			}
			filled[c]++
			if n := utf8.RuneCountInString(v); n >= 3 && n <= 9 && isKanjiOnly(strings.ReplaceAll(v, " ", "")) && rule.ValidNameListItem(v) {
				s := start + strings.Index(cell, v)
				names[c] = append(names[c], nameSpan{i, s, s + len(v)})
			}
		}
	}
	var out []nameSpan
	for c := range names {
		if len(names[c]) >= nameColumnMinCells && len(names[c])*10 >= filled[c]*nameColumnMinTenth {
			out = append(out, names[c]...)
		}
	}
	return out
}

// scanParenRosters は、「<姓>　<名>(<所属>)」だけの行（1 行に数人のこともある）が続く名簿から氏名を拾う（既定モード。person-name）。
func (d *Detector) scanParenRosters(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var found, run []nameSpan
	items := 0
	flush := func() {
		if len(run) >= parenRosterMinRows && len(run)*10 >= items*6 {
			found = append(found, run...)
		}
		run, items = nil, 0
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > 2*adjacentCueMaxLineBytes {
			flush()
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		spans := rule.ParenRosterItems(norm)
		if spans == nil {
			flush()
			continue
		}
		for _, sp := range spans {
			items++
			if rule.ValidNameListItem(norm[sp[0]:sp[1]]) {
				run = append(run, nameSpan{i, sp[0], sp[1]})
			}
		}
	}
	flush()
	return d.nameSpanFindings(file, lines, found, existing)
}
