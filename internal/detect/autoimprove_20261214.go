package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanTabRowTitledNames は、タブで区切った表の行のうち、セルの 1 つが役員・組織の長の職名だけ（「代表取締役」
// 「理事長」）で、別のセルが空白区切りの「<姓> <名>」だけである行の氏名を拾う（既定モード。CSV/TSV 以外）。
//
// 2026-12-14 に公開文書 2,092 件の人手確認で実測した見逃し: 団体の委員長の名簿
// 「<委員会名>⇥<姓> <名>⇥<会社名>⇥代表取締役」は、氏名のセルと職名のセルの間に会社名のセルがはさまるので、
// 職名の隣の氏名を拾う scanTabSeparatedNames でも全モードで見逃していた。役員の氏名は生存する個人を識別でき、
// 個人情報に当たる。氏名は、姓が姓の辞書にあり、名が名の辞書にあるか一般語でも姓でもないこと
// （rule.ValidTabRowName。「<地名> 支店⇥…⇥支店長」は通らない）。
func (d *Detector) scanTabRowTitledNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var out []Finding
	for i, line := range lines {
		if strings.Count(line, "\t") < 2 {
			continue
		}
		norm := normalize.Line(line)
		cells := strings.Split(norm, "\t")
		hasTitle := false
		for _, c := range cells {
			if rule.TabRowTitleCellRe.MatchString(c) {
				hasTitle = true
				break
			}
		}
		if !hasTitle || d.lineIgnored(line) {
			continue
		}
		off := 0
		for _, c := range cells {
			cellStart := off
			off += len(c) + 1
			m := rule.TabRowNameCellRe.FindStringSubmatchIndex(c)
			if m == nil {
				continue
			}
			entity := c[m[2]:m[3]]
			if !rule.ValidTabRowName(entity) || d.allowlisted(entity) {
				continue
			}
			rs := utf8.RuneCountInString(norm[:cellStart+m[2]])
			re := rs + utf8.RuneCountInString(entity)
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
	}
	return out
}

// 氏名の列とみなす条件: 列の空でないセルのうち「<辞書の姓> <辞書の名>」（rule.ValidHeaderlessColumnName）が
// nameMajorityColumnMinCells 個以上あり、空でないセルの nameMajorityColumnMinRatio 以上を占めること。
// 実測したファイルは法人の営業者の行（氏名の列が空）が先に並び、個人の行が後ろに固まっていたので、先頭の
// 一部ではなくファイル全体で数える。
const (
	nameMajorityColumnMinCells = 5
	nameMajorityColumnMinRatio = 0.6
)

// scanCSVNameMajorityColumns は、見出しが氏名のラベルでない CSV の列（「備考」の列、見出しの無い列）のうち、
// 値の大半が空白区切りの「<姓> <名>」である列の氏名を拾う（既定モード）。
//
// 2026-12-14 に公開文書 2,092 件の人手確認で実測した見逃し: 市の食品営業許可の一覧のオープンデータ CSV は、
// 個人の営業者の氏名が「備考」の列に入っていた（1 ファイルで 1,700 人ほど）。見出しが人の氏名・事業者のラベルでは
// ないので、列の文脈の経路（csv_operator_name.go）も高再現率の氏名の列の判定も対象外で、全モードで 0 件だった。
// 個人事業者の氏名は生存する個人を識別でき、個人情報に当たる。
//
// 見出しの手がかりが無いぶん、列の中身で判定する。ファイル全体で、空でないセルの 6 割以上（かつ 5 個以上）が、
// 姓が姓の辞書に・名が名の辞書にある空白区切りの 2 語である列だけを氏名の列とみなす（地名・施設名・区分の列は
// 届かない）。氏名の列とみなした列では、事業者の列と同じ検証（validOperatorName。姓名辞書の完全分割か、
// 「<辞書の姓> <名>」）を通ったセルを報告する。ほかの経路がすでに拾った範囲は足さない。
func (d *Detector) scanCSVNameMajorityColumns(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || rule.Medium < d.scanMinConf || len(lines) == 0 {
		return nil
	}
	delim := csvDelimiterForPath(file)
	_, _, dataStart, ok := csvHeaderRecord(lines, delim)
	if !ok {
		return nil
	}
	// records は、空白を含む（空白区切りの氏名がありうる）データのレコードを順に渡す。fn が false を返すと止める。
	records := func(fn func(li int, norm string, fields []csvField) bool) {
		for li := dataStart; li < len(lines); li++ {
			if !strings.ContainsAny(lines[li], " 　") {
				continue // 数値だけの統計表などの行は分割しない
			}
			norm := normalize.Line(lines[li])
			fields, terminated := splitCSVLine(norm, delim)
			if !terminated {
				next, closed := csvUnterminatedRecordEnd(lines, li)
				if !closed {
					return
				}
				li = next - 1
				continue
			}
			if !fn(li, norm, fields) {
				return
			}
		}
	}
	total, strict := map[int]int{}, map[int]int{}
	records(func(_ int, norm string, fields []csvField) bool {
		for fi, f := range fields {
			v := strings.TrimSpace(norm[f.start:f.end])
			if v == "" {
				continue
			}
			total[fi]++
			if rule.ValidHeaderlessColumnName(v) {
				strict[fi]++
			}
		}
		return true
	})
	cols := map[int]bool{}
	for fi, n := range strict {
		if n >= nameMajorityColumnMinCells && float64(n) >= nameMajorityColumnMinRatio*float64(total[fi]) {
			cols[fi] = true
		}
	}
	if len(cols) == 0 {
		return nil
	}
	nameSpans := map[int][][2]int{}
	for _, e := range existing {
		if strings.HasPrefix(e.RuleID, "person-name") {
			nameSpans[e.Line] = append(nameSpans[e.Line], [2]int{e.start, e.end})
		}
	}
	var out []Finding
	records(func(li int, norm string, fields []csvField) bool {
		for fi, f := range fields {
			if !cols[fi] {
				continue
			}
			finding, ok := d.columnValueFinding(d.sectionName, validOperatorName, file, li+1, lines[li], norm, f)
			if !ok {
				continue
			}
			overlap := false
			for _, sp := range nameSpans[finding.Line] {
				if finding.start < sp[1] && sp[0] < finding.end {
					overlap = true
					break
				}
			}
			if !overlap {
				out = append(out, finding)
			}
		}
		return true
	})
	return out
}
