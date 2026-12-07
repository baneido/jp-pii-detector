package detect

import (
	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanCSVAddressColumns は CSV の見出しが住所の列（rule.IsCSVAddressHeader）の値を、
// rule.CSVAddressValueRe と rule.ValidCSVAddressValue を通るものだけ jp-address として報告する
// （既定モード。.csv/.tsv の全走査だけ。レコード境界の扱いは scanCSVOperatorNameColumns と同じ）。
// 都道府県付きの住所は既存の行単位のパターンも拾うが、同じ範囲は resolveOverlapsPerLine で 1 件に畳まれる。
// 見出しが住所の列で実在の市区町村を含む値なので High で報告する（ラベル付きの住所の第 3 エントリと同じく、
// 高再現率モードで同じ値を jp-address-high-recall が拾っても jp-address が勝つようにするため）。
func (d *Detector) scanCSVAddressColumns(file string, lines []string) []Finding {
	if d.addressRule == nil || rule.High < d.scanMinConf || len(lines) == 0 {
		return nil
	}
	delim := csvDelimiterForPath(file)
	headerNorm := normalize.Line(lines[0])
	headerFields, terminated := splitCSVLine(headerNorm, delim)
	if !terminated || !looksLikeCSVHeader(headerNorm, headerFields) {
		return nil
	}
	cols := map[int]bool{}
	for i, f := range headerFields {
		if rule.IsCSVAddressHeader(headerNorm[f.start:f.end]) {
			cols[i] = true
		}
	}
	if len(cols) == 0 {
		return nil
	}
	var out []Finding
	for li := 1; li < len(lines); li++ {
		norm := normalize.Line(lines[li])
		fields, terminated := splitCSVLine(norm, delim)
		if !terminated {
			next, closed := csvUnterminatedRecordEnd(lines, li)
			if !closed {
				break
			}
			li = next - 1
			continue
		}
		for fi, f := range fields {
			if !cols[fi] {
				continue
			}
			if finding, ok := d.csvAddressFinding(file, li+1, lines[li], norm, f); ok {
				out = append(out, finding)
			}
		}
	}
	return out
}

func (d *Detector) csvAddressFinding(file string, lineNo int, origLine, norm string, f csvField) (Finding, bool) {
	if f.start >= f.end || d.lineIgnored(origLine) {
		return Finding{}, false
	}
	field := norm[f.start:f.end]
	m := rule.CSVAddressValueRe.FindStringSubmatchIndex(field)
	if m == nil || m[2] < 0 {
		return Finding{}, false
	}
	entity := field[m[2]:m[3]]
	if !rule.ValidCSVAddressValue(entity) || d.allowlisted(entity) {
		return Finding{}, false
	}
	rs := len([]rune(norm[:f.start+m[2]]))
	re := rs + len([]rune(entity))
	origRunes := []rune(origLine)
	if re > len(origRunes) {
		return Finding{}, false
	}
	r := d.addressRule
	finding := Finding{
		RuleID:      r.ID,
		Description: r.Description,
		File:        file,
		Line:        lineNo,
		Column:      rs + 1,
		Match:       string(origRunes[rs:re]),
		Confidence:  rule.High,
		Reason: DetectReason{
			BaseConfidence:  rule.High.String(),
			FinalConfidence: rule.High.String(),
			Validated:       true,
		},
		start:         rs,
		end:           re,
		scoreEvidence: confidenceScoreEvidence{structuredPair: true},
	}
	finalizeFindingScore(&finding)
	return finding, true
}
