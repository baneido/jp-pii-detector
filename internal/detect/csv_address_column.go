package detect

import (
	"strings"
	"unicode/utf8"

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
	headerRow, headerNorm, headerFields, ok := csvAddressHeaderRow(lines, delim)
	if !ok {
		return nil
	}
	cols := map[int]bool{}
	var municipalityCols []int
	for i, f := range headerFields {
		h := headerNorm[f.start:f.end]
		if rule.IsCSVAddressHeader(h) {
			cols[i] = true
		} else if rule.IsCSVMunicipalityHeader(h) {
			municipalityCols = append(municipalityCols, i)
		}
	}
	if len(cols) == 0 {
		return nil
	}
	var out []Finding
	for li := headerRow + 1; li < len(lines); li++ {
		norm := normalize.Line(lines[li])
		fields, terminated := splitCSVLine(norm, delim)
		if !terminated {
			// フィールド内改行で複数の物理行にまたがるレコード。最初の物理行のうち、開いたままの引用符より
			// 前の閉じたフィールド（splitCSVLine が返す分）は列がずれないので、その範囲だけ見る
			// （2026-12-08 に施設一覧のオープンデータ CSV で実測。備考の列に改行のあるレコードの住所を
			// 全モードで見逃していた）。続きの物理行は従来どおり見ない。
			out = d.appendCSVAddressRow(out, file, li, lines[li], norm, fields, cols, municipalityCols)
			next, closed := csvUnterminatedRecordEnd(lines, li)
			if !closed {
				break
			}
			li = next - 1
			continue
		}
		out = d.appendCSVAddressRow(out, file, li, lines[li], norm, fields, cols, municipalityCols)
	}
	return out
}

// appendCSVAddressRow は 1 レコード（の閉じたフィールド）のうち、住所の列の値を調べて検出を足す。
func (d *Detector) appendCSVAddressRow(out []Finding, file string, li int, origLine, norm string, fields []csvField, cols map[int]bool, municipalityCols []int) []Finding {
	for fi, f := range fields {
		if !cols[fi] {
			continue
		}
		if finding, ok := d.csvAddressFinding(file, li+1, origLine, norm, f); ok {
			out = append(out, finding)
			continue
		}
		// 値に市区町村が無く、同じ行の「市区町村名」「地方公共団体名」の列に実在の市区町村があるとき。
		for _, mi := range municipalityCols {
			if mi >= len(fields) {
				continue
			}
			municipality := strings.TrimSpace(norm[fields[mi].start:fields[mi].end])
			if finding, ok := d.csvTownAddressFinding(file, li+1, origLine, norm, f, municipality); ok {
				out = append(out, finding)
				break
			}
		}
	}
	return out
}

// csvAddressHeaderMaxRow は見出し行を探す範囲（先頭からの物理行数）。
const csvAddressHeaderMaxRow = 5

// csvAddressHeaderRow は住所の列を決める見出し行を返す。1 行目が見出しらしければ（looksLikeCSVHeader）それを使う。
// そうでないときは、先頭 csvAddressHeaderMaxRow 行のうち、表題の行の後ろにある見出し行・結合セルで空のセルが
// 混じる見出し行（「名称,,,郵便番号,所在地,電話番号,…」）を探す（2026-12-08 に児童館の一覧のオープンデータ
// CSV で実測。1 行目が表題で、列の文脈が無く住所を全モードで見逃していた）。空でないセルが 2 つ以上、
// どのセルも数字主体でなく 20 字以内で、住所の見出しを 1 つ以上含む行に限る。この緩い見出し行は住所の列の
// 判定だけに使い、ほかの列の文脈（parseCSVHeader）は変えない。
func csvAddressHeaderRow(lines []string, delim byte) (row int, norm string, fields []csvField, ok bool) {
	norm = normalize.Line(lines[0])
	fields, terminated := splitCSVLine(norm, delim)
	if terminated && looksLikeCSVHeader(norm, fields) {
		return 0, norm, fields, true
	}
	// 見出しのセルに改行がある（「"燃料\n種類①"」）とき、見出し行は複数の物理行にまたがる。引用符が閉じる
	// 物理行までを空白でつないで 1 行の見出しとして読む（2026-12-09 にばい煙発生施設の一覧のオープンデータ
	// CSV で実測。見出しの途中の改行で見出しが読めず、「所在地」の列の住所を全モードで見逃していた）。
	if !terminated {
		if next, closed := csvUnterminatedRecordEnd(lines, 0); closed && next <= csvAddressHeaderMaxRow {
			joined := normalize.Line(strings.Join(lines[:next], " "))
			if jf, ok := splitCSVLine(joined, delim); ok && looksLikeCSVHeader(joined, jf) {
				return next - 1, joined, jf, true
			}
		}
	}
	for row = 0; row < len(lines) && row < csvAddressHeaderMaxRow; row++ {
		norm = normalize.Line(lines[row])
		fields, terminated = splitCSVLine(norm, delim)
		if !terminated || len(fields) < 3 {
			continue
		}
		nonEmpty, address := 0, false
		valid := true
		for _, f := range fields {
			text := strings.TrimSpace(norm[f.start:f.end])
			if text == "" {
				continue
			}
			if isNumericMajorityText(stripOrdinalPrefix(text)) || utf8.RuneCountInString(text) > 20 {
				valid = false
				break
			}
			nonEmpty++
			if rule.IsCSVAddressHeader(text) {
				address = true
			}
		}
		if valid && address && nonEmpty >= 2 {
			return row, norm, fields, true
		}
	}
	return 0, "", nil, false
}

// csvTownAddressFinding は、住所の列の値が町名から始まり（市区町村が無い）、同じ行の市区町村の列 municipality と
// つなげると実在の市区町村 + 実在の町字 + 番地になるときに、値を jp-address として報告する。
func (d *Detector) csvTownAddressFinding(file string, lineNo int, origLine, norm string, f csvField, municipality string) (Finding, bool) {
	if f.start >= f.end || municipality == "" || d.lineIgnored(origLine) {
		return Finding{}, false
	}
	field := norm[f.start:f.end]
	m := rule.CSVTownAddressValueRe.FindStringSubmatchIndex(field)
	if m == nil || m[2] < 0 {
		return Finding{}, false
	}
	entity := csvAddressEntityWithGo(field, m[2], m[3])
	if !rule.ValidCSVTownAddressValue(municipality, entity) || d.allowlisted(entity) {
		return Finding{}, false
	}
	return d.csvAddressEntityFinding(file, lineNo, origLine, norm, f.start+m[2], entity)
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
	entity := csvAddressEntityWithGo(field, m[2], m[3])
	if !rule.ValidCSVAddressValue(entity) || d.allowlisted(entity) {
		return Finding{}, false
	}
	return d.csvAddressEntityFinding(file, lineNo, origLine, norm, f.start+m[2], entity)
}

// csvAddressEntityFinding は norm のバイト位置 start から始まる住所 entity の検出を組み立てる。
func (d *Detector) csvAddressEntityFinding(file string, lineNo int, origLine, norm string, start int, entity string) (Finding, bool) {
	rs := len([]rune(norm[:start]))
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

// csvAddressTailNotes は住所の列の値で番地の後ろに付く注記の語（地番の範囲・位置の目安）。
var csvAddressTailNotes = []string{"ほか", "他", "外", "付近", "先", "地先", "及び", "以下"}

// csvAddressEntityWithGo は住所の列の値の一致 field[start:end] を、番地の後ろの建物名・階・部屋番号まで延ばして返す。
// 正規表現は番地の直後で止まる（「<n>番<n>号1F」では「号」も外して一致する）が、従来の行単位の住所パターンは
// 「…<n>号<マンション名><n>号」「…<n>号202」まで拾っていたので、範囲が短くなってマスクが部屋番号を残さないよう、
// セルの中で空白・引用符・括弧・注記・読点・カンマ・スラッシュ・中黒と、注記の語（csvAddressTailNotes）の手前まで
// （40 字以内）を住所に含める。
func csvAddressEntityWithGo(field string, start, end int) string {
	tail := field[end:]
	if i := strings.IndexAny(tail, ` "(（※、,/・`); i >= 0 {
		tail = tail[:i]
	}
	// 番地の後ろの注記（「…<n>-<n>ほか」「…<n>番地付近」「…<n>-<n>先」）は住所に含めない。
	for _, w := range csvAddressTailNotes {
		if i := strings.Index(tail, w); i >= 0 {
			tail = tail[:i]
		}
	}
	if utf8.RuneCountInString(tail) <= 40 {
		end += len(tail)
	} else if strings.HasPrefix(tail, "号") {
		end += len("号")
	}
	return field[start:end]
}
