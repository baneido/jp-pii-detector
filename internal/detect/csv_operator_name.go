package detect

import (
	"strings"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// csvOperatorHeaders は、許認可・届出の一覧（食品営業許可などのオープンデータ）で、営業者が法人なら
// 法人名、個人事業者なら本人の氏名が入る列の見出し。
//
// 2026-12-06 に公開文書（オープンデータ CSV）で実測した既定モードの見逃し: 県の食品営業許可の一覧 18 件の
// 「法人名」列に、個人事業者の氏名が 3,500 人分ほど入っていたが、全モードで 0 件だった（見出しが人の氏名の
// ラベルではないので、高再現率の氏名列の判定 scanCSVNameColumns も対象外）。個人事業者の氏名は生存する
// 個人を識別でき、個人情報に当たる。
var csvOperatorHeaders = map[string]bool{
	"法人名": true, "営業者": true, "営業者名": true, "営業者氏名": true, "営業者氏名又は名称": true,
	"申請者": true, "申請者名": true, "申請者氏名": true, "申請者氏名又は名称": true,
	"事業者名": true, "開設者": true, "開設者名": true, "開設者氏名": true, "設置者": true, "設置者名": true,
	// 2026-12-07: 日本語教室の一覧（オープンデータ CSV）の「連絡先担当者」列の個人の氏名（ボランティアの代表者）を
	// 全モードで見逃していたのを実測した。担当者・代表者の列も、値が個人なら本人の氏名で、同じ厳しい検証で拾う。
	"担当者": true, "担当者名": true, "担当者氏名": true, "連絡先担当者": true, "連絡担当者": true, "連絡先担当者名": true,
	"代表者": true, "代表者名": true, "代表者氏名": true,
}

// validOperatorName は事業者名の列の値を氏名として採るかを決める。列には法人名も混ざるので、見出しの
// 手がかりは弱いとみて、名簿の判定と同じ厳しい姓名辞書の完全分割（rule.ValidRosterName。組織名・
// 一般語は通らない）か、空白で区切った「<辞書の姓> <名>」（rule.ValidSectionName）に限る。実測では
// 法人の値 1,923 種のうち、この検証を通ったのはすべて人の氏名（「有」を含む名）だった。
func validOperatorName(v string) bool {
	// 「<姓>　<名>君」のように敬称の付いた値は、既定の「<氏名>君」の形（person-name-role-label）が
	// 敬称を除いた範囲で拾うので、ここでは採らない（2026-12-06 に実測した範囲のずれ）。
	if strings.HasSuffix(v, "君") || strings.HasSuffix(v, "様") || strings.HasSuffix(v, "殿") {
		return false
	}
	if rule.ValidRosterName(v) {
		return true
	}
	return strings.ContainsAny(v, " 　") && rule.ValidSectionName(v)
}

// scanCSVOperatorNameColumns は CSV の見出しが csvOperatorHeaders の列の値を、validOperatorName を
// 通るものだけ person-name として報告する（既定モード。レコード境界の扱いは scanCSVNameColumns と同じ）。
func (d *Detector) scanCSVOperatorNameColumns(file string, lines []string) []Finding {
	if d.sectionName == nil || rule.Medium < d.scanMinConf || len(lines) == 0 {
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
		text := strings.Trim(strings.TrimSpace(headerNorm[f.start:f.end]), `"`)
		if csvOperatorHeaders[text] {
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
			if finding, ok := d.columnValueFinding(d.sectionName, validOperatorName, file, li+1, lines[li], norm, f); ok {
				out = append(out, finding)
			}
		}
	}
	return out
}
