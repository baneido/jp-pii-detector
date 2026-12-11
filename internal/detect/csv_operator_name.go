package detect

import (
	"regexp"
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
	// 2026-12-11: 消費生活センターの貸出図書の一覧（オープンデータ CSV）の「著者･編者」列の著者の氏名を
	// 全モードで見逃していたのを実測した。著者の氏名は公表されていても個人を識別できる。出版社・団体の名前も
	// 混ざる列なので、同じ厳しい検証（姓名辞書の完全分割）で拾う。
	"著者": true, "著者名": true, "著者・編者": true, "著者･編者": true, "編著者": true, "著者等": true,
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
//
// existing は、行単位のパターンなどがここまでに出した候補。「<役職> <氏名>」の値（csvTitledRepresentativeFinding）は、
// 同じ行の重なる範囲を氏名のルールがすでに拾っているときは出さない（同じ氏名のルール ID が
// person-name-role-label から person-name に付け替わるだけの変化を避ける）。
func (d *Detector) scanCSVOperatorNameColumns(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || rule.Medium < d.scanMinConf || len(lines) == 0 {
		return nil
	}
	delim := csvDelimiterForPath(file)
	headerNorm, headerFields, dataStart, ok := csvHeaderRecord(lines, delim)
	if !ok {
		return nil
	}
	cols := map[int]bool{}
	titled := map[int]bool{}
	for i, f := range headerFields {
		text := strings.Trim(strings.TrimSpace(headerNorm[f.start:f.end]), `"`)
		// 「申請者_氏名」「代表者_氏名」のように語の間に下線・空白を入れた見出しは、詰めた形で照合する
		// （2026-12-10 に生活衛生関係の施設の一覧のオープンデータ CSV で実測。下線のために列が対象外になり、
		// 個人の申請者・代表者の氏名を全モードで見逃していた）。
		text = csvHeaderJoiner.Replace(text)
		if csvOperatorHeaders[text] {
			cols[i] = true
		}
		if csvRepresentativeTitledHeaderRe.MatchString(text) {
			titled[i] = true
		}
	}
	if len(cols) == 0 && len(titled) == 0 {
		return nil
	}
	nameSpans := map[int][][2]int{}
	for _, e := range existing {
		if strings.HasPrefix(e.RuleID, "person-name") {
			nameSpans[e.Line] = append(nameSpans[e.Line], [2]int{e.start, e.end})
		}
	}
	covered := func(f Finding) bool {
		for _, sp := range nameSpans[f.Line] {
			if f.start < sp[1] && sp[0] < f.end {
				return true
			}
		}
		return false
	}
	var out []Finding
	for li := dataStart; li < len(lines); li++ {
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
			if titled[fi] || cols[fi] {
				if finding, ok := d.csvTitledRepresentativeFinding(file, li+1, lines[li], norm, f); ok {
					if !covered(finding) {
						out = append(out, finding)
					}
					continue
				}
			}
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

// csvHeaderJoiner は見出しの語の間の下線・空白を取り除く。
var csvHeaderJoiner = strings.NewReplacer("_", "", " ", "")

// csvRepresentativeTitledHeaderRe は、法人の代表者の「役職 + 氏名」が入る列の見出し
// （「開設者法人代表者名及び役職」「代表者職氏名」「代表者役職・氏名」「代表者の職・氏名」）。
var csvRepresentativeTitledHeaderRe = regexp.MustCompile(`代表者(?:の)?(?:名及び役職|職氏名|役職[・及び]*氏名|職[・]氏名|職名[・及び]*氏名|役職名[・及び]*氏名)$`)

// csvTitledRepresentativeValueRe は代表者・開設者の列の値「<役職> <姓> <名>」（「理事長　<姓>　<名>」
// 「中央執行委員長　<姓>　<名>」）と、前に法人名の付いた「<法人名>　理事長　<姓><名>」。役職は
// 「長・役・事・員・表・者・主」で終わる漢字の語で、氏名は空白で区切った 1〜3 字の姓と 1〜3 字の名か、
// 空白の無い 3〜6 字の漢字。
var csvTitledRepresentativeValueRe = regexp.MustCompile(`^[ ]*(?:[^ ,]{2,30}[ ]+)?[\p{Han}]{1,10}[長役事員表者主][ ]+([\p{Han}々]{1,3}[ ]+[\p{Han}々\p{Hiragana}]{1,3}|[\p{Han}々]{3,6})[ ]*$`)

// csvTitledRepresentativeFinding は、代表者の列の値「<役職> <姓> <名>」の氏名の部分を person-name として
// 報告する（既定モード）。
//
// 2026-12-10 に生活衛生関係の施設の一覧のオープンデータ CSV で実測: 「開設者法人代表者名及び役職」の列の
// 「理事長　<姓>　<名>」「中央執行委員長　<姓>　<名>」のうち、名が辞書に無いもの・役職が行単位のパターンの
// 語彙に無いものを全モードで見逃していた。見出し（代表者）と値の先頭の役職の 2 つの手がかりが重なるので、
// 姓名辞書の完全分割までは要求せず、空白区切りの片側が辞書にある（rule.ValidSectionName）か、2 語とも一般語・
// 部署名でない（rule.ValidUncommonSpacedName）ことで採る。同じファイルの「開設者名」の列の
// 「<法人名>　理事長　<姓><名>」（空白の無い氏名）も、行単位のパターンでは見逃していた。法人の代表者の氏名は生存する個人を識別でき、
// 個人情報に当たる。行単位のパターンが同じ範囲を拾ったときは dedup で 1 件になる。
func (d *Detector) csvTitledRepresentativeFinding(file string, lineNo int, origLine, norm string, f csvField) (Finding, bool) {
	cell := norm[f.start:f.end]
	m := csvTitledRepresentativeValueRe.FindStringSubmatchIndex(cell)
	if m == nil {
		return Finding{}, false
	}
	name := csvField{start: f.start + m[2], end: f.start + m[3]}
	valid := func(v string) bool {
		if !strings.Contains(v, " ") {
			// 空白の無い値は、名簿の判定と同じ厳しい姓名辞書の完全分割だけで採る。
			return rule.ValidRosterName(v)
		}
		return rule.ValidSectionName(v) || rule.ValidUncommonSpacedName(v)
	}
	return d.columnValueFinding(d.sectionName, valid, file, lineNo, origLine, norm, name)
}
