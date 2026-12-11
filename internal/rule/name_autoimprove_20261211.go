package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-11 の公開文書 1,735 件の人手確認（国会会議録 170 件・オープンデータ CSV 210 件を含む）で、既定モードの
// ルールが取りこぼしていた氏名の形 2 つ（person-name-role-label）と、予算書の CSV などで実測した偽陽性の棄却。

var (
	// personNameKunKanaSurnameRe は会議録の「○<かなの姓><漢字の名>君」「<かなの姓><漢字の名>君の動議」のように、
	// 姓をひらがなで書く議員の氏名に「君」が続く形。漢字の姓 + かなの名（「○<姓>みずほ君」）は発言者ラベルの
	// パターンが拾えていたが、かなの姓で始まる氏名は漢字で始まることを要求する既存のパターンに掛からず、
	// 全モードで見逃していた。直前はかな・漢字以外（行頭・記号・空白）に限る。
	personNameKunKanaSurnameRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])([ぁ-ん]{2,4}[` + kanji + `]{1,3})君(?:[ 、。)）にをのはとが]|から|より|$)`,
	)
	// personNameLegislatorKanaGivenRe は議員の自己紹介・サイトの題名の「衆議院議員 <漢字の姓><かなの名>」。
	// 選挙で名をひらがなで届け出る議員の表記で、名が漢字であることを要求する既存の職名のパターンに掛からず、
	// 全モードで見逃していた。値の後はかな・漢字・英字以外（区切り・行末）に限る。
	personNameLegislatorKanaGivenRe = regexp.MustCompile(
		`(?:衆議院議員|参議院議員|議会議員|市議|県議|都議|区議|町議)[ ]{1,2}([` + kanji + `]{1,3}[ぁ-ん]{2,5})(?:[^` + kanji + hiragana + katakana + `a-zA-Z]|$)`,
	)
)

// hiraganaToKatakana はひらがなをカタカナに変える（姓名辞書の読みはカタカナで持っている）。
func hiraganaToKatakana(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'ぁ' && r <= 'ゖ' {
			return r + 0x60
		}
		return r
	}, s)
}

// splitKanaKanji は値を先頭のひらがなの並びと残り、または先頭の漢字の並びと残りに分ける。
func splitLeading(v string, isHead func(rune) bool) (head, tail string) {
	for i, r := range v {
		if !isHead(r) {
			return v[:i], v[i:]
		}
	}
	return v, ""
}

func isHiraganaRune(r rune) bool { return r >= 'ぁ' && r <= 'ゖ' }

// validKunKanaSurnameName は「<かなの姓><漢字の名>君」の値を検証する。かなの部分が姓の読みとして辞書にあり、
// 漢字の部分が名の辞書にあることの両方を要求する（「でも正君は」の「でも」は姓の読みに無いので通らない）。
func validKunKanaSurnameName(v string) bool {
	sur, given := splitLeading(v, isHiraganaRune)
	return sur != "" && given != "" && dict.IsSurname(hiraganaToKatakana(sur)) && dict.IsGivenName(given)
}

// validLegislatorKanaGivenName は「<漢字の姓><かなの名>」の値を検証する。漢字の部分が姓の辞書にあり、かなの部分が
// 名の読みとして辞書にあることの両方を要求する（「衆議院議員 <姓>です」の「です」は名の読みに無いので通らない）。
func validLegislatorKanaGivenName(v string) bool {
	sur, given := splitLeading(v, func(r rune) bool { return !isHiraganaRune(r) })
	return sur != "" && given != "" && dict.IsSurname(sur) && dict.IsGivenName(hiraganaToKatakana(given))
}

// healthBudgetItemRe は予算書・決算書の科目名（「一般被保険者療養費」「退職被保険者等保険税還付金」
// 「一般被保険者移送費」「…保険証利用に係る広報事業補助金」）。文脈の語「被保険者」「保険証」で始まる語が、
// 費・金・税・料・分・報酬で終わって欄が閉じる形。
var healthBudgetItemRe = regexp.MustCompile(`(?:被保険者|保険証)[^,"\t 　]{0,24}(?:費|金|税|料|分|報酬)(?:[,"\t]|$)`)

// rejectHealthBudgetItemRow は 8 桁の値のある行の文脈の語が予算の科目名の中にだけあるときに棄却する。
// 2026-12-11 に町の予算書のオープンデータ CSV 3 件で実測した偽陽性 43 件: 「…,一般被保険者療養費,使用可能,…,経常,
// <8 桁の科目コード>,その他,…」の科目コードが、科目名の「被保険者」を手がかりに健康保険の番号として報告されていた。
// 「保険者番号」「記号」などの番号のラベルが同じ行にあるときは棄却しない。
func rejectHealthBudgetItemRow(line string, _, _ int) bool {
	if !healthBudgetItemRe.MatchString(line) {
		return true
	}
	for _, label := range []string{"保険者番号", "記号", "保険証番号", "被保険者証"} {
		if strings.Contains(line, label) {
			return true
		}
	}
	return false
}

// bankFeeItemRe は予算の科目名「口座照会手数料」「口座振替手数料」。
var bankFeeItemRe = regexp.MustCompile(`口座[^,"\t 　]{0,6}手数料`)

// rejectBankFeeItemRow は 7 桁の値のある行の「口座」が手数料の科目名の中にだけあるときに棄却する。
// 2026-12-11 に町の予算書のオープンデータ CSV で実測した偽陽性: 「…,口座照会手数料,使用可能,…,<7 桁の科目コード>,
// 徴税費,…」の科目コードが口座番号として報告されていた。口座番号・預金種別・金融機関の語が同じ行にあれば棄却しない。
func rejectBankFeeItemRow(line string, _, _ int) bool {
	if !bankFeeItemRe.MatchString(line) {
		return true
	}
	for _, label := range []string{"口座番号", "預金", "当座", "銀行", "金庫", "支店", "account"} {
		if strings.Contains(line, label) {
			return true
		}
	}
	// 「普通」は預金種別の語だが、予算書の「普通会計」は除く。
	return strings.Contains(strings.ReplaceAll(line, "普通会計", ""), "普通")
}

// rejectHorseBirthdate は競走馬の「生年月日」を棄却する。2026-12-11 に一口馬主クラブの募集馬のページ
// 「募集馬名 <馬名> 生年月日 <年月日>」で実測した偽陽性（馬の生年月日は個人情報ではない）。
func rejectHorseBirthdate(line string, _, _ int) bool {
	return !strings.Contains(line, "馬名")
}
