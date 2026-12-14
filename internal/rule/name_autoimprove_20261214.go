package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-14 の公開文書 2,092 件の人手確認（国会会議録 174 件・オープンデータ CSV 207 件・裁判例 27 件・
// 公開 Q&A 123 件を含む）で、既定モードのルールが取りこぼしていた氏名の形（person-name-role-label）と、
// 誤検出の棄却。

var (
	// personNameRoleSpacedAffilParenRe は学会・団体の委員名簿の行「委員  <姓> <名>（<所属の略称>）」。行頭の
	// 会議内の役割・空白区切りの姓名・所属の括弧だけで行が終わる形。既存の personNameAffiliationParenLineRe は
	// 括弧の中が職名（教授・会長など）で終わることを要求するので、「（<大学の略称>）」「（<市名>）」のように
	// 所属だけの括弧の名簿を、行ごと全モードで見逃していた（1 文書で 40 人ほど）。
	personNameRoleSpacedAffilParenRe = regexp.MustCompile(
		`^[ \t]*(?:副委員長|委員長|委員|副幹事長|幹事長|幹事|監事|理事|顧問|副部会長|部会長|副座長|座長|主査|オブザーバー)[ ]{1,4}` +
			`([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,3})[ ]?[（(][^（()）]{1,20}[)）][ ]*$`,
	)
	// personNameEventRoleGapRe は PDF から取り出した歴代の大会の表「第 3 回   <大学名>   実行委員長   <姓><名>   2008 年 6 月」。
	// 催しの役（実行委員長・大会長・代表世話人など）・2 個以上の空白・空白なしの氏名・2 個以上の空白か行末の形。
	// 既存のパターンは役と氏名の間が空白 1 つ・コロンの形か、字間を空けた氏名に限られ、全モードで見逃していた。
	// 値は姓名辞書の完全分割だけ。
	personNameEventRoleGapRe = regexp.MustCompile(
		`(?:実行委員長|大会委員長|組織委員長|準備委員長|運営委員長|大会長|代表世話人|世話人代表|当番世話人|当番幹事|会長|委員長|理事長|座長)[ ]{2,}` +
			`([` + kanji + `]{3,6})(?:[ ]{2,}|[ ]*$)`,
	)
	// personNameCommaAppointRe は企業の沿革の「●<姓> <名>、代表取締役社長に就任。」「<姓> <名>が代表取締役に就任」。
	// 氏名・読点か「が」・職名・「に就任」の形。「<姓><名>が社長就任」「<氏名>社長就任」は拾っていたが、読点で区切る形と、
	// 空白区切りの氏名に「が」が続く形は既定モードで見逃していた。
	personNameCommaAppointRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])(` + spacedKanjiName + `|[` + kanji + `]{3,6}?)(?:氏)?(?:、[ ]?|が)` +
			`(?:第[0-9一二三四五六七八九十]{1,3}代)?(?:` + appointTitles + `)(?:に|へ)?(?:就任|着任|昇格)`,
	)
	// personNameSchoolYearKanaGivenRe は「<大学名><学部名>3年 <漢字の姓><かなの名>さん」。学校・学部の名前 + 学年の
	// 後ろの、名がひらがなの氏名 + 敬称。名が漢字の氏名は拾っていたが、かなの名は姓名辞書の完全分割に通らず
	// 既定モードで見逃していた。漢字の部分が姓の辞書に、かなの部分が名の読みの辞書にあることを要求する。
	personNameSchoolYearKanaGivenRe = regexp.MustCompile(
		`(?:学部|学科|研究科|学院|大学|高等学校|高校|中学校|小学校|専門学校)[^ 、。,]{0,6}?[0-9一二三四五六]年(?:生)?[ ]{1,2}` +
			`([` + kanji + `]{1,3}[ぁ-ん]{2,4}[` + kanji + `]?)(?:さん|君|くん)`,
	)
	// personNameLineParenPostRe は対談・座談会の出席者の行「<姓><名>（<機関名>局長）」「<姓> <名>（<団体名>会長・税理士）」。
	// 行が氏名と括弧だけで、括弧の中が官職・役員の職名・士業の資格で終わる形。既存の
	// personNameAffiliationParenLineRe の語彙（教授・会長・所長など）に無い職名の行を全モードで見逃していた。
	personNameLineParenPostRe = regexp.MustCompile(
		`^[ \t]*([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,3}|[` + kanji + `]{3,6})[ ]*[（(][^（()）]{2,40}` +
			`(?:局長|部長|課長|次長|長官|社長|頭取|取締役|理事|監事|税理士|公認会計士|弁護士|司法書士|行政書士|社会保険労務士|弁理士|医師|議員|知事|市長|町長|村長|区長|編集長|支店長|事務局長)[)）][ ]*$`,
	)
)

// validRoleSpacedAffilParenName は委員名簿の行「委員  <姓> <名>（<所属>）」の値を確かめる。空白区切りで、
// 姓か名の片側が辞書にあり、もう一方が氏名の形であること（validSpacedNameOneSideDict）。組織・地名の語尾の値
// （「委員  <地名> 支部（…）」）は通さない。
func validRoleSpacedAffilParenName(v string) bool {
	t := strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	for _, suf := range affiliationParenNameStopSuffixes {
		if strings.HasSuffix(t, suf) {
			return false
		}
	}
	f := strings.Fields(v)
	if len(f) != 2 || dict.IsCommonWord(f[1]) && !dict.IsGivenName(f[1]) {
		return false
	}
	return validSpacedNameOneSideDict(v)
}

// validEventRoleGapName は表の「<役>   <氏名>   <年月>」の値を確かめる。姓名辞書の完全分割で、組織名
// （「会長   <大学名>」。「大学」は名の辞書にもある）・一般語でないこと。
func validEventRoleGapName(v string) bool {
	v = strings.TrimSpace(v)
	return validPersonNameFullSplit(v) && notOrgName(v) && notPlaceholderName(v) && !dict.IsCommonWord(v)
}

// lifespanAfterRe は氏名の直後（敬称を挟んでもよい）の生没年の括弧「（1901～1994）」「（1901年-1994年）」。
var lifespanAfterRe = regexp.MustCompile(`^[ ]?(?:さん|氏|先生|博士)?[ ]?[（(](?:1[5-9]|20)\d{2}年?[ ]?[~〜～\-－–—][ ]?(?:1[5-9]|20)\d{2}年?[)）]`)

// LifespanAfter は line[start:end] の氏名の直後に生年と没年の括弧が続くかを返す。2026-12-14 に学校の校歌の紹介
// 「作曲の<氏名>氏（<生年>～<没年>）は」で person-name-role-label の偽陽性として実測した。没年が書かれた人は
// 亡くなっていて、その氏名は個人情報保護法の個人情報（生存する個人に関する情報）ではない。生年だけの
// 「（1950～）」は存命の人なので棄却しない。
func LifespanAfter(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return false
	}
	_, lineEnd := physicalLineBounds(line, start, end)
	return lifespanAfterRe.MatchString(line[end:lineEnd])
}

// insuredCategoryRe は介護保険・国民年金の区分の語「第 1 号被保険者」「第2号被保険者」。番号のラベルではない。
var insuredCategoryRe = regexp.MustCompile(`第[ ]?[0-9一二三][ ]?号被保険者`)

// rejectInsuredCategoryOnlyRow は 8 桁の値のある行の文脈の語が、区分の語「第 N 号被保険者」の中にだけあるときに
// 棄却する。2026-12-14 に市の事業の一覧のオープンデータ CSV で実測した偽陽性: 「…,"<8 桁の事業コード>",
// "<事業名>","所得の少ない第１号被保険者の介護保険料について…」の事業コードが、事業概要の「被保険者」を
// 手がかりに健康保険の番号として報告されていた。区分の語を取り除いても文脈の語が残る行は棄却しない。
func rejectInsuredCategoryOnlyRow(line string, _, _ int) bool {
	if !insuredCategoryRe.MatchString(line) {
		return true
	}
	rest := insuredCategoryRe.ReplaceAllString(line, "")
	for _, label := range []string{"保険者番号", "被保険者", "保険証", "記号"} {
		if strings.Contains(rest, label) {
			return true
		}
	}
	lower := strings.ToLower(rest)
	return strings.Contains(lower, "health insurance") || strings.Contains(lower, "hokensha")
}

// ValidTabRowName はタブ区切りの表の行で、職名のセルと同じ行にある「<姓> <名>」のセルの値を確かめる。姓が姓の
// 辞書にあり、名は名の辞書にあるか、一般語でも姓でもない 2〜3 字であること（「<姓と同じ形の地名> 支店」を除く）。
func ValidTabRowName(v string) bool {
	return notOrgName(v) && notPlaceholderName(v) && validTenureListName(v)
}

// TabRowNameCellRe はタブ区切りの表のセルが空白区切りの「<姓> <名>」だけである形（正規化済みのセルに当てる）。
var TabRowNameCellRe = regexp.MustCompile(`^[ ]*([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,3})[ ]*$`)

// TabRowTitleCellRe はタブ区切りの表のセルが役員・組織の長の職名だけである形（「代表取締役」「代表取締役社長」
// 「理事長」「取締役 工場長」）。
var TabRowTitleCellRe = regexp.MustCompile(`^[ ]*(?:` + appointTitles + `|代表社員|代表|専務|常務|相談役|監査役|支配人|店長|事務局長|局長)(?:[ ・兼]{1,3}(?:` + appointTitles + `|CEO|COO|CFO))?[ ]*$`)

// ValidHeaderlessColumnName は、見出しが氏名のラベルでない CSV の列が氏名の列かを判定するときに、値を氏名として数えるかを決める。空白区切りで、姓が姓の
// 辞書に、名が名の辞書にあること（どちらも辞書を要求する。組織名・プレースホルダは通さない）。
func ValidHeaderlessColumnName(v string) bool {
	v = strings.TrimSpace(v)
	f := strings.Fields(v)
	if len(f) != 2 || !notOrgName(v) || !notPlaceholderName(v) || spacedGivenStopwords[f[1]] {
		return false
	}
	return spacedNameSurnameRe.MatchString(f[0]) && dict.IsSurname(f[0]) && dict.IsGivenName(f[1])
}
