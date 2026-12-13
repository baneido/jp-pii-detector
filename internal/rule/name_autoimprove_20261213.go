package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-13 の公開文書 3,412 件の人手確認（国会会議録 175 件・オープンデータ CSV 245 件・裁判例 60 件・
// 公開 Q&A 100 件を含む）で、既定モードのルールが取りこぼしていた氏名の形（person-name-role-label）。

var (
	// personNameMinisterSuffixRe は「<姓><名>厚生労働大臣（代理…）に提出し」のように、氏名の直後に大臣の職名が
	// 続く形。職名が前に来る形と「<氏名>衆議院議員」は拾っていたが、氏名 + 大臣は全モードで見逃していた。
	// 値は姓名辞書の完全分割だけ（「<姓>外務大臣」の姓だけは報告しない）。
	personNameMinisterSuffixRe = regexp.MustCompile(
		`(?:^|[^` + kanji + katakana + `])([` + kanji + `]{3,6}?)(?:内閣総理|厚生労働|文部科学|農林水産|経済産業|国土交通|外務|財務|法務|総務|環境|防衛|復興|国務|厚生|文部|大蔵|通商産業|建設|運輸|郵政|自治|農林|デジタル)大臣`,
	)
	// personNameGluedTitleParenRe は「代表幹事<姓><名>（<所属>理事長）」「役員<姓><名>。」のように、団体の職名に
	// 空白なしで氏名が続き、括弧・句点・行末で終わる形。「会長<氏名>、」「代表<氏名>、」は拾っていたが、
	// 代表幹事・事務局長・理事長・役員と、後ろが括弧・句点の形を全モードで見逃していた。
	personNameGluedTitleParenRe = regexp.MustCompile(
		`(?:代表幹事|幹事長|事務局長|副理事長|理事長|専務理事|常務理事|役員|実行委員長|貫主)([` + kanji + `]{3,6})(?:[（(。]|$)`,
	)
	// personNameReligiousHeadRe は寺社の沿革の「代表役員 <姓><名>就任。」「貫主 <姓><名>により」。宗教法人の
	// 代表者の職名（代表役員・貫主・管長・門主）のあとの氏名を全モードで見逃していた。
	personNameReligiousHeadRe = regexp.MustCompile(
		`(?:代表役員|貫主|貫首|管長|門主|法主)[ ]{1,2}([` + kanji + `]{3,6}?|[` + kanji + `]{1,4}[ ][` + kanji + `]{1,3})(?:就任|により|[ 、。（(]|$)`,
	)
	// personNameShortCreditLabelRe は書籍・記事の「著：<姓> <名>」「文：<姓><名>」「写真／<姓><名>」のように、
	// 1〜2 字の役割のラベル + コロン・スラッシュに続く氏名。「著者：」「撮影：」は拾っていたが、「著：」などの
	// 短いラベルは全モードで見逃していた。ラベルの左は行頭・空白・括弧・区切りに限る（「注文：」「論文：」を除く）。
	personNameShortCreditLabelRe = regexp.MustCompile(
		`(?:^|[ （(／/「」『』・、。】\]|])(?:著|編著|共著|編|訳|監修|監訳|文|写真|絵|作|画|構成|取材)[ ]?[：:／/][ ]*` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{3,6})(?:[ （()）、,／/・。]|$)`,
	)
	// personNameCreditSuffixRe は参考文献の「<姓><名>･著(<出版社>)」「<姓><名>／著」「<姓> <名>(著)」「<姓> <名> 著」の
	// ように、氏名の後ろに「著」「編」「訳」「監修」が付く形。全モードで見逃していた。
	personNameCreditSuffixRe = regexp.MustCompile(
		`(?:^|[^` + kanji + katakana + hiragana + `])([` + kanji + `]{3,6}|[` + kanji + `]{1,4}[ ][` + kanji + `]{1,3})[ ]?` +
			`(?:[・･／/][ ]?(?:著|編著|編|訳|監修)|[（(](?:著|編著|編|訳|監修)[)）]|[ ](?:著|編著|訳|監修))(?:[ （(／/、。)）]|$)`,
	)
	// personNameKanaGivenAffilTitleRe は講演の案内の「<漢字の姓><かなの名>・<大学><研究センター>教授」のように、
	// 名がひらがなの氏名に所属と職名が続く形。名が漢字の「<氏名>・<大学>名誉教授」は拾っていたが、かなの名は
	// 姓名辞書の完全分割に通らず全モードで見逃していた。漢字の部分が姓の辞書に、かなの部分が名の読みの辞書に
	// あることを要求する。
	personNameKanaGivenAffilTitleRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])([` + kanji + `]{1,3}[ぁ-ん]{2,4}[` + kanji + `]?)・?[^ 、。・()（）]{0,20}?` +
			`(?:大学|研究所|研究センター|高等専門学校)[^ 、。()（）]{0,16}?(?:名誉教授|特任教授|客員教授|准教授|教授|助教|講師|研究員|所長)`,
	)
	// personNameLabRe は大学のページの「【<姓><名> 研究室】」「<姓><名>研究室」。研究室の名前に入った教員の氏名を
	// 全モードで見逃していた。値は姓名辞書の完全分割か、姓・名とも辞書にある空白区切り（「<姓>研究室」の姓だけ、
	// 「<分野名>研究室」は報告しない）。
	personNameLabRe = regexp.MustCompile(
		`(?:^|[^` + kanji + katakana + hiragana + `])([` + kanji + `]{3,6}|[` + kanji + `]{1,4}[ ][` + kanji + `]{1,3})[ ]?研究室`,
	)
)

// ministerNameNonGivenTails は「<姓><語>大臣」で、名の位置に来る名ではない語（「<姓>厚生労働大臣」の「厚生」、
// 「<姓>元総務大臣」「<姓>前外務大臣」の「元」「前」）。「厚生」「元」は名の辞書にもあるため、値の末尾で棄却する。
var ministerNameNonGivenTails = []string{"厚生", "文部", "農林", "国務", "元", "前", "新", "現"}

// surnameTailRunes は 3 字の姓の末尾に多い字。「<3 字の姓>厚生労働大臣」が「<2 字の姓> + <1 字の名>」に
// 分割されて通るのを防ぐ（姓の辞書に無い 3 字の姓が「<2 字の姓>」+「山」に分かれる）。
const surnameTailRunes = "山川田野原島崎沢澤村本谷井木口藤"

// validMinisterSuffixName は「<氏名><省>大臣」の値を確かめる。姓名辞書の完全分割で、末尾が省名の一部・「元」「前」で
// なく、3 字の値の末尾が姓の末尾に多い字でないこと（2026-12-13 に同じ 3,412 件の再走査で、「<姓>厚生労働大臣」が
// 「<姓>厚生」+「労働大臣」、「<姓>元総務大臣」が「<姓>元」として 26 件報告されたのを実測して加えた）。
func validMinisterSuffixName(v string) bool {
	v = strings.TrimSpace(v)
	if !validPersonNameFullSplit(v) {
		return false
	}
	for _, t := range ministerNameNonGivenTails {
		if strings.HasSuffix(v, t) {
			return false
		}
	}
	rs := []rune(v)
	return len(rs) != 3 || !strings.ContainsRune(surnameTailRunes, rs[2])
}

// validCreditName は役割のラベル・研究室名に付いた氏名を確かめる。空白なしは姓名辞書の完全分割、空白区切りは
// 姓が姓の辞書に、名が名の辞書にあること（「写真：<地名> <語>」「<分野> <分野> 研究室」を除く）。
func validCreditName(v string) bool {
	v = strings.TrimSpace(v)
	if strings.Contains(v, " ") {
		return validTitledSpacedName(v)
	}
	return validPersonNameFullSplit(v)
}

// validShortCreditName は「著：」などの短いラベルの後ろの氏名を確かめる。validCreditName に加えて、空白区切りで
// 姓が辞書に無くても、姓が 1〜3 字の漢字で一般語・都道府県名でなく、名が名の辞書にあれば通す
// （「著：<辞書に無い姓> <名>」。「構成：<姓> 事務所」「文：<地名> 支社」は通さない）。
func validShortCreditName(v string) bool {
	if validCreditName(v) {
		return true
	}
	v = strings.TrimSpace(v)
	f := strings.Fields(v)
	return len(f) == 2 && notOrgName(v) && notPlaceholderName(v) && !prefectureWordRe.MatchString(f[0]) &&
		spacedNameSurnameRe.MatchString(f[0]) && !dict.IsCommonWord(f[0]) && dict.IsGivenName(f[1]) && !spacedGivenStopwords[f[1]]
}

// validKanaGivenAffilName は「<漢字の姓><かなの名>」（かなの後ろに漢字 1 字が付く「<姓>ゆり子」を含む）を確かめる。
// 漢字の部分が姓の辞書にあり、残りが名の辞書（かなの読みを含む）にあること。
func validKanaGivenAffilName(v string) bool {
	sur, given := splitLeading(v, func(r rune) bool { return !isHiraganaRune(r) })
	if sur == "" || given == "" || !dict.IsSurname(sur) {
		return false
	}
	return dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))
}

// alnumHyphenPrefixRe は番号の直前の「<英字で始まる英数字>-」（「AB-」「X12-」）。
var alnumHyphenPrefixRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9]{0,7}-$`)

// rejectAlnumHyphenPrefixedID は 7 桁の値の直前に「<英字で始まる英数字>-」が付くときに棄却する。2026-12-13 に
// 番組のお知らせ「口座番号：<英字で始まる接頭辞>-<7 桁>」（番組内の企画の ID）で jp-bank-account の偽陽性として実測した。
// 銀行の口座番号に英字の接頭辞は付かない。
func rejectAlnumHyphenPrefixedID(line string, start, _ int) bool {
	if start < 0 || start > len(line) {
		return true
	}
	return !alnumHyphenPrefixRe.MatchString(line[:start])
}

// CSVTownColumnHeader は CSV の見出し h が町字の列（自治体標準オープンデータセットの「所在地_町字」「町字」）かを返す。
func CSVTownColumnHeader(h string) bool {
	h = strings.TrimSpace(strings.Trim(strings.TrimSpace(h), `"`))
	return strings.HasSuffix(h, "町字") && !strings.Contains(h, "ID") && !strings.Contains(h, "コード")
}

// CSVBanchiColumnHeader は CSV の見出し h が番地以下の列（「所在地_番地以下」「番地以下」）かを返す。
func CSVBanchiColumnHeader(h string) bool {
	h = strings.TrimSpace(strings.Trim(strings.TrimSpace(h), `"`))
	return strings.HasSuffix(h, "番地以下")
}

// CSVBanchiCellRe は番地以下の列のセルの値（キャプチャ 1 が値）。字名が先に付く「<字名>933」も含める。
var CSVBanchiCellRe = regexp.MustCompile(
	`^[ "]*([` + kanji + katakana + hiraganaNoParticle + `]{0,8}\d{1,5}(?:[-番丁目地号のノ条]|\d){0,14})[ "]*$`,
)

// ValidCSVSplitAddress は、住所が「市区町村」「町字」「番地以下」の列に分かれた行を確かめる。市区町村の列の値
// municipality と町字の列の値 town をつなげたものが実在の市区町村 + 実在の町字で始まること
// （dict.MunicipalityThenTownMatch）。municipality は市・区・町・村で終わる値に限る。
func ValidCSVSplitAddress(municipality, town string) bool {
	if town == "" || (!strings.HasSuffix(municipality, "市") && !strings.HasSuffix(municipality, "区") &&
		!strings.HasSuffix(municipality, "町") && !strings.HasSuffix(municipality, "村")) {
		return false
	}
	return dict.MunicipalityThenTownMatch(municipality + town)
}
