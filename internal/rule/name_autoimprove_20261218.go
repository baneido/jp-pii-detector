package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-18 の公開文書 5,316 件の人手確認（国会会議録 162 件・オープンデータ CSV 240 件・裁判例 60 件・
// 公開 Q&A 150 件を含む）で、既定モードのルールが取りこぼしていた氏名・住所の形と、番号のルールが
// 個人の番号でない値を拾っていた形の棄却。

const titleAfterSpacedName = `(?:名誉教授|特任教授|客員教授|准教授|教授|講師|助教)`

var (
	// personNameRoleNakaguroKanaSanRe は対談・催しの題名の「<団体>の代表・<漢字の姓><かなの名>さん」。役職・中黒・
	// 氏名・「さん」の形。名が漢字の氏名は拾っていたが、名がひらがなの氏名は姓名辞書の完全分割に通らず全モードで
	// 見逃していた。値は漢字の部分が姓の辞書にあり、かなの部分が名の読みの辞書（団体名と同形の読みを含む）に
	// あること（validRoleKanaGivenSanName）。
	personNameRoleNakaguroKanaSanRe = regexp.MustCompile(
		`(?:代表|会長|理事長|院長|所長|社長|店主|主宰|編集長)・([` + kanji + `]{1,3}[ぁ-ん]{2,4}[` + kanji + `]?)さん`,
	)
	// personNameTaidanLatinOrgSanRe は対談の題名の「<氏名>さん×<英字の団体名><氏名>さん」の 2 人目。「さん×」の後ろに
	// 英大文字の略称（2〜8 字）が区切りなしで付いた氏名は、直前が英字のために全モードで見逃していた。
	// 値は姓名辞書の完全分割（validBareContextName）。
	personNameTaidanLatinOrgSanRe = regexp.MustCompile(
		`さん[ ]?[×✕][ ]?[A-Z][A-Za-z]{1,7}([` + kanji + `]{3,6})さん`,
	)
	// personNameSpacedNameSpaceTitleRe は紹介ページの「<役職>のご紹介 <姓> <名> 教授 略歴」のように、行の途中の
	// 空白の後ろに空白区切りの氏名・空白・教員の職名が続く形。行頭の「<姓> <名> 教授」は拾っていたが、行の途中は
	// 全モードで見逃していた。値は姓・名とも辞書にあること（validTitledSpacedName）。
	personNameSpacedNameSpaceTitleRe = regexp.MustCompile(
		`[^ ][ ](` + spacedKanjiName + `)[ ]` + titleAfterSpacedName + `(?:[ 、。）)]|$)`,
	)
	// personNameZaijuNoHonorificRe は公募の結果の「<都道府県>在住の<氏名>氏の作品」。「在住の」と敬称（氏・さん）に
	// はさまれた氏名。名が辞書にある氏名は拾っていたが、名が辞書に無い氏名は全モードで見逃していた。前後 2 つの
	// 手がかりがそろう形なので、辞書の姓（2 字以上）+ 1〜3 字の名で、組織名・一般語でなければ採る（validZaijuName）。
	personNameZaijuNoHonorificRe = regexp.MustCompile(
		`在住の([` + kanji + `]{3,6})(?:氏|さん)(?:[のがはをにと、。]|$)`,
	)
	// personNameParenRoleCloseNameRe は人事のお知らせの「<職名>（<大学名>学長）<氏名> の任期満了」。括弧書きの役職で
	// 閉じた直後の氏名。括弧の前に氏名が来る形（「<氏名>（<団体名>会長）」）は拾っていたが、括弧の後ろに氏名が来る形は
	// 全モードで見逃していた。値は空白区切りなら姓・名とも辞書にあること、区切りなしなら姓名辞書の完全分割で、
	// 組織名・一般語でないこと（validBareContextName）。
	personNameParenRoleCloseNameRe = regexp.MustCompile(
		`[（(][^（()）]{2,24}?(?:学長|校長|園長|会長|社長|理事長|所長|院長|館長|総長|局長|部長|課長|議長|委員長)[）)][ ]?` +
			`(` + spacedKanjiName + `|[` + kanji + `]{3,6})(?:[ 、。]|[のがはをにと]|$)`,
	)
	// personNameAffiliationParenCellRe は講演の一覧表の「<題名>⇥<氏名>（<団体名>会長）⇥<題名>」のように、タブ区切りの
	// セルの先頭の氏名の直後に所属と職名の括弧書きが続く形。行頭の形（personNameAffiliationParenLineRe）は拾っていたが、
	// 行の途中のセルは全モードで見逃していた。値は同じ検証（validAffiliationParenName）。
	personNameAffiliationParenCellRe = regexp.MustCompile(
		`\t[ ]*([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,3}|[` + kanji + `]{3,6})[ ]*[（(]` +
			`[^（()）\t]{2,40}(?:名誉教授|准教授|教授|講師|会長|委員長|校長|園長|理事長|所長|館長|学長|院長|代表|主任研究員|研究員)[）)]`,
	)
	// addressSpacedComponentsRe は「〒<郵便番号><県> <市> <町名><番地>」のように、都道府県・市区町村・町名の間を
	// 空白 1 つで区切った住所。区切りなしの住所と、町名と番地の間の空白は拾っていたが、都道府県の直後に空白がある形は
	// 全モードで見逃していた。値から空白を除いたものが実在の市区町村 + 実在の町字名で始まること
	// （validSpacedComponentAddress）。
	addressSpacedComponentsRe = regexp.MustCompile(
		`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)[ ]` +
			`[` + kanji + hiragana + katakana + `]{1,10}?[市区町村][ ]?` +
			`(?:[` + kanji + hiragana + katakana + `]{1,8}[市区町村][ ]?)?` +
			`[` + kanji + hiragana + katakana + `]{1,12}` +
			`(?:` + banchiMarked + `|` + banchiDash + `))(?:$|[^0-9-])`,
	)
)

// validRoleKanaGivenSanName は personNameRoleNakaguroKanaSanRe の値「<漢字の姓><かなの名>」を確かめる。漢字の部分が
// 姓の辞書にあり、かなの部分（後ろに漢字 1 字が付く「ゆり子」を含む）が名の辞書にあること。役職・中黒と敬称に
// はさまれた形なので、団体名と同形のかなの読み（IsGivenNameExtended）も名として認める。
func validRoleKanaGivenSanName(v string) bool {
	sur, given := splitLeading(v, func(r rune) bool { return !isHiraganaRune(r) })
	if sur == "" || given == "" || !dict.IsSurname(sur) {
		return false
	}
	return dict.IsGivenNameExtended(given) || dict.IsGivenNameExtended(hiraganaToKatakana(given))
}

// zaijuNonNameTails は「在住の<…>氏」の値の末尾に来ると氏名ではない語（「在住の外国人」など）。
var zaijuNonNameTails = []string{"人", "者", "方", "民", "員", "達"}

// validZaijuName は personNameZaijuNoHonorificRe の値を確かめる。姓名辞書の完全分割（validBareContextName）か、
// 辞書の 2 字以上の姓 + 1〜3 字の名（startsWithSurnameName）で、組織名・一般語・「〜人」「〜者」でないこと。
func validZaijuName(v string) bool {
	v = strings.TrimSpace(v)
	if validBareContextName(v) {
		return true
	}
	if !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(v) || !startsWithSurnameName(v) {
		return false
	}
	for _, t := range zaijuNonNameTails {
		if strings.HasSuffix(v, t) {
			return false
		}
	}
	return true
}

// validSpacedComponentAddress は addressSpacedComponentsRe の値を、空白を除いてから確かめる（暦日の形でなく、
// 実在の市区町村の直後が実在の町字名で始まること）。
func validSpacedComponentAddress(v string) bool {
	return notCalendarDateBanchiAndRealTown(strings.ReplaceAll(v, " ", ""))
}

// urlParamOrDataAttrBeforeRe は値の直前が URL のクエリのパラメータ名（「?tclass=」「&amp;tstat=」）か、HTML の
// data 属性（「data-value1="」）である形。
var urlParamOrDataAttrBeforeRe = regexp.MustCompile(`(?:[?&;][A-Za-z_][A-Za-z0-9_]{0,31}=|data-[A-Za-z0-9_-]{1,32}=["'])$`)

// rejectZeroLedURLParamID は 12 桁の値が「0000」で始まり、URL のクエリのパラメータの値か HTML の data 属性の値である
// ときに棄却する。2026-12-18 に統計の公開サイトのページ（「…?tclass1=<0000 で始まる 12 桁>&amp;…」
// 「data-value1="<同>"」）で jp-my-number の偽陽性として実測した（2 ファイルで 602 件。検査用数字は 11 個に 1 個が
// 偶然通る）。統計表・分類の ID で、個人の番号ではない。先頭が 0000 でない値と、URL・属性の外の値は従来どおり。
func rejectZeroLedURLParamID(line string, start, end int) bool {
	if start < 0 || end > len(line) || start >= end {
		return true
	}
	if !strings.HasPrefix(line[start:end], "0000") {
		return true
	}
	return !urlParamOrDataAttrBeforeRe.MatchString(line[:start])
}

// rejectConsecutiveTwoDigitRun は 12 桁の値が「252627282930」のように、1 ずつ増える 2 桁の数 6 個の並びである
// ときに棄却する。2026-12-18 に Web ページのカレンダー（日付の数字が区切りなしで並んだ行）で jp-my-number の
// 偽陽性として実測した。日付・連番の並びで、個人の番号ではない。
func rejectConsecutiveTwoDigitRun(line string, start, end int) bool {
	if start < 0 || end > len(line) || end-start != 12 {
		return true
	}
	v := line[start:end]
	for i := 0; i < 12; i++ {
		if !isASCIIDigit(v[i]) {
			return true
		}
	}
	for i := 2; i < 12; i += 2 {
		if twoDigits(v[i:i+2]) != twoDigits(v[i-2:i])+1 {
			return true
		}
	}
	return false
}

// rejectDigitLetterPrefixedCode は数字列の直前が「<数字><英字>」（「01A<11 桁>」）であるときに棄却する。
// 2026-12-18 に県の文書管理のオープンデータ CSV（文書の分類コード「<2 桁><英字 1 字><11 桁>」の列。同じ行の
// 文書名に「雇用保険」「住民票」がある）で jp-employment-insurance・jp-juminhyo-code の偽陽性として実測した
// （1 ファイルで 86 件）。英数字の分類コードの一部で、個人の番号ではない。
func rejectDigitLetterPrefixedCode(line string, start, _ int) bool {
	if start < 2 || start > len(line) {
		return true
	}
	return !(isASCIILetter(line[start-1]) && isASCIIDigit(line[start-2]))
}
