package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-22 の公開文書 17,773 件の人手確認（国会会議録 181 件・公開 Q&A 221 件・オープンデータ CSV 135 件・
// 裁判例 76 件を含む）で、既定モードのルールが取りこぼしていた氏名・住所の形。
// 氏名はどれも、姓名辞書で確かめる（空白区切りは姓・名とも辞書、空白なしは完全分割）。

var (
	// personNameCreditSpaceCross20261222Re は催しの見出し・クレジットの「音楽監督 <氏名>×<楽団名>メンバーが」
	// 「指揮　<氏名>」「司会　<氏名>」（行末）。「作詞」「作曲」「編曲」は校歌の作者（亡くなった人）が大半だったので入れない。役割の語・空白・氏名の後ろが「×」か行末の形。「音楽監督 <氏名>が」の
	// ように後ろが助詞の形は拾っていたが、後ろが「×」・行末の形は全モードで見逃していた。
	personNameCreditSpaceCross20261222Re = namePair20261220(
		`(?:^|[^`+kanji+`])(?:音楽監督|芸術監督|舞台監督|総監督|指揮者|指揮|司会|振付)[ ]{1,2}`,
		`(?:[ ]?[×✕][^ ]|[ ]*$)`,
	)
	// personNameTantouQualified20261222Re は相談窓口・講座の案内の「担当：<資格・職名>　<姓>　<名>」
	// （「担当：<…>認定看護師　<姓>　<名>」）。「担当：<氏名>」は拾っていたが、ラベルと氏名の間に資格・職名
	// （「師」「士」「員」「医」で終わる語）が入る形は全モードで見逃していた。
	personNameTantouQualified20261222Re = regexp.MustCompile(
		`担当[ ]?[：:][ ]?[^ \t、。：:（()）]{2,22}[師士員医][ ]{1,3}(` + nameSpaced20261220 + `)(?:$|` + notJP20261220 + `)`,
	)

	// addressTownReadingParen20261222Re は町名の読みがなの括弧をはさんだ住所
	// （「<県><市><区><町名>（<よみ>）185-10」「<県><市>大字<町名>（<よみ>）2944-9」）。難読の町名に読みを添える
	// 所在地の書き方で、町名と番地の間に括弧が入るため、全モードで見逃していた。括弧の中はひらがなだけに限る。
	addressTownReadingParen20261222Re = regexp.MustCompile(
		`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)` +
			`[` + kanji + hiragana + katakana + `]{1,20}?[市区町村]` +
			`[` + kanji + katakana + `]{1,12}[（(][` + hiragana + `]{2,10}[）)]` +
			`(?:` + banchiMarked + `|` + banchiDash + `))(?:$|[^0-9-])`,
	)
	// addressKyotoStreet20261222Re は京都市の通り名の住所（「京都市<区><通り名>通<通り名>下る<町名>939」
	// 「京都市<区><通り名>通<通り名>西入<町名>579番地の27」）。通り名と「上る・下る・東入・西入」で場所を示す
	// 書き方で、都道府県が無く、番地が数字だけのことも多いため、全モードで見逃していた。区は京都市の 11 区に限り、
	// 「上る・下る・東入・西入」を必須にする（番地は数字だけでも採る）。通り名は漢字・カタカナだけ、その後ろは
	// 「<町名>町」か番地だけに限る（「<通り名>通を西入した先の会場で 100 人」のような文は通さない）。
	addressKyotoStreet20261222Re = regexp.MustCompile(
		`((?:京都府)?京都市(?:北|上京|左京|中京|東山|下京|南|右京|伏見|山科|西京)区` +
			`[` + kanji + katakana + `]{2,16}?(?:上る|下る|上ル|下ル|上がる|下がる|東入る|西入る|東入ル|西入ル|東入|西入)` +
			`(?:[` + kanji + katakana + `]{1,10}町)?` +
			`(?:` + banchiMarked + `|` + banchiDash + `|\d{1,4}))(?:$|[^0-9-])`,
	)

	// AdjacentCueNameLineRe は行全体が空白区切りの氏名だけの行（行頭の記号 1 つは許す）。値は氏名の範囲。
	// internal/detect の scanAdjacentCueNames が、隣の行の手がかり（職名だけの行・氏名のラベルだけの行・
	// ローマ字の氏名だけの行・かなの読みだけの行）と合わせて使う。
	AdjacentCueNameLineRe = regexp.MustCompile(
		`^[ \t]*(?:[■・●◆○◎▼▶][ ]?)?([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4})[ \t]*$`,
	)
	// AdjacentTitleOnlyLineRe は行全体が職名だけの行（「教授」「代表取締役社長」「<町名>町長」「理事（<…>委員長）」
	// 「<会社名>法務部長」「●理事長 :」「[園長]」）。前に所属の語（空白 1 つまで）が付いてもよい。
	AdjacentTitleOnlyLineRe = regexp.MustCompile(
		`^[ \t【\[（(●■・◆○◎]*(?:[^ \t、。,:：]{1,14}[ ])?[^ \t、。,:：]{0,14}?(?:` + adjacentTitleWords20261222 + `)[ \t】\]）):：]*$`,
	)
	// AdjacentNameLabelLineRe は行全体が氏名のラベルだけの行（「本名」「NAME」「代表者名」）。
	AdjacentNameLabelLineRe = regexp.MustCompile(
		`^[ \t■・●◆○◎【]*(?:本名|名前|お名前|氏名|Name|NAME|name|代表者名|代表者氏名|担当者名|講師名|著者名)[ \t】:：]*$`,
	)
	// AdjacentRomajiLineRe は行全体がローマ字の氏名 2 語だけの行（「Taro Yamada」「YAMADA, Taro」「(YAMADA Taro)」）。
	// 値 1・2 が 2 語。どちらかがローマ字の姓・名の辞書にあることを ValidAdjacentRomajiCue で確かめる。
	AdjacentRomajiLineRe = regexp.MustCompile(
		`^[ \t]*[（(]?[ ]?([A-Za-z]{2,14})[ ]?,?[ ]{1,2}([A-Za-z]{2,14})[ ]?[）)]?[ \t]*$`,
	)
	// AdjacentKanaLineRe は行全体が氏名の読みがな 2 語だけの行（「やまだ たろう」「（ヤマダ　タロウ）」）。
	AdjacentKanaLineRe = regexp.MustCompile(
		`^[ \t]*[（(]?[ ]?(?:[` + hiragana + `]{2,8}[ ]{1,2}[` + hiragana + `]{2,8}|[` + katakana + `]{2,8}[ ]{1,2}[` + katakana + `]{2,8})[ ]?[）)]?[ \t]*$`,
	)
)

// adjacentTitleWords20261222 は AdjacentTitleOnlyLineRe の行末の職名。
const adjacentTitleWords20261222 = `名誉教授|特任教授|客員教授|准教授|教授|助教|講師|助手|理事長|理事|評議員|監事|院長|部長|課長|係長|店長|所長|室長|局長|` +
	`会長|社長|顧問|校長|教頭|園長|館長|学長|委員長|委員|代表|担任|主任|主査|主事|医長|幹事|支部長|支店長|工場長|センター長|` +
	`取締役|執行役員|監査役|議長|議員|市長|町長|村長|知事|研究員|弁護士|税理士|司法書士|看護師|薬剤師|保育士|` +
	`マネージャー|リーダー|ディレクター`

// ValidAdjacentCueName は scanAdjacentCueNames の値（空白区切りの氏名）を確かめる。姓・名とも姓名辞書にあること
// （validBareContextName）に加えて、姓・名とも 1 字の並び（「平 成」「岡 山」「前 文」のような、字間を空けた
// 一般語・地名と区別できない形）は採らない。
func ValidAdjacentCueName(v string) bool {
	f := strings.Fields(v)
	if len(f) != 2 || (utf8.RuneCountInString(f[0]) == 1 && utf8.RuneCountInString(f[1]) == 1) {
		return false
	}
	return validBareContextName(f[0] + " " + f[1])
}

// ValidAdjacentRomajiCue は AdjacentRomajiLineRe の 2 語のどちらかが、ローマ字の姓か名の辞書にあることを確かめる
// （「Read More」「Art Director」のような英語の 2 語の行を手がかりにしない）。
func ValidAdjacentRomajiCue(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	return dict.IsRomajiSurname(a) || dict.IsRomajiSurname(b) || dict.IsRomajiGivenName(a) || dict.IsRomajiGivenName(b)
}
