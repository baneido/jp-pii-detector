package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// 2026-12-25 の公開文書 9,611 件の人手確認（国会会議録 131 件・公開 Q&A 119 件・裁判例 54 件・オープンデータ
// CSV 81 件を含む）で、既定モードのルールが取りこぼしていた氏名の形と、生年月日でない日付の棄却。氏名はどれも
// 姓名辞書の完全分割（空白区切りなら姓・名とも辞書）で確かめる（validBareContextName）。

const (
	// creditLabels20261225 はコロンの前に来る役割・担当・出演の語。
	creditLabels20261225 = `会計|相談役|語り|ガイド|解説|助手|パーソナリティー?|ゲスト|著者情報|責任著者|副代表者|共同研究員|作詩|受賞者|` +
		performerPartWords
	// lineHead20261225 は行頭（行頭の記号 1 つまで）。広い手がかりのパターンを行の途中から試さないための固定。
	lineHead20261225 = `^[ \t]*(?:[■・●◆○◎▼▶★☆][ ]?)?`
	// slashLabels20261225 は「監督/<氏名>」のように斜線で氏名につながる役割の語。
	slashLabels20261225 = `監督|演出|脚本|原作|音楽|主演|出演|振付|撮影|衣裳|衣装|宣伝|装置|照明|音響|美術|補佐|助手|パーソナリティー?|講師`
	// qualifiedTitles20261225 は「<姓> <名> 弁護士」のように空白を挟んで氏名の後ろに来る資格・職業。
	qualifiedTitles20261225 = `弁護士|司法書士|税理士|公認会計士|社会保険労務士|行政書士|弁理士|中小企業診断士|理学療法士|作業療法士|管理栄養士|看護師|薬剤師`
)

var (
	// personNameParenAttr20261225Re は氏名の直後の括弧に年齢・学年・卒業回・所属・資格が入る「<氏名>(47歳・…)」「<姓> <名>(男 47歳)」
	// 「<氏名>(学部3年)」「<氏名>(B3)」「<氏名>(3年)」「<姓> <名>(高99回)」「<氏名> (株式会社<…>)」「<姓> <名>(保育士)」。
	personNameParenAttr20261225Re = namePair20261220(
		nameHead20261224,
		`[ ]?\((?:(?:[男女][ ・、]?)?\d{1,3}歳|(?:学部|修士|博士)?[1-6]年[)・、]|[BMD][1-6][)・、]|[高中大]\d{1,3}回[)・、]|`+
			`(?:株式会社|有限会社)[^) ]|\(株\)|㈱[^) ]|[`+kanji+`]{2,8}(?:消防局|消防本部|消防庁)\)|保育士\)|植物画家\))`,
	)
	// personNameCreditLabel20261225Re は「責任著者:<氏名>」「ソプラノ:<氏名>|アルト:<氏名>」「解説:<氏名>」。
	personNameCreditLabel20261225Re = namePair20261220(`(?:`+creditLabels20261225+`)[ ]?:[ ]?`, nameTail20261224)
	// personNameSlashLabel20261225Re は「(監督/<氏名>)」「衣裳/<氏名>」。
	personNameSlashLabel20261225Re = namePair20261220(`(?:`+slashLabels20261225+`)[ ]?/[ ]?`, nameTail20261224)
	// personNameQualified20261225Re は一覧の「<姓> <名> 弁護士」「<姓> <名> 理学療法士長」。
	personNameQualified20261225Re = regexp.MustCompile(
		`(?:^|[\t、・|]|[ ]{2})(` + nameSpaced20261220 + `)[ ](?:` + qualifiedTitles20261225 + `)長?(?:$|[ \t、(/])`,
	)
	// personNameBout20261225Re は大会の結果の「〇<姓> <名>(<道場名>)」「✕<姓> <名>(<所属>)」。
	personNameBout20261225Re = regexp.MustCompile(`[〇○◯✕×●][ ]?(` + nameSpaced20261220 + `)[ ]?\(`)
	// personNameAffilHead20261225Re は行全体が「<…>大学 <姓> <名>」「株式会社<…> <姓> <名>」の形。
	personNameAffilHead20261225Re = regexp.MustCompile(
		`^[ \t]*(?:[^ \t。、:]{0,20}(?:大学|大学院|研究科|研究所|病院|高等学校|株式会社)|(?:株式会社|有限会社)[^ \t。、:]{1,20})[ \t]{1,4}` +
			`(` + nameSpaced20261220 + `)[ \t]*$`,
	)
	// personNameGeneration20261225Re は歴代の一覧の「9代  <姓> <名>  平成25年…」。没後の人も多い一覧なので、在任の
	// 期間が平成・令和の行に限る。
	personNameGeneration20261225Re = regexp.MustCompile(
		`^[ \t]*第?\d{1,3}代[ \t]+(` + nameSpaced20261220 + `)[ \t]+(?:平成|令和)`,
	)
	// personNameReading20261225Re は行頭の「<氏名> ( <読みがな 2 語> )」（括弧の内側に空白）と
	// 行全体の「<姓> <名><読みがな 2 語>」。括弧の内側に空白の無い形は既存のパターンが拾う。
	personNameReading20261225Re = namePair20261220(
		lineHead20261225, `(?:[ ]?\([ ]{1,2}[`+hiragana+`]{2,6}[ ]{1,2}[`+hiragana+`]{2,6}[ ]{1,2}\)|[ ]{0,2}[`+hiragana+`]{2,6}[ ]{1,2}[`+hiragana+`]{2,6}[ ]*$)`,
	)
	// personNameRomajiAfter20261225Re は行頭の「<氏名> Taro Yamada」「<氏名> (Taro Yamada)」（後ろは行末・閉じ括弧・区切り）。後ろの 2 語がローマ字の姓名の
	// 辞書にあることは requireRomajiAfter で確かめる。
	personNameRomajiAfter20261225Re = namePair20261220(lineHead20261225, `[ ]{1,2}\(?[A-Z][A-Za-z]{1,13}[ ][A-Z][A-Za-z]{1,13}[ ]*(?:$|[)\t|/])`)
	romajiPairAfter20261225Re       = regexp.MustCompile(`^[ ]{1,2}\(?([A-Za-z]{2,14})[ ]([A-Za-z]{2,14})(?:$|[^A-Za-z])`)

	// AdjacentWideCueLineRe は、行全体が空白区切りの氏名だけの行の、前か次の行に来る手がかりの行。前後 1 行のどちらでも使う。
	// 職業・立場・年度の卒業生・入社年・「<長い所属> 教授」「(<職名>)」。2026-12-22 に足した職名だけの行
	// （AdjacentTitleOnlyLineRe）は、所属が長い形・兼任の括弧・職業の語・英語の肩書きを見逃していた。
	AdjacentWideCueLineRe = regexp.MustCompile(
		`^[ \t【\[(●■・◆○◎]*(?:` +
			`[^。、:]{0,50}(?:` + adjacentTitleWords20261222 + `|専攻長|塾長|医師|医員|専攻医|技術補佐員|検査技師|研究官|課長補佐|ナビゲーター|` +
			`デザイナー|トレーナー|コーチ|プランナー|コンサルタント|アーティスト|卒業生|卒論生|研修生|歌人|俳人|画家|写真家|作曲家|ピアニスト)(?:[ ]?\((?:兼|兼任|非常勤|常勤)\))?` +
			`|(?:19|20)\d{2}年(?:度)?(?:入社|入所|入学|卒|卒業|卒業生)[^。、]{0,20}` +
			`|(?:Writer|Planner|Partner|Speaker|Director|Designer|Photographer|Producer|Editor|Profile|PROFILE)(?:[ ]?/[ ]?[A-Za-z ]{3,30})?` +
			`)[ \t】\]):]*$`,
	)
	// AdjacentWideLabelLineRe は氏名だけの行の前に来る見出し・ラベルの行。
	AdjacentWideLabelLineRe = regexp.MustCompile(
		`^[ \t■・●◆○◎【]*(?:(?:運営|運営統括|販売|統括|管理)?責任者名?|この記事を書いた人|(?:教員|研究者|理事|講師|職員|スタッフ|弁護士|医師|執筆者|著者)(?:の)?紹介|` +
			`写真提供|執筆者|監修者|登壇者|参加メンバー|出演者)[ \t】:]*$`,
	)
	// AdjacentAffilLineRe は氏名だけの行の次に来る所属だけの行（「<…>大学」「<…>大学大学院<…>研究科」「株式会社<…>」）。
	AdjacentAffilLineRe = regexp.MustCompile(
		`^[ \t(]*(?:[` + kanji + katakana + `ー]{2,12}(?:大学|高等学校|高専)(?:[ ]?[` + kanji + katakana + `ー・ ]{2,24})?|` +
			`(?:株式会社|一般社団法人|公益社団法人|公益財団法人)[ ]?[^ \t。、]{2,24}|[^ \t。、]{2,24}株式会社)[ \t)]*$`,
	)

	// deceasedParenBeforeDateRe は裁判例の「亡Ｄ(<生年月日>生,死亡時 <年齢>)」。
	deceasedParenBeforeDateRe = regexp.MustCompile(`亡[^ 、,，。(]{1,8}[(][ ]?$`)
	// noticeAfterDateRe は日付の後ろが更新・お知らせの文の形（「【5月誕生日】」の次の行の「<日付> ブログ更新しました」）。
	noticeAfterDateRe = regexp.MustCompile(`^[ \t　]*(?:ブログ|お知らせ|新着|更新)`)
	// enrollmentRangeBeforeRe は入園・入学の対象の範囲の「(<日付>- <日付>生まれ)」の、日付の前。
	enrollmentRangeBeforeRe = regexp.MustCompile(`月\d{1,2}日(?:生|生まれ)?[ ]?[-~〜～–][ ]?$`)
	// enrollmentRangeAfterRe は「<日付>生 ～」の、日付の後ろ。
	enrollmentRangeAfterRe = regexp.MustCompile(`^生(?:まれ)?[ 　]*[~〜～]`)
)

// requireRomajiAfter は値の後ろのローマ字 2 語のどちらかが、ローマ字の姓・名の辞書にあることを確かめる。
func requireRomajiAfter(line string, _, end int) bool {
	m := romajiPairAfter20261225Re.FindStringSubmatch(line[end:])
	return m != nil && ValidAdjacentRomajiCue(m[1], m[2])
}

// rejectNonBirthdateDate は jp-birthdate の値が、人の生年月日でないと前後から分かる形を棄却する。亡くなった人
// （裁判例の「亡Ｄ(<日付>生」）、お知らせの日付、入園・入学の対象になる生まれの範囲の端（どれも 2026-12-25 に
// 公開文書 9,611 件で実測した偽陽性）。
func rejectNonBirthdateDate(line string, start, end int) bool {
	lo := strings.LastIndex(line[:start], "\n") + 1
	before, after := line[lo:start], line[end:]
	return !deceasedParenBeforeDateRe.MatchString(before) && !noticeAfterDateRe.MatchString(after) &&
		!enrollmentRangeBeforeRe.MatchString(before) && !enrollmentRangeAfterRe.MatchString(after)
}

// historicalNames20261225 は、列に 1 つでもあれば歴史の説明とみなす、広く知られた歴史上の人物。
// 個人情報は生存する個人に関する情報なので、その列は氏名として報告しない。
var historicalNames20261225 = []string{
	"織田信長", "豊臣秀吉", "羽柴秀吉", "徳川家康", "徳川光圀", "明智光秀", "武田信玄", "上杉謙信", "伊達政宗", "石田三成", "毛利元就",
	"足利尊氏", "足利義満", "源頼朝", "源義経", "平清盛", "坂本龍馬", "西郷隆盛", "大久保利通", "木戸孝允", "勝海舟", "吉田松陰",
	"福澤諭吉", "福沢諭吉", "渋沢栄一", "伊藤博文", "大隈重信", "夏目漱石", "森鴎外", "芥川龍之介", "太宰治", "川端康成", "志賀直哉",
	"正岡子規", "石川啄木", "樋口一葉", "与謝野晶子", "宮沢賢治", "葛飾北斎", "歌川国芳", "歌川広重", "松尾芭蕉", "小林一茶",
}

// HistoricalNameLine は行に歴史上の人物の名前か、江戸時代以前の時代の名前、作品の登場人物の説明の語が
// あるかを返す（どれも生存する個人の氏名ではない）。
func HistoricalNameLine(line string) bool {
	for _, n := range historicalNames20261225 {
		if strings.Contains(line, n) {
			return true
		}
	}
	for _, w := range []string{"江戸時代", "戦国", "幕府", "室町", "鎌倉時代", "武将", "大名", "登場人物", "キャラクター"} {
		if strings.Contains(line, w) {
			return true
		}
	}
	return false
}

// NameListItemRe は区切りで並ぶ氏名の列の 1 項目。先頭の「*」、後ろの注の番号「*1」、括弧書きの所属を許す。
// 値 1 が氏名の形の部分（漢字だけとは限らない。芸名・かなの名の項目は列をつなぐだけで、報告しない）。
var NameListItemRe = regexp.MustCompile(
	`^[ *]*([` + kanji + `][` + kanji + hiragana + katakana + `ー]{0,5}[ ]{0,2}[` + kanji + hiragana + katakana + `ー]{1,5})[ ]?(?:\*{1,3}\d?)?[ ]?(?:\((?:[^()]|\([^()]{0,10}\)){1,30}\))?[ ]*$`,
)

// ValidNameListItem は列の項目が、報告してよい氏名かを確かめる。
func ValidNameListItem(v string) bool {
	f := strings.Fields(v)
	if len(f) == 2 {
		v = f[0] + " " + f[1]
		if utf8.RuneCountInString(f[0]) == 1 && utf8.RuneCountInString(f[1]) == 1 {
			return false
		}
	} else if !validCommaRunItem(v) {
		return false
	}
	return validNonMunicipalityName(v)
}
