package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-30 の公開文書の人手確認で、既定モードのルールが取りこぼしていた氏名。同じ氏名が同じ文書のほかの場所では手がかりつきで
// 拾えているもの、読みがなの列が続く選手の一覧、対談の話し手の括弧、題名の「<題名> | <サイト名>」の中の氏名が主。

const (
	// creditLabels20261230 は、コロン・スラッシュ・タブの後ろに氏名が来るラベル。
	creditLabels20261230 = `担当|出演者?|出演・運営|主将|副将|主務|得点王|MVP|MIP|最優秀選手賞?|敢闘賞|先発|主審|副審|お?名前|本名|芸名|運営|案内人|語り部`
	// battingPosition20261230 は野球の打順と守備位置（「4番・サード」）。
	battingPosition20261230 = `\d番[・ ]?(?:ピッチャー|キャッチャー|ファースト|セカンド|サード|ショート|レフト|センター|ライト|DH|指名打者|投手|捕手|一塁手?|二塁手?|三塁手?|遊撃手?|左翼手?|中堅手?|右翼手?)`
)

var (
	// personNameCredit20261230Re は「担当/<氏名>」「MVP :<姓> <名>(<所属>)」。
	personNameCredit20261230Re = `(?:^|[^` + kanji + `])(?:` + creditLabels20261230 + `)[ ]?[:/=][ ]?(%s)[ ]*(?:$|` + notJP20261220 + `)`
	// personNameNameCell20261230Re は紹介の表の「名前⇥<氏名>」。
	personNameNameCell20261230Re = `(?:^|\t)[ ]*(?:お?名前|氏名|本名|芸名)[ ]*\t[ ]*(%s)[ ]*(?:$|[\t(])`
	// personNameBatting20261230Re は打順の行「4番・サード <姓> <名>」。
	personNameBatting20261230Re = `(?:^|[ \t])` + battingPosition20261230 + `[ \t:]{1,3}(%s)[ ]*(?:$|[(\t、])`
	// personNameNewRole20261230Re は「主将には<姓> <名>(<出身校>)が」。
	personNameNewRole20261230Re = `(?:主将|副将|主務|会長|社長|理事長|代表|監督|コーチ|キャプテン|部長|委員長|議長)(?:には|に|は)(%s)[ ]?\(`
	// personNameBullet20261230Re は出演者・受賞者の紹介の行「・<氏名>(<職業>)」。
	personNameBullet20261230Re = `^[ ]*[・●◆■◇○◎*▼▽☆★][ ]?(%s)[ ]?\([^()]{1,24}\)[ ]*$`
	// personNameOrgEnd20261230Re は見出しの行末「<所属>の<氏名>」。
	personNameOrgEnd20261230Re = `^[^、。:]{0,30}[` + kanji + katakana + `ーA-Za-z0-9]の(%s)[ ]*$`
	// personNameTitleBetween20261230Re は「代表取締役社長 <氏名> 出演のお知らせ」。
	personNameTitleBetween20261230Re = `(?:代表取締役(?:社長|会長)?|社長|会長|理事長|校長|園長|院長|館長|学長|市長|町長|村長|知事|監督|コーチ|教授|議員)[ ](%s)[ ][^\s]`
	// personNameDated20261230Re は公演の予定の行「■2026.12.25 <氏名> <会場>」。
	personNameDated20261230Re = `^[^` + hiragana + kanji + katakana + `]{0,3}20\d\d[./-]\d{1,2}[./-]\d{1,2}(?:\([^()]{1,3}\))?[ ]+(%s)[ ]+[^\s]{2}`
	// personNameBook20261230Re は書評・新刊の紹介の「<氏名>『<書名>』」。
	personNameBook20261230Re = `(?:^|[】〉》\])!?。][ ]?|[ ])(%s)[ ]?『[^』]{2}`

	// readingColumnRe は選手の一覧の行の「<姓> <名>    <セイ> <メイ>」。PDF から取り出した表では、読みがなの列が空白で続く。
	readingColumnRe = regexp.MustCompile(`(?:^|[ \t])([` + kanji + `]{1,4}[ ]{1,2}[` + kanji + hiragana + katakana + `]{1,4})[ \t]{2,24}[` + katakana + `ー]{2,8}[ ]{1,2}[` + katakana + `ー]{2,8}(?:$|[ \t(])`)

	// speakerParenRe は対談・放送の書き起こしの行頭の話し手「(<氏名>)」。後ろに発言が続く。
	speakerParenRe = regexp.MustCompile(`^[ ]*\(([` + kanji + `]{3,6}|` + nameKanaGiven20261226 + `)\)[ ]?[^\s(]`)
)

const (
	// parenTitles20261230 は、氏名の直後に来て括弧を閉じる肩書き（「(<町名>、<氏名>総支配人)」）。
	parenTitles20261230 = `総?支配人|住職|副住職|牧師|神父|宮司|禰宜|代表|代表取締役(?:社長)?|代表理事|理事長|社長|会長|組合長|支部長|支店長|店長|店主|園長|校長|院長|館長|所長|局長|部長|課長|室長|署長|駅長|編集長|市議|県議|町議|区議|村議|都議|府議|道議`
	// personOfRoles20261230 は「<…>の<氏名>さん」の直前に来て、後ろが人だと分かる語。
	personOfRoles20261230 = `\d年生?|\d歳|在住|出身|店主|代表|会長|社長|理事長|住職|職員|社員|担当|担任|顧問|部長|課長|園長|校長|院長|館長|オーナー|リーダー|キャプテン|主将|看護師|保育士|農家|農業|会社員|主婦|大学生|高校生|卒業生`
)

var (
	// parenTitleNameRe は「(<氏名>住職)」「(<町名>、<氏名>総支配人)」「(<氏名> 代表)」。
	parenTitleNameRe = regexp.MustCompile(`[(、][ ]?([` + kanji + `]{3,5}?)[ ]?(?:` + parenTitles20261230 + `)\)`)
	// personOfNameRe は「高校3年の<氏名>さん」「店主の<氏名>さん」。
	personOfNameRe = regexp.MustCompile(`(?:` + personOfRoles20261230 + `)(?:の|・)([` + kanji + `]{3,5}|[` + kanji + `]{1,3}[ ][` + kanji + `]{1,3})さん`)
	// gradeParenNameRe は「<氏名>(3年=<学校名>)」「<姓> <名>(2年)」。
	gradeParenNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])([` + kanji + `]{3,5}|[` + kanji + `]{1,4}[ ][` + kanji + `]{1,4})[ ]?\([1-6]年[=・、)]`)
	// positionNameRe は打順・先発の「投手 <姓> <名>」の行。
	positionNameRe = regexp.MustCompile(`(?:^|[ :\t])(?:投手|捕手|内野手|外野手|GK|DF|MF|FW)[ \t]{1,3}([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4})[ ]*(?:$|[(\t])`)
	// authorSlashNameRe は記事の著者の「コラム/<氏名>」と、作家の「<氏名>描き下ろし」。
	authorSlashNameRe = regexp.MustCompile(`^[ ]*(?:コラム|連載|寄稿|エッセイ|レビュー|文章|記事)[ ]?[/:][ ]?([` + kanji + `]{3,5})(?:$|の|[ ])`)
	drawnByNameRe     = regexp.MustCompile(`(?:^|[^` + kanji + `])([` + kanji + `]{4,5})描き下ろし`)

	// creditLineRe はスタッフ・配役の一覧の行「■撮影監督:<氏名>」「・<役名>:<姓> <名>」。値 1 は役割、値 2 は氏名の並び。
	creditLineRe = regexp.MustCompile(`^[ ■・●◆◇▼▽◎○□◉*]*([^:/、。\t]{1,16}?)[ ]?[:/][ ]?([^:。\t]{2,60})$`)
	creditItemRe = regexp.MustCompile(`^[ ]*([` + kanji + `]{3,5}|[` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|` + nameKanaGiven20261226 + `)[ ]*(?:\([^()]{1,24}\))?[ ]*(?:他|ほか)?[ ]*$`)
	// creditFictionRe は、登場人物の一覧だと分かる役割の語。
	creditFictionRe = regexp.MustCompile(`主人公|ヒロイン|キャラクター(?:$|[^ーデ・])|登場人物|友人|幼なじみ|幼馴染`)
	// castParenLineRe は配役の行「<氏名>(<役名>)」。
	castParenLineRe = regexp.MustCompile(`^[ ・△▲○●◎□■◇◆*]*([` + kanji + `]{3,5}|[` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|` + nameKanaGiven20261226 + `)[ ]?\([^()\d][^()]{0,19}\)[ ]*$`)
	// dutyPairRe は 1 行に並ぶ当番・役割「司会:<氏名> 奏楽:<氏名>」。
	dutyPairRe = regexp.MustCompile(`(?:^|[ 、,])[` + kanji + katakana + hiragana + `ー・]{1,10}[:/][ ]?([` + kanji + `]{3,5}|[` + kanji + `]{2,3}[` + katakana + `ー]{2,4})`)

	// actorTopicRe は、行が出演者の紹介だと分かる語。役の名前と俳優の名前が同じ行に並ぶ。
	actorTopicRe = regexp.MustCompile(`俳優陣|出演者|共演|キャスト|出演|役には|役に、?|声優|登壇|実力派`)
	// actorListItemRe は出演者の紹介の文に読点で並ぶ氏名「…をはじめ、<氏名>、<氏名>ら、」。
	actorListItemRe = regexp.MustCompile(`(?:はじめ|として|出演は|[、&×])[、]?(` + nameLong20261227 + `|` + nameKanaGiven20261226 + `)(?:[、&×。]|ら[、が、]|など|が(?:出演|共演|登壇|務め)|の出演)`)
	// actorForRoleRe は配役の文「<…>役には、<…>を発揮する<氏名>。」。
	actorForRoleRe = regexp.MustCompile(`役(?:に|には|を)、?[^。、]{0,40}[るたのな](` + nameLong20261227 + `)(?:[。、]|が(?:扮|演|出演)|$)`)
	// uncuedLooseNameRes は、前後の記号だけで人の名前と分かる形。値は辞書で厳密に確かめる。
	uncuedLooseNameRes = []*regexp.Regexp{
		regexp.MustCompile(`[ ][-–—][ ](` + nameLong20261227 + `)[ ][|]`),                      // 「[第1話]<題名> - <氏名> | <誌名>」
		regexp.MustCompile(`^[ ]*(?:第)?\d{1,3}代[ ].{0,30}?[ ](` + nameLong20261227 + `)[ ]*$`), // 「02代 2002年-2004年 <氏名>」
		regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameLong20261227 + `)[ ]?・[ ]?(?:プロフィール|作[『「])`),
		regexp.MustCompile(`[&×](` + nameLong20261227 + `)(?:$|` + notJP20261220 + `|[がのをにと])`),
		regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameLong20261227 + `)[&×]`),
		regexp.MustCompile(`^[ ]*(?:文章?|写真|撮影|取材|著者|筆者|執筆)[ ]{1,3}(` + nameLong20261227 + `)[ ]*$`),
	}
)

// validCuedName は、手がかりの強い位置の氏名を確かめる。姓だけ辞書にあればよいが、値の全体・名の部分が一般語のもの、地名・組織名は採らない。
func validCuedName(v string) bool {
	key := strings.ReplaceAll(v, " ", "")
	if !validReadingName(key) || historicalPersons20261228[key] || deceasedPersons20261229[key] || sampleFormNames[key] || hasAnySuffix(key, nameStop20261228) || dict.IsSurname(key) {
		return false
	}
	if hasAnySuffix(key, []string{"投手", "捕手", "選手", "主将", "監督", "部長", "会長", "社長"}) {
		return false
	}
	if last, _ := utf8.DecodeLastRuneInString(key); strings.ContainsRune(markedNameStopTails, last) {
		return false
	}
	if l, ok := dict.TownPrefixMatch(key); ok && l == len(key) {
		return false
	}
	if sur, given, ok := strings.Cut(v, " "); ok {
		return dict.IsSurname(sur) && !(dict.IsCommonWord(sur) && dict.IsCommonWord(given)) && !spacedGivenStopwords[given]
	}
	rs := []rune(key)
	for i := 2; i <= 3 && i < len(rs); i++ {
		sur, given := string(rs[:i]), string(rs[i:])
		if len(rs)-i <= 3 && dict.IsSurname(sur) && !dict.IsCommonWord(sur) && (utf8.RuneCountInString(given) == 1 || !dict.IsCommonWord(given)) && !dict.IsMunicipalityOrPrefecture(sur+"市") {
			return true
		}
	}
	return ValidNameListItem(v)
}

// CuedNames は、手がかりの強い位置（括弧の中の肩書きの前、「高校3年の」の後ろ、学年の括弧の前など）の氏名の範囲を返す。
func CuedNames(norm string) [][2]int {
	var out [][2]int
	for _, re := range []*regexp.Regexp{parenTitleNameRe, personOfNameRe, gradeParenNameRe, positionNameRe, authorSlashNameRe, drawnByNameRe} {
		for _, m := range re.FindAllStringSubmatchIndex(norm, -1) {
			if validCuedName(norm[m[2]:m[3]]) && rejectRoleplayContext(norm, m[2], m[3]) {
				out = append(out, [2]int{m[2], m[3]})
			}
		}
	}
	for _, re := range uncuedLooseNameRes {
		for _, m := range re.FindAllStringSubmatchIndex(norm, -1) {
			if strings.ContainsAny(norm[m[0]:m[1]], "&×") && !requireTextAfterPair(norm, m[2], m[3]) && utf8.RuneCountInString(norm[:m[2]]) < pairMinTextBefore {
				continue
			}
			if ValidUncuedName(norm[m[2]:m[3]]) && rejectRoleplayContext(norm, m[2], m[3]) {
				out = append(out, [2]int{m[2], m[3]})
			}
		}
	}
	if actorTopicRe.MatchString(norm) && !historyWordRe.MatchString(norm) {
		out = append(out, actorNames(norm)...)
	}
	if ms := dutyPairRe.FindAllStringSubmatchIndex(norm, -1); len(ms) >= 2 && !creditFictionRe.MatchString(norm) {
		var pairs [][2]int
		for _, m := range ms {
			after, _ := utf8.DecodeRuneInString(norm[m[3]:])
			if v := norm[m[2]:m[3]]; isJapaneseRune20261229(after) {
				continue
			} else if validCuedName(v) || validKanaGivenName20261226(v) {
				pairs = append(pairs, [2]int{m[2], m[3]})
			}
		}
		if len(pairs) >= 2 && len(pairs) == len(ms) {
			out = append(out, pairs...)
		}
	}
	return out
}

// actorNames は出演者の紹介の行の氏名の範囲を返す。読点の列は、氏名の形の項目が 2 つ以上あるときだけ採る。
func actorNames(norm string) [][2]int {
	valid := func(v string) bool {
		return isKanjiOnly20261230(v) && ValidUncuedName(v) || validKanaGivenName20261226(v)
	}
	var out, list [][2]int
	for off := 0; off < len(norm); {
		m := actorListItemRe.FindStringSubmatchIndex(norm[off:])
		if m == nil {
			break
		}
		if valid(norm[off+m[2] : off+m[3]]) {
			list = append(list, [2]int{off + m[2], off + m[3]})
		}
		off += m[3] // 後ろの読点は次の項目の前の読点でもある
	}
	if len(list) >= 2 {
		out = append(out, list...)
	}
	for _, m := range actorForRoleRe.FindAllStringSubmatchIndex(norm, -1) {
		if valid(norm[m[2]:m[3]]) {
			out = append(out, [2]int{m[2], m[3]})
		}
	}
	return out
}

// spacedNameLineRe は「<姓> <名>」だけの行（後ろの「さん」「様」は許す）。
var spacedNameLineRe = regexp.MustCompile(`^[ ・]*([` + kanji + `]{1,4}[ ][` + kanji + hiragana + katakana + `ー]{1,5}?)[ ]?(?:さん)?[ ]*$`)

// SpacedNameLine は、行全体が「<姓> <名>」の形のとき、氏名の範囲と、姓・名とも辞書にあるかを返す。
func SpacedNameLine(norm string) (start, end int, strict, ok bool) {
	m := spacedNameLineRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false, false
	}
	v := norm[m[2]:m[3]]
	sur, given, _ := strings.Cut(v, " ")
	if dict.IsCommonWord(sur) && dict.IsCommonWord(given) || !notOrgName(v) || !notPlaceholderName(v) || dict.IsMunicipalityOrPrefecture(sur) && dict.IsCommonWord(given) {
		return m[2], m[3], false, true
	}
	return m[2], m[3], dict.IsSurname(sur) && (dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))), true
}

// ParenNameLine は、行全体が「<氏名>(<所属・役名>)」の形のとき、氏名の範囲と、辞書で確かめられたかを返す。
func ParenNameLine(norm string) (start, end int, strict, ok bool) {
	m := castParenLineRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false, false
	}
	names, st := appendCreditName(nil, norm, m[2], m[3])
	return m[2], m[3], st == 1, len(names) == 1
}

// CreditLineNames は、スタッフ・配役の一覧の行の、氏名の形の項目の範囲を返す。items は区切った項目の数、strict は辞書で確かめられた氏名の数。
// 一覧の行の形でなければ ok は false。
func CreditLineNames(norm string) (names [][2]int, items, strict int, ok bool) {
	if m := castParenLineRe.FindStringSubmatchIndex(norm); m != nil {
		names, strict = appendCreditName(nil, norm, m[2], m[3])
		return names, 1, strict, true
	}
	m := creditLineRe.FindStringSubmatchIndex(norm)
	if m == nil || creditFictionRe.MatchString(norm[m[2]:m[3]]) {
		return nil, 0, 0, false
	}
	for pos := m[4]; pos <= m[5]; {
		end := m[5]
		if k := strings.IndexAny(norm[pos:m[5]], "、,・/&"); k >= 0 {
			end = pos + k
		}
		items++
		if im := creditItemRe.FindStringSubmatchIndex(norm[pos:end]); im != nil {
			var s int
			names, s = appendCreditName(names, norm, pos+im[2], pos+im[3])
			strict += s
		}
		_, size := utf8.DecodeRuneInString(norm[end:])
		pos = end + max(size, 1)
	}
	return names, items, strict, true
}

func appendCreditName(names [][2]int, norm string, s, e int) ([][2]int, int) {
	v := norm[s:e]
	strict := 0
	if isKanjiOnly20261230(strings.ReplaceAll(v, " ", "")) && strictName20261228(v) || validKanaGivenName20261226(v) {
		strict = 1
	}
	if strict == 1 || validCuedName(v) || validHonorificName(v) {
		names = append(names, [2]int{s, e})
	}
	return names, strict
}

// pairMinTextBefore は、行末の「…は<氏名>&<氏名>」の 2 人目を採るのに要る、前の文字の数。2 人だけの行「<氏名>×<氏名>」は採らない。
const pairMinTextBefore = 8

// creditRules20261230 は 2026-12-30 に足した、手がかりのある氏名のルール。必要な語がある行だけで正規表現を試すよう、手がかりごとに分ける。
func creditRules20261230() []Rule {
	forms := func(tmpl string) []Pattern {
		var out []Pattern
		for _, form := range []string{nameSpaced20261220, nameLong20261227} {
			out = append(out, Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", form, 1)), Base: Medium, Validate: strictName20261228, ValidateLine: rejectRoleplayContext})
		}
		return append(out, Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", nameKanaGiven20261226, 1)), Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectRoleplayContext})
	}
	short := func(tmpl string) Pattern {
		return Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", `[`+kanji+`]{3}`, 1)), Base: Medium, Validate: validShortStrictName, ValidateLine: rejectRoleplayContext}
	}
	var out []Rule
	for _, g := range []struct {
		literals []string
		patterns []Pattern
	}{
		{
			[]string{"担当", "出演", "将", "主務", "得点王", "MVP", "MIP", "ＭＶＰ", "ＭＩＰ", "最優秀選手", "敢闘賞", "先発", "審", "名前", "本名", "芸名", "運営", "案内人", "語り部"},
			append(forms(personNameCredit20261230Re), short(personNameCredit20261230Re)),
		},
		{[]string{"名前", "氏名", "本名", "芸名"}, append(forms(personNameNameCell20261230Re), short(personNameNameCell20261230Re))},
		{[]string{"番"}, append(forms(personNameBatting20261230Re), short(personNameBatting20261230Re))},
		{[]string{"将", "主務", "長", "代表", "監督", "コーチ", "キャプテン"}, forms(personNameNewRole20261230Re)},
		{[]string{"(", "（"}, forms(personNameBullet20261230Re)},
		{[]string{"の"}, forms(personNameOrgEnd20261230Re)[1:]},
		{[]string{"長", "代表取締役", "知事", "監督", "コーチ", "教授", "議員"}, forms(personNameTitleBetween20261230Re)[1:]},
		{[]string{"20", "２０"}, forms(personNameDated20261230Re)[1:]},
		{[]string{"『"}, append(forms(personNameBook20261230Re)[1:], short(personNameBook20261230Re))},
	} {
		out = append(out, Rule{
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: g.literals,
			Validate:          notPlaceholderName,
			Patterns:          g.patterns,
		})
	}
	return out
}

// ReadingColumnName は「<姓> <名>    <セイ> <メイ>」の並ぶ行の、氏名の範囲を返す。読みがなの列が強い手がかりなので、辞書に無い名も採る。
func ReadingColumnName(norm string) (start, end int, ok bool) {
	m := readingColumnRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false
	}
	v := norm[m[2]:m[3]]
	f := strings.Fields(v)
	if len(f) != 2 || !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(f[0]) && dict.IsCommonWord(f[1]) {
		return 0, 0, false
	}
	return m[2], m[3], dict.IsSurname(f[0]) || dict.IsGivenName(f[1])
}

// SpeakerParenName は行頭の話し手の括弧「(<氏名>)」の、氏名の範囲を返す。
func SpeakerParenName(norm string) (start, end int, ok bool) {
	m := speakerParenRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false
	}
	return m[2], m[3], validRepeatableName(norm[m[2]:m[3]])
}

// validRepeatableName は、同じ文書のほかの場所の手がかりで確かめた氏名を、手がかりの無い場所でも採ってよいかを返す。
func validRepeatableName(v string) bool {
	key := strings.ReplaceAll(v, " ", "")
	if historicalPersons20261228[key] || deceasedPersons20261229[key] || sampleFormNames[key] || !notOrgName(v) || !notPlaceholderName(v) {
		return false
	}
	if dict.IsCommonWord(key) || dict.IsSurname(key) || dict.IsMunicipalityOrPrefecture(key) {
		return false
	}
	if l, ok := dict.TownPrefixMatch(key); ok && l == len(key) {
		return false
	}
	switch n := utf8.RuneCountInString(key); {
	case n < 3 || n > 8:
		return false
	case n == 3 && isKanjiOnly20261230(key):
		return validShortStrictName(key)
	case isKanjiOnly20261230(key):
		return strictName20261228(v)
	}
	return validKanaGivenName20261226(v)
}

// ValidRepeatableName は validRepeatableName を internal/detect から使うための関数。
func ValidRepeatableName(v string) bool { return validRepeatableName(v) }

// RepeatContext は、氏名の 2 回目以降の出現が、作品・故人・歴史の話の行でないことを確かめる。
func RepeatContext(norm string, s, e int) bool {
	return rejectRoleplayContext(norm, s, e) && !uncuedPlaceAfterRe.MatchString(norm[e:])
}

func isKanjiOnly20261230(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !isKanjiRune20261226(r) }) < 0
}

// uncuedMaxPipes は、題名の区切り「<題名> | <連載名> | <サイト名>」とみなす「|」の数の上限。
const uncuedMaxPipes = 3

// isPipeTableRow は、「|」で区切られた表の行かを返す。題名の区切りの「|」は表とみなさない。
func isPipeTableRow(norm string) bool {
	t := strings.TrimSpace(norm)
	return strings.HasPrefix(t, "|") || strings.HasSuffix(t, "|") || strings.Count(t, "|") > uncuedMaxPipes
}

const (
	// honorifics20261230 は、すぐ前が人の名前だと分かる敬称・肩書き。
	honorifics20261230 = `さん|氏|先生|くん|選手|監督|投手|捕手|騎手|コーチ|アナ|(?:名誉|特任|准|助)?教授|被告|容疑者`
	// afterHonorific20261230 は敬称の直後。「さんざん」「監督署」「選手権」のような別の語を除く。
	afterHonorific20261230 = `(?:$|[^` + kanji + hiragana + katakana + `ー]|[がのをにはもとやでへら]|から|より|だ|ほか|退団|加入|引退|現役|入団|契約|獲得|復帰|移籍|描き下ろし|監修|直筆|ご[^\s]|単独)`
	// officeTitles20261230 は、氏名に直結する公職・役職。
	officeTitles20261230 = `(?:経済産業|財務|外務|防衛|総務|法務|厚生労働|文部科学|国土交通|農林水産|農水|環境|デジタル|内閣官房|官房)(?:相|大臣|長官|副大臣)|外相|首相|総裁|執行役員|常務|専務|取締役|代表取締役|本部長|名誉会長|総支配人|理事長|CEO`
)

var (
	honorificNameRe     = regexp.MustCompile(`([` + kanji + `]{3,6})[ ]?(?:` + honorifics20261230 + `)` + afterHonorific20261230)
	honorificKanaNameRe = regexp.MustCompile(`([` + kanji + `]{2,3}(?:[` + hiragana + `]{2,4}|[` + katakana + `ー]{2,5}|[` + hiragana + `]{1,2}[` + kanji + `]))[ ]?(?:` + honorifics20261230 + `)` + afterHonorific20261230)
	officeNameRe        = regexp.MustCompile(`([` + kanji + `]{3,5}?)(?:` + officeTitles20261230 + `)`)
	// symbolCuedNameRes は、前後の記号と語で、値が人の名前と分かる形。
	symbolCuedNameRes = []*regexp.Regexp{
		regexp.MustCompile(`^[ ]*([` + kanji + `]{3,6})[ ]?(?:\([^()]{1,12}\))?[ ]?@[ ]?[^\s]`),                             // 転載記事の署名「<氏名>@<媒体名>」
		regexp.MustCompile(`([` + kanji + `]{3,6})(?:主演|出演決定|の個展|個展)`),                                                      // 「<氏名>主演ミュージカル」
		regexp.MustCompile(`[。.!?」』]\(([` + kanji + `]{3,6})\)[ ]*$`),                                                       // 記事の末尾の署名「…です。(<氏名>)」
		regexp.MustCompile(`([` + kanji + `]{3,6})[ ]#\d{1,3}[ ]?「`),                                                        // 連載「<氏名> #4「<題名>」」
		regexp.MustCompile(`[ ][-–—][ ]([` + kanji + `]{3,6})[ ][-–—|][ ]`),                                                 // 「<作品名> 5 – <氏名> – <誌名>」
		regexp.MustCompile(`《([` + kanji + `]{3,6})の[^》]{2,20}》`),                                                           // 連載の題名「《<氏名>の<…>》」
		regexp.MustCompile(`^[ ]*(?:【[^】]{1,16}】|\\[[^\\]]{1,16}\\])([` + kanji + `]{4,5})[ ]*$`),                           // 「【脚本】<氏名>」
		regexp.MustCompile(`(?:^|[^` + kanji + `])([` + kanji + `]{3,5})[ ]?(?:(?:写真|法律|税理士|司法書士|行政書士|会計|建築設計|設計)事務所|後援会)`), // 「<氏名> 写真事務所」
		regexp.MustCompile(`(?:音声ガイド|司会|ゲスト|主演|声優|MC|パーソナリティ|ナビゲーター)(?:に|は|に、)([` + kanji + `]{3,6})(?:が|さん|、|$)`),          // 「音声ガイドに<氏名>が就任」
	}
	// spacedHonorificNameRe は「<姓> <名>プロ(<団体>)」「<姓> <名>選手」。
	spacedHonorificNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])([` + kanji + `]{2,3}[ ][` + kanji + `]{1,3})(?:プロ|師匠|` + honorifics20261230 + `)` + afterHonorific20261230)
	// readingNameRes は、ひらがなの読みの括弧が続く氏名「<氏名>(<せい> <めい>)」「【<氏名>(<読み>)】」。
	readingNameRes = []*regexp.Regexp{
		regexp.MustCompile(`([` + kanji + `]{2,5})[ ]?\([ぁ-ん]{2,6}[ ・][ぁ-ん]{1,6}\)`),
		regexp.MustCompile(`[【《\[][ ]?([` + kanji + `]{3,5})[ ]?\([ぁ-ん]{4,10}\)`),
	}
	// formerTitleNameRe は「<氏名>前検事総長」「<氏名>元社長」。
	formerTitleNameRe = regexp.MustCompile(`([` + kanji + `]{3,5}?)[前元][` + kanji + `]{0,8}(?:総長|長官|大臣|社長|会長|知事|市長|町長|村長|議員|首相|監督|総裁|理事長)`)
	// shortSubjectNameRe は、記号の直後の 3 字の氏名が主語の形「『<番組名>』<氏名>が…」「中日・<氏名>が…」。
	shortSubjectNameRe = regexp.MustCompile(`[。』」】・!?][ ]?([` + kanji + `]{3})が[^\s、。]{6}`)
	// shortWorkNameRes は、3 字の氏名も採る「主演 <氏名>単独」「《<氏名>》」。
	shortWorkNameRes = []*regexp.Regexp{
		regexp.MustCompile(`(?:主演|出演|著者|作者)[ ]([` + kanji + `]{3,6})(?:単独|インタビュー|さん|、|$)`),
		regexp.MustCompile(`^[ ]*(?:Vol\.\d{1,3}[ ])?([` + kanji + `]{3,6})[ ]?\((?:作家|俳優|女優|歌手|声優|医師|弁護士|漫画家|写真家|翻訳家|料理家|音楽家|画家|記者)\)`),
	}
	// bracketKanaNameRe は記事の署名の行「《<漢字の姓><かなの名>》」と「Vol.2 <…>(作家)」。
	bracketKanaNameRe = regexp.MustCompile(`(?:^[ ]*《|(?:^|[ ]))(` + nameKanaGiven20261226 + `)[ ]?(?:》[ ]*$|\((?:作家|俳優|女優|歌手|声優|医師|弁護士|漫画家|写真家|翻訳家|料理家|音楽家|画家|記者)\))`)
	// kanaCuedNameRes は、名がかなの氏名の、記号の手がかりがある形「【<氏名>】 選手」「<氏名>、2027年…」。
	kanaCuedNameRes = []*regexp.Regexp{
		regexp.MustCompile(`[【「](` + nameKanaGiven20261226 + `)[】」][ ]?(?:さん|選手|氏|先生|監督|が|の)`),
		regexp.MustCompile(`^[ ]*(` + nameKanaGiven20261226 + `)、[^、]{8}`),
	}
	bareHonorificRe = regexp.MustCompile(`^[ ]?(?:` + honorifics20261230 + `)[ ]*$`)
	// deadBeforeRe は「故・<氏名>」。
	deadBeforeRe = regexp.MustCompile(`故[・ ]?$`)
	// honorificStopTails は、敬称の前の 3 字以上の語のうち、人の集まり・職業・場所を表す語の末尾の字。
	honorificStopTails = "副座者員屋社店局課室会所館園校家師士党組団隊班部科学院市区県年用製式型的化性力生客主手側派流級位戦軍前後兼現元両各全新旧初外内連"
)

// looseSplit は、値が「辞書の姓(2〜3 字。一般語・地名でない) + 1〜3 字」に割れるかを返す。
func looseSplit(rs []rune) bool {
	for i := 2; i <= 3 && i < len(rs); i++ {
		sur, given := string(rs[:i]), string(rs[i:])
		if len(rs)-i > 3 || !dict.IsSurname(sur) || dict.IsCommonWord(sur) || dict.IsMunicipalityOrPrefecture(sur) {
			continue
		}
		if len(rs)-i >= 2 && dict.IsCommonWord(given) && !dict.IsGivenName(given) {
			continue
		}
		return true
	}
	// 辞書に無い 2 字の姓でも、名が 2 字以上で辞書にあれば採る（「永江」「今江」のような少ない姓）。
	if len(rs) == 4 || len(rs) == 5 {
		sur, given := string(rs[:2]), string(rs[2:])
		return dict.IsGivenName(given) && !dict.IsCommonWord(sur) && !dict.IsMunicipalityOrPrefecture(sur)
	}
	return false
}

// validHonorificName は、敬称・肩書きが直後に続く漢字の氏名を確かめる。名は辞書に無くてもよいが、一般語で終わる語・地名・組織名は採らない。
func validHonorificName(v string) bool {
	if !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(v) || dict.IsSurname(v) || v == "足利尊" || v == "好奇心" || hasAnySuffix(v, nameStop20261228) {
		return false
	}
	if historicalPersons20261228[v] || deceasedPersons20261229[v] || sampleFormNames[v] || strings.HasPrefix(v, "故") {
		return false
	}
	for _, suffix := range []string{"", "市", "町", "村", "区", "県", "郡"} {
		if dict.IsMunicipalityOrPrefecture(v + suffix) {
			return false
		}
	}
	if l, ok := dict.TownPrefixMatch(v); ok && l == len(v) {
		return false
	}
	rs := []rune(v)
	last := rs[len(rs)-1]
	if strings.ContainsRune(honorificStopTails, last) || len(rs) == 3 && strings.ContainsRune(markedNameStopTails, last) {
		return false
	}
	// 「<…>業者さん」「<…>職員さん」。辞書の名と同じ綴りの一般語（「翔」「流星」）は語尾とみなさない。
	for i := 1; i <= len(rs)-2; i++ {
		if tail := string(rs[i:]); dict.IsCommonWord(tail) && !dict.IsGivenName(tail) {
			return false
		}
	}
	if strings.HasSuffix(v, "外国人") {
		return false
	}
	return looseSplit(rs)
}

// kanaGivenHeadStop は、姓の後ろのひらがなが助詞・敬称で始まり、名ではないと分かる字。
const kanaGivenHeadStop = "のはがをにとでやもへさっ"

func validHonorificKanaName(v string) bool {
	sur, given := splitLeading(v, isKanjiRune20261226)
	if sur == "" || !dict.IsSurname(sur) || dict.IsCommonWord(sur) || dict.IsMunicipalityOrPrefecture(sur) || !notOrgName(v) || !notPlaceholderName(v) {
		return false
	}
	if dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given)) {
		return !kanaGivenStop20261226[given]
	}
	head, _ := utf8.DecodeRuneInString(given)
	last, _ := utf8.DecodeLastRuneInString(given)
	if utf8.RuneCountInString(given) < 2 || isKanjiRune20261226(last) || dict.IsCommonWord(given) || kanaGivenStop20261226[given] || strings.ContainsRune(kanaGivenHeadStop, head) {
		return false
	}
	return !kanaGivenWordRe.MatchString(given)
}

// kanaGivenWordRe は、姓の後ろに来る、名でないかなの語。
var kanaGivenWordRe = regexp.MustCompile(`コーチ|キャプテン|マネージャ|クラブ|チーム|ファン|サポーター|スタッフ|オーナー|リーダー|トレーナ|イケメン|ヘッド|みな|たく|おじ|おば|おっ|こと|から|まで|より|する|した|[はがをのにと]$`)

// HonorificNames は、敬称・肩書き・記号の手がかりがある、辞書に名が無い氏名や 3 字の氏名の範囲を返す。
func HonorificNames(norm string) [][2]int {
	var out [][2]int
	add := func(s, e int, valid func(string) bool) {
		if before, _ := utf8.DecodeLastRuneInString(norm[:s]); isKanjiRune20261226(before) {
			return
		}
		// 「<氏名>さん」だけの行は、宛名・受賞者の一覧と区別できないので、これまでどおり高再現率モードに任せる。
		if strings.TrimSpace(norm[:s]) == "" && bareHonorificRe.MatchString(norm[e:]) {
			return
		}
		if valid(norm[s:e]) && !deadBeforeRe.MatchString(norm[:s]) && rejectRoleplayContext(norm, s, e) {
			out = append(out, [2]int{s, e})
		}
	}
	for _, m := range honorificNameRe.FindAllStringSubmatchIndex(norm, -1) {
		// 「一橋大学助教授」「山田准教授」は、職名の一部まで値に入っている。
		if v := norm[m[2]:m[3]]; strings.HasPrefix(norm[m[3]:], "教授") && hasAnySuffix(v, []string{"助", "准", "任"}) {
			continue
		}
		add(m[2], m[3], validHonorificName)
	}
	for _, m := range honorificKanaNameRe.FindAllStringSubmatchIndex(norm, -1) {
		add(m[2], m[3], validHonorificKanaName)
	}
	for _, m := range officeNameRe.FindAllStringSubmatchIndex(norm, -1) {
		add(m[2], m[3], validHonorificName)
	}
	for _, m := range spacedHonorificNameRe.FindAllStringSubmatchIndex(norm, -1) {
		add(m[2], m[3], validCuedName)
	}
	for _, re := range readingNameRes {
		for _, m := range re.FindAllStringSubmatchIndex(norm, -1) {
			add(m[2], m[3], func(v string) bool { return validHonorificName(v) || strictName20261228(v) })
		}
	}
	for _, m := range formerTitleNameRe.FindAllStringSubmatchIndex(norm, -1) {
		add(m[2], m[3], validHonorificName)
	}
	for _, m := range shortSubjectNameRe.FindAllStringSubmatchIndex(norm, -1) {
		add(m[2], m[3], func(v string) bool { return validShortStrictName(v) && validHonorificName(v) })
	}
	for _, re := range shortWorkNameRes {
		for _, m := range re.FindAllStringSubmatchIndex(norm, -1) {
			add(m[2], m[3], validHonorificName)
		}
	}
	for _, m := range bracketKanaNameRe.FindAllStringSubmatchIndex(norm, -1) {
		add(m[2], m[3], validKanaGivenName20261226)
	}
	for _, re := range kanaCuedNameRes {
		for _, m := range re.FindAllStringSubmatchIndex(norm, -1) {
			add(m[2], m[3], validKanaGivenName20261226)
		}
	}
	for _, re := range symbolCuedNameRes {
		for _, m := range re.FindAllStringSubmatchIndex(norm, -1) {
			// 「<姓><姓>建築設計事務所」の 2 つ目の姓。
			if rs := []rune(norm[m[2]:m[3]]); strings.HasSuffix(norm[m[0]:m[1]], "事務所") && len(rs) >= 4 && dict.IsSurname(string(rs[2:])) && !dict.IsGivenName(string(rs[2:])) {
				continue
			}
			add(m[2], m[3], validHonorificName)
		}
	}
	// 話題の判定は重いので、候補がある行だけで行う。
	if len(out) > 0 && (historyWordRe.MatchString(norm) || fictionStrongRe.MatchString(norm)) {
		return nil
	}
	return out
}

// deathAfterRe は「<氏名>さんのお別れの会」「<氏名>さんが亡くなった」。
// 「<氏名>さんの父が亡くなり」は、亡くなったのが別の人なので採らない。
var deathAfterRe = regexp.MustCompile(`^[ ]?(?:` + honorifics20261230 + `)?(?:のお別れの?会|の訃報|(?:が|は|も)?[^。、の父母夫妻祖兄弟姉妹息娘]{0,10}(?:亡くな|死去|逝去|永眠|他界|帰天))`)

// DeathNoticeAfter は、氏名の直後の文から、その人が亡くなったと分かるかを返す。
func DeathNoticeAfter(after string) bool { return deathAfterRe.MatchString(after) }
