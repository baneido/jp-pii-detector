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
