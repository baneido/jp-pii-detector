package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-29 の公開文書の人手確認で、既定モードのルールが取りこぼしていた氏名。これまでは「<氏名>さんに聞く」のような手がかりの形を
// 1 つずつ足してきたが、材料にしていない文書での効き目が小さかった。そこで、姓・名とも辞書にあって一般語でなく、前後が漢字でない
// 氏名（strictName20261228）は、手がかりが無くても拾う。その代わり、行とファイルの側で歴史・作品の話を外す。

var (
	// StrictNameTokenRe は「<4〜6 字の漢字>」「<姓> <名>」「<漢字の姓><かなの名>」の候補。前後の文字は呼び出し側で確かめる。
	StrictNameTokenRe = regexp.MustCompile(nameSpaced20261220 + `|[` + kanji + `]+`)

	// uncuedPlaceAfterRe は、値が町名・計画の名前の一部だと分かる直後の文字（「松が丘」「<市名>未来ビジョン」）。
	uncuedPlaceAfterRe = regexp.MustCompile(`^(?:が丘|ヶ|ケ丘|の(?:内|里|丘|台)|ビジョン|プラン|プロジェクト|スタジアム|ダム|インター|バイパス)`)
	// uncuedStopTails は、辞書の姓・名に割れるが、学校・病院の略称である語の末尾。
	uncuedStopTails  = []string{"日大", "東大", "厚生", "医大", "総合", "記念", "協会", "書店", "出版"}
	kanaNameTokenRe  = regexp.MustCompile(nameKanaGiven20261226)
	honorificAfterRe = regexp.MustCompile(`^[ ]?(?:さん|様|氏|殿|君|くん|ちゃん|先生)`)

	// historyWordRe は、歴史・大河ドラマ・古典の話だと分かる語。
	historyWordRe = regexp.MustCompile(`江戸時代|江戸初期|江戸後期|戦国|幕府|幕末|室町|鎌倉時代|平安|奈良時代|安土桃山|武将|大名|藩主|将軍|城主|家臣|明治維新|` +
		`大河ドラマ|元和|寛永|元禄|享保|天明|文化文政|天保|嘉永|安政|慶応|明治\d{1,2}年|明治時代|大正時代|銅像`)
)

// fictionWordRe は、漫画・小説・ドラマの筋の紹介だと分かる語。fictionStrongRe は 1 行あるだけで筋の紹介とみなす語。
var (
	fictionWordRe   = regexp.MustCompile(`漫画|マンガ|コミック|小説|アニメ|ミステリ|ヒロイン|主人公|物語|作中|原作|ゲーム`)
	fictionStrongRe = regexp.MustCompile(`あらすじ|ネタバレ|登場人物|試し読み|ストーリー紹介|主人公`)
)

const (
	fictionFileMinLines  = 8
	fictionFileMinStrong = 2
)

// TopicCounter は、ファイルの話題を行ごとの語で数える。
type TopicCounter struct{ history, fiction, strong int }

// Add は 1 行を数え、手がかりの無い氏名を報告しない話題（歴史・作品の筋の紹介）のファイルと分かったら true を返す。
func (c *TopicCounter) Add(norm string) bool {
	if historyWordRe.MatchString(norm) {
		c.history++
	}
	if fictionStrongRe.MatchString(norm) {
		c.strong++
	}
	if fictionWordRe.MatchString(norm) {
		c.fiction++
	}
	return c.history >= historyFileMinLines || c.fiction >= fictionFileMinLines || c.strong >= fictionFileMinStrong
}

// historyFileMinLines は、ファイルを歴史の話とみなす、historyWordRe のある行の数。
const historyFileMinLines = 4

// StrictNameTokens は、手がかりが無くても氏名と確かめられる範囲（normalize 済みの行のバイト位置）を返す。
func StrictNameTokens(norm string) [][2]int {
	var out [][2]int
	for off := 0; off < len(norm); {
		m := StrictNameTokenRe.FindStringIndex(norm[off:])
		if m == nil {
			break
		}
		s, e := off+m[0], off+m[1]
		off = e
		v := norm[s:e]
		if before, _ := utf8.DecodeLastRuneInString(norm[:s]); isKanjiRune20261226(before) {
			continue
		}
		if after, _ := utf8.DecodeRuneInString(norm[e:]); isKanjiRune20261226(after) {
			continue
		}
		if ValidUncuedName(v) && uncuedNameContext(norm, s, e) {
			out = append(out, [2]int{s, e})
		}
	}
	for _, m := range kanaNameTokenRe.FindAllStringIndex(norm, -1) {
		if validUncuedKanaName(norm, m[0], m[1]) && uncuedNameContext(norm, m[0], m[1]) {
			out = append(out, [2]int{m[0], m[1]})
		}
	}
	return out
}

// validUncuedKanaName は、名がかな 3 字以上の氏名で、前後が日本語の文字でない（名がカタカナなら後ろの助詞は許す）ことを確かめる。
func validUncuedKanaName(norm string, s, e int) bool {
	v := norm[s:e]
	_, given := splitLeading(strings.ReplaceAll(v, " ", ""), isKanjiRune20261226)
	if utf8.RuneCountInString(given) < 3 || strings.Contains(v, " ") || !validKanaGivenName20261226(v) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(norm[:s])
	after, _ := utf8.DecodeRuneInString(norm[e:])
	if isJapaneseRune20261229(before) {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(v)
	if last >= 0x30a1 {
		return !(after >= 0x30a1 && after <= 0x30ff) && !isKanjiRune20261226(after)
	}
	return !isJapaneseRune20261229(after)
}

func isJapaneseRune20261229(r rune) bool {
	return r >= 0x3041 && r <= 0x30ff && r != '・' || isKanjiRune20261226(r)
}

// ValidUncuedName は手がかりの無い氏名の値を確かめる。
func ValidUncuedName(v string) bool {
	n := utf8.RuneCountInString(v)
	if n < 4 || n > 9 || !strings.Contains(v, " ") && n > 6 {
		return false
	}
	if !strictName20261228(v) || !notPlaceholderName(v) {
		return false
	}
	if hasAnySuffix(v, uncuedStopTails) || strings.HasPrefix(v, "妻") {
		return false
	}
	// 町名の一覧と同じ綴り（「<町名>」「<通り名>」）は氏名とみなさない。
	if l, ok := dict.TownPrefixMatch(v); ok && l == len(v) {
		return false
	}
	return true
}

// uncuedNameContext は値の前後と行全体が、生存する個人の氏名として読めるかを返す。氏名だけの行は、これまでどおり報告しない。
func uncuedNameContext(norm string, s, e int) bool {
	if !rejectRoleplayContext(norm, s, e) || historyWordRe.MatchString(norm) || fictionStrongRe.MatchString(norm) {
		return false
	}
	// 「<…> <姓> <名>」のように前も空白だと、地名・商品名の並びの途中と区別できない。
	if strings.Contains(norm[s:e], " ") && strings.HasSuffix(norm[:s], " ") && strings.TrimSpace(norm[:s]) != "" {
		return false
	}
	if uncuedPlaceAfterRe.MatchString(norm[e:]) {
		return false
	}
	// 表の行と、敬称だけが手がかりの形（「<氏名>様」）は、これまでどおり列の見出しの経路と高再現率モードに任せる。
	if strings.ContainsAny(norm, "\t|") || honorificAfterRe.MatchString(norm[e:]) {
		return false
	}
	rest, kana := 0, 0
	for _, r := range norm[:s] + norm[e:] {
		if r >= 0x3041 && r <= 0x9fff && r != '・' {
			rest++
		}
		if r >= 0x3041 && r <= 0x309f {
			kana++
		}
	}
	return rest >= uncuedMinText && kana >= 2
}

// uncuedMinText は手がかりの無い氏名を採る行に要る、値のほかの文字の数。短い行（「注文：<氏名>」「<氏名>・<氏名>」）と、
// ひらがなの無い行（語の並び・表の行）は採らない。
const uncuedMinText = 12

var (
	// BylineDateLineRe は記事の署名の次に来る、日付だけの行（「<年>年<月>月<日>日 09:00」）。
	BylineDateLineRe = regexp.MustCompile(`^[ ]*20\d\d[年./-][ ]?\d{1,2}[月./-][ ]?\d{1,2}日?(?:[ ]*\([日月火水木金土]\))?(?:[ ]+\d{1,2}:\d{2}(?::\d{2})?)?(?:[ ]*(?:更新|公開|掲載))?[ ]*$`)
	// BylineEditorLineRe は記事の署名の次に来る、編集部・編集長の行（「<雑誌名>編集部」「<雑誌名>編集長」）。
	BylineEditorLineRe = regexp.MustCompile(`^[ ]*[^ 、。「」]{0,20}(?:編集部|編集長|編集者)[ ]*$`)
	// bylineNameLineRe は氏名だけの行。
	bylineNameLineRe = regexp.MustCompile(`^[ ]*(` + nameSpaced20261220 + `|` + nameLong20261227 + `|` + nameKanaGiven20261226 + `)(?:[ ]氏)?[ ]*$`)

	// SquadCellRe は選手の一覧の表の、学年・ポジションだけのセル。
	SquadCellRe = regexp.MustCompile(`^[ ]*(?:[高中小大][1-6]|[1-6]年生?|GK|DF|MF|FW|PG|SG|SF|PF|投手|捕手|内野手|外野手)[ ]*$`)

	creditLabels20261229 = `編集部|声|解説|作者|漫画|作画|原案|制作協力|対談|報告者?|執筆者?|聞き手|文責`
	// personNameCreditColon20261229Re は記事・作品のスタッフ欄の「声:<氏名>」「編集部:<氏名>」。
	personNameCreditColon20261229Re = `(?:^|[^` + kanji + `])(?:` + creditLabels20261229 + `)[ ]?[:/][ ]?(%s)[ ]*(?:$|` + notJP20261220 + `)`
	// personNameBy20261229Re は記事の題名の末尾の署名「<題名> by<氏名>」。
	personNameBy20261229Re = `(?:^|[^A-Za-z])[Bb][Yy][ ]?(%s)[ ]*(?:$|` + notJP20261220 + `)`
	// personNameStaffParen20261229Re は「<氏名>(<媒体名>副編集長)」「<姓> <名>(<読みがな> マネージャー)」。
	personNameStaffParen20261229Re = nameHead20261224 + `(%s)[ ]?\([^()]{0,24}(?:編集長|編集者|記者|マネージャー|主将|主務|副将)\)`
)

// staffCreditPatterns20261229 は、スタッフ欄・署名の氏名のパターン。
func staffCreditPatterns20261229() []Pattern {
	var out []Pattern
	for _, tmpl := range []string{personNameCreditColon20261229Re, personNameBy20261229Re, personNameStaffParen20261229Re} {
		for _, form := range []string{nameSpaced20261220, nameLong20261227} {
			out = append(out, Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", form, 1)), Base: Medium, Validate: strictName20261228, ValidateLine: rejectRoleplayContext})
		}
		out = append(out, Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", nameKanaGiven20261226, 1)), Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectRoleplayContext})
	}
	return out
}

// BylineName は、氏名だけの行の氏名の範囲を返す。無ければ ok は false。
func BylineName(norm string) (start, end int, ok bool) {
	m := bylineNameLineRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false
	}
	v := norm[m[2]:m[3]]
	return m[2], m[3], ValidUncuedName(v) || validKanaGivenName20261226(v)
}

// ValidUnspacedListName は、空白で並ぶ氏名の列の、空白の無い項目を確かめる（漢字 3〜6 字か、名がかなの氏名）。
func ValidUnspacedListName(v string) bool {
	if n := utf8.RuneCountInString(v); n < 3 || n > 8 {
		return false
	}
	return ValidNameListItem(v) && notPlaceholderName(v) || validKanaGivenName20261226(v)
}
