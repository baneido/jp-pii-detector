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
	uncuedPlaceAfterRe = regexp.MustCompile(`^(?:が丘|ヶ|ケ丘|の(?:内|里|丘|台)|ビジョン|プラン|プロジェクト|スタジアム|[大小]?ホール|ダム|インター|バイパス)`)
	// uncuedStopTails は、辞書の姓・名に割れるが、学校・病院の略称である語の末尾。
	uncuedStopTails = []string{"日大", "東大", "厚生", "医大", "総合", "記念", "協会", "書店", "出版", "順", "主幹", "書", "行政"}
	// titleAfterNameRe は氏名の直後に続く肩書き。
	titleAfterNameRe = regexp.MustCompile(`^(?:代表取締役|代表理事|[` + kanji + `]{0,6}(?:部|課|室|局|所|署|校|院|館|園|会|支社|支店|工場|団|隊|組合)長|社長|会長|会頭|市長|町長|村長|知事|議長|議員|准?教授|助教|選手|監督|投手|捕手|主将|被告|容疑者|理事|委員|騎手|棋士|名人|竜王|[一二三四五六七八九]段)$`)
	// kanaNameAfterRe はかなの名の直後。
	kanaNameAfterRe  = regexp.MustCompile(`^(?:$|` + notJP20261220 + `|[がのはをにもと](?:$|[^` + hiragana + `])|さん|先生|選手|議員|准?教授)`)
	kanaNameTokenRe  = regexp.MustCompile(nameKanaGiven20261226)
	honorificAfterRe = regexp.MustCompile(`^[ ]?(?:さん|様|氏|殿|君|くん|ちゃん|先生)`)

	// historyWordRe は、歴史・大河ドラマ・古典の話だと分かる語。
	historyWordRe = regexp.MustCompile(`江戸時代|江戸初期|江戸後期|戦国|幕府|幕末|室町|鎌倉時代|平安|奈良時代|安土桃山|武将|大名|藩主|将軍|城主|家臣|明治維新|` +
		`大河ドラマ|元和|寛永|元禄|享保|天明|文化文政|天保|嘉永|安政|慶応|明治\d{1,2}年|明治時代|大正時代|当主|銅像`)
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
		// 「<氏名> <次の語>」が「<姓> <名>」の形に見えるときは、空白の前だけを見直す。
		if sp := strings.IndexByte(v, ' '); sp > 0 && !ValidUncuedName(v) {
			e, off = s+sp, s+sp
			v = norm[s:e]
		}
		if before, _ := utf8.DecodeLastRuneInString(norm[:s]); isKanjiRune20261226(before) {
			continue
		}
		if after, _ := utf8.DecodeRuneInString(norm[e:]); isKanjiRune20261226(after) {
			continue
		}
		if ValidUncuedName(v) && uncuedNameContext(norm, s, e) {
			out = append(out, [2]int{s, e})
		} else if n := nameBeforeTitle(v); n > 0 && uncuedLineContext(norm, s, s+n) {
			out = append(out, [2]int{s, s + n})
		}
	}
	for _, m := range kanaNameTokenRe.FindAllStringIndex(norm, -1) {
		if e := kanaNameEnd(norm, m[0], m[1]); e > 0 && uncuedLineContext(norm, m[0], e) {
			out = append(out, [2]int{m[0], e})
		}
	}
	return out
}

// nameBeforeTitle は「<氏名><肩書き>」と続く漢字の並び（「<氏名>代表取締役」「<氏名>刑務課長」）の、氏名の長さ（バイト）を返す。
func nameBeforeTitle(v string) int {
	if strings.Contains(v, " ") || strings.Contains(v, "大学") || strings.Contains(v, "学校") || strings.Contains(v, "学院") {
		return 0
	}
	rs := []rune(v)
	for n := min(6, len(rs)-2); n >= 4; n-- {
		if name := string(rs[:n]); titleAfterNameRe.MatchString(string(rs[n:])) && ValidUncuedName(name) {
			return len(name)
		}
	}
	return 0
}

// kanaNameEnd は、「<漢字の姓><かなの名>」の後ろに助詞・敬称が続く形から、氏名の終わり（バイト位置）を返す。
// 名がひらがなだと助詞と続けて読めるので、名の辞書にある最も長い切り方で、後ろが助詞・敬称・記号のものだけを採る。
func kanaNameEnd(norm string, s, e int) int {
	rs := []rune(norm[s:e])
	for n := len(rs); n >= 5; n-- {
		v := string(rs[:n])
		if kanaNameAfterRe.MatchString(norm[s+len(v):]) && validUncuedKanaName(norm, s, v) {
			return s + len(v)
		}
	}
	return 0
}

// validUncuedKanaName は、名がかな 3 字以上の氏名で、前が日本語の文字でないことを確かめる。
func validUncuedKanaName(norm string, s int, v string) bool {
	_, given := splitLeading(v, isKanjiRune20261226)
	if utf8.RuneCountInString(given) < 3 || strings.Contains(v, " ") || !validKanaGivenName20261226(v) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(norm[:s])
	return !isJapaneseRune20261229(before)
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
	// 「本同意書」「当営業所」のような、「本・当・同・各・両・全・新・旧 + 一般語」と、値の全体が一般語のもの。
	if dict.IsCommonWord(v) {
		return false
	}
	if head, size := utf8.DecodeRuneInString(v); strings.ContainsRune("本当同各両全新旧", head) && dict.IsCommonWord(v[size:]) {
		return false
	}
	// 「<姓> 等」「<姓> 他」は姓だけの例示。「<記入例の定番の氏名>」は、手がかりが無ければ記入例の説明の文とみなす。
	if _, given, ok := strings.Cut(v, " "); ok && uncuedEtcWords[given] {
		return false
	}
	if sampleFormNames[strings.ReplaceAll(v, " ", "")] {
		return false
	}
	// 町名の一覧と同じ綴り（「<町名>」「<通り名>」）は氏名とみなさない。
	if l, ok := dict.TownPrefixMatch(v); ok && l == len(v) {
		return false
	}
	return true
}

var (
	uncuedEtcWords  = map[string]bool{"等": true, "他": true, "外": true, "氏": true, "様": true, "殿": true, "著": true, "編": true, "作": true, "画": true, "選": true, "教": true}
	sampleFormNames = map[string]bool{"山田太郎": true, "山田花子": true, "山田一郎": true, "日本太郎": true, "日本花子": true, "東京太郎": true, "東京花子": true}
)

// uncuedNameContext は値の前後と行全体が、生存する個人の氏名として読めるかを返す。氏名だけの行は、これまでどおり報告しない。
func uncuedNameContext(norm string, s, e int) bool {
	// 「<…> <姓> <名>」のように前も空白だと、地名・商品名の並びの途中と区別できない。
	if strings.Contains(norm[s:e], " ") && strings.HasSuffix(norm[:s], " ") && strings.TrimSpace(norm[:s]) != "" {
		return false
	}
	if uncuedPlaceAfterRe.MatchString(norm[e:]) || facilityAfterRe.MatchString(norm[e:]) || strings.Contains(norm, "家系図") {
		return false
	}
	// 敬称だけが手がかりの形（「<氏名>様」）は、これまでどおり高再現率モードに任せる。
	return !honorificAfterRe.MatchString(norm[e:]) && uncuedLineContext(norm, s, e)
}

// uncuedLineContext は、値のある行が表の行でなく、歴史・作品の話でなく、文と呼べる長さがあるかを返す。
func uncuedLineContext(norm string, s, e int) bool {
	if strings.Contains(norm, "\t") || isPipeTableRow(norm) || !rejectRoleplayContext(norm, s, e) || historyWordRe.MatchString(norm) || fictionStrongRe.MatchString(norm) {
		return false
	}
	rest, kana, ascii := 0, 0, 0
	for _, r := range norm[:s] + norm[e:] {
		if r >= 0x3041 && r <= 0x9fff && r != '・' {
			rest++
		}
		if r >= 0x3041 && r <= 0x309f {
			kana++
		}
		if r >= 'A' && r <= 'z' || r >= '0' && r <= '9' {
			ascii++
		}
	}
	return kana >= 2 && (rest >= uncuedMinText || rest >= uncuedMinText/2 && rest+ascii >= uncuedMinText)
}

// uncuedMinText は手がかりの無い氏名を採る行に要る、値のほかの文字の数。短い行（「注文：<氏名>」「<氏名>・<氏名>」）と、
// ひらがなの無い行（語の並び・表の行）は採らない。
const uncuedMinText = 12

var (
	// BylineDateLineRe は記事の署名の次に来る、日付だけの行（「<年>年<月>月<日>日 09:00」）。
	BylineDateLineRe = regexp.MustCompile(`^[ ]*20\d\d[年./-][ ]?\d{1,2}[月./-][ ]?\d{1,2}日?(?:[ ]*\([日月火水木金土]\))?(?:[ ]+\d{1,2}:\d{2}(?::\d{2})?)?(?:[ ]*(?:更新|公開|掲載))?[ ]*$`)
	// BylineEditorLineRe は記事の署名の次に来る、編集部・編集長の行（「<雑誌名>編集部」「<雑誌名>編集長」）。
	BylineEditorLineRe = regexp.MustCompile(`^[ ]*[^ 、。「」]{0,20}(?:編集部|編集長|編集者|プロフィール)[ ]*$`)
	// AwardHeadLineRe は、次の行が氏名の、順位・賞だけの見出しの行（「【第1位】」「【審査員特別賞】」）。
	AwardHeadLineRe = regexp.MustCompile(`^[ ]*[【\[<〈《][^】\]>〉》]{0,14}(?:位|賞|優勝)[】\]>〉》][ ]*$`)
	// bracketNameLineRe は記事の署名の行「《<氏名>》」。
	bracketNameLineRe = regexp.MustCompile(`^[ ]*《(` + nameSpaced20261220 + `|` + nameLong20261227 + `)》[ ]*$`)
	// bylineNameLineRe は氏名だけの行。
	bylineNameLineRe = regexp.MustCompile(`^[ ]*(` + nameSpaced20261220 + `|` + nameLong20261227 + `|` + nameKanaGiven20261226 + `)(?:[ ]氏)?[ ]*$`)

	// SquadCellRe は選手の一覧の表の、学年・ポジションだけのセル。
	SquadCellRe = regexp.MustCompile(`^[ ]*(?:[高中小大][1-6]|[1-6]年生?|GK|DF|MF|FW|PG|SG|SF|PF|投手|捕手|内野手|外野手)[ ]*$`)

	creditLabels20261229 = `文|写真|撮影|イラスト|取材|構成|レッスン|指導|編集|協力|モデル|編集部|声|解説|作者|漫画|作画|原案|制作協力|対談|報告者?|執筆者?|聞き手|文責`
	// personNameCreditColon20261229Re は記事・作品のスタッフ欄の「声:<氏名>」「編集部:<氏名>」。
	personNameCreditColon20261229Re = `(?:^|[^` + kanji + `])(?:` + creditLabels20261229 + `)[ ]?[:/=●・][ ]?(%s)[ ]*(?:$|` + notJP20261220 + `)`
	// personNameKatakanaReading20261229Re は「<氏名>(<セイ> <メイ>)」。読みが空白で 2 つに分かれているものだけを採る。
	personNameKatakanaReading20261229Re = regexp.MustCompile(`(?:\d位|^|[^` + kanji + `])([` + kanji + `]{3,6})[ ]?\([ァ-ヶー]{2,6}[ ][ァ-ヶー]{2,6}\)`)
	// personNameBy20261229Re は記事の題名の末尾の署名「<題名> by<氏名>」。
	personNameBy20261229Re = `(?:^|[^A-Za-z])[Bb][Yy][ ]?(%s)[ ]*(?:$|` + notJP20261220 + `)`
	// personNameStaffParen20261229Re は「<氏名>(<媒体名>副編集長)」「<姓> <名>(<読みがな> マネージャー)」。
	personNameStaffParen20261229Re = nameHead20261224 + `(%s)[ ]?\([^()]{0,24}(?:編集長|編集者|記者|マネージャー|主将|主務|副将)\)`
)

// staffCreditRules20261229 は、スタッフ欄・署名の氏名のルール。必要な語がある行だけで正規表現を試すよう、手がかりごとに分ける。
func staffCreditRules20261229() []Rule {
	forms := func(tmpl string) []Pattern {
		var out []Pattern
		for _, form := range []string{nameSpaced20261220, nameLong20261227} {
			out = append(out, Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", form, 1)), Base: Medium, Validate: strictName20261228, ValidateLine: rejectRoleplayContext})
		}
		return append(out, Pattern{Re: regexp.MustCompile(strings.Replace(tmpl, "%s", nameKanaGiven20261226, 1)), Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectRoleplayContext})
	}
	short := func(src string) Pattern {
		return Pattern{Re: regexp.MustCompile(src), Base: Medium, Validate: validShortStrictName, ValidateLine: rejectRoleplayContext}
	}
	var out []Rule
	for _, g := range []struct {
		literals []string
		patterns []Pattern
	}{
		{
			strings.Split(strings.ReplaceAll(creditLabels20261229, "?", ""), "|"),
			append(forms(personNameCreditColon20261229Re), short(`(?:^|[^`+kanji+`])(?:`+creditLabels20261229+`)[ ]?[:/=●][ ]?([`+kanji+`]{3})[ ]*(?:$|`+notJP20261220+`)`)),
		},
		{[]string{"by", "By", "BY", "bY"}, forms(personNameBy20261229Re)},
		{[]string{"編集長", "編集者", "記者", "マネージャー", "主将", "主務", "副将"}, forms(personNameStaffParen20261229Re)},
		{[]string{"さん", "選手", "監督"}, []Pattern{short(`[のはがとやでに、。・]([` + kanji + `]{3})(?:さん|選手|監督)[がのをにはもとや、。]`)}},
		{[]string{"("}, []Pattern{{Re: personNameKatakanaReading20261229Re, Base: Medium, Validate: validReadingName, ValidateLine: rejectRoleplayContext}}},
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

// validReadingName は、読みの括弧が続く氏名を確かめる。読みが強い手がかりなので、姓だけ辞書にあればよい（一般語・組織名は採らない）。
func validReadingName(v string) bool {
	if !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(v) || dict.IsMunicipalityOrPrefecture(v) {
		return false
	}
	rs := []rune(v)
	for i := 1; i <= 3 && i < len(rs); i++ {
		if dict.IsSurname(string(rs[:i])) {
			return true
		}
	}
	return false
}

// validShortStrictName は、手がかりのある 3 字の氏名を確かめる。姓・名とも辞書にあり、姓も値の全体も一般語でないこと。
func validShortStrictName(v string) bool {
	if !validMarkedName(v) || dict.IsCommonWord(v) || dict.IsSurname(v) || notRealPerson20261231(v) || strings.HasSuffix(v, "工") || strings.HasSuffix(v, "商") {
		return false
	}
	rs := []rune(v)
	return dict.IsSurname(string(rs[:2])) && dict.IsGivenName(string(rs[2:])) && !dict.IsCommonWord(string(rs[:2]))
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

// BracketedNameLine は「《<氏名>》」だけの行の、氏名の範囲を返す。
func BracketedNameLine(norm string) (start, end int, ok bool) {
	m := bracketNameLineRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false
	}
	return m[2], m[3], ValidUncuedName(norm[m[2]:m[3]])
}

// ValidUnspacedListName は、空白で並ぶ氏名の列の、空白の無い項目を確かめる（漢字 3〜6 字か、名がかなの氏名）。
func ValidUnspacedListName(v string) bool {
	if n := utf8.RuneCountInString(v); n < 3 || n > 8 {
		return false
	}
	return ValidNameListItem(v) && notPlaceholderName(v) || validKanaGivenName20261226(v)
}

// parenRosterItemRe は名簿の 1 人分「<姓>　<名>(<所属>)」。PDF の名簿は 1 行に 2〜4 人が並ぶ。
var parenRosterItemRe = regexp.MustCompile(`[ ]*([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4})[ ]?\([^()]{1,20}\)[ ]*`)

// ParenRosterItems は、行全体が「<姓>　<名>(<所属>)」の 1 つ以上の並びのとき、氏名の範囲を返す。
func ParenRosterItems(norm string) [][2]int {
	var out [][2]int
	pos := 0
	for pos < len(norm) {
		m := parenRosterItemRe.FindStringSubmatchIndex(norm[pos:])
		if m == nil || m[0] != 0 {
			return nil
		}
		out = append(out, [2]int{pos + m[2], pos + m[3]})
		pos += m[1]
	}
	return out
}
