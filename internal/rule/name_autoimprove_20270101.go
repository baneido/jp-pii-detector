package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2027-01-01 の公開文書の確認で、既定モードのルールが取りこぼしていた氏名。区切りの記号で並ぶ氏名の列、表のセル、括弧・記号の中の
// 「<姓> <名>」、ドラフトの順位・人数・件数の括弧の前、ラベルの後ろの名がかなの氏名が主。

const (
	nameToken20270101 = nameSpaced20261220 + `|` + nameKanaGiven20261226 + `|[` + kanji + `]{3,6}`
	// roleLabels20270101 は、後ろのコロンに氏名が続く役割の語。
	roleLabels20270101 = `脚本|演出|演出補|主題歌|挿入歌|歌|音楽|作詞|作曲|編曲|監修|監督|助監督|出演|主演|原作|推薦|推薦者|企画|制作|製作|プロデューサー|ディレクター|デザイン|振付|衣装|照明|美術|編者|著|翻訳|訳|朗読|ナレーター|ナレーション|MC|ピアノ|指揮|取材・文|文・写真|スコア|インタビュー|司会|講師|撮影`
)

var (
	// itemSplitRe は、氏名の列の区切り（記号・タブ・2 つ以上の空白）。
	itemSplitRe = regexp.MustCompile(`[、,;/|#★☆●◆■▼▽◇◎・×&\t]|[ ]{2,}`)
	// itemTrimRe は、列の項目の後ろに付く敬称・括弧・件数。
	itemTrimRe = regexp.MustCompile(`[ ]?(?:さん|氏|選手|ほか|ら|など)?[ ]?(?:\([^()]{0,24}\)?)?[ ]*$`)

	// parenSpacedNameRe は「Vol.12(<姓> <名>)」。
	parenSpacedNameRe = regexp.MustCompile(`\([ ]?([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4})[ ]?\)`)
	// markedSpacedNameRe は、記号・コロンの直後か「+フォロー」「監修」の直前の「<姓> <名>」。
	markedSpacedNameRe = regexp.MustCompile(`[▽△▼▲◇◆★☆:|/〉》】][ ]{0,2}(` + nameSpaced20261220 + `|[` + kanji + `]{2,3}[ ][` + katakana + `ー]{2,5})(?:$|[、,/|(★☆◆「『]|[ ]{1,3}[` + kanji + `]{1,2}[:/])`)
	followNameRe       = regexp.MustCompile(`^[ ]*(` + nameToken20270101 + `)[ ]*(?:\+[ ]?フォロー|をフォロー)`)
	// rankParenNameRe は「<氏名>(<球団>3位)」「<氏名>(<球団>育成1位)」。
	rankParenNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameToken20270101 + `)[ ]?\([^()\d]{1,12}(?:育成)?[ ]?\d{1,2}位[^()]{0,4}\)`)
	// groupCountNameRe は「<氏名>ら7人が」。
	groupCountNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameToken20270101 + `)ら[ ]?(?:\d{1,3}|[二三四五六七八九十]+)(?:人|名)`)
	// roleOfNameRe は「れい役の<氏名>。」。
	roleOfNameRe = regexp.MustCompile(`役の(` + nameToken20270101 + `)(?:$|[。、)」』]|[がはとをもにら](?:$|[^` + hiragana + `]))`)
	// labelKanaNameRe は「主題歌:<名がかなの氏名>「<曲名>」」。
	labelKanaNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(?:` + roleLabels20270101 + `)[ ]?[:/][ ]?(` + nameKanaGiven20261226 + `|` + nameSpaced20261220 + `|[` + kanji + `]{3,6})(?:$|` + notJP20261220 + `)`)
	// tagKanaNameRe はタグ「#<名がかなの氏名>」。
	tagKanaNameRe = regexp.MustCompile(`#(` + nameKanaGiven20261226 + `)(?:$|[ #,、])`)
	// countAfterNameRe は「<氏名> (1)」「<氏名>(08/09)」。カテゴリの件数・年齢・投稿日。
	countAfterNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameToken20270101 + `)[ ]?\((?:\d{1,4}|\d{2}/\d{2})\)`)
	// rankSubjectRe は「準優勝は<氏名>に」「優勝:<氏名>」。
	rankSubjectRe = regexp.MustCompile(`(?:優勝|優勝者|首位|最優秀選手|MVP|受賞者|ゲスト|司会|講師|主演|代表)は[、]?(` + nameToken20270101 + `)(?:$|[。、!)」]|[がとにで](?:$|[^` + hiragana + `]))`)

	// titleGapNameRe は「<姓> <名> 教育長」で終わる行（教育委員会・役員の一覧）。
	titleGapNameRe = regexp.MustCompile(`(?:^|[ ])(` + nameSpaced20261220 + `)[ ]{1,3}(?:教育長|代表社員|代表取締役(?:社長|会長)?|代表理事|理事長|委員長|事務局長|事務総長|学長|校長|園長|館長|所長|院長|支部長|会長|社長|市長|町長|村長|議長|写真家)[ ]*$`)
	// bookAuthorNameRe は「『<書名>』 <姓> <名> 編」。
	bookAuthorNameRe = regexp.MustCompile(`』[ ]{0,2}(` + nameSpaced20261220 + `)[ ]?(?:$|[/、,(]|(?:編著?|著|訳注?|訓注|校注|監修|解説|作|文|絵|画)(?:$|[ /、,)]))`)
	// bracketAffilNameRe は「<氏名> [<学部> 2年次生 <…>出身]」「<氏名>(<媒体>ライター)」。
	bracketAffilNameRe = regexp.MustCompile(`(?:^|[^` + kanji + hiragana + katakana + `])(` + nameToken20270101 + `)[ ]?[\[(][^\[\]()]{0,20}(?:年次?生|出身|ライター|タレント|研究家|写真家|評論家|専門家|記者|編集部|編集者|道場|ジム|CLUB|アナウンサー|弁護士|税理士|社長|教授|医師|学芸員|デザイナー|建築家)[^\[\]()]{0,16}[\])]`)
	// romajiBracketNameRe は「<氏名>【Taro Yamada】」。
	romajiBracketNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameToken20270101 + `)[ ]?[【\[<〈](` + romajiWord20261231 + `)[ ](` + romajiWord20261231 + `)[】\]>〉]`)
	// designCreditNameRe は「設計/<事務所名> <氏名>」。
	designCreditNameRe = regexp.MustCompile(`^[ ]*(?:設計|施工|デザイン|撮影|写真)[ ]?[:/][ ]?[^ ]{2,20}[ ](` + nameToken20270101 + `)(?:$|[+、,/(])`)

	// realPersonCueRe は、行の氏名が登場人物でなく、出演者・作り手だと分かる語。
	realPersonCueRe = regexp.MustCompile(`俳優|女優|声優|歌手|監督|出演|主演|共演|吹替|声を担当|演じ|務め|作曲|脚本|司会|紅白|ゲスト|登壇|舞台挨拶|インタビュー|番組|ドラマー|ボーカル|メンバー|CM`)
	// characterAfterRe は、値が役名だと分かる直後の形。
	characterAfterRe = regexp.MustCompile(`^(?:[ ]?\(|役|[をが](?:演じ|好演|熱演)|の声(?:は|を)|[」』])`)
	// characterAroundRe は、値が役名だと分かる直前の形。
	characterAroundRe = regexp.MustCompile(`(?:主人公[^、。]{0,24}|ヒロイン[^、。]{0,16}|キャラクター[^、。]{0,8}|幼なじみ[^、。]{0,10}|親友[^、。]{0,6}|刑事[^、。]{0,4})$`)

	// eligibilityAfterRe は、生年月日が対象者の条件（「昭和31年3月2日以前」「～」で始まる範囲）だと分かる直後の語。
	eligibilityAfterRe = regexp.MustCompile(`^[ ]*(?:生まれ)?[ ]*(?:以前|以後|以降|まで(?:の|に)|より(?:前|後)|[~〜～][ ]*(?:$|(?:\d{4}|明治|大正|昭和|平成|令和)))`)
	// formLabelLineRe は、同姓同名の生存者の記載とみなす、届け出・連絡先の行の語。
	formLabelLineRe = regexp.MustCompile(`氏名|名前|担当|連絡先|電話|TEL|Tel|住所|様|宛`)
)

// deceasedPersons20270101 は、2027-01-01 に公開文書で実測した、広く知られた故人・歴史上の人物。
var deceasedPersons20270101 = map[string]bool{
	"川瀬巴水": true, "本田竹曠": true, "本田竹広": true, "金子文子": true, "丹羽保次郎": true, "真田幸村": true, "福沢諭吉": true, "福澤諭吉": true, "大島渚": true,
	"吉村昭": true, "八木重吉": true, "吉本隆明": true, "手塚治虫": true, "道元禅師": true, "酒井七馬": true, "石牟礼道子": true, "坂本龍一": true, "佐竹昭広": true, "佐藤忠良": true, "桑名正博": true, "水上浩躬": true, "宮本武蔵": true, "清少納言": true, "紫式部": true, "久保貞次郎": true, "外山滋比古": true, "宇野千代": true,
}

// virtualPersons20270101 は、2027-01-01 に公開文書で実測した、配信者の架空の人物（演じる人の氏名ではない）。
var virtualPersons20270101 = map[string]bool{"渋谷ハジメ": true, "佐伯イッテツ": true, "白上フブキ": true}

// eventWords20270101 は、辞書の姓・名に割れるが、賞・行事・施設・番組の名前である語の末尾。
var eventWords20270101 = []string{"賞", "戦", "杯", "大", "町", "通", "行", "発", "攻", "港", "戦国", "世界", "中央", "広告", "三山", "程度", "親王", "禅師", "楽", "エリア", "アナ", "サイト", "クラン", "イオン", "かな", "組", "源"}

// KnownNonLiving は、値が登場人物・広く知られた故人で、行に届け出・連絡先の語が無いかを返す。
func KnownNonLiving(norm, v string) bool {
	return KnownDeceased(v) && !formLabelLineRe.MatchString(norm)
}

// EligibilityDate は、生年月日の値が対象者の条件の日付（「昭和31年3月2日以前」）かを返す。特定の個人の生年月日ではない。
func EligibilityDate(after string) bool { return eligibilityAfterRe.MatchString(after) }

// strongName20270101 は、手がかりの弱い位置・列の判定で「確かな氏名」と数える値かを返す。
func strongName20270101(v string) bool {
	return !hasAnySuffix(v, eventWords20270101) && strictCoreName(v)
}

// listedName20270101 は、確かな氏名と同じ列・強い手がかりの隣にあるときに氏名とみなす値かを返す。
func listedName20270101(v string) bool {
	if hasAnySuffix(v, eventWords20270101) || notRealPerson20261231(v) || notStageWord(v) || !notPlaceholderName(v) || sampleFormNames[strings.ReplaceAll(v, " ", "")] {
		return false
	}
	return ValidUncuedName(v) || strictShortCoreName(v) || validKanaGivenName20261226(v) || newGivenName(v)
}

func isKanjiName20270101(v string) bool {
	for _, r := range v {
		if r != ' ' && !isKanjiRune20261226(r) {
			return false
		}
	}
	return true
}

// SeparatedNames は、記号・空白で区切って並ぶ氏名の列の範囲を返す。確かな氏名が minStrongNames 以上あり、項目の半分以上が氏名のとき
// だけ採る。氏名 2 つの列と氏名だけの行は、これまでどおり報告しない（名簿の判定は --name-roster の範囲）。
func SeparatedNames(norm string) [][2]int {
	const (
		minStrongNames  = 3
		minStrongInTags = 6
	)
	collect := func(spans [][2]int) [][2]int {
		var out, sure [][2]int
		items, strong := 0, 0
		seen := map[string]bool{}
		for _, sp := range spans {
			v := norm[sp[0]:sp[1]]
			if v == "" {
				continue
			}
			items++
			// 「<姓> <名がかな>」は、列の中では「<姓> <かなの語>」と区別しにくいので数えるだけにする。
			if !listedName20270101(v) || strings.Contains(v, " ") && !isKanjiName20270101(v) {
				continue
			}
			out = append(out, sp)
			if strongName20270101(v) {
				sure = append(sure, sp)
				if !seen[v] {
					strong++
				}
			}
			seen[v] = true
		}
		if strong >= minStrongNames && len(out)*2 >= items {
			return out
		}
		// 作品名・話題の語が混じるタグの列では、確かな氏名が多く並ぶときに、その氏名だけを採る。
		if strong >= minStrongInTags && strong*5 >= items {
			return sure
		}
		return nil
	}
	// 記号の区切り。
	var spans [][2]int
	pos := 0
	add := func(s, e int) {
		for s < e && norm[s] == ' ' {
			s++
		}
		// 先頭の項目の「<ラベル>:<氏名>」は、ラベルを外す。
		if k := strings.LastIndexAny(norm[s:e], ":】》〉"); k >= 0 {
			_, size := utf8.DecodeRuneInString(norm[s+k:])
			s += k + size
		}
		for s < e && norm[s] == ' ' {
			s++
		}
		if m := itemTrimRe.FindStringIndex(norm[s:e]); m != nil {
			e = s + m[0]
		}
		spans = append(spans, [2]int{s, e})
	}
	for _, m := range itemSplitRe.FindAllStringIndex(norm, -1) {
		add(pos, m[0])
		pos = m[1]
	}
	add(pos, len(norm))
	if len(spans) >= minStrongNames {
		if out := collect(spans); out != nil {
			return out
		}
	}
	// 1 つの空白の区切り（「<氏名> <氏名> <氏名>」）。
	if strings.Contains(norm, "\t") {
		return nil
	}
	spans, pos = nil, 0
	for _, f := range strings.Fields(norm) {
		s := pos + strings.Index(norm[pos:], f)
		pos = s + len(f)
		// 「【出演】<氏名> <氏名>」の見出しを外す。
		if k := strings.LastIndexAny(f, ":】"); k >= 0 {
			_, size := utf8.DecodeRuneInString(f[k:])
			s += k + size
		}
		// 空白の無い氏名に混じる「<姓> <名>」は 1 つの項目にまとめる。
		if n := len(spans); n > 0 && s-spans[n-1][1] == 1 && pos-spans[n-1][0] <= 21 {
			if prev := norm[spans[n-1][0]:spans[n-1][1]]; !listedName20270101(prev) && !strings.Contains(prev, " ") && strongName20270101(norm[spans[n-1][0]:pos]) {
				spans[n-1][1] = pos
				continue
			}
		}
		spans = append(spans, [2]int{s, pos})
	}
	return collect(spans)
}

// CuedNames20270101 は、括弧・記号・順位・人数・役名・ラベルの隣の氏名の範囲を返す。
func CuedNames20270101(norm string) [][2]int {
	var out [][2]int
	scan := func(re *regexp.Regexp, valid func(string) bool) {
		for off := 0; off < len(norm); {
			m := re.FindStringSubmatchIndex(norm[off:])
			if m == nil {
				return
			}
			s, e := off+m[2], off+m[3]
			if valid(norm[s:e]) && rejectRoleplayContext(norm, s, e) && !facilityAfterRe.MatchString(norm[e:]) && !uncuedPlaceAfterRe.MatchString(norm[e:]) {
				out = append(out, [2]int{s, e})
			} else if sp := strings.IndexByte(norm[s:e], ' '); sp > 0 {
				// 「<会の名前> <氏名>(2)」は、空白の後ろから見直す。
				e = s + sp
			}
			off = e
		}
	}
	if strings.Contains(norm, "(") {
		// 括弧だけの行は、地名・作品名の注記と区別できないので採らない。
		if !strings.HasPrefix(strings.TrimSpace(norm), "(") {
			scan(parenSpacedNameRe, strongName20270101)
		}
		scan(rankParenNameRe, listedName20270101)
		scan(countAfterNameRe, func(v string) bool { return strongName20270101(v) || strings.Contains(v, " ") && listedName20270101(v) })
	}
	if strings.Contains(norm, " ") {
		scan(titleGapNameRe, listedName20270101)
		scan(designCreditNameRe, listedName20270101)
	}
	if strings.Contains(norm, "』") {
		scan(bookAuthorNameRe, listedName20270101)
	}
	if strings.ContainsAny(norm, "[(") {
		scan(bracketAffilNameRe, listedName20270101)
	}
	for _, m := range romajiBracketNameRe.FindAllStringSubmatchIndex(norm, -1) {
		if v := norm[m[2]:m[3]]; validCuedName(v) && !notRealPerson20261231(v) && ValidAdjacentRomajiCue(norm[m[4]:m[5]], norm[m[6]:m[7]]) {
			out = append(out, [2]int{m[2], m[3]})
		}
	}
	scan(markedSpacedNameRe, func(v string) bool { return strongName20270101(v) || !isKanjiName20270101(v) && listedName20270101(v) })
	if strings.Contains(norm, "フォロー") {
		scan(followNameRe, listedName20270101)
	}
	if strings.Contains(norm, "ら") {
		scan(groupCountNameRe, listedName20270101)
	}
	if strings.Contains(norm, "役の") {
		scan(roleOfNameRe, listedName20270101)
	}
	if strings.Contains(norm, "は") {
		scan(rankSubjectRe, listedName20270101)
	}
	if strings.ContainsAny(norm, ":/") {
		scan(labelKanaNameRe, listedName20270101)
	}
	if strings.Contains(norm, "#") {
		scan(tagKanaNameRe, listedName20270101)
	}
	return out
}

// ProductionNames は、「ゲーム」「アニメ」「小説」の語が多い記事（scanUncuedStrictNames が見ないファイル）の文の中から、出演者・作り手の
// 語がある行の確かな氏名を返す。役名（「<役名>(<氏名>)」「<役名>役の」「主人公の<役名>」）は採らない。
func ProductionNames(norm string) [][2]int {
	if !realPersonCueRe.MatchString(norm) {
		return nil
	}
	var out [][2]int
	for off := 0; off < len(norm); {
		m := StrictNameTokenRe.FindStringIndex(norm[off:])
		if m == nil {
			break
		}
		s, e := off+m[0], off+m[1]
		if sp := strings.IndexByte(norm[s:e], ' '); sp > 0 && !strongName20270101(norm[s:e]) {
			e = s + sp
		}
		off = e
		if before, _ := utf8.DecodeLastRuneInString(norm[:s]); isKanjiRune20261226(before) {
			continue
		}
		if strongName20270101(norm[s:e]) && uncuedNameContext(norm, s, e) && !characterAfterRe.MatchString(norm[e:]) && !characterAroundRe.MatchString(norm[:s]) {
			out = append(out, [2]int{s, e})
		}
	}
	return out
}

// TableCellNames は、タブで列に分かれた行の、セルの全体が確かな氏名のものの範囲を返す。空白の無い氏名は、ほかに 2 つ以上のセルが要る。
func TableCellNames(norm string) [][2]int {
	if !strings.Contains(norm, "\t") {
		return nil
	}
	var out, spaced [][2]int
	cells, pos := 0, 0
	for _, c := range strings.Split(norm, "\t") {
		v := strings.TrimSpace(c)
		if v != "" {
			cells++
			if s := pos + strings.Index(c, v); strongName20270101(v) && !dict.IsSurname(v) {
				out = append(out, [2]int{s, s + len(v)})
				if strings.Contains(v, " ") {
					spaced = append(spaced, [2]int{s, s + len(v)})
				}
			}
		}
		pos += len(c) + 1
	}
	switch {
	case cells >= 3:
		return out
	case cells == 2:
		return spaced
	}
	return nil
}

// HistoryOrStoryLine は、行が歴史の話・作品の筋の紹介かを返す。
func HistoryOrStoryLine(norm string) bool {
	return historyWordRe.MatchString(norm) || fictionStrongRe.MatchString(norm)
}

// HistoryLine は、行に歴史の話の語があるかを返す。
func HistoryLine(norm string) bool { return historyWordRe.MatchString(norm) }
