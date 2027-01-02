package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-31 の公開文書の人手確認で、既定モードのルールが取りこぼしていた氏名。文の長さや助詞が手がかりにならない場所
// （氏名だけの行、題名の先頭、見出しの括弧の中）と、ローマ字の表記が隣にあるもの、配役の括弧が主。

const (
	romajiWord20261231 = `[A-Z][A-Za-zōūŌŪ]{1,11}`
	name36of20261231   = `[` + kanji + `]{3,6}|[` + kanji + `]{1,4}[ ][` + kanji + hiragana + katakana + `ー]{1,5}`
)

var (
	// romajiAfterNameRe は「<姓> <名>(Taro Yamada)」「<氏名> TARO YAMADA」「<姓> <名>_Yamada Taro」。
	romajiAfterNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(` + name36of20261231 + `)[ ]{0,2}(?:[(/_|][ ]?)?(` + romajiWord20261231 + `)[ ](` + romajiWord20261231 + `)(?:$|[^A-Za-z])`)
	// romajiBeforeNameRe は「Taro Yamada <氏名>」「TARO YAMADA / <氏名>」。
	romajiBeforeNameRe = regexp.MustCompile(`(?:^|[^A-Za-z ][ ]?)(` + romajiWord20261231 + `)[ ](` + romajiWord20261231 + `)[ ]?[ (/_|][ ]?(` + name36of20261231 + `)(?:$|[^` + kanji + hiragana + katakana + `])`)
	// castParenRe は配役の括弧「<役名>(<氏名>)」。前が日本語の文字で、括弧の中が氏名だけのもの。
	castParenRe = regexp.MustCompile(`[` + kanji + hiragana + katakana + `ー」』]\([ ]?(?:演[:・ ]?[ ]?)?([` + kanji + `]{3,6}|[` + kanji + `]{1,3}[ ][` + kanji + `]{1,3}|` + nameKanaGiven20261226 + `)[ ]?\)`)
	castAfterRe = regexp.MustCompile(`^[ ]?\([ ]?(?:演[:・ ]?[ ]?)?([` + kanji + `]{3,6})[ ]?\)`)
	// castTopicRe は、括弧の中が俳優の名前だと分かる語。
	castTopicRe = regexp.MustCompile(`演じ|役|出演|主演|共演|俳優|女優|キャスト|舞台|映画|ドラマ`)

	// headShortNameRe は行・見出しの先頭の 3 字（姓が 3 字のときは 4 字）の氏名「<氏名>、東京・大阪で…」「<氏名>が北海道を…」「【<氏名>】…」。
	headShortNameRe = regexp.MustCompile(`(?:^[ ]*(?:[#・●◆■▶◎※][ ]?)?|[【「『《〈!?！？。]|[A-Z・&×✕][ ]?)([` + kanji + `]{3,4})(?:[】」』》〉]|が[^\s、。]|とは|と[^\s、。]{3}|は[^\s、。]{3}|、|[ ]?[|]|の(?:新|初|写真|インタビュー|学歴|経歴|年齢|結婚|熱愛|個展|発見|場合)|[ ]?\((?:\d|[A-Z]))`)
	// symbolShortNameRe は、記号と助詞・記号にはさまれた 3〜4 字の氏名「ライター <氏名>の…」「店主・<氏名>です」「…、<氏名>、…」。
	symbolShortNameRe = regexp.MustCompile(`(?:^|[^` + kanji + hiragana + katakana + `])([` + kanji + `]{3,4})(?:$|[^` + kanji + hiragana + katakana + `]|[がはのをともにで](?:$|[^` + hiragana + `])|から|による|ら(?:$|[^` + hiragana + `]))`)
	// showNameRe は出演の知らせの「<氏名> 出演情報」「<姓> <名> 主演」。
	showNameRe = regexp.MustCompile(`(?:^|[^` + kanji + hiragana + katakana + `])(` + name36of20261231 + `)[ ]?(?:出演|(?:W|ダブル)?主演|登壇|初出演|客演)(?:$|[^` + kanji + `]|情報|決定|舞台|作品|映画|予定)`)
	// showListRe は「<氏名>,<氏名>、<氏名>出演…」の、出演の前に並ぶ氏名の列。
	showListRe = regexp.MustCompile(`(?:^|[^` + kanji + hiragana + katakana + `ー ,、])([` + kanji + hiragana + katakana + `ー ]{2,9}(?:[,、・][` + kanji + hiragana + katakana + `ー ]{2,9}){1,11})(?:出演|(?:W|ダブル)?主演|登壇)`)
	// kanaSubjectRe は、見出しの括弧・句点の直後の、名がかなの氏名が主語の「【<見出し>】<氏名>が、」。
	kanaSubjectRe = regexp.MustCompile(`(?:^|[】」』。!?])(` + nameKanaGiven20261226 + `)(?:が、|は、|と[` + kanji + `]{3,5}が|さん)`)
	// andSubjectRe は「<氏名>と<氏名>が、」の 2 人目。
	andSubjectRe = regexp.MustCompile(`[` + hiragana + kanji + `]と([` + kanji + `]{3,5})(?:が、|の2人|の二人)`)
	// bracketKanaGivenRe は、見出しの括弧・引用符の中の、名がかなの氏名。
	bracketKanaGivenRe = regexp.MustCompile(`[【「《](` + nameKanaGiven20261226 + `)[】」》]`)
	// facilityAfterRe は、値が施設・団体の名前の一部だと分かる直後の語（「<地名>シーワールド」「<氏名に見える語>クリニック」）。
	facilityAfterRe = regexp.MustCompile(`^(?:の星)?[ ]?(?:クリニック|学院|学園|歯科|シーワールド|パーク|ランド|センター(?:$|[^曲ポにをで])|タワー|ビル|マラソン|ホテル|エリア|ショップ|まつり|フェス|店|FC|SC)`)
	// fictionalPersons20261231 は、公開文書で実測した、広く知られた漫画・アニメの登場人物。実在の人ではないので個人情報に当たらない。
	fictionalPersons20261231 = map[string]bool{
		"吉良吉影": true, "工藤新一": true, "五島桐絵": true, "五条悟": true, "空条承太郎": true, "東方仗助": true, "岸辺露伴": true, "虎杖悠仁": true, "伏黒恵": true, "江戸川コナン": true,
		"毛利小五郎": true, "服部平次": true, "竈門炭治郎": true, "我妻善逸": true, "冨岡義勇": true, "緑谷出久": true, "爆豪勝己": true, "桜木花道": true, "流川楓": true, "碇シンジ": true, "成歩堂龍一": true, "月島秀九郎": true, "猪狩進": true, "神戸尊": true, "亀山薫": true, "千堂武士": true, "宮田一郎": true, "影山飛雄": true, "上杉達也": true, "広田勝利": true, "日向翔陽": true, "月島蛍": true, "及川徹": true,
	}
	// deceasedPersons20261231 は、2026-12-31 に実測した、広く知られた故人・歴史上の人物。
	deceasedPersons20261231 = map[string]bool{
		"堀川国広": true, "笹川良一": true, "武田勝頼": true, "豊臣秀次": true, "志田林三郎": true, "高林謙三": true, "藤井善助": true, "尾崎豊": true, "永井荷風": true, "司馬遼太郎": true, "谷山豊": true,
		"向田邦子": true, "井上ひさし": true, "立花隆": true, "大江健三郎": true, "西部邁": true, "鳥山明": true, "堀文子": true, "朝倉響子": true, "西城秀樹": true, "中川一政": true, "高倉健": true, "松岡正剛": true, "種村直樹": true, "田辺茂一": true, "倉本聰": true, "塩谷宏": true, "河野裕子": true, "星新一": true, "尾崎士郎": true, "小松左京": true, "金正日": true, "李登輝": true, "金日成": true, "中山世鑑": true, "羽地朝秀": true,
	}
)

const (
	// modifierSurnames は、姓でもあるが、語の前に付いて「南信州」「新世界」「前大将」「今年一」のような語を作る 1 字。
	modifierSurnames = "東西南北新前大今平金橘宮中上下小本同各全旧現元両当初"
	// shortGivenStops は、姓 2 字 + 名 1 字に割れる語（「山西省」「朝日等」「大迫力」）の、名でない末尾の 1 字。
	shortGivenStops = "省等市堂力生県府都州区郡型系式号分目毎間年月日家族達側用"
	// newGivenStops は、辞書に無い名とはみなさない語（「渋谷年越」「秋山郷」「<姓>准空尉」）に出てくる字。
	newGivenStops = "年月日高長新尉曹郷鑑沢越家族党軍派省県府都州郡型系式号園院校館店社寺城駅港橋坂丘池沼滝峠崎浦浜島山川谷村町市区堂師政治論頌自全面"
)

// nonGivenWords は、名の辞書にあるが、姓の後ろでは「<姓><語>」（「<姓>政治」「<姓>一家」）と読む語。
var nonGivenWords = map[string]bool{
	"政治": true, "一家": true, "一族": true, "一門": true, "明日": true, "今日": true, "世界": true, "大神": true, "夕焼": true, "大将": true, "時代": true, "世代": true, "文化": true,
	"小紋": true, "家族": true, "兄弟": true, "姉妹": true, "夫妻": true, "夫婦": true, "事件": true, "政権": true, "内閣": true, "理論": true, "主義": true, "学園": true, "農園": true, "建設": true,
	"工業": true, "商事": true, "本町": true, "本店": true, "新道": true, "大橋": true, "大学": true, "高校": true, "中学": true, "小学": true, "中学校": true, "小学校": true, "信州": true,
	"平野": true, "高原": true, "温泉": true, "渓谷": true, "海岸": true, "街道": true, "銀座": true, "一番": true, "祭": true, "暦": true,
}

// titleTails20261231 は、姓の後ろに続くと「<姓><肩書き>」になる語。
var titleTails20261231 = []string{"大臣", "監督", "部長", "課長", "社長", "会長", "選手", "投手", "教授", "議員", "知事", "市長", "町長", "村長", "校長", "院長", "先生", "代表"}

// shortNameStops20261231 は、辞書の姓と名に割れる 3〜4 字の語のうち、2026-12-31 に実測した学校の略称・地名・植物の名前。
var shortNameStops20261231 = map[string]bool{"関東一": true, "土肥桜": true, "仲伊保": true, "新丸子": true, "河津桜": true, "東青梅": true, "高次元": true, "三国志": true, "安保理": true, "今年一": true, "神聖衣": true, "朝日賞": true, "新千歳": true, "草薙剣": true, "古舘節": true, "山外舞": true}

// notRealPerson20261231 は、値が登場人物・故人・歴史上の人物かを返す。
func notRealPerson20261231(v string) bool {
	key := strings.ReplaceAll(v, " ", "")
	return fictionalPersons20261231[key] || deceasedPersons20261231[key] || historicalPersons20261228[key] || deceasedPersons20261229[key] || deceasedPersons20270101[key] || virtualPersons20270101[key] || virtualPersons20270102[key] || deceasedPersons20270102[key] || placeNames20270102[key]
}

// uncuedPlaceGiven は、名の辞書にあるが、前の語が地名のときは地名・施設の一部である語。
var uncuedPlaceGiven = map[string]bool{"明神": true, "須磨": true, "親子": true, "永和": true, "東部": true, "西部": true, "南部": true, "北部": true, "中央": true, "神社": true, "稲荷": true, "天満": true, "八幡": true, "大社": true}

// placeLikeSplit は、姓が地名でもあり、名の側も地名・施設の続きに読めるかを返す（「<市名>市生まれ」「<県名> <県名>」）。
func placeLikeSplit(sur, given string) bool {
	return uncuedPlaceGiven[given] || nonGivenWords[given] || strings.HasPrefix(given, "市") && dict.IsMunicipalityOrPrefecture(sur+"市") || prefectureStem(sur) && prefectureStem(given)
}

// placeLikeName20261231 は、4 字の値が「<地名の姓><地名・施設の続き>」に割れるか（「神戸須磨」「神田明神」）を返す。
func placeLikeName20261231(key string) bool {
	rs := []rune(key)
	return len(rs) == 4 && placeLikeSplit(string(rs[:2]), string(rs[2:]))
}

func prefectureStem(s string) bool {
	return dict.IsMunicipalityOrPrefecture(s+"県") || dict.IsMunicipalityOrPrefecture(s+"府") || dict.IsMunicipalityOrPrefecture(s+"都")
}

// strictCoreName は、姓が既定辞書にあり、名も辞書にあって、どちらも一般語でない氏名かを返す。手がかりの無い位置に使う。
func strictCoreName(v string) bool {
	if !ValidUncuedName(v) {
		return false
	}
	if sur, given, ok := strings.Cut(v, " "); ok {
		return dict.IsCoreSurname(sur) && dict.IsGivenName(given) && !dict.IsCommonWord(given) && !dict.IsMunicipalityOrPrefecture(sur) && !dict.IsCommonWord(sur) && !placeLikeSplit(sur, given)
	}
	rs := []rune(v)
	for i := 2; i <= 3 && i <= len(rs)-2; i++ {
		sur, given := string(rs[:i]), string(rs[i:])
		if dict.IsCoreSurname(sur) && dict.IsGivenName(given) && !dict.IsCommonWord(sur) && !dict.IsCommonWord(given) && !placeLikeSplit(sur, given) {
			return true
		}
	}
	return false
}

// strictShortCoreName は 3 字の氏名（姓 2 字 + 名 1 字、姓 1 字 + 名 2 字）と、姓 3 字 + 名 1 字の氏名を同じように確かめる。
func strictShortCoreName(v string) bool {
	rs := []rune(v)
	n := len(rs)
	if n < 3 || n > 4 || !validMarkedName(v) || dict.IsCommonWord(v) || dict.IsSurname(v) || dict.IsMunicipalityOrPrefecture(v) || townOnly(v) || !notPlaceholderName(v) || !notOrgName(v) {
		return false
	}
	if strings.ContainsRune("大戦式杯店流線駅城寺院校展祭便号版系群会工商発初的錦市省県", rs[n-1]) || shortNameStops20261231[v] || hasAnySuffix(v, titleTails20261231) {
		return false
	}
	split := func(i int) bool {
		sur, given := string(rs[:i]), string(rs[i:])
		if i == 1 && strings.Contains(modifierSurnames, sur) || n == 3 && i == 2 && strings.ContainsRune(shortGivenStops, rs[2]) {
			return false
		}
		return dict.IsCoreSurname(sur) && dict.IsGivenName(given) && !dict.IsMunicipalityOrPrefecture(sur) && !placeLikeSplit(sur, given) &&
			(i == 1 || !dict.IsCommonWord(sur)) && (n-i == 1 || !dict.IsCommonWord(given))
	}
	return n == 3 && (split(2) || split(1)) || n == 4 && split(3) && !strings.ContainsRune(markedNameStopTails, rs[3])
}

// newGivenMinCount は、名らしい字とみなすのに要る、その字を含む名の数。
const newGivenMinCount = 12

// newGivenName は、名が辞書に無い（新しい名付けの）4〜5 字の氏名を確かめる。姓が既定辞書にあって一般語・地名でなく、残りの 2〜3 字が
// 一般語でなく、どの字も名によく使われるもの。
func newGivenName(v string) bool {
	rs := []rune(v)
	if len(rs) < 4 || len(rs) > 5 || strings.Contains(v, " ") || !notOrgName(v) || !notPlaceholderName(v) || sampleFormNames[v] || dict.IsCommonWord(v) || dict.IsMunicipalityOrPrefecture(v) || townOnly(v) ||
		hasAnySuffix(v, nameStop20261228) || hasAnySuffix(v, uncuedStopTails) || hasAnySuffix(v, titleTails20261231) || notStageWord(v) {
		return false
	}
	sur, given := string(rs[:2]), string(rs[2:])
	if !dict.IsCoreSurname(sur) || dict.IsCommonWord(sur) || dict.IsMunicipalityOrPrefecture(sur) || prefectureStem(sur) || dict.IsMunicipalityOrPrefecture(sur+"市") ||
		uncuedPlaceGiven[given] || strings.ContainsRune("公実守展宛編著像行林園荘館宅", rs[len(rs)-1]) || dict.IsCommonWord(given) || dict.IsSurname(given) || dict.IsCommonWord(string(rs[1:])) || dict.IsCommonWord(string(rs[:3])) {
		return false
	}
	if townOnly(string(rs[:3])) || len(rs) == 5 && (dict.IsCommonWord(string(rs[2:4])) || dict.IsCommonWord(string(rs[3:]))) {
		return false
	}
	for _, r := range rs[2:] {
		if strings.ContainsRune(newGivenStops, r) || dict.GivenNameRuneCount(r) < newGivenMinCount {
			return false
		}
	}
	return true
}

// notStageWord は「公式番組出演」「地方公演出演」のような、出演の前に来る氏名でない語かを返す。
func notStageWord(v string) bool {
	return hasAnySuffix(v, []string{"番組", "公演", "舞台", "映画", "放送", "独占", "初", "生", "特別", "友情", "全員", "全国", "祭", "選手", "俳優", "女優", "芸人", "出演", "同時", "作品", "本人", "版", "声"})
}

// listNames20261231 は、区切りの記号で並ぶ氏名の列の範囲を返す。項目の半分以上が氏名と確かめられるときだけ採る。
func listNames20261231(norm string, s, e int) [][2]int {
	var out [][2]int
	items := 0
	for pos := s; pos < e; {
		end := e
		if k := strings.IndexAny(norm[pos:e], ",、・"); k >= 0 {
			end = pos + k
		}
		items++
		v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(norm[pos:end]), "ほか"))
		vs := pos + strings.Index(norm[pos:end], v)
		if v != "" && (validCuedName(v) || validKanaGivenName20261226(v)) && !notRealPerson20261231(v) && !notStageWord(v) && notPlaceholderName(v) {
			out = append(out, [2]int{vs, vs + len(v)})
		}
		_, size := utf8.DecodeRuneInString(norm[end:])
		pos = end + max(size, 1)
	}
	if len(out) < 2 || len(out)*2 < items {
		return nil
	}
	return out
}

func townOnly(v string) bool {
	l, ok := dict.TownPrefixMatch(v)
	return ok && l == len(v)
}

// MarkedPositionNames は、1 行の中の記号・ローマ字・位置で氏名と確かめられる範囲を返す。story が true のファイル（歴史の話・作品の筋の
// 紹介）では、登場人物と区別できないので、ローマ字・出演の語・配役の括弧だけを手がかりにする。
func MarkedPositionNames(norm string, story bool) [][2]int {
	var out [][2]int
	add := func(s, e int) {
		// 「<役名>(<氏名>)」の役名。括弧の中が俳優の名前のとき、前の名前は登場人物なので採らない。
		if m := castAfterRe.FindStringSubmatch(norm[e:]); m != nil && (ValidUncuedName(m[1]) || strictShortCoreName(m[1])) {
			return
		}
		if rejectRoleplayContext(norm, s, e) && !uncuedPlaceAfterRe.MatchString(norm[e:]) && !facilityAfterRe.MatchString(norm[e:]) && !notRealPerson20261231(norm[s:e]) && !shortNameStops20261231[norm[s:e]] {
			out = append(out, [2]int{s, e})
		}
	}
	for _, m := range romajiAfterNameRe.FindAllStringSubmatchIndex(norm, -1) {
		if validCuedName(norm[m[2]:m[3]]) && ValidAdjacentRomajiCue(norm[m[4]:m[5]], norm[m[6]:m[7]]) {
			add(m[2], m[3])
		}
	}
	for _, m := range romajiBeforeNameRe.FindAllStringSubmatchIndex(norm, -1) {
		if validCuedName(norm[m[6]:m[7]]) && ValidAdjacentRomajiCue(norm[m[2]:m[3]], norm[m[4]:m[5]]) {
			add(m[6], m[7])
		}
	}
	for _, m := range showNameRe.FindAllStringSubmatchIndex(norm, -1) {
		if v := norm[m[2]:m[3]]; validCuedName(v) && !notStageWord(v) {
			add(m[2], m[3])
		}
	}
	for _, m := range showListRe.FindAllStringSubmatchIndex(norm, -1) {
		out = append(out, listNames20261231(norm, m[2], m[3])...)
	}
	if historyWordRe.MatchString(norm) {
		return out
	}
	for _, m := range kanaSubjectRe.FindAllStringSubmatchIndex(norm, -1) {
		if validKanaGivenName20261226(norm[m[2]:m[3]]) {
			add(m[2], m[3])
		}
	}
	for _, m := range andSubjectRe.FindAllStringSubmatchIndex(norm, -1) {
		if v := norm[m[2]:m[3]]; strictCoreName(v) || strictShortCoreName(v) {
			add(m[2], m[3])
		}
	}
	cast := castParenRe.FindAllStringSubmatchIndex(norm, -1)
	for _, m := range cast {
		v := norm[m[2]:m[3]]
		if strictCoreName(v) || (len(cast) >= 2 || castTopicRe.MatchString(norm)) && (ValidUncuedName(v) || strictShortCoreName(v) || validKanaGivenName20261226(v)) {
			add(m[2], m[3])
		}
	}
	if story || strings.Contains(norm, "家系図") || !shortLineContext(norm) {
		return out
	}
	for _, m := range bracketKanaGivenRe.FindAllStringSubmatchIndex(norm, -1) {
		if validKanaGivenName20261226(norm[m[2]:m[3]]) {
			add(m[2], m[3])
		}
	}
	for _, m := range headShortNameRe.FindAllStringSubmatchIndex(norm, -1) {
		if strictShortCoreName(norm[m[2]:m[3]]) {
			add(m[2], m[3])
		}
	}
	for off := 0; off < len(norm); {
		m := symbolShortNameRe.FindStringSubmatchIndex(norm[off:])
		if m == nil {
			break
		}
		if strictShortCoreName(norm[off+m[2]:off+m[3]]) && shortTextAround(norm, off+m[2], off+m[3]) {
			add(off+m[2], off+m[3])
		}
		off += m[3]
	}
	for off := 0; off < len(norm); {
		m := StrictNameTokenRe.FindStringIndex(norm[off:])
		if m == nil {
			break
		}
		s, e := off+m[0], off+m[1]
		off = e
		if sp := strings.IndexByte(norm[s:e], ' '); sp > 0 && !strictCoreName(norm[s:e]) {
			e, off = s+sp, s+sp
		}
		before, _ := utf8.DecodeLastRuneInString(norm[:s])
		after, _ := utf8.DecodeRuneInString(norm[e:])
		if isKanjiRune20261226(before) || isKanjiRune20261226(after) || honorificAfterRe.MatchString(norm[e:]) {
			continue
		}
		if v := norm[s:e]; (ValidUncuedName(v) || after != '(' && !isKatakanaRune20261231(before) && newGivenName(v)) && shortTextAround(norm, s, e) {
			add(s, e)
		}
	}
	return out
}

var (
	// roleNextLineRe は、氏名だけの行の次に来る、肩書き・所属の行（「<会社名> 代表」「<誌名> 主宰/ライター」「プロフィールを見る」）。
	roleNextLineRe = regexp.MustCompile(`^[ <(]*[^。、「」]{0,30}(?:代表|主宰|編集長|ディレクター|ライター|デザイナー|カメラマン|フォトグラファー|スタイリスト|プロデューサー|プランナー|バイヤー|評論家|アナウンサー|エディター|マネージャー|コンサルタント|アーティスト|漫画家|イラストレーター|弁護士|税理士|DJ)(?:[ ]*[/・、|].{0,20})?[ >)]*$|^[ ]*プロフィールを?見る`)
	// authorPrevLineRe は、氏名だけの行の前に来る、書き手の見出しの行（「この記事を書いた人」）。
	authorPrevLineRe = regexp.MustCompile(`^[ ■◆●▼【\[]*(?:この(?:記事|コラム|投稿)(?:を書いた|の)(?:人|記者|ライター|筆者|著者|執筆者|専門家)|(?:記事)?(?:執筆者|監修者|書き手|筆者|著者)(?:紹介|プロフィール|情報)?|ライタープロフィール|注目(?:の)?ライター)[ 】\]:]*$`)
)

// RoleNextLine・AuthorPrevLine は、氏名だけの行の隣の行が、書き手・肩書きの手がかりかを返す。
func RoleNextLine(norm string) bool   { return norm != "" && roleNextLineRe.MatchString(norm) }
func AuthorPrevLine(norm string) bool { return norm != "" && authorPrevLineRe.MatchString(norm) }

// NeighborCuedName は、隣の行に手がかりがある、氏名だけの行の氏名の範囲を返す。辞書に無い名（newGivenName）も採る。
func NeighborCuedName(norm string) (start, end int, ok bool) {
	m := bylineNameLineRe.FindStringSubmatchIndex(norm)
	if m == nil {
		return 0, 0, false
	}
	v := norm[m[2]:m[3]]
	return m[2], m[3], (ValidUncuedName(v) || newGivenName(v) || validKanaGivenName20261226(v)) && !notRealPerson20261231(v)
}

// shortLineContext は、行が表の行（タブ・「|」・2 つ以上の空白で列に分かれた行）でないかを返す。
func shortLineContext(norm string) bool {
	return !strings.Contains(norm, "\t") && !strings.Contains(strings.TrimSpace(norm), "  ") && !isPipeTableRow(norm)
}

// shortTextMin・shortTextMinKana は、手がかりの弱い位置の氏名を採る行に要る、値のほかの日本語の文字とひらがなの数。
// uncuedLineContext（12 字以上）より短い見出し・題名の行も採るが、氏名だけの行・氏名の並びだけの行・ラベルだけの行は、
// これまでどおり報告しない（名簿の判定は --name-roster の範囲）。
const (
	shortTextMin     = 6
	shortTextMinKana = 2
)

func shortTextAround(norm string, s, e int) bool {
	rest, kana := 0, 0
	for _, r := range norm[:s] + norm[e:] {
		if r >= 0x3041 && r <= 0x9fff && r != '・' {
			rest++
		}
		if r >= 0x3041 && r <= 0x30ff && r != '・' {
			kana++
		}
	}
	return rest >= shortTextMin && kana >= shortTextMinKana
}

func isKatakanaRune20261231(r rune) bool { return r >= 0x30a1 && r <= 0x30fc && r != '・' }

// StoryCounter は、行ごとの語から、ファイルが歴史の話か作品の筋の紹介かを数える。TopicCounter と違い、「ゲーム」「アニメ」の語が多いだけの
// ファイル（作品の記事・番組の告知。出てくる氏名の多くは声優・作者・出演者）は、筋の紹介とみなさない。
type StoryCounter struct{ history, strong int }

// Add は 1 行を数え、歴史の話か筋の紹介のファイルと分かったら true を返す。
func (c *StoryCounter) Add(norm string) bool {
	if historyWordRe.MatchString(norm) {
		c.history++
	}
	if fictionStrongRe.MatchString(norm) {
		c.strong++
	}
	return c.history >= historyFileMinLines || c.strong >= fictionFileMinStrong
}
