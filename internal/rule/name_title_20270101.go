package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2027-01-01 の公開文書の確認（検出器と無関係に選んだ場所を読んだ標本）で見逃していた、肩書き・敬称の隣の氏名。名が辞書に無い、名がかな、
// 3 字、の 3 つが主。肩書きが強い手がかりなので、姓だけを辞書で確かめる。

const (
	// nameKanaLazy20270101 は「<漢字の姓><かなの名>」。後ろの敬称・助詞を名に取り込まないよう、ひらがなは最短で取る。
	nameKanaLazy20270101  = `[` + kanji + `]{1,3}[ ]?(?:[` + hiragana + `]{2,4}?|[` + katakana + `ー]{2,5})`
	titledName20270101    = nameSpaced20261220 + `|[` + kanji + `]{3,6}|` + nameKanaLazy20270101
	titleBefore20270101   = `代表取締役(?:[ ]?(?:社長|会長|CEO|社長執行役員))?|代表理事|代表社員|代表|総?支配人|社長|会長|理事長|院長|副院長|店長|店主|女将|園長|館長|学長|校長|学校長|教育長|知事|市長|町長|村長|区長|議長|委員長|事務局長|キャプテン|主将|人間国宝|ボーカル|ギタリスト|ドラマー|ベーシスト|ピアニスト|スタイリスト|カメラマン|フォトグラファー|ヘア&?メイク|プロデューサー|ディレクター|デザイナー|Designer|Director|CEO|シェフ|杜氏|弁護士|税理士|行政書士|司法書士|社会保険労務士|建築家|写真家`
	titleAfter20270101    = `さん|氏|女史|杜氏|監督|キャプテン|コーチ|選手|騎手|棋士|シェフ|教授|准教授|先生|アナウンサー|アナ(?:$|[^ァ-ヶー])`
	titledNameEnd20270101 = `(?:$|[^` + kanji + hiragana + katakana + `ー]|さん|氏|[がはをにもと](?:$|[^` + hiragana + `])|です|による)`
)

var (
	titledNameRe20270101 = regexp.MustCompile(`(?:` + titleBefore20270101 + `)(?:[ ]?[:/・=_][ ]?(?:[A-Za-z]{2,12}[ ])?|[ ]{1,3}|の)(` + titledName20270101 + `)` + titledNameEnd20270101)
	// officerNameRe は「代表取締役社長:<氏名>、」。会社の代表の肩書きは、ほぼ必ず氏名が続くので、姓が辞書に無くても採る。
	officerNameRe = regexp.MustCompile(`(?:代表取締役(?:[ ]?(?:社長|会長|CEO|社長執行役員))?|取締役社長|代表理事|総支配人)(?:[ ]?[:/][ ]?(?:[A-Za-z]{2,12}[ ])?|[ ]{1,3})(` + nameSpaced20261220 + `|[` + kanji + `]{3,5})(?:$|[、,。()「])`)
	honoredNameRe = regexp.MustCompile(`(?:^|[^` + kanji + `])(` + nameSpaced20261220 + `|[` + kanji + `]{3,6}?|` + nameKanaLazy20270101 + `)(?:` + titleAfter20270101 + `)`)
	// commentByRe は、最近のコメントの一覧「<記事の題> に <氏名> より」。
	commentByRe = regexp.MustCompile(` に (` + titledName20270101 + `) より[ ]*$`)
	// kanaListHeadRe は「<名がかなの氏名>、<氏名>…」で始まる見出し。
	kanaListHeadRe = regexp.MustCompile(`^[ ]*(` + nameKanaGiven20261226 + `)[、・&×]`)
	// actsInRe は「、<氏名>主演で」「<氏名>といった選手」。
	actsInRe = regexp.MustCompile(`(?:^|[^` + kanji + `])([` + kanji + `]{4,6}?|` + nameSpaced20261220 + `)(?:(?:W|ダブル)?主演(?:$|[^` + kanji + `])|といった(?:選手|俳優|歌手|メンバー|作家))`)
	// seriesAuthorRe は「<連載の題>論 <氏名>(公開終了)」。
	seriesAuthorRe = regexp.MustCompile(`[論評記集話録][ ](` + titledName20270101 + `)[ ]?(?:\(|$)`)

	// kanaParticleHeadRe は、姓の後ろのかなが名でなく助詞・語尾だと分かる形（「<地名>からは」「<姓>たちが」）。
	kanaParticleHeadRe = regexp.MustCompile(`^(?:から|まで|では|にも|には|とも|とは|だけ|など|より|との|への|でも|だっ|だと|のみ|たち|らが|らの|って|なら|しか|ほど|です|でし|さ(?:ん|ま)|くん|ちゃ)`)

	// notLivingBeforeRe は、値が役名・故人だと分かる直前の形（「<俳優>が演じる新聞記者の<役名>」「亡き夫・<氏名>」）。
	notLivingBeforeRe = regexp.MustCompile(`(?:演じ(?:る|た|ている)[^、。]{0,12}|亡き?[^、。]{0,4}|故)$`)

	// titledNameStop は、肩書きの隣に来るが氏名でない語の末尾。
	titledNameStop = []string{"挨拶", "紹介", "略歴", "経歴", "交代", "就任", "退任", "日記", "室長", "委員", "会議", "制度", "選挙", "名簿", "会見", "候補", "電話", "番号", "作品", "作", "者", "的", "例", "部", "課", "所", "社", "会", "店", "様", "氏",
		"さん", "くん", "ちゃん", "から", "まで", "など", "して", "した", "する", "です", "ます", "について", "あいさつ", "ブログ", "コラム", "メッセージ", "プロフィール", "インタビュー", "おじ", "おば", "たく", "みな", "先生", "監督", "選手", "教授", "代表", "准", "副", "元", "助", "新", "前", "芸妓", "杜", "源", "組", "学園高", "学院高", "学園", "学院"}
)

// titledPerson20270101 は、肩書き・敬称の隣の値が氏名かを返す。姓が辞書にあって一般語・地名でなく、名が一般語でないこと。
func titledPerson20270101(v string) bool {
	key := strings.ReplaceAll(v, " ", "")
	if strings.Contains(key, "さん") || hasAnySuffix(key, titledNameStop) || hasAnySuffix(key, eventWords20270101) || notRealPerson20261231(key) || sampleFormNames[key] || !notPlaceholderName(v) || !notOrgName(v) || dict.IsCommonWord(key) || dict.IsMunicipalityOrPrefecture(key) || townOnly(key) {
		return false
	}
	if !isKanjiName20270101(v) {
		sur, given := splitLeading(key, isKanjiRune20261226)
		if sur == "" || kanaGivenStop20261226[given] || !dict.IsSurname(sur) || dict.IsMunicipalityOrPrefecture(sur) {
			return false
		}
		if kanaParticleHeadRe.MatchString(given) {
			return false
		}
		known := dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))
		if utf8.RuneCountInString(sur) == 1 {
			return known && isKatakanaRune20261231([]rune(given)[0]) && dict.IsCoreSurname(sur)
		}
		return !dict.IsCommonWord(sur) && (known || dict.IsCoreSurname(sur) && !dict.IsCommonWord(given) && !dict.IsCommonWord(hiraganaToKatakana(given)))
	}
	if sur, given, ok := strings.Cut(v, " "); ok {
		return dict.IsSurname(sur) && !dict.IsCommonWord(given) && !dict.IsSurname(key) && !(dict.IsCommonWord(sur) && !dict.IsGivenName(given))
	}
	rs := []rune(key)
	// 姓・名とも辞書にあれば、名が一般語でもあるもの（「<姓>大道」）と、姓 1 字 + 名 3 字（「<姓>誠一郎」）も採る。
	for i := 1; i <= 3 && i < len(rs)-1; i++ {
		sur, given := string(rs[:i]), string(rs[i:])
		if dict.IsCoreSurname(sur) && dict.IsGivenName(given) && !nonGivenWords[given] && !uncuedPlaceGiven[given] &&
			(i == 1 && len(rs) == 4 && !strings.Contains(modifierSurnames, sur) && !dict.IsCommonWord(given) || i > 1 && !dict.IsCommonWord(sur) && !placeLikeSplit(sur, given)) {
			return true
		}
	}
	if len(rs) == 3 {
		if validShortStrictName(v) || strictShortCoreName(v) {
			return true
		}
		// 姓 1 字 + 名 2 字。
		sur, given := string(rs[:1]), string(rs[1:])
		return dict.IsCoreSurname(sur) && !strings.Contains(modifierSurnames, sur) && dict.IsGivenName(given) && !dict.IsCommonWord(given) && !dict.IsSurname(key)
	}
	return validCuedName(v) || newGivenName(v)
}

// officerPerson20270101 は、代表の肩書きの後ろの値が氏名かを返す。姓は辞書に無くてもよいが、名は辞書にあること。
func officerPerson20270101(v string) bool {
	if titledPerson20270101(v) {
		return true
	}
	key := strings.ReplaceAll(v, " ", "")
	if hasAnySuffix(key, titledNameStop) || notRealPerson20261231(key) || !notPlaceholderName(v) || !notOrgName(v) || dict.IsCommonWord(key) || dict.IsMunicipalityOrPrefecture(key) || sampleFormNames[key] {
		return false
	}
	if sur, given, ok := strings.Cut(v, " "); ok {
		return dict.IsGivenName(given) && !dict.IsCommonWord(sur) && !dict.IsMunicipalityOrPrefecture(sur)
	}
	rs := []rune(key)
	return dict.IsGivenName(string(rs[2:])) && !dict.IsCommonWord(string(rs[:2])) && !dict.IsMunicipalityOrPrefecture(string(rs[:2]))
}

// TitledNames は、肩書き・敬称の隣の氏名の範囲を返す。
func TitledNames(norm string) [][2]int {
	var out [][2]int
	scan := func(re *regexp.Regexp, valid func(string) bool) {
		for off := 0; off < len(norm); {
			m := re.FindStringSubmatchIndex(norm[off:])
			if m == nil {
				return
			}
			s, e := off+m[2], off+m[3]
			// 途中から見直すときに、語の途中で切れた値（直前が漢字・「ノ」）を採らない。
			before, _ := utf8.DecodeLastRuneInString(norm[:s])
			if !isKanjiRune20261226(before) && !strings.ContainsRune("ノヶケ", before) && valid(norm[s:e]) && rejectRoleplayContext(norm, s, e) && !notLivingBeforeRe.MatchString(norm[:s]) {
				out = append(out, [2]int{s, e})
				off = e
				continue
			}
			_, size := utf8.DecodeRuneInString(norm[s:])
			off = s + size
		}
	}
	// 必要な語が無い行では正規表現を試さない（結果は変わらない）。
	if containsAny20270101(norm, officerWords20270101) {
		scan(officerNameRe, officerPerson20270101)
	}
	if containsAny20270101(norm, titleWords20270101) {
		scan(titledNameRe20270101, titledPerson20270101)
	}
	honored := len(out)
	if containsAny20270101(norm, honorWords20270101) {
		scan(honoredNameRe, titledPerson20270101)
	}
	// 「<氏名>さん」「<氏名>氏」だけの行は、これまでどおり高再現率モードに任せる。
	kept := out[:honored]
	for _, sp := range out[honored:] {
		if shortTextAround(norm, sp[0], sp[1]) {
			kept = append(kept, sp)
		}
	}
	out = kept
	if strings.Contains(norm, "主演") || strings.Contains(norm, "といった") {
		scan(actsInRe, titledPerson20270101)
	}
	if m := kanaListHeadRe.FindStringSubmatchIndex(norm); m != nil && validKanaGivenName20261226(norm[m[2]:m[3]]) {
		out = append(out, [2]int{m[2], m[3]})
	}
	if strings.Contains(norm, " ") {
		scan(commentByRe, titledPerson20270101)
		scan(seriesAuthorRe, titledPerson20270101)
	}
	return out
}

// officerWords20270101・titleWords20270101・honorWords20270101 は、officerNameRe・titledNameRe20270101・honoredNameRe が合う行に必ずある語。
var (
	officerWords20270101 = []string{"代表取締役", "取締役社長", "代表理事", "総支配人"}
	titleWords20270101   = []string{"代表", "支配人", "長", "店主", "女将", "知事", "キャプテン", "主将", "人間国宝", "ボーカル", "リスト", "ニスト", "ドラマー", "ベーシスト", "カメラマン", "グラファー", "メイク", "プロデューサー", "ディレクター", "デザイナー", "Designer", "Director", "CEO", "シェフ", "杜氏", "士", "建築家", "写真家"}
	honorWords20270101   = []string{"さん", "氏", "女史", "監督", "キャプテン", "コーチ", "選手", "騎手", "棋士", "シェフ", "教授", "先生", "アナ"}
)

func containsAny20270101(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}
