package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-27 の公開文書 3,853 件の人手確認で、既定モードのルールが取りこぼしていた氏名の形と、カード番号でない値の棄却。
// 手がかりが弱い形（「<氏名>×」「<氏名>の<カタカナ>」「（<氏名>）」など）が多いので、値は strictName20261227 で厳しく確かめる。

const (
	// nameLong20261227 は空白の無い 4〜6 字の氏名。
	nameLong20261227 = `[` + kanji + `]{4,6}`
	// nameAny20261227 は空白区切りか、空白の無い 4〜6 字の氏名。
	nameAny20261227 = `(?:` + nameSpaced20261220 + `|` + nameLong20261227 + `)`
	// sports20261227 は競技の名前。
	sports20261227 = `野球|サッカー|ラグビー|テニス|バレーボール|バスケットボール|陸上|柔道|水泳|体操|卓球|ゴルフ|レスリング|ボクシング|スケート|スキー|フェンシング`
	// jobs20261227 は氏名の直前に来る職業。「作家」「監督」は亡くなった人の紹介が多いので入れない。
	jobs20261227 = `ピアニスト|ギタリスト|ドラマー|ベーシスト|ヴァイオリニスト|バイオリニスト|チェリスト|フルーティスト|ソプラノ歌手|フォトグラファー|カメラマン|` +
		`デザイナー|アナウンサー|キャスター|ナビゲーター|イラストレーター|スタイリスト|店主|席亭|選手|アドバイザー|コーディネーター`
	// newsVerbs20261227 は「<氏名>が…」の後ろに来る、いま活動している人の動き。
	newsVerbs20261227 = `語る|語った|来場|出演|登場|優勝|契約|受賞|就任|出場|初共演|発表|明かす|明かした|披露|逮捕|対戦|判定|移籍|引退|結婚`
)

var (
	// strictTailStop20261227 は、姓名辞書に割れるが氏名でない語の末尾（「<姓>大臣」「江戸時代」「入場自由」「<地名>中央」）。
	// 2026-12-27 に設計用の文書で、辞書に割れる 4 字以上の並び 330 個を読んで、氏名でなかったものから取った。
	strictTailStop20261227 = []string{
		"大臣", "時代", "自由", "中央", "工事", "到来", "哲学", "唯一", "高生", "和水", "街道", "海道", "市長", "知事", "政治", "文化", "政権", "公正", "構造", "野菜",
		"大師", "一家", "一族", "諸島", "半島", "温泉", "神社", "大社", "城下", "本店", "支店", "本線", "高校", "大学", "学園", "小学", "中学",
	}
	// fictionalAroundRe は作品の登場人物・役の名前だと行から分かる語。
	fictionalAroundRe = regexp.MustCompile(`主人公(?:$|[^役])|[ ]役[ (（]|役で|転校生|の声[::]|コスプレ|キャラクター名`)

	// voiceActorAfterRe は役名の直後の「(CV:<声優名>)」「(声:<声優名>)」。
	voiceActorAfterRe = regexp.MustCompile(`^[ ]?\([ ]?(?:(?i:cv)|声)[ ]?[:.]?`)

	// personNameSan20261227Re は「<英字のグループ名><氏名>さんが」「劇団「<…>」<氏名>さん」。「<氏名>さん」だけの形は、
	// これまでどおり高再現率モードに任せる。personNameInterview20261227Re は「<氏名>さん特別インタビュー」。
	personNameSan20261227Re       = regexp.MustCompile(`[A-Za-z0-9」』)】](` + nameLong20261227 + `)(?:さん|氏)(?:$|[^名族ご])`)
	personNameInterview20261227Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)(?:さん|氏)(?:特別|独占|単独|へ)の?(?:インタビュー|取材)`)
	// personNameRank20261227Re は順位の記事の「1位は<氏名>、」。
	personNameRank20261227Re = regexp.MustCompile(`\d位[はが:]?[ ]?(` + nameLong20261227 + `)(?:$|` + notJP20261220 + `|さん)`)
	// personNameGroupOf20261227Re は「<英字のグループ名>の<氏名>などが」「<役名>役の<氏名>の」。
	personNameGroupOf20261227Re = regexp.MustCompile(`(?:[A-Za-z0-9]|役)の(` + nameLong20261227 + `)(?:$|[がのをとはに、]|など|さん|ら)`)
	// personNameQuoteHead20261227Re は見出しの「<氏名>「<発言>」」。
	personNameQuoteHead20261227Re = regexp.MustCompile(`^[ ]*(` + nameLong20261227 + `)[「『]`)
	// personNameEditor20261227Re は編集部の一覧の「副編集長 / <氏名>」。
	personNameEditor20261227Re = regexp.MustCompile(`(?:編集長|編集者|編集部|ライター|記者)[ ]?/[ ]?(` + nameAny20261227 + `)(?:$|` + notJP20261220 + `)`)
	// personNameTimes20261227Re は共演・対談・対戦の「<氏名>×<氏名>」「<氏名>＆<氏名>」「vs<氏名>」。
	personNameTimesHead20261227Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)[ ]?(?:[×&]|(?i:vs))`)
	personNameTimesTail20261227Re = regexp.MustCompile(`(?:[×&]|(?i:vs)\.?)[ ]?(` + nameLong20261227 + `)(?:` + notJP20261220 + `|[がのをとはに]|さん|夫妻)`)
	// personNameTitleSlash20261227Re は目次の「<論文の題名>/<氏名>」「…/<氏名>,<氏名>」。
	personNameTitleSlash20261227Re = regexp.MustCompile(`[^\s0-9A-Za-z:/.]{4}/(` + nameAny20261227 + `)(?:$|[,、]|他$)`)
	// personNameTabTitle20261227Re は教員の表の「<氏名><タブ>准教授」。
	personNameTabTitle20261227Re = regexp.MustCompile(`(?:^|\t)[ ]?(` + nameAny20261227 + `)[ ]?\t[ ]?(?:特任|客員|名誉)?(?:教授|准教授|助教|講師|助手|技師|教諭)`)
	// personNameReadingParen20261227Re は「<氏名> （<せい> <めい>）」「<氏名>（<セイ>・<メイ>）」。
	personNameReadingParen20261227Re = regexp.MustCompile(
		nameHead20261224 + `(` + nameAny20261227 + `)[ ]?\([ ]?(?:[` + hiragana + `]{1,6}[ ・]{1,2}[` + hiragana + `]{1,6}|[` + katakana + `]{1,6}[ ・]{1,2}[` + katakana + `]{1,6})[ ]?\)`,
	)
	// personNameParenOnly20261227Re は記事の署名などの「…します。(<氏名>)」。
	personNameParenOnly20261227Re = regexp.MustCompile(`[。」』!?すただるい][ ]?\((` + nameLong20261227 + `)\)`)
	// personNameAttrParen20261227Re は「<氏名>(野球)」「<氏名>(アニメ背景画家)」「<氏名>(<…>スクール)」。
	personNameAttrParen20261227Re = regexp.MustCompile(
		nameHead20261224 + `(` + nameAny20261227 + `)[ ]?[(【](?:` + sports20261227 + `|[^()【】]{0,16}(?:奏者|画家|写真家|建築士|デザイナー|アナウンサー|ディレクター|プロデューサー|スクール|事務所|ボーカル|ヴォーカル|コーチ|選手|語り|まとめ|ピアノ|テューバ|サックス))(?:[ ][^()【】]{0,20})?[)】]`,
	)
	// personNameTabLabel20261227Re は表の「監督<タブ><氏名>」「作曲者<タブ><氏名>」。
	personNameTabLabel20261227Re = regexp.MustCompile(
		`(?:監督|作曲者?|編曲者?|作詞者?|脚本|演出|講師|ゲスト|登壇者|執筆者|出演者?|MC|司会)[\]】]?\t[ ]?(` + nameAny20261227 + `)(?:$|` + notJP20261220 + `)`,
	)
	// personNameBeforeDirector20261227Re は「<氏名> 監督ワークショップ」。
	personNameBeforeDirector20261227Re = regexp.MustCompile(nameHead20261224 + `(` + nameAny20261227 + `)[ ]監督`)
	// personNameLeadRole20261227Re は「主演の<氏名>、」「主人公役は<氏名>」「ゲストに<氏名>を」。
	personNameLeadRole20261227Re = regexp.MustCompile(
		`(?:主演|主役|主人公役|ヒロイン役|キャスター|ナビゲーター|司会|講師|ゲスト|モデル|メゾソプラノ|ソプラノ|テノール|バリトン)(?:の|は|に|に、)(` + nameLong20261227 + `)(?:$|` + notJP20261220 + `|[がをとの]|さん|氏|ら)`,
	)
	// personNameEvidence20261227Re は判決の証拠の「甲7 <著者名>「<題名>」」「甲71(<著者名>ほか「…」)」。
	personNameEvidence20261227Re = regexp.MustCompile(`[甲乙]\d{1,3}[ ]{0,5}\(?(` + nameLong20261227 + `)(?:ほか)?[「『]`)
	// personNameAssembly20261227Re は「<市>議会議員 <氏名>」。
	personNameAssembly20261227Re = regexp.MustCompile(`議会議員[ ]{1,3}([` + kanji + `]{3,6}|` + nameSpaced20261220 + `)(?:$|` + notJP20261220 + `)`)
	// personNameRomajiAfter20261227Re は出演者の表の「<役名> <氏名> Taro YAMADA - Tenor」。
	personNameRomajiAfter20261227Re = regexp.MustCompile(`(?:^|[ \t])(` + nameAny20261227 + `)[ ]{1,4}[A-Z][a-z]{1,11}[ ]{1,2}[A-Z]{3,}`)
	// personNameProfile20261227Re は「著者プロフィール:<氏名>」と、紹介のページの題名の「<氏名>について」「<氏名>の経歴」。
	personNameProfileHead20261227Re = regexp.MustCompile(`(?:プロフィール|略歴)[ ]?:[ ]?(` + nameAny20261227 + `)(?:$|` + notJP20261220 + `)`)
	personNameProfileTail20261227Re = regexp.MustCompile(`^[ ]*(` + nameLong20261227 + `)(?:について$|の?プロフィール|の?経歴|(?i:wiki))`)
	// personNameColumn20261227Re は連載・番組の題名の「<氏名>の<カタカナ・英字・数字>…」。
	personNameColumn20261227Re = regexp.MustCompile(`(?:^|[【「~|:])[ ]?(` + nameLong20261227 + `)の[ ]?[「『` + katakana + `A-Z0-9]`)
	// personNameNews20261227Re は記事の見出しの「<氏名>が<…>と契約」「<氏名>が語る」。
	personNameNews20261227Re = regexp.MustCompile(`(?:^|` + notJP20261220 + `|の)(` + nameLong20261227 + `)が[^。、]{0,14}(?:` + newsVerbs20261227 + `)`)
	// personNamePosition20261227Re は試合の記事の「MF<氏名>が」。
	personNamePosition20261227Re = regexp.MustCompile(`(?:^|[^A-Za-z])(?:MF|FW|DF|GK|内野手|外野手|投手|捕手)[ ]?(` + nameLong20261227 + `)(?:$|` + notJP20261220 + `|[がのをとはに])`)
	// personNameSport20261227Re は所属選手の一覧の行「<氏名> ラグビー」。
	personNameSport20261227Re = regexp.MustCompile(`^[ ]*(` + nameAny20261227 + `)[ ]{1,3}(?:プロ|スピード|フィギュア|パワー)?(?:` + sports20261227 + `|リフティング)[ ]*$`)
	// personNameSiteTitle20261227Re はページの題名の「<氏名> – <サイト名>」「<氏名> @ <編集部>」。
	personNameSiteTitle20261227Re = regexp.MustCompile(`^[ ]*(` + nameAny20261227 + `)[ ]{1,2}[–—@-][ ][^\d\s]`)
	// personNameJob20261227Re は「ピアニスト<氏名>」「画家・<氏名>の個展」「長距離選手・<氏名>(…)」。
	personNameJob20261227Re     = regexp.MustCompile(`(?:` + jobs20261227 + `)[・ ]?(` + nameLong20261227 + `)(?:$|` + notJP20261220 + `|[がのをとはに]|さん|氏)`)
	personNamePainter20261227Re = regexp.MustCompile(`(?:画家|写真家|陶芸家)・(` + nameLong20261227 + `)の(?:個展|新作|作品展)`)

	// ProseListHeadRe は文の中の列の先頭の 1 人（「<…>主演の<氏名>」の末尾の漢字の並び）。
	ProseListHeadRe = regexp.MustCompile(`(?:^|[^` + kanji + `ヶケヵ])([` + kanji + `]{3,6}|` + nameKanaGiven20261226 + `|` + nameSpaced20261220 + `)[ ]?(?:\([^()]{1,30}\))?[ ]*$`)
	// ProseListTailRe は文の中の列の末尾の 1 人（「<氏名>が来場」「<氏名>ら」の先頭の漢字の並び）。
	ProseListTailRe = regexp.MustCompile(`^[ ]*([` + kanji + `]{3,6}|` + nameSpaced20261220 + `)[ ]?(?:\([^()]{1,30}\))?(?:ら|が|は|の|を|と|に|も|へ|で|さん|氏|[^` + kanji + hiragana + katakana + `])`)

	// ProseListVerbTailRe は 2 人だけの並びの後ろ（「<氏名>が高校時代を…」）。
	ProseListVerbTailRe = regexp.MustCompile(`^(?:が|は|らが?|による|の)[^\s]{2,}`)

	// counselLabelRe は判決書の代理人・裁判官の行。次の字下げだけの行に、同じ資格の人の氏名が続く。
	counselLabelRe = regexp.MustCompile(`(?:弁護士|弁理士|裁[ ]*判[ ]*官)[ ]{2,}[` + kanji + `]`)
	// CounselContinuationRe は「<10 字以上の字下げ><姓の字>   <姓の字>   <名の字>」だけの行。
	CounselContinuationRe = regexp.MustCompile(`^[ ]{10,}([` + kanji + `](?:[ ]{1,14}[` + kanji + `]){1,5}|` + nameLong20261227 + `)[ ]*$`)

	// postalBeforePrefecture20261227Re は〒もラベルも無い「<3 桁>-<4 桁> <都道府県><市区町村>」。直後が都道府県と市区町村なので、郵便番号と分かる。
	postalBeforePrefecture20261227Re = regexp.MustCompile(
		`(?:^|[^\d-])(\d{3}-\d{4})[ \t]{0,3}(?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)[` + kanji + hiragana + katakana + `]{1,8}[市区郡町村]`,
	)

	// productIDKeyBeforeRe は JSON の商品・画像の ID の「"id":」「"variant_ids":[…,」。
	productIDKeyBeforeRe = regexp.MustCompile(`"[a-z_]*ids?"\s*:\s*"?\[?[\d,\s]*$`)
)

// strictName20261227 は弱い手がかりの氏名を確かめる。空白の無い値は、姓・名とも 2 字以上で、どちらも一般語でなく、
// 末尾が氏名でない語（strictTailStop20261227）でないこと。空白区切りの値は validLongName20261226 と同じ。
func strictName20261227(v string) bool {
	if !validLongName20261226(v) {
		return false
	}
	if strings.Contains(v, " ") {
		return utf8.RuneCountInString(v) >= 4
	}
	if hasAnySuffix(v, strictTailStop20261227) {
		return false
	}
	rs := []rune(v)
	for i := 2; i <= len(rs)-2 && i <= 3; i++ {
		sur, given := string(rs[:i]), string(rs[i:])
		if dict.IsSurname(sur) && dict.IsGivenName(given) && !dict.IsCommonWord(sur) && !dict.IsCommonWord(given) {
			return true
		}
	}
	return false
}

// ValidStrictName は strictName20261227 を internal/detect から使うための関数。
func ValidStrictName(v string) bool { return strictName20261227(v) }

// rejectWeakCueContext は、亡くなった人・歴史上の人物・登場人物の話だと行から分かるときに棄却する。
func rejectWeakCueContext(line string, start, end int) bool {
	lo, hi := physicalLineBounds(line, start, end)
	l := line[lo:hi]
	return !CharacterBeforeVoiceActor(line[end:]) && rejectMemorialTopic(line, start, end) && !HistoricalNameLine(l) && !fictionalAroundRe.MatchString(l)
}

// weakCueNamePatterns20261227 は弱い手がかりの氏名のパターン。
func weakCueNamePatterns20261227() []Pattern {
	var out []Pattern
	for _, re := range []*regexp.Regexp{
		personNameSan20261227Re, personNameInterview20261227Re, personNameRank20261227Re, personNameGroupOf20261227Re,
		personNameQuoteHead20261227Re, personNameEditor20261227Re, personNameTitleSlash20261227Re,
		personNameTabTitle20261227Re, personNameReadingParen20261227Re, personNameParenOnly20261227Re, personNameAttrParen20261227Re,
		personNameTabLabel20261227Re, personNameBeforeDirector20261227Re, personNameLeadRole20261227Re, personNameEvidence20261227Re,
		personNameRomajiAfter20261227Re, personNameProfileHead20261227Re, personNameProfileTail20261227Re, personNameColumn20261227Re,
		personNameNews20261227Re, personNamePosition20261227Re, personNameSport20261227Re, personNameSiteTitle20261227Re,
		personNameJob20261227Re, personNamePainter20261227Re,
	} {
		// 空白区切りと 4 字以上の形を 1 つの正規表現にすると、「<役名> <氏名>」の役名からの一致が先に採られて氏名を落とすので分ける。
		for _, form := range []string{nameSpaced20261220, nameLong20261227} {
			src := strings.Replace(re.String(), nameAny20261227, form, 1)
			if src == re.String() {
				out = append(out, Pattern{Re: re, Base: Medium, Validate: strictName20261227, ValidateLine: rejectWeakCueContext})
				break
			}
			out = append(out, Pattern{Re: regexp.MustCompile(src), Base: Medium, Validate: strictName20261227, ValidateLine: rejectWeakCueContext})
		}
	}
	for _, re := range []*regexp.Regexp{personNameTimesHead20261227Re, personNameTimesTail20261227Re} {
		out = append(out, Pattern{Re: re, Base: Medium, Validate: strictName20261227, ValidateLine: allValidateLine(rejectWeakCueContext, requireTextAfterPair)})
	}
	return append(out, Pattern{Re: personNameAssembly20261227Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectWeakCueContext})
}

// CounselLine は判決書の代理人・裁判官の行かを返す。
func CounselLine(norm string) bool { return counselLabelRe.MatchString(norm) }

// ValidCounselName は字間を空けた氏名を詰めて、姓名辞書の完全分割で確かめる。
func ValidCounselName(v string) bool {
	v = strings.ReplaceAll(v, " ", "")
	return utf8.RuneCountInString(v) >= 3 && validNonMunicipalityName(v)
}

// rejectProductID は、値が JSON の ID（「"id":<14 桁>」）か、同じ桁数で上位の桁が同じ番号の並び
// （「"variant_ids":[<14 桁>,<14 桁>,…]」）の 1 つのときに棄却する。2026-12-27 にネットショップの商品ページで、
// 1 ページに最大 186 件の偽陽性を実測した（連番の ID の 10 個に 1 個は検査用数字が偶然合う）。
func rejectProductID(line string, start, end int) bool {
	v := line[start:end]
	if strings.ContainsAny(v, " -") {
		return true
	}
	if lo := max(0, start-4000); productIDKeyBeforeRe.MatchString(line[lo:start]) {
		return false
	}
	const same = 4 // 上位のこの桁数が同じなら、同じ系列の番号とみなす
	near := func(s string) bool {
		return len(s) >= len(v) && s[:same] == v[:same] && strings.Trim(s[:len(v)], "0123456789") == ""
	}
	if start > len(v) && line[start-1] == ',' && near(line[start-1-len(v):start-1]) {
		return false
	}
	return !(end < len(line) && line[end] == ',' && near(line[end+1:]))
}

// requireTextAfterPair は「<氏名>×<氏名>」の値の後ろに、相手の氏名のほかにも文が続くことを求める。2 人の氏名だけの行
// （「<氏名>×<氏名>」）は、これまでどおり既定モードでは報告しない。
func requireTextAfterPair(line string, start, end int) bool {
	_, hi := physicalLineBounds(line, start, end)
	rest := strings.TrimSpace(line[end:hi])
	if strings.HasPrefix(rest, "×") || strings.HasPrefix(rest, "&") || strings.HasPrefix(strings.ToLower(rest), "vs") {
		return utf8.RuneCountInString(rest) >= 9
	}
	return rest != ""
}

// CharacterBeforeVoiceActor は、値の直後が「(CV:<声優名>)」で、値が作品の登場人物の名前だと分かるかを返す。
func CharacterBeforeVoiceActor(after string) bool { return voiceActorAfterRe.MatchString(after) }

// ValidProseListName は文の中の列の項目を確かめる。漢字だけの氏名に加えて、名がかなの氏名（「<漢字の姓><かなの名>」）も採る。
func ValidProseListName(v string) bool {
	if key := strings.ReplaceAll(v, " ", ""); historicalPersons20261228[key] || deceasedPersons20261229[key] {
		return false // 「<作家>、<画家>らが訪れた」の列の、広く知られた故人
	}
	return ValidNameListItem(v) || !strings.Contains(v, " ") && validKanaGivenName20261226(v)
}

// isIslandOrDepartureWord は「<島名>」（空白の無い 4 字以上で「島」で終わる）と「<地名>発」（航空券・ツアーの出発地）
// かを返す。辞書の姓・名に割れるが氏名ではない（2026-12-27 に公開文書 3,853 件で実測した偽陽性）。
func isIslandOrDepartureWord(v string) bool {
	if !strings.Contains(v, " ") && strings.HasSuffix(v, "島") && utf8.RuneCountInString(v) >= 4 {
		return true
	}
	place, ok := strings.CutSuffix(v, "発")
	return ok && (dict.IsMunicipalityOrPrefecture(place+"市") || dict.IsMunicipalityOrPrefecture(place+"県"))
}
