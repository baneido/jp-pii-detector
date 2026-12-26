package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-26 の公開文書 5,121 件の人手確認（国会会議録 179 件・公開 Q&A 93 件・裁判例 98 件・オープンデータ
// CSV 123 件を含む）で、既定モードのルールが取りこぼしていた氏名の形と、氏名・生年月日・マイナンバーでない値の棄却。
// 氏名はどれも姓名辞書の完全分割（空白区切りなら姓・名とも辞書）で確かめる。

const (
	// nameKanaGiven20261226 は「<漢字の姓><かなの名>」（かなの名の後ろの「子」「美」などの漢字 1 字までを含む）。
	nameKanaGiven20261226 = `[` + kanji + `]{2,3}[ ]?(?:[` + hiragana + `]{2,4}|[` + katakana + `ー]{2,4})子?`
	// occupations20261226 は氏名に中黒でつながる職業・役職。
	occupations20261226 = `作家|小説家|漫画家|俳優|女優|歌手|ジャーナリスト|映画監督|写真家|評論家|アナウンサー|落語家|起業家|投資家|` +
		`代表取締役(?:社長|会長)?|専務理事|常務理事|事務局長`
	// topicParticles20261226 は氏名の直後の助詞。
	topicParticles20261226 = `(?:が|は|の|に|を|から|へ)`
)

var (
	// personNameShop20261226Re は「<氏名>シェフ」「<氏名>トレーナーが」「<氏名>ガバナー」。
	personNameShop20261226Re = namePair20261220(nameHead20261224, `(?:シェフ|トレーナー|ガバナー|オーナー|パティシエ)`)
	// personNameOccupationOf20261226Re は「中小企業診断士の<氏名>さんで、」「洋菓子職人の<氏名>氏が」「弁護士の<氏名>(<読みがな>)です」。
	personNameOccupationOf20261226Re = namePair20261220(
		`[士師家長員者手優授]の`,
		`(?:さんで|氏(?:で|に|の|が|を|は|、)|[ ]?\([`+hiragana+katakana+`ー・ ]{4,14}\))`,
	)
	// personNameOccupationDot20261226Re は「小説家・<氏名>が語る」「代表取締役・<氏名>から」「当団専務理事 <氏名>が」。
	personNameOccupationDot20261226Re = namePair20261220(`(?:`+occupations20261226+`)[・ ]`, topicParticles20261226)
	// personNamePartyIntro20261226Re は国会会議録の質疑の名乗り「<会派>連合の<氏名>です。」「<会派>の風、<氏名>です。」。
	// 2026-12-24 までに足した会派名（「社民の」「の会、」など）に無い、新しい会派の名前の語尾。
	personNamePartyIntro20261226Re = namePair20261220(`(?:連合|みらい|の風|緑風会|無所属|保守党|参政党)(?:の|、)`, `(?:です|でございます|であります)`)
	// personNamePartyIntroKana20261226Re は同じ名乗りの、名がかなの形。
	personNamePartyIntroKana20261226Re = regexp.MustCompile(
		`(?:連合|みらい|の風|緑風会|無所属|の会|[党新])(?:の|、)(` + nameKanaGiven20261226 + `)(?:です|でございます|であります)`,
	)
	// personNameKanaHonorific20261226Re は「俳優・<漢字の姓><かなの名>さん」「<漢字の姓><カタカナの名>先生」。漢字だけの氏名に比べて、
	// 名がかなの氏名は敬称が付いていても見逃していた。
	personNameKanaHonorific20261226Re = regexp.MustCompile(
		`(?:^|[^` + kanji + `])(` + nameKanaGiven20261226 + `)[ ]?(?:さん|先生|氏|ちゃん|選手|監督|議員)`,
	)
	// personNameActs20261226Re は「<氏名>演じる<役名>」「<氏名>が演じる」。演じる人は実在の個人（役名は対象でない）。
	personNameActs20261226Re = namePair20261220(`(?:^|`+notJP20261220+`|[のをは])`, `(?:さん)?が?演じる`)
	// personNameTopicLabel20261226Re は「監督は<氏名>、」「主演は<氏名>。」「講師は<氏名>さん」。
	personNameTopicLabel20261226Re = namePair20261220(
		`(?:監督|主演|脚本|演出|講師|ゲスト|司会)は[、,]?`, `(?:$|[、,。.)]|さん|氏|先生)`,
	)
	// personNameCastParen20261226Re は配役の「<氏名>(<役名>役)」「<氏名>(<役名>役・子ども時代)」。
	personNameCastParen20261226Re = namePair20261220(nameHead20261224, `[ ]?\([^() ]{1,12}役[・、)]`)
	// personNameEvent20261226Re は催しの見出しの「<氏名>トークイベント」「<氏名> 公演」「<氏名>個展」「<氏名>BD2026」。
	personNameEvent20261226Re = namePair20261220(
		nameHead20261224,
		`(?:[ ]?(?:トークイベント|トークショー|サイン会|リサイタル|個展|ワンマンライブ|ソロライブ|バースデー|ディナーショー|カルテット|BD20\d{2})|[ ]公演)`,
	)
	// personNameCreditSlash20261226Re は制作の表示の「翻訳/<氏名>」「写真:<氏名>」。
	personNameCreditSlash20261226Re = namePair20261220(
		`(?:翻訳|写真|構成|司会|イラスト|執筆|取材|聞き手|監修|編集|作画)[ ]?[/:][ ]?`, nameTail20261224,
	)
	// personNameCreditEnglish20261226Re は英語の制作の表示の「text:<氏名>」「Photo:<氏名>」「illustration : <氏名>」。
	personNameCreditEnglish20261226Re = namePair20261220(
		`(?i:illustration|photo|text|writer|movie|interview|author)[ ]?[/:][ ]?`, nameTail20261224,
	)
	// personNameOfficeParen20261226Re は記事の末尾の「(事務局 <氏名>)」「(文責 <氏名>)」。
	personNameOfficeParen20261226Re = namePair20261220(`\((?:事務局|文責|取材・文|記)[ :]{1,2}`, `\)`)
	// personNameLab20261226Re は研究室のページの題名の「<氏名>(<専門>)研究室」。
	personNameLab20261226Re = namePair20261220(nameHead20261224, `[ ]?\([^() ]{2,12}\)[ ]?研究室`)
	// personNameViceTitle20261226Re は「<姓> <名>副理事長の」「<…> <氏名>主任が」のように、職名が氏名に地続きの形。名は最短で取り、「副」を名に含めない。
	personNameViceTitle20261226Re = regexp.MustCompile(
		`(?:^|` + notJP20261220 + `)([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}?)副?(?:理事長|会長|学長|所長|館長|支部長|事務局長)(?:$|の|が|は|より|から|に|を|と)`,
	)

	// memorialTopicRe は、作家・写真家などの氏名が亡くなった人の回顧だと行から分かる語。
	memorialTopicRe = regexp.MustCompile(`生誕|没後|遺作|遺品|追悼|回顧展|記念館|文学館|受賞\d+年|ゆかりの|足跡|偲`)
	// petBirthAfterRe は「<日付>生まれの2代目のメスの猫の」のように、生まれたのが動物だと分かる、日付の後ろ。
	petBirthAfterRe = regexp.MustCompile(`^生まれ[^。、]{0,14}(?:猫|犬|ネコ|イヌ|ワンちゃん|ニャンコ|メス|オス|♂|♀)`)
	// birthdayHeadlineBeforeRe は「<6 字以上の文>お誕生日」の見出しの次の行が投稿日である形の、日付の前。入力欄の
	// 「お誕生日」だけの行の次の行は、生年月日の値なので対象にしない。
	birthdayHeadlineBeforeRe = regexp.MustCompile(`[^\n]{6,}お?誕生日[ ]*\n[ ]*$`)
	// chinesePhoneLabelBeforeRe は中国語（簡体字）の電話番号のラベル。
	chinesePhoneLabelBeforeRe = regexp.MustCompile(`(?:电话|手机|传真)[ ]*[::]?[ ]*$`)

	// NameAffilRosterLineRe は「<氏名>　　<所属・肩書き>」の行（名簿・発表者の表）。値 1 が氏名、値 2 が残り。
	NameAffilRosterLineRe = regexp.MustCompile(
		`^[ ・●○■◆※]*(` + nameSpaced20261220 + `|[` + kanji + `]{3,6})(?:[ ]*\t[ ]*|[ ]{2,})([^ \t].*)$`,
	)
	// rosterRestStopRe は残りの列が統計の数字・生没年・氏名でない表の値の形。
	rosterRestStopRe = regexp.MustCompile(`^(?:[-−△▲¥]?\d[\d,.]*(?:$|[^\d年歳代])|1[0-8]\d{2}|〒|[-－]$|[^\t]{0,20}(?:没|逝去|\(故\)))`)
	// NameLabelListRe は「出演:<氏名>　<氏名>　<氏名>」「参加メンバー:<氏名>・<氏名>」のラベル。直後から氏名の列を読む。
	NameLabelListRe = regexp.MustCompile(
		`(?:声の出演|出演者?|キャスト|CAST|主演|司会|ゲスト|登壇者|パネリスト|審査員|受賞者|メンバー)[ ]?[:\]】〉][ ]?`,
	)
	// NameLabelListItemRe は列の 1 項目（かなの混じる芸名は列をつなぐだけ）。
	NameLabelListItemRe = regexp.MustCompile(`^[ ]*([` + kanji + hiragana + katakana + `ー]{2,9})(?:\([^()]{1,30}\))?(?:[ ]{0,3}[、,/・]|[ ]{1,4}|$)`)
)

// kanaGivenStop20261226 は名の位置に来ても名でない、かなの助詞・語尾・敬称。
var kanaGivenStop20261226 = map[string]bool{
	"とも": true, "なら": true, "から": true, "まで": true, "など": true, "さえ": true, "より": true, "には": true, "とは": true,
	"への": true, "での": true, "たち": true, "さん": true, "くん": true, "さま": true, "ちゃん": true, "こと": true, "もの": true,
	"です": true, "ます": true, "また": true, "とか": true, "のり": true, "みな": true, "サン": true, "クン": true, "チャン": true, "サマ": true,
}

// validKanaGivenName20261226 は「<漢字の姓><かなの名>」を確かめる。漢字の部分が姓の辞書にあって一般語・地名でなく、
// かなの部分が名の辞書（読みを含む）にあること。
func validKanaGivenName20261226(v string) bool {
	v = strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	sur, given := splitLeading(v, isKanjiRune20261226)
	if sur == "" || given == "" || kanaGivenStop20261226[given] || !notOrgName(v) || !notPlaceholderName(v) {
		return false
	}
	if !dict.IsSurname(sur) || dict.IsCommonWord(sur) || dict.IsMunicipalityOrPrefecture(sur) {
		return false
	}
	return dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))
}

// isKanjiRune20261226 は kanji 定数の範囲の文字かを返す。
func isKanjiRune20261226(r rune) bool { return kanjiRune20261226Re.MatchString(string(r)) }

var kanjiRune20261226Re = regexp.MustCompile(`^[` + kanji + `]$`)

// validLongName20261226 は validMarkedName に加えて、区切りの無い値に 4 字以上を求める（3 字の姓「長谷山」「小早川」と
// 地名を採らないため。手がかりが弱い形に使う）。
func validLongName20261226(v string) bool {
	return (strings.Contains(v, " ") || utf8.RuneCountInString(v) >= 4) && validMarkedName(v)
}

// isBroadcastOrParkingWord は「【生中継】」「駐車場 有」（店舗案内の設備の行）かを返す。辞書の姓・名に割れるが氏名ではない
// （2026-12-26 に公開文書 5,121 件で実測した偽陽性）。
func isBroadcastOrParkingWord(v string) bool {
	return strings.HasSuffix(v, "中継") || strings.HasPrefix(v, "駐車場")
}

// rejectMemorialTopic は rejectMemorialOrRoleName に加えて、回顧の文（memorialTopicRe）の氏名を棄却する。
func rejectMemorialTopic(line string, start, end int) bool {
	lo, hi := physicalLineBounds(line, start, end)
	return rejectMemorialOrRoleName(line, start, end) && !memorialTopicRe.MatchString(line[lo:hi])
}

// rejectPetOrPostDate は jp-birthdate の値が、動物の生まれた日か、「お誕生日」で終わる見出しの次の行の投稿日のときに
// 棄却する（どちらも 2026-12-26 に公開文書 5,121 件で実測した偽陽性。生存する個人の生年月日ではない）。
func rejectPetOrPostDate(line string, start, end int) bool {
	return !petBirthAfterRe.MatchString(line[end:]) && !birthdayHeadlineBeforeRe.MatchString(line[:start])
}

// rejectChinesePhoneLabel は 12 桁の数字の直前が中国語の電話番号のラベルのときに棄却する（中国の固定電話は
// 市外局番を含めて 11〜12 桁で、検査用数字が偶然合うとマイナンバーに見える。2026-12-26 に実測した偽陽性）。
func rejectChinesePhoneLabel(line string, start, _ int) bool {
	return !chinesePhoneLabelBeforeRe.MatchString(line[:start])
}

// ValidRosterRest は NameAffilRosterLineRe の残りの列が、所属・肩書きとみてよい形かを確かめる。
func ValidRosterRest(rest string) bool {
	return !rosterRestStopRe.MatchString(rest) && !ValidAdjacentCueName(strings.TrimSpace(rest))
}

// ValidRosterLineName は名簿の行の氏名を確かめる（区切りの無い 3 字は、地名・一般語の語尾を除く）。
func ValidRosterLineName(v string) bool {
	return ValidNameListItem(v) && validMarkedName(v)
}
