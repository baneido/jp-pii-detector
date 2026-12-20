package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-20 の公開文書 9,608 件の人手確認（国会会議録 134 件・オープンデータ CSV 170 件・裁判例 80 件・
// 公開 Q&A 164 件を含む）で、既定モードのルールが取りこぼしていた氏名の形と、生年月日のルールが亡くなった人の
// 日付を拾っていた形の棄却。氏名はどれも、姓名辞書の完全分割（空白区切りなら姓・名とも辞書）で確かめる
// （validBareContextName）。

// titleAfterGluedName は氏名の直後に付く職名・敬称（「<氏名>教授」「<氏名>記者」「<氏名>プロ」）。
const titleAfterGluedName = personTitleWords + `|記者|選手|プロ|弁護士|医師|監督|先生|アナウンサー`

// performerPartWords は出演者の一覧で氏名の後ろの括弧に入る楽器・声種・役割。
const performerPartWords = `ピアノ|ヴァイオリン|バイオリン|ヴィオラ|ビオラ|チェロ|コントラバス|フルート|クラリネット|オーボエ|ファゴット|` +
	`サックス|サクソフォン|サクソフォーン|トランペット|トロンボーン|ホルン|チューバ|ユーフォニアム|マリンバ|パーカッション|打楽器|` +
	`ドラムス|ドラム|ギター|ベース|ボーカル|ヴォーカル|メゾソプラノ|ソプラノ|アルト|テノール|バリトン|指揮|司会|箏|三味線|尺八|` +
	`二胡|ハープ|オルガン|チェンバロ|語り|朗読|作曲|編曲`

// bareParenTitleWords は氏名の後ろの括弧に単独で入る役職（「<氏名>（准教授）が担当」「<氏名>（支部長）」）。
const bareParenTitleWords = `名誉教授|特任教授|客員教授|准教授|教授|講師|助教|支部長|本部長|部長|課長|副会長|会長|代表幹事|幹事長|幹事|` +
	`代表理事|理事長|理事|事務局長|委員長|院長|校長|館長|所長|社長|監督|主将|団長|座長|議長|代表`

const (
	nameUnspaced20261220 = `[` + kanji + `]{3,6}`
	nameSpaced20261220   = `[` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}`
	// notJP20261220 は漢字・ひらがな・カタカナ以外の 1 字（記号・英数字・空白・タブ）。
	notJP20261220 = `[^` + kanji + hiragana + katakana + `]`
)

var (
	// personNameGluedTitleSymbolTailRe は見出し・一覧の「<氏名>教授【プレスリリース】」「工学部・<氏名>教授<日付>」
	// 「（東京・渋谷区、<氏名>社長）は」「<氏名>院長のもと」「<氏名>記者の予想会」「<氏名>プロが 2 位」
	// 「委員長の<氏名>先生より」「<氏名> 選手」。区切りのない氏名に職名が直結し、その後ろが記号・英数字・行末・
	// 助詞の形。「<氏名>教授が受賞」のように後ろが決まった助詞・語の形は拾っていたが、後ろが記号・数字・行末の形と、
	// 「記者」「プロ」「選手」などの語は全モードで見逃していた。
	personNameGluedTitleSymbolTailRe = regexp.MustCompile(
		`(?:^|` + notJP20261220 + `|[のはがとをにもや])(` + nameUnspaced20261220 + `?)[ ]?(?:` + titleAfterGluedName + `)` +
			`(?:$|` + notJP20261220 + `|[のがはとをにもへや]|より|から|ら[がはのとを])`,
	)
	// personNameCreditColonLabelRe は公演・番組・記事のクレジットの「出演：<氏名>」「演出：<氏名>＠<劇場>」
	// 「（原作：<氏名>、制作：…）」「監修：<氏名>（<所属>）」「MC：<氏名> 氏」。「撮影：」「脚本：」「舞台監督：」などは
	// 拾っていたが、これらのラベルは語彙に無く、全モードで見逃していた。
	personNameCreditColonLabelRe = namePair20261220(
		`(?:出演|主演|演出|原作|原案|監修|構成|翻訳|写真|取材|著者|編者|訳者|担当|責任者|研究代表者|コーディネーター|モデレーター|`+
			`ファシリテーター|ナビゲーター|ナレーター|ナレーション|MC)[ ]?[：:][ ]?`,
		`(?:$|`+notJP20261220+`|氏|さん|プロ(?:$|[^`+katakana+`]))`,
	)
	// personNameCreditSpaceLabelRe は奥付・掲示の「著者　<氏名>」「写真　<氏名>」「訳 <氏名>」「担当 <氏名>」
	// 「動物取扱責任者 <氏名>」「（研究代表者<氏名>）」。ラベルと氏名の間がコロンでなく空白（か、区切りなし）の形。
	// 「写真」「訳」「担当」は語の一部にもなるので、行頭・空白・括弧の後ろに限る。
	personNameCreditSpaceLabelRe = namePair20261220(
		`(?:(?:著者|訳者|撮影者|責任者|研究代表者|担当者|文責)[ ]{0,3}|(?:^|[ \t（(【])(?:写真|訳|担当)[ ]{1,3})`,
		`(?:$|[ \t（(,、）)])`,
	)
	// personNameRoleWordGluedHonorificRe は催しの案内の「コーディネーター<姓>　<名> 氏」。カタカナの役割の語に氏名が
	// 直結し、敬称で終わる形。全モードで見逃していた。
	personNameRoleWordGluedHonorificRe = namePair20261220(
		`(?:コーディネーター|モデレーター|ファシリテーター|パネリスト|パネラー|ナビゲーター|コメンテーター)[ ]?`,
		`[ ]?(?:氏|さん|先生)(?:$|[^`+kanji+`])`,
	)
	// personNameTitleSpaceNameParenRe は沿革・奥付の「初代会長　<氏名>（会員 <人数> 名）」「<医院名>院長　<氏名>（<資格>）」。
	// 職名・空白 1 つ・区切りのない氏名の後ろが括弧の形。全モードで見逃していた。
	personNameTitleSpaceNameParenRe = regexp.MustCompile(
		`(?:` + letterSpacedTitleWords + `|院長|館長|所長|学長)[ ](` + nameUnspaced20261220 + `)[（(]`,
	)
	// personNameParenPerformerPartRe は演奏会の案内の「<氏名>（フルート）<氏名>（クラリネット）」「<氏名>(テノール)」
	// 「<氏名>（ボーカル・ピアノ）」。氏名の直後の括弧に楽器・声種が入る形。ラベル（出演：）の無い一覧は全モードで
	// 見逃していた。
	personNameParenPerformerPartRe = namePair20261220(
		`(?:^|`+notJP20261220+`)`,
		`[ ]?[（(](?:`+performerPartWords+`)(?:[・／/、,＆&][^（()）]{1,14})?[）)]`,
	)
	// personNameParenBareTitleRe は「本学の作業療法士 <姓>　<名>（准教授）が担当」「<氏名>（代表幹事）より贈賞」
	// 「<姓>　<名>（支部長）」。氏名の直後の括弧に役職だけが入る形。括弧の中に所属が付く形（<大学名>教授）は
	// 拾っていたが、役職だけの形は全モードで見逃していた。
	personNameParenBareTitleRe = namePair20261220(
		`(?:^|`+notJP20261220+`|[のはがとをにも])`,
		`[ ]?[（(](?:`+bareParenTitleWords+`)[）)]`,
	)
	// personNameSpaceProfileRe は演奏家・講師の紹介ページの題名「<氏名> プロフィール」「【<氏名>　プロフィール】」。
	// 行頭か括弧の後ろの氏名・空白・「プロフィール」。「<氏名> 選手プロフィール」は拾っていたが、「選手」の無い形は
	// 全モードで見逃していた。
	personNameSpaceProfileRe = namePair20261220(
		`(?:^|[【\[「｜|])[ ]?`,
		`[ ]プロフィール`,
	)
	// personNameAuthorChoRe は図書の一覧・引用の「<氏名>著（<出版社>）」「<姓> <名>著      <書名>」「発行の<氏名>著「…」」。
	// 氏名に「著」が直結し、その後ろが漢字・かな以外の形（「著者」「著作」「著しい」を除く）。「著：<氏名>」は拾っていたが、
	// 氏名が先の形は全モードで見逃していた。
	personNameAuthorChoRe = namePair20261220(
		`(?:^|`+notJP20261220+`|[のと])`,
		`[ ]?(?:編著|共著|著)(?:$|`+notJP20261220+`)`,
	)
	// personNameSanTopicTailRe は催しの案内の「<日付>（<曜日>）<氏名>さんお話会」「<氏名>さんトークショー」。
	// 「<氏名>さん」の後ろが催しの語（お話会・トーク・インタビュー・講演会）の形。後ろが助詞・記号の形は拾っていたが、
	// この形は既定モードで見逃していた（行末の「<氏名>さん」は、これまでどおり高再現率モードの範囲）。
	personNameSanTopicTailRe = regexp.MustCompile(
		`(?:^|` + notJP20261220 + `|[のはがとをにもや])(` + nameUnspaced20261220 + `)さん(?:お話|トーク|インタビュー|講演)`,
	)

	// deceasedSubjectBeforeDateRe は裁判例の「亡Ｄは，<生年月日>生まれの女性であり」。日付の前の主語が「亡」で始まる。
	deceasedSubjectBeforeDateRe = regexp.MustCompile(`亡[^ 、,，。]{1,8}は[、,，]?[ ]?$`)
	// deathAfterDateRe は日付の直後の「没」「逝去」や、没年へ続く範囲（「<生年月日> 没…」「<生年月日>～<没年>」）。
	deathAfterDateRe = regexp.MustCompile(
		`^(?:生まれ|生)?[ ]{0,3}(?:没|歿|逝去|死去|永眠|[~〜～\-－–—][ ]?(?:(?:1[89]|20)\d{2}|明治|大正|昭和|平成|令和))`,
	)
)

// namePair20261220 は、氏名の部分だけが違う 2 つの正規表現（空白区切りの「<姓> <名>」と、区切りのない氏名）を作る。
// 1 つにまとめると、「<氏名> 氏」の「<氏名> 氏」を空白区切りの値として先に取り、検証で落ちて後ろの形を試さない。
func namePair20261220(prefix, suffix string) [2]*regexp.Regexp {
	return [2]*regexp.Regexp{
		regexp.MustCompile(prefix + `(` + nameSpaced20261220 + `)` + suffix),
		regexp.MustCompile(prefix + `(` + nameUnspaced20261220 + `)` + suffix),
	}
}

// rejectDeceasedBirthdate は jp-birthdate の値が、亡くなった人の生年月日だと文面から分かる形を棄却する
// （「亡Ｄは，<日付>生まれの女性であり」「生年月日 <日付> 没…」「<日付>～<没年>」。2026-12-20 に裁判例と
// 音楽家の紹介ページで実測した偽陽性。個人情報保護法の個人情報は生存する個人に関する情報）。
func rejectDeceasedBirthdate(line string, start, end int) bool {
	lo := strings.LastIndex(line[:start], "\n") + 1
	return !deceasedSubjectBeforeDateRe.MatchString(line[lo:start]) && !deathAfterDateRe.MatchString(line[end:])
}

// titlePrefixCharTails は職名の前に付く語（「准教授」「元監督」「副会長」「前社長」「栄誉教授」）。値がこれで終わるときは、
// 「<姓>准教授」の「<姓>准」のように、姓 + 職名の頭の字を氏名として切り出した候補なので採らない。
var titlePrefixCharTails = []string{"准", "元", "前", "副", "現", "故", "新", "栄誉", "名誉", "特任", "客員", "特命", "主任", "専任", "兼任",
	"担当", "代行", "代理", "補佐", "首席", "上席", "主席", "常勤"}

// orgSuffixCharTails は組織・施設の名前の末尾の字（「<…>館社長」「<…>堂会長」）。値がこれで終わるときは、
// 社名・施設名 + 職名の並びなので採らない。
var orgSuffixCharTails = []string{"館", "社", "店", "堂", "屋", "園", "院", "会", "所", "部", "課", "局", "組", "団", "校", "寺", "庁", "省", "塾", "荘", "座", "党", "派", "軍"}

// ministryStemTails は「<姓>大蔵大臣」「<姓>厚生大臣」の省の名前。値がこれで終わり、直後が「大臣」「長官」「政務官」の
// ときは、姓 + 省の名前を氏名として切り出した候補なので採らない。
var ministryStemTails = []string{"大蔵", "厚生", "外務", "文部", "法務", "農林", "通産", "運輸", "郵政", "労働", "建設", "自治", "総理",
	"防衛", "財務", "国務", "環境", "総務", "経産", "国交", "内閣", "復興", "農水", "文科", "厚労", "担当", "官房", "通商"}

var (
	ministerTitleAfterRe  = regexp.MustCompile(`^[ ]?(?:副?大臣|長官|政務官|次官)`)
	localHeadTitleAfterRe = regexp.MustCompile(`^[ ]?副?(?:市長|知事|町長|村長|区長)`)
	academicTitleAfterRe  = regexp.MustCompile(`^[ ]?(?:副?学長|総長|名誉教授|特任教授|客員教授|准教授|教授|講師|助教|大学院生|病院長)`)
	// memorialPrefixBeforeRe は氏名の直前の「追悼・」「故・」「故 」。亡くなった人だと文面から分かる。
	memorialPrefixBeforeRe = regexp.MustCompile(`(?:追悼|故)[ ・:：]?$`)
	// roleNameAfterRe は氏名の直後の「 役」（「主演：<役名> 役」。演じた役の名前で、個人の氏名ではない）。
	roleNameAfterRe = regexp.MustCompile(`^[ ]?役(?:$|[^` + kanji + `])`)
)

func hasAnySuffix(v string, tails []string) bool {
	for _, t := range tails {
		if strings.HasSuffix(v, t) {
			return true
		}
	}
	return false
}

// rejectMemorialOrRoleName は、2026-12-20 に足した氏名のパターンに共通の棄却。氏名の直前が「追悼・」「故・」の形
// （亡くなった人。個人情報保護法の個人情報は生存する個人に関する情報）と、直後が「 役」の形（役の名前）を採らない。
func rejectMemorialOrRoleName(line string, start, end int) bool {
	lo := strings.LastIndex(line[:start], "\n") + 1
	return !memorialPrefixBeforeRe.MatchString(line[lo:start]) && !roleNameAfterRe.MatchString(line[end:])
}

// rejectGluedTitleFragment は personNameGluedTitleSymbolTailRe の値が、姓 + 職名の頭の字（「<姓>准」教授、「<姓>元」監督）、
// 姓 + 省の名前（「<姓>大蔵」大臣）、市区町村の名前（「<市名>」市長）、社名・施設名（「<…>館」社長）、大学の略称
// （「<…>大」学長）のときに棄却する（いずれも 2026-12-20 に公開文書 9,608 件で実測した偽陽性）。
func rejectGluedTitleFragment(line string, start, end int) bool {
	if !rejectMemorialOrRoleName(line, start, end) {
		return false
	}
	v := line[start:end]
	after := line[end:]
	if hasAnySuffix(v, titlePrefixCharTails) || hasAnySuffix(v, orgSuffixCharTails) || strings.Contains(v, "大学") {
		return false
	}
	// 「<大学名>助教授」の「<…>助」+「教授」。
	if strings.HasSuffix(v, "助") && strings.HasPrefix(strings.TrimLeft(after, " "), "教") {
		return false
	}
	// 「<町名>町会長」「<町名>町教育長」の町名。
	if !rejectTownAssocTitle(line, start, end) {
		return false
	}
	if ministerTitleAfterRe.MatchString(after) && hasAnySuffix(v, ministryStemTails) {
		return false
	}
	if localHeadTitleAfterRe.MatchString(after) {
		for _, suf := range []string{"", "市", "町", "村", "区", "県", "府", "都"} {
			if dict.IsMunicipalityOrPrefecture(v + suf) {
				return false
			}
		}
	}
	if strings.HasSuffix(v, "大") && academicTitleAfterRe.MatchString(after) {
		stem := strings.TrimSuffix(v, "大")
		if utf8.RuneCountInString(stem) == 2 || dict.IsMunicipalityOrPrefecture(stem) || dict.IsMunicipalityOrPrefecture(stem+"県") ||
			dict.IsMunicipalityOrPrefecture(stem+"市") {
			return false
		}
	}
	return true
}
