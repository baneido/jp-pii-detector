package rule

import (
	"regexp"
	"strings"
)

// 2026-12-28 の公開文書の人手確認で、既定モードのルールが取りこぼしていた氏名の形。値はどれも strictName20261228
// （姓・名とも辞書にあり一般語でない 4 字以上、空白区切りなら姓・名とも辞書）で確かめる。

const (
	// jpWord20261228 は「<所属>・<氏名>」の所属に使う、日本語・英数字の並び。
	jpWord20261228 = `[` + kanji + hiragana + katakana + `A-Za-z0-9]{2}`
	// afterName20261228 は氏名の直後（行末・記号・空白か、氏名に続く助詞・敬称）。
	afterName20261228 = `(?:$|` + notJP20261220 + `|[がをにらはもと]|の[^` + hiragana + `]|さん|選手|投手|アナ|コーチ)`
	// occupationTail20261228 は「<氏名>　<所属と肩書き>」の行の末尾の肩書き。
	occupationTail20261228 = `牧師|住職|司祭|神父|宮司|評論家|学者|伝道師|議員|ライター|校長|園長|院長|館長|弁護士|税理士|医師|作家|記者|研究者|研究員|教授|准教授|講師|編集長|編集委員|アナリスト|エコノミスト`
)

var (
	// nameStop20261228 は辞書の姓 + 名に割れるが氏名でない語の末尾（道路・学校・施設・区域・開発の語）。
	nameStop20261228 = []string{
		"大路", "小路", "明誠", "徳栄", "商業", "工業", "学院", "球場", "球団", "全域", "方面", "地方", "県内", "市内", "区内", "病院", "空港",
		"知識", "拡大", "開拓", "共生", "風月", "禅師", "野菜", "町内", "市子", "海岸", "公園", "高原", "観光", "会館", "山荘", "立飛", "八方", "第一", "第二", "大市", "氏", "五岳",
	}
	// historicalPersons20261228 は、公開文書の歴史・大河ドラマの記事と目次で実測した、広く知られた歴史上の人物と故人。
	// 個人情報は生存する個人に関する情報なので、手がかりの弱い形では氏名として報告しない。
	historicalPersons20261228 = map[string]bool{
		"井伊直弼": true, "井伊直政": true, "井伊直亮": true, "徳川吉宗": true, "徳川斉昭": true, "徳川慶喜": true, "徳川秀忠": true, "徳川家光": true, "徳川綱吉": true,
		"松平定信": true, "松平容保": true, "田沼意次": true, "本多正信": true, "本多正純": true, "渡辺崋山": true, "高野長英": true, "鳥居耀蔵": true,
		"真田幸村": true, "島津義久": true, "島津斉彬": true, "沖田総司": true, "土方歳三": true, "清水次郎長": true, "上野彦馬": true, "荻野吟子": true,
		"小栗上野介": true, "小栗忠順": true, "栗本鋤雲": true, "西郷隆盛": true, "徳川光圀": true, "坂本龍馬": true, "豊臣秀吉": true, "織田信長": true, "宮沢賢治": true, "松下幸之助": true, "本田宗一郎": true, "大倉喜八郎": true, "藤田傳三郎": true, "田中絹代": true, "黒田官兵衛": true,
		"前田利家": true, "山本五十六": true, "板垣退助": true, "江戸川乱歩": true, "谷崎潤一郎": true, "三島由紀夫": true, "北原白秋": true, "竹久夢二": true,
		"岡倉天心": true, "岩崎弥太郎": true, "小林一三": true, "榎本武揚": true, "依田勉三": true, "小田氏治": true, "土岐頼兼": true, "土岐頼元": true, "浦島太郎": true, "横山大観": true, "黒田清輝": true, "新渡戸稲造": true, "野口英世": true, "北里柴三郎": true, "南方熊楠": true, "柳田國男": true,
	}
	// roleplayAroundRe は、値が登場人物・亡くなった人の名前だと行から分かる語（「役：<役名>」「演・<俳優名>」の行は別に扱う）。
	roleplayAroundRe = regexp.MustCompile(`主人公|ヒロイン|原作漫画では|鬼滅|逝去|永眠|追悼|死去|訃報|亡くな|故人|享年|生家|の生涯|ゆかりの|登場人物|キャラクター`)
	// actorParenAfterRe は「<役名>(演・<俳優名>)」の役名の直後。
	actorParenAfterRe = regexp.MustCompile(`^[ ]?\([^()]{0,24}演[・:/]`)

	// characterBeforeRe は「<俳優名>が演じる<役名>」。役名は氏名ではない（「<役名>を演じる<俳優名>」は俳優名なので対象外）。
	characterBeforeRe = regexp.MustCompile(`が演じ(?:る|た)$`)

	// personNameBookRole20261228Re は図書館の図書リストの「<姓> <名>∥著」「<氏名>ほか∥編」。
	personNameBookRole20261228Re = regexp.MustCompile(`(?:^|[ 　\t、,])(` + nameSpaced20261220 + `)(?:ほか)?[ ]?[∥‖][ ]?(?:\[?[著編監絵訳文作写画撰]|さく|え|ぶん|やく|イラスト)`)
	// personNameAffilDot20261228Re は記事の見出しの「<グループ・学校・球団・職業>・<氏名>、」「…・<氏名>「」「…・<氏名>が」。
	personNameAffilDot20261228Re = regexp.MustCompile(jpWord20261228 + `・(` + nameLong20261227 + `)(?:[「『、,&×!|]|[がをにらはも]|の[^` + hiragana + `\n]|と[^` + hiragana + `\n]|さん|[ ](?:選手|[^\s` + kanji + `]|$))`)
	// personNameHeadComma20261228Re は見出しの先頭の「<氏名>、<出来事>」。氏名だけが並ぶ列は scanDelimitedNameLists が扱う。
	personNameHeadComma20261228Re = regexp.MustCompile(`(?:^[ ]*|】[ ]?|」[ ])(` + nameLong20261227 + `)、[^、\n]{6}`)
	// personNameHeadSubject20261228Re は見出しの先頭の「<氏名>が<出来事>」「<氏名>はなぜ」「<氏名>も「」。
	personNameHeadSubject20261228Re = regexp.MustCompile(`(?:^[ ]*|】[ ]?)(` + nameLong20261227 + `)(?:が[^。、\n丘原浜台峰崎池谷][^。、\n]{4}|はなぜ|は[｢「]|も[｢「])`)
	// personNameHeadSan20261228Re は見出しの先頭の「<氏名>さん<出来事>」。「<氏名>さん」だけの行は、これまでどおり報告しない。
	personNameHeadSan20261228Re = regexp.MustCompile(`(?:^[ ]*|】[ ]?)(` + nameLong20261227 + `)(?:さん|氏|選手)(?:[^` + hiragana + `\s名族子][^\s]{5}|[がのをにはも、][^\s]{5})`)
	// personNameAsk20261228Re は「<氏名>に聞く」「<氏名>にインタビュー」。
	personNameAsk20261228Re = regexp.MustCompile(`(?:^|` + notJP20261220 + `|の|は)(` + nameLong20261227 + `)に(?:聞く|聞いた|訊く|きく|インタビュー|直撃|密着)`)
	// personNameQuoteMid20261228Re は記事の題名の途中の「】<氏名>「<発言>」」「。<氏名>『<題名>』」と、文献の「[2] <氏名>『<書名>』」。
	personNameQuoteMid20261228Re = regexp.MustCompile(`[】\]。!?|/・][ ]?(` + nameLong20261227 + `)[「『｢]`)
	// personNameCitation20261228Re は参考文献の「<氏名>(2025)「<題名>」」「<氏名>・<氏名>監訳」。
	personNameCitation20261228Re   = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)[ ]?\((?:19|20)\d\d[a-z]?(?:年)?\)`)
	personNameTranslator20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)(?:・[^・、。\s]{2,8}){0,3}(?:監訳|編著|共著|共編|編訳)`)
	// personNameCreditSlash20261228Re は雑誌のスタッフ欄の「モデル/<氏名>」「写真・<氏名>」「取材、文・<氏名>」「再構成/<氏名>」。
	personNameCreditSlash20261228Re = regexp.MustCompile(
		`(?:^|[^` + kanji + `])(?:撮影|写真|文|取材|構成|再構成|編集|モデル|ヘアメイク|メイク|スタイリスト|スタイリング|イラスト|デザイン|監修|ドライバー|翻訳)[ ]?[/・:][ ]?(` + nameAny20261227 + `)(?:$|` + notJP20261220 + `)`,
	)
	// personNameEnglishCredit20261228Re は楽曲・雑誌の英語の役割の「Mastered By – <氏名>」「EDITOR: <氏名>」「Key.:<氏名>(」。
	personNameEnglishCredit20261228Re = regexp.MustCompile(`(?:(?:[A-Za-z.]{2}|[A-Za-z]\])[ ]?[–—]|[ ]-[ ]|(?i:editor|writer|photo(?:grapher)?|text|model|stylist|director|key\.|vocals?|guitar|bass|drums|piano|(?:music|lyrics|arrangement)[ ]?)[ ]?:)[ ]?(` + nameAny20261227 + `)[ ]?(?:$|[(/,、])`)
	// personNameHereinafter20261228Re は対談の「<氏名>(以下、<姓>)」。
	personNameHereinafter20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameAny20261227 + `)(?:さん|氏)?[ ]?\(以下、?[^()]{1,8}\)`)
	// personNameOccupationTail20261228Re は寄稿者の一覧の行「<氏名>　<寺の名前>住職」「<姓>　<名>　<市>議会議員」。
	personNameOccupationTail20261228Re = regexp.MustCompile(`^[ ]*(` + nameAny20261227 + `)[ ]{1,3}[^\s、。]{0,24}(?:` + occupationTail20261228 + `)[ ]*(?:\([^()]{1,24}\))?[ ]*$`)
	// personNameTitleGap20261228Re は「司会  <氏名>」「副牧師　<氏名>」のように、肩書きと氏名の間が空白の形。
	personNameTitleGap20261228Re = regexp.MustCompile(`(?:牧師|司会|座長|伴奏|独奏|指揮|語り手?|聞き手)[ ]{1,4}(` + nameLong20261227 + `)(?:$|` + notJP20261220 + `)`)
	// personNameLetterSpacedTitle20261228Re は字間を空けた肩書きの「班 長 <姓>   <名>」。
	personNameLetterSpacedTitle20261228Re = regexp.MustCompile(`(?:[班座会所園校館院局部課室]|委[ ]員|組[ ]合)[ ]長[ ]{1,8}([` + kanji + `]{1,3}[ ]{1,4}[` + kanji + `]{1,3})[ ]*$`)
	// personNameAmongPlural20261228Re は文の中の「<氏名>や<氏名>ら」「<氏名>らが」。
	personNameAmongPlural20261228Re = regexp.MustCompile(`(?:^|` + notJP20261220 + `|[やとのるた])(` + nameLong20261227 + `)(?:ら[がのはをもとに、若先\d]|ら[^` + hiragana + `\s]|といった|なども)`)
	personNameEtc20261228Re         = regexp.MustCompile(`[やと、](` + nameLong20261227 + `)(?:など|ほか)[^\s]`)
	// personNameActor20261228Re は「(演・<氏名>)」「演じるのは<氏名>」。
	personNameActor20261228Re = regexp.MustCompile(`(?:[(/]演[・:/]|を演じる(?:のは)?)(` + nameLong20261227 + `)(?:$|` + notJP20261220 + `|さん|[がらはの])`)
	// personNameUnitOf20261228Re は「元<グループ名>.の<氏名>&」「は<氏名>&<氏名>が」。
	personNameUnitOf20261228Re = regexp.MustCompile(`(?:[A-Za-z0-9.!?)」』]の|[はがの])(` + nameLong20261227 + `)[&×]`)
	// personNameAce20261228Re は試合の記事の「エース<氏名>が」「ドラ1<氏名>投手」「ナンバー9<氏名>が」。
	personNameAce20261228Re = regexp.MustCompile(`(?:エース|ストライカー|主砲|守護神|ドラフト?\d位?|ナンバー\d{1,2}|バイエルン|ランナー)(` + nameLong20261227 + `)` + afterName20261228)
	// personNameAthlete20261228Re は敬称の代わりの肩書きが直後に付く「<氏名>コーチ」「<氏名>アナ」「の<氏名>投手」。
	personNameAthlete20261228Re = regexp.MustCompile(`(?:^|` + notJP20261220 + `|[のたるやと])(` + nameLong20261227 + `)[ ]?(?:フィジカル|ヘッド|GK)?(?:コーチ|アナウンサー|アナ(?:$|[^` + katakana + `])|投手|捕手|騎手|主将|\([ぁ-ん]{1,6}\)主将)`)
	// personNameVersus20261228Re は対戦カードの「<氏名>vs」。
	personNameVersus20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)[ ]?(?i:vs)\.?[ ]?[^\s]{2}`)
	// personNameFamily20261228Re は「<氏名>の妻・<氏名>、」の 1 人目。2 人目は personNameAffilDot20261228Re で拾う。
	personNameFamily20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)の(?:妻|夫|息子|娘|長男|長女|次男|次女|弟|妹|兄|姉|母|父)[・のが、]`)
	// personNameEmbedPost20261228Re は埋め込みの投稿の署名「— <氏名>｜<肩書き> (@…)」「— <氏名>@<…>」。
	personNameEmbedPost20261228Re = regexp.MustCompile(`^[ ]*[–—-][ ]?(` + nameAny20261227 + `)[ ]?[|@(/]`)
	// personNameParenLine20261228Re は記事の末尾の署名の行「(<氏名>)」。
	personNameParenLine20261228Re = regexp.MustCompile(`^[ ]*\((` + nameLong20261227 + `)\)[ ]*$`)
	// personNameAwardGap20261228Re は所属事務所のお知らせの「<氏名>　<…>受賞!」「<氏名> <…>に出演」。
	personNameAwardGap20261228Re = regexp.MustCompile(`(?:^|>[ ]?)[ ]*(` + nameLong20261227 + `)[ ][^\s].{3,40}(?:受賞|出演|登場|発売|決定|掲載|就任|優勝|入団|内定)`)
	// personNameCast20261228Re は配役の一覧の行「<役名>:<氏名>」と「<役名>役:<氏名>さん」。
	personNameCast20261228Re = regexp.MustCompile(`(?:^[ ]*[` + kanji + hiragana + katakana + `ー・]{2,14}|[` + kanji + hiragana + katakana + `]役|[)/]演)[ ]?:[ ]?(` + nameLong20261227 + `)(?:さん)?[ ]*(?:$|\([^()]{1,24}\)[ ]*$)`)
	// castKeyRe は配役・スタッフの一覧の左側だと分かる語。
	castKeyRe = regexp.MustCompile(`(?:役|演|設計|監督|演奏|語り手?|声優|表紙|本名|特集|協力)[ ]?:[ ]?$`)
	// personNameWith20261228Re は「<氏名>と一緒に」。
	personNameWith20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)(?:と一緒に|とともに|と共に)`)
	// personNameAffilDotSpaced20261228Re は「<グループ名>・<姓> <名>、」「…・<姓> <名>「」。
	personNameAffilDotSpaced20261228Re = regexp.MustCompile(jpWord20261228 + `・(` + nameSpaced20261220 + `)[「『、,&×]`)
	// personNameJobOf20261228Re は紹介の文の「ミュージシャンの<氏名>、」「俳優の<氏名>と」「バーテンダーの<氏名>が」。
	personNameJobOf20261228Re = regexp.MustCompile(
		`(?:俳優|女優|歌手|声優|タレント|芸人|小説家|漫画家|脚本家|ミュージシャン|バーテンダー|シェフ|ソムリエ|選手|騎手|棋士|コーチ|アシスタント|日本代表|エース|アートディレクター|ディレクター|プロデューサー|ハンター|バンカー)[の、]?(` +
			nameLong20261227 + `)(?:$|` + notJP20261220 + `|[がをにはも]|と[^` + hiragana + `]|さん)`,
	)
	// personNameLatinHead20261228Re は「<英字のグループ名><氏名>、」「…<氏名>の"」「…<氏名>が」。
	personNameLatinHead20261228Re = regexp.MustCompile(`[A-Za-z]{2}[ ]?(` + nameLong20261227 + `)(?:[、「『]|の["“”「『]|が[^\s])`)
	// personNameTilde20261228Re は記事の題名の末尾の「~<氏名>~」。
	personNameTilde20261228Re = regexp.MustCompile(`[~〜][ ]?(` + nameLong20261227 + `)[ ]?[~〜]`)
	// personNameHeadParen20261228Re は「<氏名>(心理学博士)」「<氏名>(フリーランス)」。
	personNameHeadParen20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameAny20261227 + `)[ ]?\([^()]{0,30}(?:博士|学者|科長|室長|フリーランス|編集者|アナリスト|実業家|起業家|料理家|園芸家|現・[^()]{1,16})[^()]{0,6}\)`)
	// personNameHeadObject20261228Re は記事の見出しの途中の「。<氏名>を<…>」「】<氏名>を」「! <氏名>が」。
	personNameHeadObject20261228Re = regexp.MustCompile(`(?:[】!?。…][ ]?|[^\s][ ])(` + nameLong20261227 + `)[がをにも][^\s]{4}`)
	// personNameSeriesTitle20261228Re は連載・講座の題名の行「<氏名>の<…>教室」。短い行だけを対象にする。
	personNameSeriesTitle20261228Re = regexp.MustCompile(`^[ ]*(` + nameLong20261227 + `)の[ ]?[^\s、。]{2,22}[ ]*$`)
	// personNameThree20261228Re は 3 字の氏名も採る、手がかりの強い形「<氏名>の妻・<氏名>、」「<氏名>と一緒に」「Guitar – <氏名>」。
	personNameThree20261228Re     = regexp.MustCompile(`(?:の(?:妻|夫|息子|娘|長男|長女|弟|妹|兄|姉)・|[A-Za-z]{3}[ ][–—][ ])([` + kanji + `]{3})(?:$|` + notJP20261220 + `|[がはの])`)
	personNameThreeWith20261228Re = regexp.MustCompile(nameHead20261224 + `([` + kanji + `]{3})と一緒に`)

	// personNamePairSlash20261228Re はダブルスの組・共著の「<氏名>/<氏名>(<所属>)」の 1 人目と 2 人目。
	personNamePairSlashHead20261228Re = regexp.MustCompile(`(?:^|[ 　・、☆●○(,\d〕】])[ ]?(` + nameLong20261227 + `)(?:\([右左]\))?/[` + kanji + `][` + kanji + hiragana + katakana + `]{2,5}(?:\(|$|[^` + kanji + hiragana + katakana + `])`)
	personNamePairSlashTail20261228Re = regexp.MustCompile(`[` + kanji + `][` + kanji + hiragana + katakana + `]{2,5}(?:\([右左]\))?/(` + nameLong20261227 + `)\([^()]{2,30}\)`)
	// personNameElection20261228Re は選挙の結果の「当　<得票>　<氏名>　<年齢>　無新」。
	personNameElection20261228Re = regexp.MustCompile(`(?:^|[ \t])([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{4,6})[ \t]{1,4}\d{2}[ \t]{1,4}[` + kanji + `]{1,5}[新前現元](?:$|[^` + kanji + `])`)
	// personNameKun20261228Re は子どもの大会の記事の「<氏名>くん<氏名>くんペア」。
	personNameKun20261228Re = regexp.MustCompile(`(?:^|` + notJP20261220 + `|[はとがのを]|くん)(` + nameLong20261227 + `)くん`)
	// personNameAccused20261228Re は事件の記事の「<氏名>被告」「<氏名>容疑者」。
	personNameAccused20261228Re = regexp.MustCompile(`(?:^|` + notJP20261220 + `|[^` + kanji + `])(` + nameLong20261227 + `)(?:被告|容疑者|受刑者)`)
	// personNameSentence20261228Re は文の途中の「…の<氏名>に」「…は<氏名>が」「…成長した<氏名>「」。
	personNameSentence20261228Re = regexp.MustCompile(`[` + hiragana + `](?:の|は|が|た|る|で)(` + nameLong20261227 + `)(?:[がをにはも][^\s]{3}|「)`)
	// personNameSentenceSan20261228Re は文の途中の「…のは<氏名>氏で」「…は<氏名>さんが」。
	personNameSentenceSan20261228Re = regexp.MustCompile(`[はのがとやでに、。](` + nameLong20261227 + `)(?:さん|氏)[がのをにはもとやで、。!」]`)
	// personNameOfficial20261228Re は「<氏名>オフィシャルサイト」「<氏名>リサイタル」「<氏名>ディレクションの」。
	personNameOfficial20261228Re = regexp.MustCompile(nameHead20261224 + `(` + nameLong20261227 + `)[ ]?(?:オフィシャル|公式(?:サイト|ブログ|チャンネル)|ディレクション|リサイタル|ソロコンサート|ソプラノコンサート|コンサート|ワンマンライブ)`)
	// personNameQuotedSeries20261228Re は記事の中の連載の名前「「<氏名>の<…>」」。
	personNameQuotedSeries20261228Re = regexp.MustCompile(`「(` + nameLong20261227 + `)の[^「」]{2,14}」`)
	// personNameAfterQuote20261228Re は「『<題名>』<氏名>と」「『<題名>』<氏名>が」。
	personNameAfterQuote20261228Re = regexp.MustCompile(`[』」](` + nameLong20261227 + `)(?:と|が|の[^` + hiragana + `])`)
	// personNameHeadYear20261228Re は見出しの先頭の「<氏名> 2027年の<…>」「<氏名>、」以外の、空白の後ろに文が続く形。
	personNameHeadYear20261228Re = regexp.MustCompile(`^[ ]*(` + nameLong20261227 + `)[ ](?:20\d\d年|[^\s]{1,14}[` + hiragana + `][^\s]{8})`)
	// personNameForRole20261228Re は配役の文の「<役名>役を<氏名>、」「<役名>役に<氏名>が」。
	personNameForRole20261228Re = regexp.MustCompile(`役(?:を|に|に、|は)(` + nameLong20261227 + `)(?:[がらを、。]|さん|$)`)

	// personNameKanaCue20261228Re は、名がかなの氏名（「<漢字の姓><かなの名>」）の、手がかりがはっきりした形。
	personNameKanaCue20261228Re = []*regexp.Regexp{
		regexp.MustCompile(`役(?:を|に|は)(` + nameKanaGiven20261226 + `)(?:[がらを、。]|さん|$)`),
		regexp.MustCompile(`(?:俳優|女優|歌手|声優|タレント|子役|作家|漫画家|議員|選手)[・の]?(` + nameKanaGiven20261226 + `)(?:$|` + notJP20261220 + `|[がのをに]|さん)`),
		regexp.MustCompile(nameHead20261224 + `(` + nameKanaGiven20261226 + `)[ ]?(?:オフィシャル|公式(?:サイト|ブログ|チャンネル))`),
		regexp.MustCompile(`[|/][ ]?(` + nameKanaGiven20261226 + `)[ ]?(?:\([^()]{2,30}\)|\|)`),
		regexp.MustCompile(`(?:^|[^` + kanji + hiragana + katakana + `])(` + nameKanaGiven20261226 + `)の(?:東京|音楽|ひとり|美容|ブログ|日記|部屋|お仕事|コラム|エッセイ)`),
		regexp.MustCompile(`(?:撮影|写真|文|取材|構成|編集|モデル|ヘアメイク|スタイリスト|イラスト|翻訳|著者|作画|原作)[ ]?[/・:][ ]?(` + nameKanaGiven20261226 + `)(?:$|` + notJP20261220 + `)`),
	}

	// addressSentence20261228Re は文の中の「<都道府県><市区><町名><番地>です」「…にて」。番地が数字 1 つだけの住所は、後ろの文字で
	// 住所の終わりと分かるときだけ採る。2026-12-28 に会場案内の記事で実測した見逃し。
	addressSentence20261228Re = regexp.MustCompile(
		`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)[` + kanji + hiragana + katakana + `]{1,10}[市区町村][` + kanji + `]{1,8}\d{1,4})(?:です|にて|に(?:ある|所在|あります|あり、))`,
	)

	// personNameKanaSanList20261228Re は「さん」付きで並ぶ列の、名がかなの氏名「さん、<漢字の姓><かなの名>さん」。
	personNameKanaSanList20261228Re = regexp.MustCompile(`さん[、・と][ ]?(` + nameKanaGiven20261226 + `)さん`)

	// NumberedNameLineRe は選手一覧の「<背番号> <氏名>」の行。値 1 は番号、値 2 は氏名の形の部分。
	NumberedNameLineRe = regexp.MustCompile(`^[ ]*(\d{1,3})[ \t.:]{1,3}([^\s\d][^\d]{1,19}?)[ ]*$`)
	// lineupMarkerRe は選手一覧の間に入る行（「GK」「▼ベンチメンバー」「監督」）。
	lineupMarkerRe = regexp.MustCompile(`^[ ]*(?:[A-Z]{2,3}|[▼▽■●◆【\[].{1,14}|監督|先発|控え|ベンチ|サブ|スタメン)[ ]*$`)
)

// strictName20261228 は strictName20261227 に加えて、2026-12-28 に実測した氏名でない語と、歴史上の人物・故人・
// 登場人物、地名の続きに読める語（name_autoimprove_20261231.go）を除く。
func strictName20261228(v string) bool {
	key := strings.ReplaceAll(v, " ", "")
	return !notRealPerson20261231(key) && !placeLikeName20261231(key) && !hasAnySuffix(v, nameStop20261228) && strictName20261227(v)
}

// validLetterSpacedTitleName は「<姓>   <名>」の空白を 1 つに詰めて確かめる（手がかりが肩書きなので、姓・名とも 1 字は除くだけにする）。
func validLetterSpacedTitleName(v string) bool {
	return ValidNameListItem(v)
}

// rejectRoleplayContext は、値が作品の登場人物・故人・歴史上の人物だと分かるときに棄却する。
func rejectRoleplayContext(line string, start, end int) bool {
	lo, hi := physicalLineBounds(line, start, end)
	return rejectWeakCueContext(line, start, end) && !roleplayAroundRe.MatchString(line[lo:hi]) && !actorParenAfterRe.MatchString(line[end:]) &&
		!characterBeforeRe.MatchString(line[:start])
}

// rejectActorLine は俳優名の形（「(演・<氏名>)」）に使う。同じ行の役名は歴史上の人物でもよい。
func rejectActorLine(line string, start, end int) bool {
	return rejectMemorialTopic(line, start, end)
}

// weakCueNamePatterns20261228 は 2026-12-28 に足した氏名のパターン。
func weakCueNamePatterns20261228() []Pattern {
	var out []Pattern
	for _, re := range []*regexp.Regexp{
		personNameBookRole20261228Re, personNameHeadComma20261228Re, personNameHeadSubject20261228Re,
		personNameHeadSan20261228Re, personNameAsk20261228Re, personNameQuoteMid20261228Re, personNameCitation20261228Re,
		personNameTranslator20261228Re, personNameCreditSlash20261228Re, personNameEnglishCredit20261228Re, personNameHereinafter20261228Re,
		personNameOccupationTail20261228Re, personNameTitleGap20261228Re, personNameAmongPlural20261228Re, personNameEtc20261228Re,
		personNameUnitOf20261228Re, personNameAce20261228Re, personNameAthlete20261228Re, personNameVersus20261228Re,
		personNameFamily20261228Re, personNameEmbedPost20261228Re, personNameParenLine20261228Re, personNameAwardGap20261228Re,
		personNameWith20261228Re, personNameJobOf20261228Re,
		personNameLatinHead20261228Re, personNameTilde20261228Re, personNameHeadParen20261228Re, personNameHeadObject20261228Re,
		personNameSeriesTitle20261228Re, personNamePairSlashHead20261228Re, personNamePairSlashTail20261228Re, personNameKun20261228Re,
		personNameAccused20261228Re, personNameSentence20261228Re, personNameSentenceSan20261228Re, personNameOfficial20261228Re,
		personNameQuotedSeries20261228Re, personNameAfterQuote20261228Re, personNameHeadYear20261228Re, personNameForRole20261228Re,
	} {
		for _, form := range []string{nameSpaced20261220, nameLong20261227} {
			src := strings.Replace(re.String(), nameAny20261227, form, 1)
			p := Pattern{Re: re, Base: Medium, Validate: strictName20261228, ValidateLine: rejectRoleplayContext}
			if src == re.String() {
				out = append(out, p)
				break
			}
			p.Re = regexp.MustCompile(src)
			out = append(out, p)
		}
	}
	for _, re := range personNameKanaCue20261228Re {
		out = append(out, Pattern{Re: re, Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectRoleplayContext})
	}
	for _, re := range []*regexp.Regexp{personNameAffilDot20261228Re, personNameAffilDotSpaced20261228Re} {
		out = append(out, Pattern{Re: re, Base: Medium, Validate: strictName20261228, ValidateLine: allValidateLine(rejectRoleplayContext, requireAffilBeforeDot)})
	}
	return append(out,
		Pattern{Re: personNameCast20261228Re, Base: Medium, Validate: strictName20261228, ValidateLine: allValidateLine(rejectRoleplayContext, requireCastKey)},
		Pattern{Re: personNameElection20261228Re, Base: Medium, Validate: ValidNameListItem},
		Pattern{Re: personNameActor20261228Re, Base: Medium, Validate: strictName20261228, ValidateLine: rejectActorLine},
		Pattern{Re: personNameThree20261228Re, Base: Medium, Validate: validMarkedName, ValidateLine: rejectRoleplayContext},
		Pattern{Re: personNameThreeWith20261228Re, Base: Medium, Validate: validMarkedName, ValidateLine: rejectRoleplayContext},
		Pattern{Re: personNameLetterSpacedTitle20261228Re, Base: Medium, Validate: validLetterSpacedTitleName},
		Pattern{Re: personNameKanaSanList20261228Re, Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectRoleplayContext},
	)
}

// LineupMarker は選手一覧の間に入る、氏名でない行かを返す。
func LineupMarker(norm string) bool { return lineupMarkerRe.MatchString(norm) }

// ValidLineupName は番号つきの一覧の氏名を確かめる。strict は姓・名とも一般語でない 4 字以上の氏名（列を選手一覧とみなす根拠に使う）。
func ValidLineupName(v string) (ok, strict bool) {
	if historicalPersons20261228[v] || hasAnySuffix(v, nameStop20261228) {
		return false, false
	}
	return ValidNameListItem(v), strictName20261227(v)
}

// isAreaOrDistanceWord は「<地名>中央」（駅・図書館・地区の名前。空白の無い 4 字以上）と「<…>中距離」（競走の距離の区分）かを返す。
// 辞書の姓・名に割れるが氏名ではない（2026-12-28 に公開文書で実測した偽陽性）。
func isAreaOrDistanceWord(v string) bool {
	if strings.HasSuffix(v, "中距離") || strings.HasSuffix(v, "長距離") || strings.HasSuffix(v, "短距離") {
		return true
	}
	return !strings.Contains(v, " ") && strings.HasSuffix(v, "中央") && len([]rune(v)) >= 4
}

// requireCastKey は「<左>:<氏名>」の左が、配役・スタッフの語（castKeyRe）か、役名（氏名の形）であることを求める。「注文:<氏名>」のような
// ほかの項目名は、これまでどおり報告しない。
func requireCastKey(line string, start, end int) bool {
	lo, _ := physicalLineBounds(line, start, end)
	key := line[lo:start]
	if castKeyRe.MatchString(key) {
		return true
	}
	key = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(key), ":"))
	return ValidNameListItem(key) || validKanaGivenName20261226(key)
}

// beforeDotRe は「<…>・」の「・」の直前の語。
var beforeDotRe = regexp.MustCompile(`([` + kanji + `]{3,6})(?:\([^()]{1,20}\))?・$`)

// requireAffilBeforeDot は「<所属>・<氏名>」の左が氏名でないことを求める。氏名が「・」で並ぶ列は scanProseNameLists などが
// person-name として列ごと拾うので、そちらに任せる。
func requireAffilBeforeDot(line string, start, _ int) bool {
	m := beforeDotRe.FindStringSubmatch(line[max(0, start-120):start])
	return m == nil || !ValidNameListItem(m[1])
}
