package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-24 の公開文書 10,744 件の人手確認（国会会議録 150 件・公開 Q&A 190 件・裁判例 80 件・オープンデータ
// CSV 22 件を含む）で、既定モードのルールが取りこぼしていた氏名・住所・郵便番号・メールアドレスの形と、
// カード番号でない数字の棄却。氏名はどれも姓名辞書の完全分割（空白区切りなら姓・名とも辞書）で確かめる
// （validBareContextName）。

const (
	// nameHead20261224 は氏名の直前（行頭か、漢字・かな以外の 1 字）。
	nameHead20261224 = `(?:^|` + notJP20261220 + `)`
	// nameTail20261224 は氏名の直後（行末か、漢字・かな以外の 1 字）。
	nameTail20261224 = `(?:$|` + notJP20261220 + `)`
	// creditLabels20261224 はコロンの前に来る制作スタッフ・講演者の役割。
	creditLabels20261224 = `プロデューサー|プロデュース|ディレクター|プランナー|エンジニア|アーティスト|アクション|アシスタント|マネージャー|` +
		`監督|脚本|脚本家|美術|振付|照明|音響|録音|衣裳|衣装|映像|音楽|作曲|作詞|編曲|指揮|制作|製作|企画|編集|講師|報告|報告者|` +
		`講演|座長|演者|話題提供|発表|発表者`
	// jobInParen20261224 は氏名の直後の括弧の先頭に来る職業。「作家」「小説家」「評論家」は、2026-12-24 の確認で
	// 文学者の紹介の一覧に多く、付いていた人のほとんどが亡くなった人だったので入れない。
	jobInParen20261224 = `映画監督|映画評論家|俳優|女優|脚本家|画家|詩人|写真家|デザイナー|建築家|弁護士|医師|作曲家|音楽家|歌手|` +
		`ジャーナリスト|編集者|漫画家|ライター|美術|翻訳|演出家`
)

var (
	// personNamePartEnglish20261224Re は演奏会の案内の「<氏名>(Pf)」「<氏名>(Ts, Ss)」「<氏名>(Gt.Vo.)」。担当の楽器を
	// 英字の略号で書く形。楽器名を日本語で書く形は拾っていたが、この形は既定モードで見逃していた。
	personNamePartEnglish20261224Re = namePair20261220(
		nameHead20261224,
		`[ ]?\((?:Pf|Pno|Dr|Dr[ms]|Ds|Ba|Bs|B|Ts|As|Ss|Key|Kb|Sax|Vo|Vn|Vln|Vc|Vla|Va|Gt|G|Tp|Tb|Fl|Cl|Perc|Per|Cb|Hr|Vib|Org|Cho)[.,/&・) ]`,
	)
	// personNameParenPlayer20261224Re は「<姓> <名> (クラリネット奏者)」「<氏名> (サクソフォーン/<楽団名>)」。
	personNameParenPlayer20261224Re = namePair20261220(
		nameHead20261224,
		`[ ]?\((?:`+performerPartWords+`)(?:奏者|ソロ|/[^()]{1,30})\)`,
	)
	// personNameParenUniv20261224Re は一覧の「<氏名>(<大学の略称>大)」「<氏名>(<大学名>大学<研究科>…」
	// 「<氏名> (<大学名>大 <専攻>)」。
	personNameParenUniv20261224Re = namePair20261220(
		nameHead20261224,
		`[ ]{0,2}\([`+kanji+`]{1,7}(?:大学|大[) ])`,
	)
	// personNameParenJob20261224Re は「<氏名>(映画監督)、」「<氏名>(作家・脚本家)」。
	personNameParenJob20261224Re = namePair20261220(
		nameHead20261224,
		`[ ]?\((?:`+jobInParen20261224+`)[)・、,/ ]`,
	)
	// personNameVoiceCast20261224Re は配役の「<役名>(CV:<氏名>)」「CV.<氏名>」。演じる人は実在の個人なので対象
	// （役名は対象でない）。
	personNameVoiceCast20261224Re = namePair20261220(`(?:^|[^A-Za-z])CV[ ]?[:.][ ]?`, `(?:$|`+notJP20261220+`|と)`)
	// personNameCreditLabel20261224Re は制作スタッフ・講演の一覧の「プロデューサー:<氏名>」「宣伝美術 ：<氏名>」
	// 「報告 : <姓> <名>」。コロンの前後に空白が入る形も含む。
	personNameCreditLabel20261224Re = namePair20261220(`(?:`+creditLabels20261224+`)[ ]?:[ ]?`, nameTail20261224)
	// personNameProducerSpace20261224Re は「VFXディレクター <氏名>」「音楽プロデューサー <氏名>(<会社>)」。
	personNameProducerSpace20261224Re = namePair20261220(
		`(?:プロデューサー|ディレクター|プランナー|エンジニア|マネージャー)[ ]`, `(?:$|[ \t(])`,
	)
	// personNamePartyIntro20261224Re は国会会議録の質疑の名乗り「立憲民主・社民の<氏名>です。」「<会派名>の会、<氏名>です。」。
	// 「<会派>の<氏名>です」は 2026-12-23 に足したが、会派名が「社民」で終わる形と、読点でつなぐ形を見逃していた。
	personNamePartyIntro20261224Re = namePair20261220(`(?:社民の|(?:の会|新選組|党|クラブ)、)`, `(?:です|でございます|であります)`)
	// personNameProduced20261224Re は催しの見出しの「<氏名>プロデュース」「<氏名>へのインタビュー」「<氏名>によるトークショー」。
	personNameProduced20261224Re = namePair20261220(
		`(?:^|`+notJP20261220+`|[のとやに])`,
		`(?:プロデュース|プロデューサー|(?:への|との)?インタビュー|による(?:新作|講演|講義|対談|解説|作品|トーク|ワークショップ|演奏|個展|書き下ろし))`,
	)
	// personNameSelfIntro20261224Re は自己紹介・紹介文の「理学療法士の<氏名>です。」「<所属>の<氏名>さんです。」
	// 「<氏名>と申します」。
	personNameSelfIntro20261224Re = namePair20261220(
		`(?:[士師員者長家手]|[`+katakana+`ー]{3})の`, `(?:です[。!]|です$|さんで(?:す|した)|と申します)`,
	)
	personNameMoushimasu20261224Re = namePair20261220(`(?:^|`+notJP20261220+`|[のはすた])`, `と申します`)
	// personNameEnglishOfficial20261224Re はページの題名の「<氏名> Official Website」。
	personNameEnglishOfficial20261224Re = namePair20261220(nameHead20261224, `[ ](?i:official)(?:$|[^A-Za-z])`)
	// personNameMarkedHead20261224Re は投稿のタグ・見出し・対談の並びの「#<氏名>」「【<氏名>】」「対談 <氏名>×<氏名>」。
	// 手がかりが記号だけなので、地名・一般語の語尾を除く（validMarkedName）。
	personNameHashtag20261224Re   = namePair20261220(`#`, `(?:$|[ #])`)
	personNameBracketed20261224Re = namePair20261220(`【`, `】`)
	personNameCross20261224Re     = namePair20261220(`(?:対談|座談会|鼎談|トーク|インタビュー|公演|ライブ|コンサート)[^\t。]{0,40}×[ ]?`, `(?:$|[ ×、。・(（《『】)…\t])`)
	// personNameProfessorSpaced20261224Re は一覧の「<学科> 教授 <姓> <名> <日時>」「<科> 准教授 <姓> <名> 開催日時」。
	personNameProfessorSpaced20261224Re = regexp.MustCompile(`(?:教授|助教|講師)[ ]{1,2}(` + nameSpaced20261220 + `)(?:$|[\t/]|[ ][^` + hiragana + `])`)
	// personNameTabRole20261224Re は表の「理事<タブ><姓> <名><タブ><所属>」「小児科<タブ><姓> <名>」。
	personNameTabRole20261224Re = regexp.MustCompile(
		`(?:^|\t)[^\t]{0,30}(?:理事|監事|代表者|出演者|作家名|講師|科)\t(` + nameSpaced20261220 + `)(?:$|[ \t(])`,
	)
	// personNameTitleMail20261224Re は問い合わせ先の「「<研究課題>」代表<氏名> <アドレス>」。職名に氏名が直結し、
	// 後ろがメールアドレスの形。
	personNameTitleMail20261224Re = regexp.MustCompile(
		`(?:代表|担当|幹事|世話人)(` + nameUnspaced20261220 + `)[ ]?[(<]?[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9]`,
	)

	// postalBeforePlace20261224Re は「〒<3 桁>-<4 桁> <都道府県・市区町村>…」。郵便番号の実在一覧に無い番号（廃止・新設の
	// 大口事業所の番号）でも、〒 と直後の実在の地名で郵便番号と分かる。全モードで見逃していた。
	postalBeforePlace20261224Re = regexp.MustCompile(`(?:^|[^0-9])(〒[ ]?\d{3}-\d{4})[ \t]{0,3}[` + kanji + `]{2,}`)

	// addressAfterPostal20261224Re は〒と郵便番号の直後の、ひらがなで始まる町名「<市>におの浜<番地>」と、番地の直後に
	// 建物名が続く「<市><区><町><番地><カタカナの建物名>」。〒 の後ろに限るので、文の中の数字は通らない。
	addressAfterPostal20261224Re = regexp.MustCompile(
		`〒[ ]?\d{3}-?\d{4}[ \t]{0,3}(` +
			`(?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)?[` + kanji + `]{1,6}[市区町村]` +
			`[` + kanji + hiragana + katakana + `]{1,14}?\d{1,4}(?:-\d{1,4}){0,3})(?:$|[ \t(),、` + katakana + `])`,
	)

	// emailParenA20261224Re は「@」を「(a)」「[a]」に置き換えたアドレス「<ローカル部>(a)<ドメイン>」。「(at)」は拾っていたが、
	// この形は全モードで見逃していた。関数呼び出しと紛れないよう、空白を挟まず、組織の種別まで書いた .jp に限る。
	emailParenA20261224Re = regexp.MustCompile(
		`(?:^|[^\p{L}\p{N}._%+-]|\p{Hiragana})([A-Za-z0-9._%+-]+[\[(（]a[\])）](?:[A-Za-z0-9-]+\.)+jp)(?:$|[^A-Za-z0-9_%+:.-])`,
	)

	// localPhonePair20261224Re は「<4 桁>-<4 桁> <4 桁>-<4 桁>」。市外局番を省いた電話番号と FAX 番号の並び。
	localPhonePair20261224Re = regexp.MustCompile(`^\d{4}-\d{4} \d{4}-\d{4}$`)
)

// markedNameStopTails は、記号だけが手がかりの形で、氏名でなく地名・一般語と読む 3 字の語尾
// （「【<峠の名前>】」「#<岬の名前>」「×<山の名前>」「【入場順】」「×新時代」。2026-12-24 に実測）。
const markedNameStopTails = "工商峠岬町村港駅線店順通山島川寺城岳湖橋代彩"

// validMarkedName は validNonMunicipalityName に加えて、地名・一般語の語尾を持つ 3 字の値を採らない。
func validMarkedName(v string) bool {
	if utf8.RuneCountInString(v) <= 3 && !strings.Contains(v, " ") {
		last, _ := utf8.DecodeLastRuneInString(v)
		if strings.ContainsRune(markedNameStopTails, last) {
			return false
		}
	}
	return validNonMunicipalityName(v)
}

// validParenUnivName は validNonMunicipalityName に加えて、「<…>大(現<…>大)」の大学の略称を採らない
// （2026-12-24 に大学対抗の大会の記録で実測した）。
func validParenUnivName(v string) bool {
	return (strings.Contains(v, " ") || !strings.HasSuffix(v, "大")) && validNonMunicipalityName(v)
}

// realPlaceAfterPostal は postalBeforePlace20261224Re の値の直後が、実在の都道府県か市区町村の名前で始まることを
// 確かめる（「〒123-4567 住所をご記入」のような書式の見本は通さない）。
func realPlaceAfterPostal(line string, _, end int) bool {
	after := []rune(strings.TrimLeft(line[end:], " \t"))
	for n := 2; n <= 7 && n <= len(after); n++ {
		if dict.IsMunicipalityOrPrefecture(string(after[:n])) {
			return true
		}
	}
	return false
}

// notDummyPostal は「〒123-4567」「〒000-0000」の見本の番号を採らない。
func notDummyPostal(v string) bool {
	return !strings.HasSuffix(v, "123-4567") && !strings.HasSuffix(v, "000-0000") && !strings.HasSuffix(v, "456-7890")
}

// notLocalPhonePair は市外局番を省いた電話番号 2 つの並び（会社一覧の「<ビル名> <4 桁>-<4 桁> <4 桁>-<4 桁>」）を
// カード番号として採らない。検査用数字は 10 個に 1 個が偶然に合う（2026-12-24 に実測した credit-card の偽陽性 5 件）。
func notLocalPhonePair(v string) bool { return !localPhonePair20261224Re.MatchString(v) }
