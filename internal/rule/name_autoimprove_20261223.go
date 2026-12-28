package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-23 の公開文書 7,528 件の人手確認（国会会議録 141 件・公開 Q&A 200 件・裁判例 77 件・オープンデータ
// CSV 65 件を含む）で、既定モードのルールが取りこぼしていた氏名・電話番号・メールアドレス・生年月日の形と、
// 番号でない数字の棄却。氏名はどれも姓名辞書の完全分割（空白区切りなら姓・名とも辞書）で確かめる
// （validBareContextName）。

var (
	// personNamePartySelfIntro20261223Re は国会会議録の質疑の名乗り「自由民主党の<氏名>です。」
	// 「民主党・<会派>の会の<氏名>でございます」。会派・団体の名前 +「の」+ 氏名 +「です」の形。
	// 発言者ラベル（○<氏名>君）は拾っていたが、本文の名乗りは既定モードで見逃していた。
	personNamePartySelfIntro20261223Re = namePair20261220(
		`(?:[党会派組社]|クラブ|フォーラム|グループ|無所属)の`,
		`(?:です|でございます|であります|と申します)`,
	)
	// personNameCopyright20261223Re は作品・公式サイトの権利表記「©<氏名>・<出版社>」「© 2024 <氏名>」
	// 「Copyright © <氏名> オフィシャルサイト」。既定モードで見逃していた。
	personNameCopyright20261223Re = namePair20261220(
		`(?:[©Ⓒ]|\([cC]\))[ ]{0,2}(?:(?:19|20)\d{2}(?:[-–~](?:19|20)?\d{2,4})?,?[ ]{1,2})?`,
		`(?:$|[ ]?[・/,、|\t]|[ ]+(?:オフィシャル|公式|[A-Za-z]))`,
	)
	// personNameByCredit20261223Re は記事・写真の署名「Photos by <氏名>」「text by <氏名>」「by <姓> <名>」。
	// 既定モードで見逃していた。
	personNameByCredit20261223Re = namePair20261220(
		`(?:^|[^A-Za-z0-9])(?i:by)(?:[ ]{1,2}|[ ]?:[ ]?)`,
		`(?:$|`+notJP20261220+`)`,
	)
	// personNameQuotedHonorific20261223Re は紹介文の「女優の「<氏名>」さん」「「<姓> <名>」先生による」。
	// かぎ括弧で囲んだ氏名の後ろに敬称が付く形。既定モードで見逃していた（「<氏名>」選手は一部拾っていた）。
	personNameQuotedHonorific20261223Re = namePair20261220(
		`[「『]`,
		`[」』][ ]?(?:さん|氏|選手|先生|監督)(?:$|[^`+kanji+`])`,
	)
	// personNameCreditColon20261223Re は制作スタッフの「ヘアメイク：<氏名>」「スタイリスト：<氏名>」
	// 「ブックデザイン：<氏名>」「イラスト：<氏名>」。「編集：」「写真：」などは拾っていたが、これらのラベルは
	// 語彙に無く、既定モードで見逃していた。
	personNameCreditColon20261223Re = namePair20261220(
		`(?:ヘアメイク|ヘア&メイク|メイク|スタイリスト|スタイリング|デザイン|デザイナー|イラスト|イラストレーション|イラストレーター|`+
			`カメラマン|カメラ|マンガ|漫画|衣装|装丁|聞き手|インタビュアー|取材・文|構成・文|撮影・文)[ ]?[:/][ ]?`,
		`(?:$|`+notJP20261220+`|さん|氏)`,
	)
	// personNameOfficialSite20261223Re はページの題名の「<氏名> オフィシャルサイト」「<氏名>公式ブログ」。
	// 既定モードで見逃していた。
	personNameOfficialSite20261223Re = namePair20261220(
		`(?:^|`+notJP20261220+`)`,
		`[ ]?(?:オフィシャル|公式)[ ]?(?:サイト|ウェブ|Web|WEB|web|ブログ|ホームページ|HP|ファンクラブ|チャンネル)`,
	)
	// personNameOccupation20261223Re は紹介文の「映画監督の<氏名>。」「俳優の<氏名>(22)、」「落語家の<氏名>さん」。
	// 「<資格>の<氏名>が」の形は拾っていたが、後ろが句点・年齢の括弧・敬称の形は既定モードで見逃していた。
	personNameOccupation20261223Re = namePair20261220(
		`(?:監督|俳優|女優|歌手|声優|画家|写真家|漫画家|落語家|講談師|小説家|作家|演出家|脚本家|作曲家|作詞家|書家|陶芸家|建築家|評論家|`+
			`ピアニスト|ダンサー|モデル|タレント|芸人|アナウンサー|弁護士|医師|ジャーナリスト|デザイナー|カメラマン|イラストレーター|シェフ)の`,
		`(?:[ ]?(?:さん|氏|先生)|[ ]?\(\d{2}\)|。|$)`,
	)
	// personNameLetterSpacedSurname20261223Re は PDF の役員・発表者の一覧の「教授     <姓の 1 字目> <姓の 2 字目>      <名>」のように、
	// 姓だけ字間が空き、名との間がさらに大きく空いた氏名。既定モードで見逃していた。
	personNameLetterSpacedSurname20261223Re = regexp.MustCompile(
		`(?:教授|講師|助教|院長|部長|課長|所長|理事|監事|委員|会長|校長|園長)[ ]{1,24}` +
			`([` + kanji + `][ ]{1,2}[` + kanji + `][ ]{3,10}[` + kanji + `]{2})(?:$|[^` + kanji + `])`,
	)

	// phoneSpacedLabeled20261223Re はラベル（TEL・FAX・電話など）の後ろの、区切りに空白・中黒が入った電話番号
	// 「TEL:<n>- <n>- <4 桁>」「TEL <n> - <n> - <4 桁>」「FAX (<n>)<n> - <4 桁>」「TEL <n>・<n>・<4 桁>」
	// 「TEL<n> (<n>)<4 桁>」。空白・中黒の区切りは表の数字の並びにも現れるので、ラベルの直後に限る。
	// 既定モードで見逃していた。
	phoneSpacedLabeled20261223Re = regexp.MustCompile(
		`(?i:TEL|FAX|電話(?:番号)?|ファックス|ファクス|携帯)[ .:/)】\t]{0,6}` +
			`(0\d{1,4}(?:[ ][-・][ ]?|[-・][ ]|・)\d{1,4}[ ]?[-・][ ]?\d{4}|0\d{1,4}-\d{1,4}(?:[ ][-・][ ]?|[-・][ ]|・)\d{4}|\(0\d{1,4}\)[ ]{0,2}\d{1,4}[ ]?[-・][ ]?\d{4}|0\d{1,4}[ ]\(\d{1,4}\)[ ]?\d{4}|0\d{1,4}[ ]\d{1,4}[ ]\d{4})` +
			`(?:$|[^0-9A-Za-z-])`,
	)
	// phoneTollFree42Of20261223Re はフリーダイヤルを 4-4-2 で区切った「0120-<4 桁>-<2 桁>」（語呂合わせの区切り）。
	// 既定モードで見逃していた。
	phoneTollFree42Of20261223Re = regexp.MustCompile(`(?:^|[^0-9A-Za-z-])(0120-\d{4}-\d{2})(?:$|[^0-9A-Za-z-])`)

	// birthdatePlace20261223Re は経歴の「<年月日>、<地名>生まれ」「<年月日> <地名>生まれ。」。日付と「生まれ」の間に
	// 地名（漢字だけ）が入る形。「<年月日>生まれ」は拾っていたが、この形は既定モードで見逃していた。
	birthdatePlace20261223Re = regexp.MustCompile(
		`(?:^|[^0-9])((?:(?:19|20)\d{2}|(?:昭和|平成|令和)(?:元|\d{1,2}))年\d{1,2}月\d{1,2}日)[、,]?[ ]?[` + kanji + `]{2,9}に?生まれ(?:$|[^` + kanji + hiragana + `])`,
	)

	// phoneTopicAfter20261223Re は「<10 桁>は<会社名>の電話？」「<10 桁>からの着信」のように、10 桁の数字を
	// 電話番号として説明する文。
	phoneTopicAfter20261223Re = regexp.MustCompile(`^(?:は|から|の).{0,40}?(?:電話|着信|SMS|折り返し|支払い窓口|督促|お知らせセンター)`)
)

// validNonMunicipalityName は validBareContextName に加えて、市区町村・都道府県の名前（「<町名>公式ホームページ」の
// 「<町名>」。姓 + 名に分割できる町名がある）を採らない。2026-12-23 に、修正の途中で町の公式サイトの題名で実測した
// 偽陽性（自治体の名前は個人を識別する氏名ではない）。
func validNonMunicipalityName(v string) bool {
	return !dict.IsMunicipalityOrPrefecture(strings.TrimSpace(v)) && validBareContextName(v)
}

// validLetterSpacedSurnameName は personNameLetterSpacedSurname20261223Re の値を、姓の字間を詰めた「<姓> <名>」に
// 直して確かめる。
func validLetterSpacedSurnameName(v string) bool {
	f := strings.Fields(v)
	return len(f) == 3 && validBareContextName(f[0]+f[1]+" "+f[2])
}

// rejectPhoneTopicNumber は jp-pension-number の値が、区切りの無い固定電話の番号の形（0 + 市外局番）で、後ろが
// 電話番号の説明の文のときに棄却する。2026-12-23 に電話番号の発信元を並べたページで、隣の行の「年金の電話」が
// 手がかりになった偽陽性として実測した。基礎年金番号ではない。同じ行に「年金」があるときは棄却しない。
func rejectPhoneTopicNumber(line string, start, end int) bool {
	lo, hi := physicalLineBounds(line, start, end)
	v := line[start:end]
	if len(v) != 10 || v[0] != '0' || strings.Contains(line[lo:hi], "年金") {
		return true
	}
	if _, ok := dict.ValidAreaCode(v); !ok {
		return true
	}
	return !phoneTopicAfter20261223Re.MatchString(line[end:hi])
}

// rejectDioceseHead は「<地名>教区長」の「<地名>教」を氏名と読んだ値を棄却する（2026-12-23 に宗教団体の沿革で
// 実測した偽陽性。「教区」は教会の区域で、氏名ではない）。
func rejectDioceseHead(line string, start, end int) bool {
	return !(strings.HasSuffix(line[start:end], "教") && strings.HasPrefix(line[end:], "区"))
}
