package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-16 の公開文書 3,372 件の人手確認（国会会議録 170 件・オープンデータ CSV 220 件・裁判例 55 件・
// 公開 Q&A 140 件を含む）で、既定モードのルールが取りこぼしていた氏名の形（person-name-role-label）と、
// 人の氏名でないもの・亡くなった人の情報の棄却。

var (
	// personNameGluedAuthorRe は書誌の「（<姓><名>著）」「(引用 <姓><名>著「<書名>」」。氏名に「著」「編著」「共著」「訳」が
	// 区切りなしで続き、括弧・かぎ括弧・読点・行末で終わる形。「著：<氏名>」「<氏名>･著」「<氏名>（著）」「<氏名> 著」は
	// 拾っていたが、区切りの無い形は全モードで見逃していた。値は姓名辞書の完全分割（validBareContextName）。
	personNameGluedAuthorRe = regexp.MustCompile(
		`(?:^|[ （(「『、。・／/])([` + kanji + `]{3,6}?)(?:編著|共著|著|訳)(?:[「『」』）)、。 ／/]|$)`,
	)
	// personNameStaffColonRe は作品のスタッフ欄の「撮影監督：<姓><名>」「脚本：<姓><名>」。制作の役割のラベル・コロン・
	// 空白なしの氏名の形。「監督：」「撮影：」と、空白区切りの氏名は拾っていたが、「撮影監督」「脚本」「録音」などは
	// ラベルの語彙に無く、空白なしの氏名を全モードで見逃していた。
	personNameStaffColonRe = regexp.MustCompile(
		`(?:撮影監督|美術監督|音響監督|作画監督|助監督|脚本|演出|録音|照明|編集|音楽|美術|衣装|ナレーション|ナレーター|プロデューサー|ディレクター)` +
			`[ ]?[：:][ ]?([` + kanji + `]{3,6})(?:[ 、,，／/（(]|$)`,
	)
	// personNameQualNoNameRe は「気象予報士・防災士の<姓><名>への講演のご依頼は」「弁護士の<姓><名>が講演します」。
	// 資格・職業の語 + 「の」+ 氏名 + 助詞の形。敬称（さん・氏）が続く形と、役員の職名の後ろは拾っていたが、
	// 資格・職業の語の後ろで助詞が続く形は全モードで見逃していた。値は姓名辞書の完全分割で、一般語・姓 1 つでないこと。
	personNameQualNoNameRe = regexp.MustCompile(
		`(?:気象予報士|防災士|弁護士|税理士|公認会計士|司法書士|行政書士|社会保険労務士|弁理士|建築士|管理栄養士|薬剤師|看護師|保健師|助産師|` +
			`理学療法士|作業療法士|アナウンサー|ジャーナリスト|カメラマン|写真家|漫画家|建築家|作曲家|ピアニスト|デザイナー|イラストレーター|` +
			`料理研究家|評論家|落語家|学芸員)の([` + kanji + `]{3,6}?)(?:への|が|は|を|に|と|も|、|。)`,
	)
	// personNameNthPostAppointRe は沿革の「三代校長　<姓>　<名>　就任。」「第4代会長に、<姓><名>が就任」。「<N>代」+ 施設・
	// 団体の長の職名 + 氏名 + 「就任」「着任」の形。「第4代会長に<氏名>が就任」（読点なし）と「第3代校長 <姓> <名>」（行末）は
	// 拾っていたが、「に、」の読点、氏名の後ろの空白 + 「就任」の形は全モードで見逃していた。
	personNameNthPostAppointRe = regexp.MustCompile(
		`第?[0-9一二三四五六七八九十]{1,3}代(?:目)?(?:校長|園長|学長|総長|院長|館長|所長|会長|社長|理事長|委員長|支部長|部長|市長|町長|村長)` +
			`(?:に[、,]?[ ]?|[ ]{1,2})(` + spacedKanjiName + `|[` + kanji + `]{3,6}?)(?:氏)?[ ]{0,2}が?(?:就任|着任)`,
	)
	// personNameCommaParenRepRe は委員名簿の「、<姓><名>（地域住民代表）」。読点の直後の氏名に、「代表」で終わる
	// 括弧が続く形。行頭の「<氏名>（<…>代表）」は拾っていたが、読点で前の委員とつながる形は全モードで見逃していた。
	personNameCommaParenRepRe = regexp.MustCompile(
		`[、,，][ ]?([` + kanji + `]{3,6})[（(][^（()）]{2,14}代表[)）]`,
	)
	// personNameTitleStatusWideRe は役員の異動の表の「代表取締役社長   （再任）   <姓>    <名>   COO」。職名・就任の区分の
	// 括弧・氏名が、pdftotext -layout の列の空白で離れて並ぶ形。「<職名> （再任） <姓> <名>」（空白 1 つずつ）は拾って
	// いたが、列の空白が 2 個以上の形は全モードで見逃していた。就任の区分の括弧が人名の位置を強く示すので、値は姓が辞書にあり、
	// 名が名の辞書にあるか、一般語でも姓でもない 2〜3 字であること（validStatusTableName。名の辞書に無い 3 字の名を拾うため）。
	personNameTitleStatusWideRe = regexp.MustCompile(
		`(?:取締役社長|取締役会長|取締役副社長|取締役|監査役|執行役員|社長|会長|理事長|理事|監事)[ ]{1,14}[（(](?:再任|新任|重任|留任|昇任)[）)][ ]{2,10}` +
			`([` + kanji + `]{1,4}[ ]{1,6}[` + kanji + `]{1,4})(?:[ ]|$)`,
	)
	// personNameGluedRoleSpacedRe は役員紹介の「ファウンダー・評議員<姓> <名><よみ>」。役員の職名に空白区切りの氏名が
	// 区切りなしで続く形。「理事<姓> <名>」は拾っていたが、「評議員」「監事」「顧問」などの後ろは全モードで見逃していた。
	// 値は姓・名とも辞書にあること（validTitledSpacedName）。「顧問弁護士 <姓>」は「弁護士」が姓の辞書に無いので通らない。
	personNameGluedRoleSpacedRe = regexp.MustCompile(
		`(?:評議員|監事|顧問|参与|相談役)(` + spacedKanjiName + `)(?:[ （(、。ぁ-ん]|$)`,
	)
)

// validQualNoName は「<資格・職業>の<氏名>が」の値を確かめる。validBareContextName に加えて、値全体が 1 つの姓で
// ないこと（「弁護士の長谷川が」の姓だけの形は、姓 + 名の分割が偶然通っても氏名として報告しない）。
func validQualNoName(v string) bool {
	return validBareContextName(v) && !dict.IsSurname(strings.TrimSpace(v))
}

// validStatusTableName は「<職名>   （再任）   <姓>    <名>」の値を確かめる。姓が姓の辞書にあり、名は名の辞書にあるか、
// 一般語でも姓でもない 2〜3 字であること（「（新任） <姓> 事務局」「（再任） 未定 未定」は通さない）。
func validStatusTableName(v string) bool {
	if validTitledSpacedName(v) {
		return true
	}
	if !validSpacedSurnameGiven(v) || !notOrgName(v) || !notPlaceholderName(v) {
		return false
	}
	given := strings.Fields(strings.TrimSpace(v))[1]
	n := len([]rune(given))
	return n >= 2 && n <= 3 && !dict.IsCommonWord(given) && !dict.IsSurname(given)
}

// navBracketWords は氏名の直後の角括弧に入る、役割・楽器ではない案内の語（「<町名>　[一覧]」）。
var navBracketWords = map[string]bool{
	"一覧": true, "地図": true, "詳細": true, "拡大": true, "概要": true, "目次": true, "検索": true, "案内": true, "外部リンク": true, "別窓": true,
}

// rejectNavBracketOrMunicipality は personNameCreditBracketRe（「<姓><名>［ヴァイオリン］」）の値が市区町村名で
// あるもの、直後の角括弧が案内の語（「[一覧]」「[地図]」）であるものを落とす。2026-12-16 に道路情報のページの
// 見出し「>　<町名>　[一覧]」で person-name-role-label の偽陽性として実測した（町名の「<姓と同じ形の 2 字>町」が
// 姓 + 名に分割できた）。市区町村名は個人の氏名ではない。
func rejectNavBracketOrMunicipality(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return true
	}
	v := strings.TrimSpace(line[start:end])
	if !strings.Contains(v, " ") && dict.IsMunicipalityOrPrefecture(v) {
		return false
	}
	rest := strings.TrimLeft(line[end:], " ")
	for _, open := range []string{"［", "["} {
		if r, ok := strings.CutPrefix(rest, open); ok {
			if i := strings.IndexAny(r, "］]"); i > 0 && navBracketWords[strings.TrimSpace(r[:i])] {
				return false
			}
		}
	}
	return true
}

// rejectUniversityAssistantFragment は personNamePostTitleRe の値が「<大学名>大学助」+「教授」（「<大学名>大学助教授」）の
// ように、大学名と職名の頭の「助」を取り込んだ形を落とす。2026-12-16 に研究者の略歴「東京大学助手、<大学名>大学
// 助教授、…」で person-name-role-label の偽陽性として実測した（大学名の 2 字が姓の辞書と同形で、「大学助」が名に
// 見えた）。所属と職名で、個人の氏名ではない。
func rejectUniversityAssistantFragment(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return true
	}
	v := line[start:end]
	if strings.Contains(v, "大学") || strings.Contains(v, "学院") {
		return false
	}
	return !(strings.HasSuffix(v, "助") && strings.HasPrefix(line[end:], "教授"))
}

// kyonenAfterRe は生年月日の直後の「（享年<N>歳）」「（行年<N>）」。
var kyonenAfterRe = regexp.MustCompile(`^[ ]?(?:生)?[ ]?[（(][ ]?(?:享年|行年|没年)`)

// rejectKyonenAfterDate は jp-birthdate の値の直後に享年が書かれているもの（「生年月日 <年月日>（享年<N>歳）」）を落とす。
// 2026-12-16 に企業の訃報のお知らせで jp-birthdate の偽陽性として実測した。享年が書かれた人は亡くなっていて、
// その生年月日は個人情報保護法の個人情報（生存する個人に関する情報）ではない。
func rejectKyonenAfterDate(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return true
	}
	return !kyonenAfterRe.MatchString(line[end:])
}
