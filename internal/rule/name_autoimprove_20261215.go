package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-15 の公開文書 2,046 件の人手確認（国会会議録 171 件・オープンデータ CSV 215 件・裁判例 45 件・
// 公開 Q&A 134 件を含む）で、既定モードのルールが取りこぼしていた氏名の形（person-name-role-label）と、
// 亡くなった人・動物の情報の棄却。

var (
	// personNameOrgThenHakaseRe は学会・財団の紹介の「<大学名>　<姓><名>博士」。組織名の語尾・空白・空白なしの氏名・
	// 「博士」の形。氏名だけの行「<姓> <名> 博士」は拾っていたが、組織名が同じ行の前にある形は全モードで見逃していた。
	personNameOrgThenHakaseRe = regexp.MustCompile(
		`(?:大学院|大学|研究所|研究科|研究院|研究機構|機構|センター|学部|病院)[ ]{1,2}([` + kanji + `]{3,6})博士`,
	)
	// personNameSenseiWelcomeRe は大学・学校のお知らせの「…に認定された<姓><名>先生をお迎えして」。氏名 + 「先生を」+
	// 招く・迎える動詞の形。敬称「先生」だけでは高再現率モードでも拾わない（「先生」は一般語に付く）ので、動詞まで
	// 続く形に限って既定モードで拾う。
	personNameSenseiWelcomeRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])([` + kanji + `]{3,6})先生を(?:お迎え|お招き|迎え|招い|講師に)`,
	)
	// personNameDotFormerPostRe は団体の紹介の「初代会長は、<姓><名>・元参議院議員（…）」。氏名 + 中黒 + 「元」「前」+ 公職・
	// 役職の形。「元<職名> <氏名>」は拾っていたが、氏名が先で職が後ろに中黒で続く形は全モードで見逃していた。
	personNameDotFormerPostRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])([` + kanji + `]{3,6})・(?:元|前)[` + kanji + katakana + `]{0,12}?` +
			`(?:議員|大臣|知事|市長|町長|村長|区長|長官|教授|社長|会長|理事長|学長|総長|局長|次官|大使)`,
	)
	// personNameHelperPrefixRe は謝辞の「初期の助手<姓><名>と web 管理の協力者<姓><名>、」。「助手」「協力者」
	// 「インストラクター」「アシスタント」の直後に氏名が地続きで、助詞・読点が続く形。全モードで見逃していた。
	personNameHelperPrefixRe = regexp.MustCompile(
		`(?:助手|協力者|インストラクター|アシスタント)([` + kanji + `]{3,6})(?:[と、。にがはを]|さん|氏)`,
	)
	// personNameCreditWaRe は校歌・作品の紹介の「作詞は<氏名>氏、作曲は<姓><名>氏です」。制作の役割 + 「は」+ 氏名 +
	// 敬称の形。「作曲：<氏名>」「作曲 <氏名>」は拾っていたが、「は」でつなぐ文の形は高再現率モードでしか拾って
	// いなかった。「撮影は<氏名>氏」は高再現率のルール（person-name-high-recall）の公開評価の陽性ケースなので、
	// ここには入れない（既存のケースの結果を変えない）。
	personNameCreditWaRe = regexp.MustCompile(
		`(?:作詞|作曲|編曲|作画|脚本|演出|監修|設計|指揮|題字|揮毫)は、?[ ]?(` + spacedKanjiName + `|[` + kanji + `]{3,6})(?:氏|さん|先生)`,
	)
)

// personNameFacilityHeadLineRe は施設の概要の行「　　園長　<姓><名>」。行が施設の長の職名・空白・空白なしの氏名だけで
// 終わる形。既存のパターンは姓名辞書の完全分割を要求するので、名が辞書に無い氏名（珍しい漢字の名）の行を
// 全モードで見逃していた。値は validFacilityHeadLineName（姓が辞書にあり、残りが一般語でない 1〜2 字）。
var personNameFacilityHeadLineRe = regexp.MustCompile(
	`^[ \t]*(?:園長|院長|校長|館長|所長|施設長|理事長|学長|塾長)[ ]{1,3}([` + kanji + `]{3,5})[ ]*$`,
)

// validFacilityHeadLineName は「<施設の長の職名> <氏名>」だけの行の値を確かめる。姓名辞書の完全分割か、先頭の 1〜3 字が
// 姓の辞書にあり、残りの 1〜2 字が一般語でも姓でもないこと（「校長 <姓>挨拶」「所長 <姓>支所」は通さない）。
func validFacilityHeadLineName(v string) bool {
	v = strings.TrimSpace(v)
	if isBroadcastOrParkingWord(v) {
		return false
	}
	if !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(v) {
		return false
	}
	if validPersonNameFullSplit(v) {
		return true
	}
	r := []rune(v)
	for k := 3; k >= 1; k-- {
		if k >= len(r) || len(r)-k > 2 {
			continue
		}
		sur, given := string(r[:k]), string(r[k:])
		if dict.IsSurname(sur) && !dict.IsCommonWord(given) && !dict.IsSurname(given) && !spacedGivenStopwords[given] {
			return true
		}
	}
	return false
}

var (
	// personNameKunResignRe は会議録の委員の異動「…、<氏名>君辞任、<氏名>君補欠、…」。読点・空白・「委員」の直後の
	// 氏名 + 「君」+ 「辞任」「補欠」の形。「委員<氏名>君及び<氏名>君辞任につき」は拾っていたが、読点で並ぶ異動の
	// 一覧は全モードで見逃していた（モデル同梱版だけが拾っていた）。値は validKunInBodyName（姓か名の片側が辞書にある）。
	personNameKunResignRe = regexp.MustCompile(
		`(?:^|[、。 ]|委員|議員|理事)([` + kanji + `]{2,6})君(?:辞任|補欠)(?:[、。 ]|につき|$)`,
	)
	// personNameShikkoLineRe は役員一覧の行「執行役員　<姓>　<名>」。行が「執行役員」（常務・専務・上席つきを含む）・
	// 空白・空白区切りの姓名だけで終わる形。「取締役」「監査役」の行は拾っていたが、「執行役員」は職名の語彙に無く、
	// 全モードで見逃していた（モデル同梱版だけが拾っていた）。値は姓・名とも辞書にあること（validTitledSpacedName）。
	personNameShikkoLineRe = regexp.MustCompile(
		`^[ \t]*(?:常務|専務|上席|上級|副社長)?執行役員(?:[ ]?(?:常務|専務|副社長))?[ ]{1,3}(` + spacedKanjiName + `)[ ]*$`,
	)
	// personNameWindowColonParenRe は発表資料の「広報窓口:<姓> <名>（広報部長）」。「窓口」のラベル・コロン・空白区切りの
	// 姓名・括弧の形。「担当：」「連絡先：」は拾っていたが、「窓口」で終わるラベルは語彙に無く、全モードで見逃していた。
	personNameWindowColonParenRe = regexp.MustCompile(
		`(?:窓口|お問合せ先|お問い合わせ先|問合せ先|問い合わせ先)[ ]?[:：][ ]?(` + spacedKanjiName + `)[ ]?[（(]`,
	)
	// emailDotLeaderRe は「E-Mail...<ローカル部>@<ドメイン>」のように、ラベルとアドレスの間を点の並び（リーダー）で
	// つなぐ形。emailASCIIRe は点もローカル部に含めて切り出し、先頭が点のローカル部として検証で落としていた
	// （2026-12-15 に町役場の問い合わせ先で実測した全モードの見逃し。モデル同梱版だけが拾っていた）。
	// 点の並びの後ろの、英数字で始まるアドレスだけを値にする。
	// メールのラベルの語 + 3 個以上の点に限る（ローカル部の途中の連続ドット「<名>..<姓>@…」は従来どおり検証で落とす）。
	emailDotLeaderRe = regexp.MustCompile(`(?:[Mm][Aa][Ii][Ll]|メール|アドレス|連絡先|宛先)[ ]?\.{3,}([A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?:[^\p{L}\p{N}_%+:-]|[\p{Han}\p{Hiragana}\p{Katakana}]|$)`)
)

// validBareContextName は、ラベルではなく文の形（「<氏名>先生をお迎えして」「<氏名>・元<職>」など）を手がかりに拾う
// 氏名を確かめる。姓名辞書の完全分割で、組織名・プレースホルダ・一般語でないこと（空白区切りは validCreditName）。
func validBareContextName(v string) bool {
	v = strings.TrimSpace(v)
	if isBroadcastOrParkingWord(v) {
		return false
	}
	if !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(v) {
		return false
	}
	return validCreditName(v)
}

// ValidThanksListName は謝辞の「<氏名>、<氏名>、<氏名>に、心から感謝いたします」の列の 1 人分を確かめる
// （validBareContextName と同じ）。
func ValidThanksListName(v string) bool {
	return validBareContextName(v)
}

// ThanksAnchorRe は謝辞の結びの「に、心から感謝」「に深く御礼」「に謝意」。この直前に並ぶ氏名を
// detect.scanThanksListNames が拾う。
var ThanksAnchorRe = regexp.MustCompile(`に[、,]?[ ]?(?:心から|心より|深く|厚く|深甚なる)?(?:感謝|御礼|お礼|謝意)`)

// ThanksListKanjiRunRe は謝辞の列の 1 人分の末尾（漢字 3〜6 字 + 敬称）。文字列の末尾に当てる。
var ThanksListKanjiRunRe = regexp.MustCompile(`([` + kanji + `]{3,6})(?:氏|さん|先生|様)?$`)

// lifespanBracketAfterRe は氏名の直後の「（<よみ>）【1892（明治25）～1951（昭和26）】」。よみの括弧を挟み、
// 生没年が隅付き括弧・角括弧に入り、西暦の後ろに和暦の括弧が付く形。
var lifespanBracketAfterRe = regexp.MustCompile(
	`^[ ]?(?:[（(][ぁ-んァ-ヶー・ ]{2,24}[)）])?[ ]?[【\[［（(](?:1[5-9]|20)\d{2}年?(?:[（(][^（()）]{2,8}[)）])?[ ]?[~〜～\-－–—][ ]?` +
		`(?:1[5-9]|20)\d{2}年?(?:[（(][^（()）]{2,8}[)）])?[】\]］)）]`,
)

// LifespanBracketAfter は line[start:end] の氏名の直後に、よみの括弧と生没年の括弧が続くかを返す。2026-12-15 に
// 市の「郷土の先人」の紹介ページ「<姓> <名>（<よみ>）【<生年>（<和暦>）～<没年>（<和暦>）】」で person-name の
// 偽陽性として実測した。没年が書かれた人は亡くなっていて、その氏名は個人情報保護法の個人情報（生存する個人に
// 関する情報）ではない。
func LifespanBracketAfter(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return false
	}
	_, lineEnd := physicalLineBounds(line, start, end)
	return lifespanBracketAfterRe.MatchString(line[end:lineEnd])
}

// birthDeathLineRe は「<生年月日>生まれ、<年月日>逝去」のように、生年月日と亡くなった日が並ぶ行。
var birthDeathLineRe = regexp.MustCompile(`\d(?:年|日)[ ]?(?:生まれ|生)[、,。 ]{0,2}[^。]{0,30}?(?:逝去|死去|永眠|没(?:$|[ 、。）)]))`)

// BirthDeathLine は line が、生年月日と亡くなった日を並べた行（「<年月日>生まれ、<年月日>逝去」）かを返す。
// 2026-12-15 に記念財団の「<氏名>のプロフィール」で、この行の生年月日（jp-birthdate）と、直前の行の氏名
// （person-name）の偽陽性として実測した。亡くなった人の生年月日・氏名は、生存する個人に関する情報ではない。
func BirthDeathLine(line string) bool {
	return utf8.RuneCountInString(line) <= 80 && birthDeathLineRe.MatchString(line)
}

// horseProfileRe は競走馬・引退馬の紹介の欄（「セン馬」「毛色」）。人のプロフィールには無い。2026-12-24 に牧場の
// 紹介「繁殖牝馬／<日付>生まれ／牝」で jp-birthdate の偽陽性として実測し、「繁殖牝馬」「種牡馬」を加えた。
var horseProfileRe = regexp.MustCompile(`^[ \t]*(?:セン馬|せん馬|騸馬|牡馬|牝馬|繁殖牝馬|種牡馬|毛色)[ \t]*$`)

// HorseProfileNear は lines[idx] の前 4 行・後ろ 8 行に、馬の紹介の欄（horseProfileRe）だけの行があるかを返す。
// 2026-12-15 に引退馬の支援団体のページ「プロフィール／生年月日／<日付>／性別／セン馬／毛色／<毛色>」で
// jp-birthdate の偽陽性として実測した。馬の生年月日は個人情報ではない（「馬名」と同じ行の形は
// rejectHorseBirthdate、「性別：オス」の形は AnimalProfileNear が棄却する）。
func HorseProfileNear(lines []string, idx int) bool {
	lo, hi := idx-4, idx+8
	if lo < 0 {
		lo = 0
	}
	if hi >= len(lines) {
		hi = len(lines) - 1
	}
	for i := lo; i <= hi; i++ {
		if len(lines[i]) <= 40 && horseProfileRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}
