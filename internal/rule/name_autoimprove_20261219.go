package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-19 の公開文書 5,457 件の人手確認（国会会議録 170 件・オープンデータ CSV 134 件・裁判例 70 件・
// 公開 Q&A 122 件を含む）で、既定モードのルールが取りこぼしていた氏名・住所・メールアドレスの形と、
// 氏名・番号のルールが個人の氏名・番号でない値を拾っていた形の棄却。

const professionBeforeCommaName = `(?:作家|画家|写真家|建築家|彫刻家|陶芸家|書家|詩人|歌人|俳人|作曲家|指揮者|漫画家|映画監督|演出家|脚本家)`

var (
	// personNameTitleSpacedReadingRe は学校のあいさつ文の「校長   <氏名>（<ひらがなの読み>）です」。職名・空白・
	// 区切りのない氏名・読みがなの括弧。名が辞書にある氏名は拾っていたが、名が辞書に無い氏名は全モードで
	// 見逃していた。職名と読みがなの 2 つの手がかりがそろう形なので、辞書の姓 + 1〜3 字の名で、組織名・
	// 一般語でなければ採る（validSurnamePrefixName）。
	personNameTitleSpacedReadingRe = regexp.MustCompile(
		`(?:` + letterSpacedTitleWords + `)[ ]{1,4}([` + kanji + `]{3,6})[（(][` + hiragana + `]{4,12}[）)]`,
	)
	// personNameLineHeadParenFacultyRe は教員の一覧の「<姓> <名>（<学部名>准教授）専門分野:…」。行頭の空白区切りの
	// 氏名の直後に、学部・研究科などの所属と教員の職名の括弧書きが続く形。姓か名が辞書にある氏名は拾っていたが、
	// 姓も名も辞書に無い氏名（地名と同形の姓 + 辞書に無い名）は全モードで見逃していた。行頭・空白区切り・
	// 所属 + 職名の括弧の 3 つがそろう形なので、姓・名とも 1〜3 字の漢字で、一般語・都道府県・市区町村・組織名で
	// なければ採る（validFacultyParenSpacedName）。
	personNameLineHeadParenFacultyRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{1,3}[ ][` + kanji + `]{1,3})[（(][^（()）]{0,16}(?:学部|研究科|学科|学群|学院|研究所|センター)[^（()）]{0,8}` +
			`(?:名誉教授|特任教授|客員教授|准教授|教授|講師|助教)[）)]`,
	)
	// personNameSenshuProfileRe は競技団体のページの題名「<氏名> 選手プロフィール｜<リーグ名>公式サイト」。行頭の氏名・
	// 空白・「選手プロフィール」。「<氏名>選手」（空白なし）は拾っていたが、空白を挟んで「選手プロフィール」が続く形は
	// 全モードで見逃していた。値は姓名辞書の完全分割（空白区切りなら姓・名とも辞書。validBareContextName）。
	personNameSenshuProfileRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|[` + kanji + `]{3,6})[ ]選手(?:プロフィール|名鑑|紹介|情報|データ)`,
	)
	// personNameProfessionCommaNameRe は展覧会の案内の「…活躍をみせている作家、<氏名>。本展では」。職業の語・読点・
	// 氏名・句点。「作家の<氏名>氏」は拾っていたが、読点でつなぎ、敬称なしで文が終わる形は全モードで見逃していた。
	// 値は姓名辞書の完全分割（validBareContextName）。
	personNameProfessionCommaNameRe = regexp.MustCompile(
		professionBeforeCommaName + `、([` + kanji + `]{3,6})。`,
	)
	// personNameNadoBelongRe は「<氏名>などが所属していた<団体名>」。氏名の直後に「などが所属して」「らが在籍して」が
	// 続く形。敬称・職名が無く、全モードで見逃していた。値は姓名辞書の完全分割（validBareContextName）。
	personNameNadoBelongRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])([` + kanji + `]{3,6})(?:氏|さん)?(?:など|ら)が(?:所属|在籍)して`,
	)
	// personNameGuestListSecondRe は催しの案内の「トークゲスト：<氏名>（監督）、<氏名>」の 2 人目。ラベルの後ろに
	// 「<氏名>（<役割>）、」と並ぶ列で、括弧書きの無い 2 人目は全モードで見逃していた。値は姓名辞書の完全分割
	// （空白区切りなら姓・名とも辞書。validBareContextName）。
	personNameGuestListSecondRe = regexp.MustCompile(
		`(?:ゲスト|出演者|出演|登壇者|パネリスト|パネラー|講師|司会)[ ]?[：:][^。：:]{2,40}?[）)][、,，][ ]?` +
			`([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|[` + kanji + `]{3,6})(?:$|[、,，（(])`,
	)

	// personNameAlumNoSpaceSanRe は学校のお知らせの「卒業生の<氏名> さんを紹介しています」。「卒業生の」などの語と、
	// 空白を挟んだ「さん」にはさまれた氏名。空白の無い「卒業生の<氏名>さんを」は拾っていたが、氏名と「さん」の間に
	// 空白がある形は全モードで見逃していた。値は姓名辞書の完全分割（validBareContextName）。
	personNameAlumNoSpaceSanRe = regexp.MustCompile(
		`(?:卒業生|在校生|修了生|学生|生徒|社員|職員|会員|部員)の([` + kanji + `]{3,6})[ ]さん[をがはにともの、]`,
	)
	// personNameRoleNoNameShiRe は就任のお知らせの「新任代表取締役の<氏名>氏は」「<大学名>学長の<氏名>氏からは」。
	// 役職・「の」・氏名・「氏」・助詞。姓・名とも辞書にある氏名は拾っていたが、姓が辞書に無い氏名、名が一般語と
	// 同形の氏名は全モードで見逃していた。役職と敬称の 2 つの手がかりがそろう形なので、辞書の姓 + 1〜3 字か、
	// 一般語でない 1〜3 字 + 辞書の名なら採る（validRoleNoShiName）。
	personNameRoleNoNameShiRe = regexp.MustCompile(
		`(?:代表取締役|社長|会長|理事長|学長|校長|院長|所長|館長)の([` + kanji + `]{3,6})氏(?:[はがのをにともへ、。]|から|より)`,
	)
	// personNameTitleWideGapNameRe は PDF の職員の表の「<課名>課長      <氏名>」。職名・2 個以上の空白・区切りのない
	// 氏名で行が終わる形。全モードで見逃していた。値は辞書の姓 + 1〜3 字の名で、組織名・一般語でなく、末尾の 2 字が
	// 一般語でないこと（validWideGapName。「<村名>村長      <地区名>関係」を採らない）。
	personNameTitleWideGapNameRe = regexp.MustCompile(
		`(?:` + letterSpacedTitleWords + `)[ ]{2,}([` + kanji + `]{3,6})[ ]*$`,
	)
	// personNameTitleWideGapSpacedNameRe は PDF の役職者の表の「<学部名>部長         <姓> <名>       <就任日>」。職名・
	// 2 個以上の空白・空白区切りの氏名の後ろに、2 個以上の空白か行末が続く形。全モードで見逃していた。値は姓か名が
	// 辞書にあり、漢字が合わせて 3 字以上で、姓・名とも一般語でないこと（validWideGapSpacedName。表の見出しの
	// 「歴代副町長      代 位    氏 名」を採らない）。
	personNameTitleWideGapSpacedNameRe = regexp.MustCompile(
		`(?:` + letterSpacedTitleWords + `)[ ]{2,}([` + kanji + `]{1,4}[ ]{1,2}[` + kanji + `]{1,3})(?:[ ]{2,}|$)`,
	)
	// personNameStageStaffColonRe は公演のスタッフ欄の「舞台監督：<姓>　<名>」。「撮影監督：」「脚本：」などは拾っていたが、
	// 「舞台監督」「音楽監督」「振付」などはラベルの語彙に無く、全モードで見逃していた。値は姓名辞書の完全分割
	// （空白区切りなら姓・名とも辞書。validBareContextName）。
	personNameStageStaffColonRe = regexp.MustCompile(
		`(?:舞台監督|技術監督|音楽監督|芸術監督|総監督|振付|作詞|作曲|編曲|指揮)[ ]?[：:][ ]?` +
			`([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|[` + kanji + `]{3,6})(?:[ 、,，／/（(]|$)`,
	)
	// personNameCommaRunRe は選考結果の「出席の選考委員、<氏名>、<氏名>、<氏名>、<氏名>…」のように、読点で区切って
	// 氏名だけが並ぶ列の 1 人分。ラベル + コロンのある列（著者：…）は拾っていたが、本文の途中の列は全モードで
	// 見逃していた。値の前後に、姓名辞書の完全分割に通る項目が 4 つ以上続くときだけ採る（requireCommaNameRun）。
	personNameCommaRunRe = regexp.MustCompile(`[、,，][ ]?([` + kanji + `]{3,6})`)
	// personNameWideSpacedNameTitleRe は PDF の教員の表の「<番号>      <姓>    <名> 准教授」。姓と名の間が 3 個以上の
	// 空白の氏名に、空白 1 つと教員の職名が続く形。姓と名の間が空白 1〜2 個の形は拾っていたが、均等割付で広く
	// 空いた形は全モードで見逃していた。値は姓・名とも辞書にあること（validTitledSpacedName）。
	personNameWideSpacedNameTitleRe = regexp.MustCompile(
		`[ ]([` + kanji + `]{1,4}[ ]{3,6}[` + kanji + `]{1,3})[ ]` + titleAfterSpacedName + `(?:[ 、。）)]|$)`,
	)

	// emailUnderscoreAtRe は「@」を「_AT_」「_at_」に置き換えたアドレス（「<ローカル部>_AT_<ドメイン>（_AT_→@）」）。
	// 大学の研究室の連絡先に多い書き方で、全モードで見逃していた。「_at_」は識別子（created_at_…）にも出るので、
	// 同じ行に「_AT_→@」「_at_ を @ に」のような置き換えの指示がある行に限る（requireUnderscoreAtInstruction）。
	// 値の検証は validEmail が「_AT_」を「@」に戻して通常のアドレスと同じく行う。
	emailUnderscoreAtRe = regexp.MustCompile(
		`(?:^|[^\p{L}\p{N}._%+-]|\p{Hiragana}|メール|アドレス|宛先|連絡先)([A-Za-z0-9.%+-]+(?:_[A-Za-z0-9.%+-]+)*?_(?:AT|at)_[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?:[^\p{L}\p{N}_%+:-]|[\p{Han}\p{Hiragana}\p{Katakana}]|$)`,
	)
	// emailUnderscoreAtInstructionRe は置き換えの指示「_AT_→@」「_at_ を @ に」「_AT_ は半角の @」「_AT_=@」。
	emailUnderscoreAtInstructionRe = regexp.MustCompile(`_(?:AT|at)_[」』"”]?[ ]*(?:→|⇒|->|=>|=|を|は)[ ]*(?:半角|全角)?の?[「『"“]?[@＠]`)

	// titleReadingTailRe は職名の読みがなの括弧（「（…ぐみ・くみちょう）」「（…ちょうかいちょう）」）。
	titleReadingTailRe = regexp.MustCompile(`^[（(][` + hiragana + ` ・]{2,24}ちょう[）)]`)
	// deceasedParenAfterRe は氏名（+ 職名）の直後の括弧書きに亡くなったことが書いてある形
	// （「<氏名>教授（1995年当時<大学名>教授、2010年に逝去）」）。
	deceasedParenAfterRe = regexp.MustCompile(`^[^（()）、。 ]{0,8}[（(][^（()）]{0,40}(?:逝去|死去|永眠|他界|年没)`)
	// permitWordBeforeDigitsRe は数字の直前の「許可」「許可番号」「許可第」（「<県>公安委員会許可<12 桁>号」）。
	permitWordBeforeDigitsRe = regexp.MustCompile(`(?:許可|認可|届出)(?:番号)?[ ]?第?[ ]?$`)
)

// validFacultyParenSpacedName は personNameLineHeadParenFacultyRe の値（空白区切りの氏名）を確かめる。姓か名が辞書に
// あればそのまま採り、どちらも辞書に無いときは、姓・名とも一般語・都道府県・市区町村の名前・組織名でないことを
// 確かめる（「経済 学部（経済学部教授）」のような語の並びを採らない）。
func validFacultyParenSpacedName(v string) bool {
	v = strings.TrimSpace(v)
	if validSpacedNameOneSideDict(v) {
		return true
	}
	f := strings.Fields(v)
	if len(f) != 2 || !notOrgName(v) || !notPlaceholderName(v) || endsWithTitleWord(v) {
		return false
	}
	for _, w := range f {
		if !allKanji(w) || dict.IsCommonWord(w) || prefectureWordRe.MatchString(w) || spacedGivenStopwords[w] {
			return false
		}
	}
	// 姓の側は地名と同形でもよい（地名に由来する姓）。名の側は市区町村の名前を採らない。
	return !dict.IsMunicipalityOrPrefecture(f[1]) && !dict.IsCommonWord(f[0]+f[1])
}

// requireUnderscoreAtInstruction は、行に「_AT_→@」のような置き換えの指示があるときだけ候補を通す。 隣の行との組（「\n」でつないだ 2 行）では、値と同じ行だけを見る（指示が隣の行にあるだけの識別子
// 「created_at_….rs」を採らない）。
func requireUnderscoreAtInstruction(line string, start, end int) bool {
	lo := strings.LastIndex(line[:start], "\n") + 1
	hi := len(line)
	if i := strings.Index(line[end:], "\n"); i >= 0 {
		hi = end + i
	}
	return emailUnderscoreAtInstructionRe.MatchString(line[lo:hi])
}

// rejectTitleReadingPair は personNameReadingPairRe の値が「長」で終わり、直後の読みがなの括弧が「ちょう」で
// 終わる形を棄却する（「<組の名前>組長（…ぐみ・くみちょう）」。2026-12-19 に漫画の登場人物の一覧で実測した
// 偽陽性。職名の読みがなで、個人の氏名ではない）。
func rejectTitleReadingPair(line string, start, end int) bool {
	return !(strings.HasSuffix(line[start:end], "長") && titleReadingTailRe.MatchString(line[end:]))
}

// rejectTownAssocTitle は personNamePostTitleRe の値が町・村の名前で、直後が「会長」「教育長」「議会」などの
// 形を棄却する（「・<町名>町教育長（3期）」「<町名>町会長（…ちょうかいちょう）」。2026-12-19 に経歴の
// 箇条書きと登場人物の一覧で実測した偽陽性。「<町名>」+「町」が姓 + 名の分割に偶然通っていた。自治体・町会の
// 名前で、個人の氏名ではない）。「市」「区」で終わる値は名（「…市」）と紛れるので、実在の市区町村名のときだけ
// 棄却する。
func rejectTownAssocTitle(line string, start, end int) bool {
	v := line[start:end]
	after := line[end:]
	titled := false
	for _, t := range []string{"会長", "教育長", "議会", "議長", "内会", "役場", "副町長", "副村長", "長"} {
		if strings.HasPrefix(after, t) {
			titled = true
			break
		}
	}
	if !titled {
		return true
	}
	if strings.HasSuffix(v, "町") || strings.HasSuffix(v, "村") {
		return false
	}
	if (strings.HasSuffix(v, "市") || strings.HasSuffix(v, "区")) && dict.IsMunicipalityOrPrefecture(v) {
		return false
	}
	return true
}

// rejectDeceasedParenAfter は、氏名（+ 職名）の直後の括弧書きに「逝去」「死去」などがある形を棄却する
// （「<氏名>教授（1995年当時<大学名>教授、2010年に逝去）が」。2026-12-19 に大学の資料の解説で実測した偽陽性。
// 個人情報保護法の個人情報は生存する個人に関する情報）。
func rejectDeceasedParenAfter(line string, start, end int) bool {
	return !deceasedParenAfterRe.MatchString(line[end:])
}

// rejectPermitWordPrefixed は jp-drivers-license の 12 桁の直前が「許可」「許可番号」「許可第」の形を棄却する
// （「<県>公安委員会許可<12 桁>号」。2026-12-19 に企業の会社概要で実測した偽陽性。前の行の「…免許」が手がかりに
// なっていた。古物商などの許可番号は事業者の番号で、個人の運転免許証番号ではない）。
func rejectPermitWordPrefixed(line string, start, end int) bool {
	return !permitWordBeforeDigitsRe.MatchString(line[:start])
}

// validRoleNoShiName は personNameRoleNoNameShiRe の値を確かめる。辞書の姓で始まる氏名（validZaijuName）か、
// 姓が辞書に無くても、後ろの 1〜3 字が名の辞書にあり、前の 1〜3 字が一般語・都道府県・市区町村の名前で
// なければ採る。
func validRoleNoShiName(v string) bool {
	v = strings.TrimSpace(v)
	if validZaijuName(v) {
		return true
	}
	if !allKanji(v) || !notOrgName(v) || !notPlaceholderName(v) || dict.IsCommonWord(v) || endsWithTitleWord(v) {
		return false
	}
	r := []rune(v)
	for k := 1; k <= 3 && k < len(r); k++ {
		sur, given := string(r[:len(r)-k]), string(r[len(r)-k:])
		if len(r)-k < 1 || len(r)-k > 3 || k < 2 {
			continue
		}
		if dict.IsGivenName(given) && !dict.IsCommonWord(given) && !dict.IsCommonWord(sur) &&
			!dict.IsMunicipalityOrPrefecture(sur) && !prefectureWordRe.MatchString(sur) {
			return true
		}
	}
	return false
}

// commaRunSeparators は氏名の列の区切り。
const commaRunSeparators = "、,，"

// commaRunItemRe は列の 1 項目（前後の空白を除いたもの）が漢字 3〜6 字だけかを確かめる。
var commaRunItemRe = regexp.MustCompile(`^[` + kanji + `]{3,6}$`)

// validCommaRunItem は列の 1 項目が氏名か（姓名辞書の完全分割で、組織名・一般語・市区町村名でない）を返す。
func validCommaRunItem(v string) bool {
	if !commaRunItemRe.MatchString(v) || dict.IsMunicipalityOrPrefecture(v) {
		return false
	}
	for _, t := range []string{"市", "町", "村", "区", "県", "郡"} {
		if strings.HasSuffix(v, t) {
			return false
		}
	}
	return validBareContextName(v)
}

// requireCommaNameRun は personNameCommaRunRe の値が、読点で区切った氏名の列の中にあるときだけ通す。値の直後が
// 区切り・句点・行末・「の各氏」などで、値を含めて連続する 4 項目以上が氏名（validCommaRunItem）で、そのうち
// 3 項目以上が 4 字以上であること（3 字の語だけが並ぶ地名・用語の列を採らない）。
func requireCommaNameRun(line string, start, end int) bool {
	if !validCommaRunItem(line[start:end]) {
		return false
	}
	lo := strings.LastIndex(line[:start], "\n") + 1
	hi := len(line)
	if i := strings.Index(line[end:], "\n"); i >= 0 {
		hi = end + i
	}
	rest := line[end:hi]
	okTail := rest == ""
	for _, t := range []string{"、", ",", "，", "。", " ", "の各氏", "の各委員", "の各位", "）", ")"} {
		if strings.HasPrefix(rest, t) {
			okTail = true
		}
	}
	if !okTail {
		return false
	}
	isSep := func(r rune) bool { return strings.ContainsRune(commaRunSeparators, r) }
	left := strings.FieldsFunc(line[lo:start], isSep)
	right := strings.FieldsFunc(rest, isSep)
	run, long := 1, 0
	if len([]rune(line[start:end])) >= 4 {
		long++
	}
	// 左は値の直前の区切りの手前の項目から順に見る。
	for i := len(left) - 1; i >= 0; i-- {
		it := strings.TrimSpace(left[i])
		if !validCommaRunItem(it) {
			break
		}
		run++
		if len([]rune(it)) >= 4 {
			long++
		}
	}
	for i, it := range right {
		it = strings.TrimSpace(it)
		if i == 0 && !strings.ContainsAny(rest[:min(len(rest), 4)], commaRunSeparators) {
			break
		}
		if !validCommaRunItem(it) {
			// 列の最後の項目は「<氏名>の各氏」「<氏名>。」のように後ろに語が続くことがある。
			m := commaRunTailItemRe.FindStringSubmatch(it)
			if m == nil || !validCommaRunItem(m[1]) {
				break
			}
			it = m[1]
			run++
			if len([]rune(it)) >= 4 {
				long++
			}
			break
		}
		run++
		if len([]rune(it)) >= 4 {
			long++
		}
	}
	return run >= 4 && long >= 3
}

// commaRunTailItemRe は列の最後の項目（「<氏名>の各氏」「<氏名>。」「<氏名>（敬称略）」）。
var commaRunTailItemRe = regexp.MustCompile(`^([` + kanji + `]{3,6})(?:の各|。|（|\(|[ ])`)

// wideGapHonorificTails は氏名の後ろに付く敬称。値がこれで終わるときは、敬称まで氏名に含めてしまった候補なので
// 採らない（敬称の手前までを拾う既存のパターンに任せる）。
var wideGapHonorificTails = []string{"君", "氏", "様", "殿"}

func endsWithHonorificChar(v string) bool {
	for _, t := range wideGapHonorificTails {
		if strings.HasSuffix(v, t) {
			return true
		}
	}
	return false
}

// validWideGapName は personNameTitleWideGapNameRe の値（区切りのない氏名）を確かめる。
func validWideGapName(v string) bool {
	v = strings.TrimSpace(v)
	r := []rune(v)
	if len(r) < 3 || endsWithHonorificChar(v) || !validSurnamePrefixName(v) {
		return false
	}
	return !dict.IsCommonWord(string(r[len(r)-2:]))
}

// validWideGapSpacedName は personNameTitleWideGapSpacedNameRe の値（空白区切りの氏名）を確かめる。
func validWideGapSpacedName(v string) bool {
	v = strings.TrimSpace(v)
	f := strings.Fields(v)
	if len(f) != 2 || endsWithHonorificChar(v) || !validSpacedNameOneSideDict(v) {
		return false
	}
	if len([]rune(f[0]))+len([]rune(f[1])) < 3 {
		return false
	}
	for _, w := range f {
		if len([]rune(w)) >= 2 && dict.IsCommonWord(w) {
			return false
		}
	}
	return true
}
