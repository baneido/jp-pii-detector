package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-11-13 の公開文書の走査（2,179 件）で、既定モードのルールが取りこぼしていた氏名の形
// （person-name-role-label）。会議録・大学や企業のお知らせの本文で、指名・当選・職名・敬称・
// 名乗りが氏名に直結する構造を要求し、値は姓名辞書の完全分割（姓+名）か、空白区切りの
// 「<辞書の姓> <名>」、発言者ラベルに限り「<辞書の姓> + ひらがなの名」で検証する。
// 姓だけ・一般語・組織名は通らない。

var (
	// personNameKunNominateRe は会議録の「委員長に<氏名>君を指名いたします」「<氏名>君が委員長に
	// 当選した」「補欠として<氏名>君が選任された」。値の直前は漢字以外に限る（職名に地続きの
	// 「委員長<氏名>君」は範囲を決められないので拾わない）。
	personNameKunNominateRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])([` + kanji + `]{1,4}[ ]{1,2}[` + kanji + `]{1,4}|[` + kanji + `]{3,6}|[` + kanji + `]{1,4}[` + hiragana + `]{2,5})君` +
			`(?:を[^。、]{0,12}?指名|が[^。、]{0,14}?(?:に御?当選|に御?選任|を辞任|に御?就任))`,
	)
	// personNameSenseiParticleRe は本文の「<姓><名>先生に聞く」「<姓><名>先生が講演」。「先生」は
	// 一般語にも付く（担任の先生・保健室の先生）ため、値を 3〜6 字の漢字に限り、姓名辞書の
	// 完全分割を必須にし、「先生」の直後を区切り・助詞・行末に限る。
	personNameSenseiParticleRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|[のでとはがにらをもへ])([` + kanji + `]{3,6}?)先生` +
			`(?:[ 、。・，,！!）)（(」がはのをにともへや]|$)`,
	)
	// personNameKunInlineRe は国会の会議録の本文の「民主党・無所属クラブの<姓><名>君、次に…」
	// 「<姓><名>君外八名提出」「理事に<姓><名>君及び<姓><名>君を指名」「<姓><名>君、時間が来ております」。
	// 2026-11-27 に公開文書（国会会議録 2003〜2006 年）で、発言者ラベルでも指名・当選でもない
	// 本文の「<氏名>君」の見逃しを実測した。値の前後を区切り・助詞に限り、値は 3〜6 字の漢字で
	// 姓名辞書の完全分割（姓 + 名）を必須にする（姓だけ・「諸君」・一般語は通らない）。
	// 2026-12-07 に両院協議会の報告の「本院側協議委員の<氏名>君、…<氏名>君から、また、…」の「君から」の
	// 見逃しを実測し、右の手がかりに「から」を足した。
	personNameKunInlineRe = regexp.MustCompile(
		`(?:^|[ 、・。）)]|[のにとはが]|及び|並びに)([` + kanji + `]{3,6})君` +
			`(?:[、。のがにをはと]|から|及び|並びに|外[一二三四五六七八九十0-9]+名)`,
	)
	// personNameJudgeInlineRe は判決書の本文の「裁判官<姓><名>、同<姓><名>の少数意見」
	// 「裁判官<姓><名>の反対意見」。2026-11-27 に公開文書（裁判例）で実測した見逃し。
	// 「裁判官全員一致」のような一般語は姓名辞書の完全分割を通らない。
	personNameJudgeInlineRe = regexp.MustCompile(
		`裁判官([` + kanji + `]{3,6}?)(?:同|、|の(?:少数|反対|補足|意見)|及び|並びに)`,
	)
	// personNameTitleGluedKunRe は国会の会議録の本文の「次に北陸電力株式会社副社長<姓><名>君に願います」
	// 「参考人<姓><名>君の御意見」のように、職名に氏名が地続きで続き「君」+ 助詞で終わる形。2026-11-28 に
	// 公開文書（国会会議録）で既定モードの見逃しを実測した。職名を左の手がかり、「君」+ 助詞を右の手がかりに
	// するので値の範囲が決まる。値は 3〜6 字の漢字で姓名辞書の完全分割（validKunName）を必須にする。
	// 2026-12-07 に参議院の委員長報告の「提出者衆議院<委員会>委員長代理<姓><名>君より趣旨説明を聴取」の
	// 見逃しを実測し、「委員長代理」「議長代理」と右の「より」を足した。
	personNameTitleGluedKunRe = regexp.MustCompile(
		`(?:副社長|社長|副会長|会長|副理事長|理事長|頭取|専務取締役|常務取締役|取締役|参考人|公述人|証人|委員長代理|議長代理)([` + kanji + `]{3,6})君` +
			`(?:[、。にのがをはと]|より|及び|並びに)`,
	)
	// personNameResearchLeadRe は研究課題・事業の一覧の「研究代表者　<姓><名>（<所属・職名>）」。
	// 2026-11-28 に公開文書（国の研究所の報告書）で既定モードの見逃しを実測した。値の直後の括弧を
	// 要求し、値は姓名辞書の完全分割か「<辞書の姓> <名>」に限る（「代表者氏名（ふりがな）」は通らない）。
	personNameResearchLeadRe = regexp.MustCompile(
		`(?:研究代表者|研究分担者|共同研究者|代表者)[ ]*[:：]?[ ]*([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|[` + kanji + `]{3,6})[ ]*[（(]`,
	)
	// personNameJudgeSameRe は上の列挙の 2 人目以降「、同<姓><名>の少数意見」「<氏名>同<姓><名>の」。
	// 「同」の後ろは 1 字目から姓名辞書の完全分割を要するので「同意見」「同裁判官」は通らない。
	personNameJudgeSameRe = regexp.MustCompile(
		`同([` + kanji + `]{3,6}?)(?:、|の(?:少数|反対|補足|意見)|及び|並びに)`,
	)
	// personNameSpeakerParenRe は地方議会の会議録の発言者ラベル「○副議長（<姓><名>）」
	// 「○教育長（<姓><名>）」。国会の会議録と違い「君」を付けない。PDF の 2 段組みでは行の途中に
	// 現れるため行頭に限らない。名がひらがなの議員（<姓> + ひらがな）も、○ + 職名 + 括弧という
	// 定型があるので姓の辞書だけで採る（validSpeakerParenName）。
	personNameSpeakerParenRe = regexp.MustCompile(
		`[○〇◯][ ]?(?:[0-9]{1,3}番|[` + kanji + `]{0,12}?(?:議長|委員長|市長|町長|村長|区長|知事|教育長|部長|課長|局長|室長|所長|次長|管理者|監査委員|委員|議員|理事|参事|主幹))` +
			`[ ]?[（(]([` + kanji + `]{1,4}[ ]{0,2}[` + kanji + hiragana + `]{1,5})[）)]`,
	)
	// personNameTitleNoNameRe は「取締役 専務執行役員 CFOの<姓><名>が、」「代表の<姓><名>は、」のように、
	// 職名 + 「の」 + 氏名 + 助詞 + 読点で人物を紹介する表記。後ろを「が、」「は、」などに限るのは、
	// 「社長の経営方針が示された」のような「職名 + の + 一般語」を避けるため。
	personNameTitleNoNameRe = regexp.MustCompile(
		`(?:CEO|CFO|COO|CTO|CIO|社長|会長|頭取|理事長|取締役|執行役員|役員|本部長|部長|所長|室長|局長|センター長|教授|監督|代表|委員長|弁護士|医師|アナウンサー|研究員|キャスター)の` +
			`([` + kanji + `]{3,6}?)(?:が、|は、|より、|から、|による)`,
	)
	// personNameGiinLineRe は議員紹介・一般質問の一覧の「<姓> <名> 議員」だけの行。
	personNameGiinLineRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + hiragana + `]{1,4})[ ]+議員[ ]*$`,
	)
	// personNameSelfIntroRe は会議録の名乗り「…こととなりました<姓><名>でございます」
	// 「<課>長の<姓><名>でございます」。姓だけの名乗り（<姓>でございます）は完全分割を通らない。
	personNameSelfIntroRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|ました|おります|[のはが])([` + kanji + `]{3,6})(?:でございます|と申します)`,
	)
)

// validSpeakerParenName は発言者ラベルの括弧内の値を検証する。姓名辞書の完全分割（空白は除く）、
// 「<辞書の姓> <名>」、または「<辞書の姓> + ひらがな 2〜5 字」を許可する。
func validSpeakerParenName(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" || !notPlaceholderName(t) || !notOrgName(t) {
		return false
	}
	joined := strings.Join(strings.Fields(t), "")
	if validPersonNameFullSplit(joined) || validSpacedSurnameGiven(t) {
		return true
	}
	// 漢字の姓 + ひらがなの名。
	i := 0
	for i < len(joined) {
		r, n := utf8.DecodeRuneInString(joined[i:])
		if r >= 0x3041 && r <= 0x3096 {
			break
		}
		i += n
	}
	sur, given := joined[:i], joined[i:]
	// 名簿の「<姓><ひらがな>子君」（「<姓>とも子」「<姓>えり子」）。末尾の「子」を除いたひらがなが 2 字以上の
	// ときだけ通す（2026-12-01 に国会会議録で実測した見逃し）。
	if g := strings.TrimSuffix(given, "子"); g != given && utf8.RuneCountInString(g) >= 2 {
		given = g
	}
	if sur == "" || utf8.RuneCountInString(given) < 2 || !dict.IsSurname(sur) {
		return false
	}
	for _, r := range given {
		if r < 0x3041 || r > 0x3096 {
			return false
		}
	}
	return true
}

// validSelfIntroName は名乗りの値を検証する。姓名辞書の完全分割に加え、値そのものが一般語
// （通常国会でございます・大変恐縮でございます）や組織名でないことを要求する。
func validSelfIntroName(v string) bool {
	return validPersonNameFullSplit(v) && !dict.IsCommonWord(v) && !dict.IsSurname(v) && notOrgName(v) && !endsWithTitleWord(v)
}

// rejectSenseiFragment は personNameSenseiParticleRe の値の追加検証（職業・役割の字で終わる語、
// 値全体が姓 1 つ、組織名、肩書きの一部を取り込んだ形を棄却する）。
func rejectSenseiFragment(line string, start, end int) bool {
	v := line[start:end]
	if dict.IsSurname(v) || !notOrgName(v) || dict.IsCommonWord(v) {
		return false
	}
	for _, s := range strictHonorificRoleTails {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	return rejectPostTitleFragment(line, start, end)
}

// letterSpacedWordGivenTails は「整 備する」「援 を行う」のように、行の折り返しや字間を空けた
// 組版で 1 字目だけが離れた文の断片の 2 語目に現れる形。
var letterSpacedVerbTailRe = regexp.MustCompile(`^(?:を.*|.*(?:する|した|して|される|行う|図る|なる))$`)

// isLetterSpacedWord は、空白で 2 語に分かれた値 f0・f1 が氏名ではなく、字間を空けた見出し語
// （「主 催」「概 要」）や文の断片（「整 備する」「援 を行う」）かを返す。2026-11-13 に商工会議所・
// 県の催し案内と大学の計画書（PDF）で、項目行の次の行の person-name の偽陽性として実測した。
// つなげた語が一般語（主催・概要）になる 1 字 + 1 字の組と、2 語目が助詞「を」で始まるか
// 動詞の活用で終わる組を、姓名辞書に片側が一致していても氏名とみなさない。
func isLetterSpacedWord(f0, f1 string) bool {
	if letterSpacedVerbTailRe.MatchString(f1) {
		return true
	}
	return utf8.RuneCountInString(f0) == 1 && utf8.RuneCountInString(f1) == 1 && dict.IsCommonWord(f0+f1)
}

// rejectHandleDigits は「@<数字>」のように @ に直結する数字列（SNS・技術記事サイトの
// ユーザー名）を個人番号とみなさない。12 桁の数字だけのユーザー名は 1/11 の確率で検査用数字が
// 一致する（2026-11-13 に技術記事サイトのフォロー一覧で実測した偽陽性）。
func rejectHandleDigits(line string, start, end int) bool {
	return !strings.HasSuffix(line[:start], "@")
}

// rejectUjiReadingName は「<姓>氏<1 字>（…うじ…）」のように、読みに「うじ」を含む括弧が続く
// 「氏」を敬称とみなさない（名が「氏〜」の歴史上の人物。2026-11-13 に人名の曖昧さ回避の一覧で
// 実測した高再現率モードの偽陽性）。
var ujiReadingRe = regexp.MustCompile(`^氏[` + kanji + `][ ]?[（(][` + hiragana + ` ]*うじ`)

func rejectUjiReadingName(line string, start, end int) bool {
	return !ujiReadingRe.MatchString(line[end:])
}

// requireJudgeLine は personNameJudgeSameRe 用。値より前に「裁判官」がある行（判決書の裁判官の
// 列挙の続き）に限る。「同<氏名>」だけでは同社・同市のような一般の「同」と区別できないため。
func requireJudgeLine(line string, start, end int) bool {
	return strings.Contains(line[:start], "裁判官")
}

// personNameMinutesInitialSpeakerRe は衆議院の会議録の発言者ラベル「○<姓>（<名の 1〜2 字>）委員　…」。
// 同じ姓の委員が複数いる委員会では、名の頭の字を括弧に入れて区別する書式が定型で、括弧書きの名と
// 合わせて特定の議員を指す。2026-12-01 に公開文書 2,118 件の人手確認で、国会会議録 130 件に 361 か所あり
// （「○<姓>（<1 字>）委員」）、全モードで 22 か所しか拾えていなかった（括弧の外の姓だけを別の形で拾ったもの）。
// 値は「<姓>（<字>）」で、行頭の○・直後の「委員」「君」を要求する。姓は辞書の姓（一般語でない）、
// 括弧の中は 1〜2 字の漢字に限る（validMinutesInitialSpeaker）。
//
// 2026-12-06 に公開文書（国会会議録 1980〜1992 年、160 件）で、同じ書式の政府側の発言者ラベル
// 「○<姓>（<字>）政府委員」「○<姓>（<字>）説明員」「○<姓>（<字>）小委員」「○<姓>（<字>）議員」
// 「○<姓>（<字>）国務大臣」が 556 行あり、全モードで 2 行しか拾えていなかった（「委員」の直前に
// 「政府」「説明」などが入るため）。職名の語を右の手がかりに足す。
var personNameMinutesInitialSpeakerRe = regexp.MustCompile(
	`^[ ]*[○〇◯]([` + kanji + `]ッ?[` + kanji + `]{0,3}[（(][` + kanji + `]{1,2}[）)])(?:委員|君|政府委員|政府参考人|説明員|小委員|議員|国務大臣|参考人)`,
)

// validMinutesInitialSpeaker は personNameMinutesInitialSpeakerRe の値「<姓>（<字>）」を検証する。
func validMinutesInitialSpeaker(v string) bool {
	i := strings.IndexAny(v, "（(")
	if i <= 0 {
		return false
	}
	sur := v[:i]
	inner := strings.TrimRight(v[i:], "）)")
	inner = strings.TrimLeft(inner, "（(")
	if !dict.IsSurname(sur) || dict.IsCommonWord(sur) || endsWithTitleWord(sur) || !notOrgName(sur) {
		return false
	}
	switch utf8.RuneCountInString(inner) {
	case 1:
		// 名の頭の 1 字（「頼」「次」「富」）は一般語の辞書にもあるので一般語の検査はせず、続き・代理・
		// 前職のような注記の字だけを除く。
		return !minutesInitialStop[inner]
	case 2:
		return !dict.IsCommonWord(inner)
	}
	return false
}

// minutesInitialStop は「○<姓>（<字>）委員」の括弧に来ても名の頭の字ではない注記の字。
var minutesInitialStop = map[string]bool{"続": true, "代": true, "副": true, "前": true, "元": true, "新": true, "故": true, "旧": true, "仮": true, "略": true}

// 2026-12-03 に公開文書（国会会議録 2023〜2025 年、130 件）で実測した既定モードの見逃し。
// どれも会議録の定型で、氏名の左右の手がかりが決まっている。値は姓名辞書の完全分割、
// 「<辞書の姓> <名>」、または「<辞書の姓> + ひらがなの名」（validKunOrKanaGivenName）に限る。
var (
	// personNameKunShokaiRe は請願の一覧の「…に関する請願（<氏名>君紹介）（第一四〇九号）」
	// 「同（<氏名>君紹介）（第一四一〇号）」。会議録 10 件に 416 か所あり、全モードで 0 件だった。
	// 括弧と「君紹介」で囲まれるので値の範囲が決まる。
	personNameKunShokaiRe = regexp.MustCompile(
		`[（(]([` + kanji + `][` + kanji + hiragana + `ッ ]{1,11}?)君紹介[）)]`,
	)
	// personNameKunQuestionEndRe は委員会の「これにて<氏名>君の質疑は終了いたしました」。
	// 会議録 10 件に 110 か所あり、全モードで 0 件だった（姓だけの「これにて<姓>君の」は検証で落ちる）。
	// 2026-12-15 に「以上で<氏名>君の質疑は終了いたしました」「午前に引き続き<氏名>君の質疑を行います」の見逃しを
	// 実測し（モデル同梱版だけが拾っていた）、書き出しに「以上で」「引き続き」を加えた。
	personNameKunQuestionEndRe = regexp.MustCompile(
		`(?:これにて|以上で|引き続き、?)([` + kanji + `][` + kanji + hiragana + `ッ ]{1,11}?)君の質疑`,
	)
	// personNameKunPartyTimeRe は議院運営委員会の質疑者の割当て「<姓><名>君（自民）　10分以内　総理、文科」のように、
	// 行頭の氏名に「君（<会派>）」と持ち時間「<n>分以内」が続く形（2026-12-04 に会議録 4 件で 6 か所を実測。全モード 0 件）。
	personNameKunPartyTimeRe = regexp.MustCompile(
		`^[ 　]*([` + kanji + `][` + kanji + hiragana + `ッ]{1,7}?)君[（(][^）)]{1,8}[）)][ 　]*[0-9０-９]{1,3}分以内`,
	)
	// personNameOfficialGluedKunRe は政府参考人の出席要求の「…大臣官房審議官<姓><名>君、…局長<姓><名>君
	// 外十名の出席を求め」のように、官職名に氏名が地続きで続き「君」+ 読点・「外<n>名」・「及び」・
	// 「の出席」で終わる形。personNameTitleGluedKunRe（社長・参考人など）と同じ考え方で、官職名を左の
	// 手がかりにする。会議録で 158 か所あり、検出は 1 か所だった。値は 3〜6 字の漢字。
	// 「官房長官」は「官房長」より先に置く（「内閣官房長官<氏名>君」の値に「官」を含めないため）。
	personNameOfficialGluedKunRe = regexp.MustCompile(
		`(?:官房長官|総括審議官|審議官|局次長|局長|次長|統括官|調整官|官房長|部長|課長|長官|総裁|理事長|室長|所長|参事官|政策官)` +
			`([` + kanji + `]{3,6})君(?:、|外[一二三四五六七八九十0-9]+名|及び|の出席)`,
	)
)
