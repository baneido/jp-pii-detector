package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-08 の公開文書 4,676 件の人手確認で、既定モードのルールが取りこぼしていた氏名の形
// （person-name-role-label）と、jp-my-number の偽陽性 1 つ。いずれも「人を指す語」（法人の長の職名・
// 会議録の「君」・名簿の役割と職名・代表取締役）が氏名を挟む構造を要求し、値は姓名辞書で検証する。
// 姓だけ・一般語・組織名・職名は通らない。

var (
	// personNameOrgHeadColonDotAffilRe は「<団体名>（会長：<姓> <名>・<会社名> <支店>長）は、」のように、
	// 法人・団体の長の職名 + コロンの後の氏名に、中黒で本務の所属と職名が続いて括弧が閉じる形
	// （業界団体の支部の報道発表で実測。personNameOrgHeadColonRe は氏名の直後に読点・閉じ括弧・
	// 2 個以上の空白・行末を要求するので、中黒が続く形を全モードで取りこぼしていた）。
	// 中黒の後は括弧・読点・句点を含まない 2〜30 字で、職名の末尾（長・役・理事・教授 など）で終わって
	// 括弧が閉じることを要求する。「（会長：<姓>・<姓>）」のような姓だけの並びは職名で終わらないので拾わない。
	personNameOrgHeadColonDotAffilRe = regexp.MustCompile(
		orgHeadColonTitle + `[：:][ ]*` +
			`([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4}|[` + kanji + `]{3,6}?)・` +
			`[^（()）、。]{2,30}?(?:長|役|理事|教授|代表|委員|顧問|監事|幹事|参与)[）)]`,
	)
	// personNameKunTadaimaRe は国会の会議録の「ただいま<氏名>君より提案の、」「只今<氏名>君から」のように、
	// 「ただいま」に氏名が地続きで続く形（委員長の発言で実測。personNameKunInlineRe の左側の手がかりは
	// 行頭・区切り・助詞「のにとはが」・「及び」で、「ただいま」の「ま」の直後は対象外だった）。
	// 値は姓名辞書の完全分割（姓+名）だけを採る。
	personNameKunTadaimaRe = regexp.MustCompile(
		`(?:ただいま|只今)([` + kanji + `]{3,6})君(?:より|から|[、。のがにをはと])`,
	)
	// personNameRosterRoleTitleRowRe は PDF から抽出した委員会の名簿の行
	// 「委員      <姓>   <名>   <部署名>課長」のように、行頭の会議内の役割・2 個以上の空白・空白区切りの姓名・
	// 2 個以上の空白・職名で終わる所属の順に並ぶ形（大学の委員会の名簿で実測。既存の
	// personNameAffiliationTitleRe は職名を教授・学長などの personTitleWords に限るので、課長・室長などの
	// 事務職の行を全モードで取りこぼしていた）。姓は姓の辞書、名は名の辞書の両方を要求する
	// （validTitledSpacedName）。「委員   総務   企画   <部署名>課長」のような一般語の並びは通らない。
	personNameRosterRoleTitleRowRe = regexp.MustCompile(
		`^[ ]*(?:副委員長|委員長|委員|幹事|副議長|議長|副会長|会長|副座長|座長|オブザーバー|事務局長|事務局|監事|顧問)[ ]{2,}` +
			`([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,4})[ ]{2,}` +
			`[` + kanji + katakana + `ー・]{0,20}?` +
			`(?:課長補佐|課長|部長|室長|係長|事務局長|局長|次長|参事|主幹|主査|准教授|教授|講師|助教|学長|校長|館長|センター長|所長|院長|園長|理事長|理事|会長|社長)[ ]*$`,
	)
	// personNameExecTitleShortGivenRe は「（回答者：代表取締役社長 <姓><名>）」のように、代表権のある役職名・
	// 空白 1 つ・3 字の氏名に閉じ括弧・「氏」・行末が続く形のうち、名が 1 字で名の辞書に無いもの
	// （株主総会の質疑の要旨で実測。personNameExecTitleRe は姓名辞書の完全分割を要求するので、同じ形の
	// 「<姓><2 字の名>」は拾えて 1 字の名だけ全モードで取りこぼしていた）。2026-12-07 の発言者ラベル
	// （validTitledSpeakerParenName）と同じ考え方で、役職名を代表取締役社長・代表取締役会長・代表取締役・
	// 取締役社長に限ったうえで、「辞書の 2 字の姓 + 漢字 1 字」を採る（validExecShortGivenName）。
	personNameExecTitleShortGivenRe = regexp.MustCompile(
		`(?:代表取締役社長|代表取締役会長|代表取締役|取締役社長)[ ]([` + kanji + `]{3})(?:[）)]|氏|[ ]*$)`,
	)
	// timetableTrainNumberRe は時刻表の見出し「列車番号」（PDF の字間の空いた「列 車 番 号」を含む）。
	timetableTrainNumberRe = regexp.MustCompile(`列[ ]*車[ ]*番[ ]*号`)
	// markedNumberTokenBeforeRe / markedNumberTokenAfterRe は、空白をはさんで隣に並ぶ「※7804」のような
	// 記号つきの数値（rejectSpacedNumberRow は記号の無い数値だけを隣の数値とみなす）。
	markedNumberTokenBeforeRe = regexp.MustCompile(`\d[ ]+[※*＊]$`)
	markedNumberTokenAfterRe  = regexp.MustCompile(`^[ ]+[※*＊]\d`)
)

// execShortGivenStopTails は validExecShortGivenName で名の 1 字として採らない字（職名・部署・敬称・
// 「ほか」の類。「代表取締役社長 <姓>氏」「代表取締役 <2 字の語>長」を氏名と読まないため）。
var execShortGivenStopTails = []string{
	"長", "員", "事", "官", "臣", "人", "部", "課", "係", "室", "会", "所", "局", "科", "者",
	"氏", "様", "殿", "君", "役", "職", "等", "他", "外", "名", "姓", "側", "宛", "社", "店", "家", "方", "達", "兼",
}

// validOrgHeadColonDotAffilName は personNameOrgHeadColonDotAffilRe の値を検証する。空白区切りの値は
// 「<辞書の姓> <1〜3 字の名>」、空白の無い値は姓名辞書の完全分割を要求し、職名で終わる語・組織名は採らない。
func validOrgHeadColonDotAffilName(v string) bool {
	if !notOrgName(v) || !notPlaceholderName(v) || endsWithTitleWord(v) {
		return false
	}
	return validFullSplitOrSpacedSurnameGiven(v)
}

// validKunTadaimaName は personNameKunTadaimaRe の値を検証する。姓名辞書の完全分割に加えて、一般語
// （「ただいま議長君より」の類は 3 字に満たないので正規表現で落ちるが、「委員長」などの職名 3 字）と
// 姓 1 つだけの値を採らない。
func validKunTadaimaName(v string) bool {
	if dict.IsCommonWord(v) || dict.IsSurname(v) || endsWithTitleWord(v) || !notOrgName(v) {
		return false
	}
	r := []rune(v)
	for _, t := range kunSurnameStopTails {
		if t != "人" && t == string(r[len(r)-1]) {
			return false
		}
	}
	return validPersonNameFullSplit(v)
}

// validExecShortGivenName は personNameExecTitleShortGivenRe の値（漢字 3 字）を検証する。先頭 2 字が
// 姓の辞書にあり、残りの 1 字が職名・部署・敬称の字でなく、3 字全体が一般語・姓 1 つ・組織名・職名で
// ないことを要求する（「代表取締役社長 <姓>氏」「代表取締役社長 本部長」「代表取締役 社長室」は通らない）。
func validExecShortGivenName(v string) bool {
	r := []rune(v)
	if len(r) != 3 || !allKanji(v) || !notPlaceholderName(v) || !notOrgName(v) || !notRoleWord(v) || endsWithTitleWord(v) {
		return false
	}
	if dict.IsCommonWord(v) || dict.IsSurname(v) {
		return false
	}
	sur, given := string(r[:2]), string(r[2:])
	if !dict.IsSurname(sur) || execSurnameStopwords[sur] || spacedGivenStopwords[given] {
		return false
	}
	for _, t := range execShortGivenStopTails {
		if t == given {
			return false
		}
	}
	return true
}

// rejectTimetableNumberRow は jp-my-number の 4-4-4 の空白区切りの値が、時刻表の列車番号の行に並んだ
// 4 桁の番号である場合に棄却する（2026-12-08 に鉄道の時刻表の PDF で実測した偽陽性。「列 車 番 号 ※<4 桁>
// <4 桁> <4 桁> ※<4 桁>」の記号の無い 3 つの列車番号が、検査用数字に偶然一致していた。列車番号は個人の番号
// ではない）。rejectSpacedNumberRow は隣の数値に「※」が付くと数値の並びとみなさないので、次の 2 つを足す。
//   - 行に「列車番号」（字間の空白を許す）がある
//   - 値の前か後ろに、空白をはさんで「※」「*」つきの数値が並ぶ
//
// 「個人番号」「マイナンバー」の語がある行は従来どおり報告する。
func rejectTimetableNumberRow(line string, start, end int) bool {
	if !strings.Contains(line[start:end], " ") {
		return true
	}
	lineStart, lineEnd := physicalLineBounds(line, start, end)
	phys := line[lineStart:lineEnd]
	if strings.Contains(phys, "個人番号") || strings.Contains(phys, "マイナンバー") {
		return true
	}
	if timetableTrainNumberRe.MatchString(phys) {
		return false
	}
	if markedNumberTokenBeforeRe.MatchString(line[lineStart:start]) {
		return false
	}
	return !markedNumberTokenAfterRe.MatchString(line[end:lineEnd])
}
