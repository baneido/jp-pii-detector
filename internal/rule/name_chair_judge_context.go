package rule

import (
	"regexp"
	"strings"
)

// 2026-11-30 の公開文書の走査（1,489 件）で、既定モードのルールが全モードで取りこぼしていた氏名の形
// （person-name-role-label）。人を指す語のある無作為 320 行に人手で付けた正解（氏名 61 人）のうち、
// 次の 3 つの形は高再現率モードでも一部しか拾えていなかった。

var (
	// personNameCommitteeChairSanRe は衆議院の会議録の「委員長の報告を求めます。<委員会名>委員長<姓><名>さん。」
	// のように、委員長・調査会長・特別委員長の職名に氏名が地続きで、「さん」「君」と句点・読点・行末が続く形。
	// 職名に地続きのため、敬称のパターン（personNameWideHonorificRe）は職名まで値に含めて棄却していた。
	// 値は姓名辞書の完全分割（validLooseTitleName）か、辞書の姓 + 一般語でない 1〜3 字（validSurnamePrefixName）。
	personNameCommitteeChairSanRe = regexp.MustCompile(
		`(?:委員長|調査会長|審査会長)([` + kanji + `]{3,6})(?:さん|君)(?:[。、，,]|$)`,
	)
	// personNameJudgeUnableToSignRe は判決書の末尾の「裁判官<姓><名>は，転補のため署名押印することができない。」
	// 「裁判長裁判官<姓><名>は，差支えにつき，署名押印することができない」のように、署名できない裁判官の氏名を
	// 書く定型文。値の後に「署名押印」が続くことを要求する（「裁判官は，」のような一般の文は名が無いので落ちる）。
	personNameJudgeUnableToSignRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])(?:裁判長裁判官|裁判官)[ 　]*([` + kanji + `][` + kanji + ` 　]{0,8}[` + kanji + `])[ 　]*は[，,、]?[^。]{0,20}?署名押印`,
	)
	// personNameKaitoRe は商工会議所の紹介の「（<県名>、<姓><名>会頭・<社名>）」のように、氏名に「会頭」
	// 「副会頭」が直結する形。値は姓名辞書の完全分割（「本商工会議所会頭」は分割できない）。
	personNameKaitoRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|[のとは])([` + kanji + `]{3,6}?)(?:副会頭|会頭)(?:[ 、。・，,）)（(がはのをにともへ]|$)`,
	)
	// personNameDiplomatRe は「在<国名>日本国大使館の<姓><名>公使は」のように、外交官の官職名が氏名に直結する形
	// （2026-12-04 に業界団体のニュースで実測した見逃し）。値は personNameKaitoRe と同じく姓名辞書の完全分割で、
	// 「日本国大使」「特命全権大使」のような語は分割できないので落ちる。
	personNameDiplomatRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|[のとは])([` + kanji + `]{3,6}?)(?:特命全権大使|大使|公使|総領事)(?:[ 、。・，,）)（(がはのをにともへ]|$)`,
	)
)

// validChairSanName は personNameCommitteeChairSanRe の値の検証。
func validChairSanName(v string) bool {
	return validLooseTitleName(v) || validSurnamePrefixName(v)
}

// validJudgeUnableToSignName は personNameJudgeUnableToSignRe の値の検証。空白を除いた 2〜6 字を
// 1 字ずつ区切って、判決書の署名と同じ検証（validJudgeSignatureName）にかける。
func validJudgeUnableToSignName(v string) bool {
	rs := []rune(strings.Join(strings.Fields(v), ""))
	if len(rs) < 2 || len(rs) > 6 {
		return false
	}
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = string(r)
	}
	return validJudgeSignatureName(strings.Join(parts, " "))
}
