package rule

import (
	"regexp"
	"strings"
)

// 2026-12-10 の公開文書 2,804 件の人手確認（国会会議録 171 件・寺社のサイト 42 件を含む）で、既定モードの
// ルールが取りこぼしていた氏名の形 2 つ（person-name-role-label）と、介護保険被保険者番号の偽陽性 1 つ。

var (
	// personNameKunOccupationPrefixRe は会議録の本文の「<大学><学部>教授<氏名>君、<大学>名誉教授<氏名>君及び…に
	// 御出席をいただき」のように、参考人・公述人の職業の語に氏名が地続きで続き、「君」の後が読点・「及び」・助詞の形。
	// 「君」は会議録で議員・参考人を呼ぶ語で、職業の語と「君」に挟まれた 3〜5 字の漢字は氏名になる。
	// personNameKunTitlePrefixRe（議会の役割の語: 理事・委員・議長）と同じ検証（validKunInBodyName: 辞書なしの形 +
	// 姓か名の片側が辞書にある）で採る。姓名とも辞書にある氏名でも、職業の語と地続きだと既存の「<氏名>君」の
	// パターン（前が漢字でないことを要求）が拾えず、全モードで見逃していた。
	personNameKunOccupationPrefixRe = regexp.MustCompile(
		`(?:名誉教授|准教授|助教授|教授|講師|学長|総長|所長|会長|社長|弁護士|医師|院長|館長|研究員|総裁|頭取|知事|市長|町長|村長)` +
			`([` + kanji + `]{3,5})君(?:及び|並びに|から|より|[、。にをのはと])`,
	)
	// personNameTempleHeadColonRe は寺社の概要の「住職：<氏名>」「宮司：<姓> <名>」。「住職」「宮司」は
	// 1 つの寺社に 1 人の代表者の職名で、コロンの後は本人の氏名になる（生存する個人を識別でき、個人情報に当たる）。
	// 既存の法人の長のラベル（orgHeadColonTitle: 理事長・社長・学長…）に寺社の職名が無く、全モードで見逃していた。
	// 値の後に読点・閉じ括弧・2 個以上の空白・行末を要求する。
	personNameTempleHeadColonRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])(?:副住職|住職|権宮司|宮司|禰宜)[ ]*[：:][ ]*` +
			`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)(?:[ ]*[、,)）]|[ ]{2,}|[ ]*$)`,
	)
)

// validTempleHeadName は「住職：<氏名>」の値を検証する。姓名辞書の完全分割、空白区切りで片側が辞書にある値に
// 加えて、僧名・社家の名は名の辞書に無いことが多いので、空白の無い 3〜5 字の値は会議録の本文の氏名と同じ
// 「辞書なしの形 + 姓か名の片側が辞書にある」（validKunInBodyName）でも採る。
func validTempleHeadName(v string) bool {
	if validFullSplitOrSpacedOneSideDict(v) {
		return true
	}
	return !strings.Contains(v, " ") && validKunInBodyName(v)
}

// rejectKaigoDocumentNumber は 10 桁の値が「第<10 桁>号」の形（文書番号・入札の案件番号）のときに棄却する。
// 2026-12-10 に町の入札情報のページ「・介護保険課 第<10 桁>号 <物件名>」で実測した偽陽性: 課の名前の
// 「介護保険」が文脈の語になり、案件番号が介護保険被保険者番号として報告されていた。被保険者番号を
// 「第…号」で書くことはない。
func rejectKaigoDocumentNumber(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return true
	}
	before := strings.TrimRight(line[:start], " ")
	after := strings.TrimLeft(line[end:], " ")
	return !(strings.HasSuffix(before, "第") && strings.HasPrefix(after, "号"))
}
