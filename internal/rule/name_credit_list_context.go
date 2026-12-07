package rule

import (
	"regexp"
	"strings"
)

// 研究業績の一覧の「発表者：<氏名>、<氏名>、<氏名>、」「著者名：<氏名>, <氏名>,」の 2 人目以降の氏名
// （person-name-role-label）。
//
// 2026-12-07 に公開文書 1,872 件の人手確認（大学の教員の研究業績のページ）で、「発表者：」の直後の 1 人目は
// personNameColonCreditRe が拾うが、読点・カンマで続く共同発表者・共著者の氏名を全モードで見逃していたのを
// 実測した（1 行に 6〜7 人）。共同発表者・共著者は生存する個人を特定でき、個人情報に当たる。
//
// 値の左は読点・カンマ（または「著者名：」などのラベルのコロン）、右は読点・カンマ・行末に限り、
// 行の値より前に業績のラベル + コロンがあること（requireCreditListLabel）と、値が姓名辞書の完全分割か
// 「<辞書の姓> <名>」であること（validColonCreditName）を要求する。編者・組織名・一般語は辞書の分割を通らない。
var (
	personNameCreditListItemRe = regexp.MustCompile(
		`(?:[、,，]|(?:著者名|発表者名|共著者|共同発表者)[ ]?[：:])[ ]*([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{3,6})[ ]*(?:[、,，]|$)`,
	)
	creditListLabelRe = regexp.MustCompile(`(?:著者名|発表者名|共著者|共同発表者|著者|発表者|演者|報告者|執筆者)[ ]?[：:]`)
)

// requireCreditListLabel は値より前に業績のラベル + コロンがある行に限る。
func requireCreditListLabel(line string, start, end int) bool {
	return creditListLabelRe.MatchString(line[:start]) && !strings.Contains(line[:start], "。")
}
