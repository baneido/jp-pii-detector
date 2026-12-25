package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

const (
	// cityHead20261225 は住所の先頭の市区。「町」「村」は同じ名前の町名（「栄町一丁目…」）と紛れるので、郡が付くときだけ。
	cityHead20261225 = `(?:[` + kanji + hiragana + katakana + `]{1,7}市(?:[` + kanji + `]{1,5}区)?|[` + kanji + `]{2,4}区|[` + kanji + `]{1,4}郡[` + kanji + hiragana + katakana + `]{1,6}[町村])`
	// banchiTail20261225 は番地（「1丁目2-3」「1丁目2番地」「1番2号」「1-2-3」）。数字 1 つだけの形は含まない。
	banchiTail20261225 = `(?:\d{1,2}丁目[ ]?\d{1,4}(?:番地?(?:の?\d{1,4})?(?:号)?|(?:-\d{1,4}){0,2})|\d{1,4}番(?:地(?:の?\d{1,4})?|\d{1,4}号)|\d{1,4}(?:-\d{1,4}){1,3})`
	// addressLeft20261225 は値の直前（行頭・空白・表やかぎ括弧・コロンの区切り）。
	addressLeft20261225 = `(?:^|[ \t,"(:/「〇○●■])`
)

var (
	// addressBareCityPhone20261225Re は、都道府県もラベルも無い「<市><区><町名><番地>」の直後に電話番号が続く形
	// 「<市><町名><数字> 電話(…)」「<店名><タブ><市><町名><番地><タブ><電話番号>」「<市><町名><番地> TEL …」。
	// 2026-12-25 に公開文書 9,611 件の人手確認で実測した見逃し。都道府県もラベルも無い住所は、既定モードでは報告しない
	// 方針（高再現率モードの範囲）なので、電話のラベルか電話番号が続いて連絡先の欄と分かるときに限る。直前が区切りで、
	// 実在の市区と実在の町字名で始まる（validBareCityAddress）ものだけを採る。
	addressBareCityPhone20261225Re = regexp.MustCompile(
		addressLeft20261225 + `(` + cityHead20261225 + `[` + kanji + hiragana + katakana + `]{1,14}?(?:` + banchiTail20261225 + `|\d{1,5}))` +
			`[ \t]{1,8}(?:【?[ ]?(?:電話|TEL|Tel|℡)|\(?0\d{1,4}[-)(]\d{1,4}[-)]\d{3,4}(?:$|[^\d-]))`,
	)
)

// validBareCityAddress は値が実在の市区町村名で始まり、その直後が実在の町字名であることと、番地が暦日の形でない
// ことを確かめる（「高岡市長の会見 1-2」「<市>大会 3-1」のような文・得点は通さない）。
func validBareCityAddress(v string) bool {
	if !notCalendarDateBanchi(v) || !dict.MunicipalityThenTownMatch(v) {
		return false
	}
	for i, r := range v {
		if strings.ContainsRune("市区町村", r) && dict.IsMunicipalityOrPrefecture(v[:i+utf8.RuneLen(r)]) {
			return true
		}
	}
	return false
}
