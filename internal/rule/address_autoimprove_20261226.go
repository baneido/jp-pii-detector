package rule

import "regexp"

var (
	// addressHokkaidoLine20261226Re は北海道の農村部の「北海道<郡><村>第<n>線北<n>」「<町>西<n>線北<n>号」。条・丁目・番地が無く、
	// 開拓のときの区画の線の番号で書く。2026-12-26 に公開文書 5,121 件の人手確認で、役場・商工会の所在地で実測した見逃し。
	addressHokkaidoLine20261226Re = regexp.MustCompile(
		`(北海道[` + kanji + hiragana + katakana + `]{2,14}[市町村][` + kanji + `]{0,6}(?:第?\d{1,3}|基)線[東西南北]?\d{1,4}(?:号|番地?)?(?:-\d{1,4}|\d{1,4}番地?)?)(?:$|[^\d-])`,
	)
	// addressBareCityParenPhone20261226Re は「<施設名>(<市><町名><番地>)電話:…」。都道府県もラベルも無い住所が括弧に入り、
	// 閉じ括弧の直後に電話のラベルが来る。addressBareCityPhone20261225Re は空白・タブでつながる形だけだった。
	addressBareCityParenPhone20261226Re = regexp.MustCompile(
		`\([ ]?(` + cityHead20261225 + `[` + kanji + hiragana + katakana + `]{1,14}?(?:` + banchiTail20261225 + `|\d{1,5}))[ ]?\)[ ]?(?:電話|TEL|Tel|℡)`,
	)
)
