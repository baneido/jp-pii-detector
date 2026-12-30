package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// addressSpaced20261230Re は「東京都 <区> <町名> <番地>」のように、都道府県・市区町村・町名・番地を空白で区切った住所。
// 2026-12-30 に公開文書の人手確認で、店舗のフッターで実測した見逃し。
var addressSpaced20261230Re = regexp.MustCompile(
	`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)[ ][` + kanji + hiragana + katakana + `]{1,8}[市区町村][ ]?[` + kanji + hiragana + katakana + `]{1,10}[ ]\d{1,4}(?:-\d{1,4}){1,2})(?:$|[^\d-])`,
)

// validSpacedAddress20261230 は、空白を詰めた値が実在の市区町村名 + 実在の町名で続くことを確かめる（「東京都 千代田区 大会 3-1」を採らない）。
func validSpacedAddress20261230(v string) bool {
	return dict.MunicipalityThenTownMatch(strings.ReplaceAll(v, " ", ""))
}

// rejectFediverseHandle は「@<アカウント名>@<サーバー名>」（Mastodon・Misskey のアカウント名）を、メールアドレスとして採らない。
// 2026-12-30 に公開文書の人手確認で、投稿の埋め込みの署名で実測した偽陽性。届くアドレスではない。
func rejectFediverseHandle(line string, start, _ int) bool {
	return !strings.HasSuffix(line[:start], "@")
}
