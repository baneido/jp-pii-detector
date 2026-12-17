package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// CSV の見出しが「住所」「所在地」の列の値（jp-address）。
//
// 2026-12-07 に公開文書（オープンデータ CSV）の人手確認で実測した既定モードの見逃し:
//   - 「実施施設住所」列の「<市><区><町名><n>-<n>-<n>」のように都道府県の無い住所。都道府県なしの住所は
//     「住所：」「所在地：」のラベルが値の直前にあるときだけ拾う作り（addressLabeledPrefix）で、CSV では
//     見出しが別の行にあるため全モードで 0 件だった。
//   - 「所在地_連結表記」列の「<県><市><町名><n>」のように番地が数字だけで、丁目・番地・ダッシュの無い住所。
//
// 見出しが住所の列という構造を左の手がかりにして、値がセルの先頭から市区町村 + 町名 + 番地の形で、
// 実在の市区町村名を含む（dict.MunicipalitySuffixMatch）ものだけを拾う。番地の後ろはセルの終わり・空白・
// 括弧・注記（※）・読点に限る（「<市>第<n>号」のような番号は町名の文字クラスに「第」を含めても
// 「号」で終わる banchiMarked 側に寄るので、実在の市区町村を要求して落とす）。
// 2026-12-09 に、番地の直後にビル名・階が地続きで続くセル（「<市><区><町名><n>丁目<n>番<n>号1F」
// 「…<n>番<n>号<ビル名>5階」「<町名>1-11-27<ビル名>2階」。施術所・美容所の一覧の CSV で 600 件余り）を
// 全モードで見逃していたのを実測し、番地の後ろは番地の続きになる字（数字・ダッシュ・番・丁・目・地・条・の・ノ）
// 以外なら何でもよいことにした（「<n>番<n>－<n>号」を「<n>」で切らないため。「号」の後ろが数字のときは
// 正規表現が「号」を外して一致するので、検出側で「号」まで範囲を延ばす）。

// csvAddressHeaderExcludes は住所の列とみなさない見出しの語（住所の一部だけの列・コード・座標）。
var csvAddressHeaderExcludes = []string{
	"コード", "郵便", "緯度", "経度", "ID", "方書", "建物", "都道府県", "市区町村", "町字", "番地以下", "メール", "URL", "カナ", "かな", "英",
}

// IsCSVAddressHeader は CSV の見出し h が住所の列（「住所」「所在地」「実施施設住所」「所在地_連結表記」）かを返す。
func IsCSVAddressHeader(h string) bool {
	h = strings.TrimSpace(strings.Trim(strings.TrimSpace(h), `"`))
	// 「設置場所」は危険物施設の一覧の住所の列（2026-12-09 に給油取扱所の一覧のオープンデータ CSV で実測。
	// 「設置場所-1」の列の「<市><区><町名><番地>」を既定モードで見逃していた）。
	// 「地番又は番地」はポスター掲示場の一覧の、町名と番地の列（2026-12-17 に選挙のポスター掲示場のオープンデータ CSV で実測。
	// 市区町村は別の列にあり、「<町名>2-1」を全モードで見逃していた）。
	if !strings.Contains(h, "住所") && !strings.Contains(h, "所在地") && !strings.Contains(h, "設置場所") && !strings.Contains(h, "地番") {
		return false
	}
	for _, x := range csvAddressHeaderExcludes {
		if strings.Contains(h, x) {
			return false
		}
	}
	return true
}

// CSVAddressValueRe は住所の列のセルの値（キャプチャ 1 が住所）。
var CSVAddressValueRe = regexp.MustCompile(
	`^[ "]*((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)?` +
		`[` + kanji + hiragana + katakana + `]{1,15}?[市区町村]` +
		`[` + kanji + hiraganaNoParticle + katakana + `0-9-]{0,30}?` +
		`(?:` + banchiMarked + `|` + banchiDash + `|\d{1,5}(?:番地)?))(?:$|[^0-9\-番丁目地条のノ])`,
)

// ValidCSVAddressValue は住所の列の値を検証する。実在の市区町村名を含み、番地が暦日の形でないこと。
func ValidCSVAddressValue(v string) bool {
	return dict.MunicipalitySuffixMatch(v) && notCalendarDateBanchi(v)
}

// csvMunicipalityHeaders は、行の市区町村を持つ列の見出し（自治体標準オープンデータセットの「市区町村名」、
// 「地方公共団体名」など）。
var csvMunicipalityHeaders = map[string]bool{
	"市区町村名": true, "市区町村": true, "市町村名": true, "市町村": true, "地方公共団体名": true, "自治体名": true, "団体名": true,
}

// IsCSVMunicipalityHeader は CSV の見出し h が、行の市区町村名を持つ列かを返す。
func IsCSVMunicipalityHeader(h string) bool {
	h = strings.TrimSpace(strings.Trim(strings.TrimSpace(h), `"`))
	// 自治体標準オープンデータセットの「所在地_市区町村」（2026-12-13 に公共施設一覧の CSV で実測）。
	return csvMunicipalityHeaders[h] || strings.HasSuffix(h, "_市区町村") || strings.HasSuffix(h, "_市区町村名")
}

// CSVTownAddressValueRe は、住所の列のセルの値が町名から始まる形（キャプチャ 1 が住所）。市区町村は同じ行の
// 別の列にある（「…,大津市,…,<町名>三丁目17-8,…」「…,静岡県静岡市,…,駿河区<町名>二丁目25-45,…」）。
// 2026-12-08 に公開文書（自治体標準オープンデータセットの施設一覧 CSV）の人手確認で、住所の列の値に
// 市区町村が無いために全モードで見逃していたのを実測した。
var CSVTownAddressValueRe = regexp.MustCompile(
	`^[ "]*([` + kanji + katakana + hiraganaNoParticle + `][` + kanji + hiraganaNoParticle + katakana + `0-9-]{0,30}?` +
		`(?:` + banchiMarked + `|` + banchiDash + `|\d{1,5}(?:番地)?))(?:$|[^0-9\-番丁目地条のノ])`,
)

// ValidCSVTownAddressValue は、同じ行の市区町村の列の値 municipality と住所の列の値 v をつなげたものが、
// 実在の市区町村 + 実在の町字で始まり（dict.MunicipalityThenTownMatch）、番地が暦日の形でないことを確かめる。
// municipality は市・区・町・村で終わる値に限る（「福岡県」だけの列や団体名は通さない）。
func ValidCSVTownAddressValue(municipality, v string) bool {
	if !strings.HasSuffix(municipality, "市") && !strings.HasSuffix(municipality, "区") &&
		!strings.HasSuffix(municipality, "町") && !strings.HasSuffix(municipality, "村") {
		return false
	}
	return dict.MunicipalityThenTownMatch(municipality+v) && notCalendarDateBanchi(v)
}
