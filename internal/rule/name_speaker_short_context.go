package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-05 に公開文書 1,446 件の人手確認（人を指す語・連絡先の語のある無作為 300 行の正解 200 個）で
// 見つけた、参議院の会議録の発言者ラベルの見逃し（person-name-role-label）。
//
//   - 発言が途中で切れて再開するときの「○<氏名>君（続）　…」。personNameKunSpeakerRe は「君」の直後に
//     空白か行末を要求するので、「（続）」が続くと落ちていた（会議録 9 件で 21 か所、全モード 0 件）。
//   - 漢字 2 字の氏名の発言者ラベル「○<2 字>君　…」「○議長（<2 字>君）」。姓 1 字 + 名 1 字の氏名や、
//     名だけで活動する議員の氏名は、姓名辞書の完全分割（3 字以上）を通らず落ちていた（会議録で 2 人・
//     242 か所、全モード 0 件）。行頭の○に続く発言者ラベルは会議録の定型で、2 字の値は姓だけにはならない
//     （参議院のラベルは常に氏名全体。衆議院の委員会の「○<姓>委員」は「君」が付かない）。
//     値が姓の辞書の語そのもの・一般語・職名の末字で終わる語のときは通さない（validTwoKanjiSpeakerName）。
//
// どちらも氏名は国会議員・政府参考人で、生存する個人を識別でき、個人情報保護法の個人情報に当たる。
var (
	personNameKunSpeakerContRe = regexp.MustCompile(
		`^[ ]*[○〇◯]([` + kanji + `][` + kanji + hiragana + `ッ ]{1,11}?)君[（(]続[）)]`,
	)
	personNameKunSpeakerTwoKanjiRe = regexp.MustCompile(
		`^[ ]*[○〇◯]([` + kanji + `]{2})君(?:[ ]|$|[（(]続[）)])`,
	)
	personNameKunSpeakerParenTwoKanjiRe = regexp.MustCompile(
		`^[ ]*[○〇◯][` + kanji + `]{1,15}[（(]([` + kanji + `]{2})君[）)]`,
	)
)

// validTwoKanjiSpeakerName は発言者ラベルの漢字 2 字の値を検証する。姓の辞書の語そのもの（姓だけの
// 呼びかけ）・一般語・名の辞書の語そのもの（名だけ）・職名の末字（長・員・官…）で終わる語は通さない。
// 姓 1 字 + 名 1 字に分けられる値（「東」+「徹」）か、どちらの辞書にも無い固有の 2 字の値を採る。
func validTwoKanjiSpeakerName(v string) bool {
	t := strings.TrimSpace(v)
	if utf8.RuneCountInString(t) != 2 || !allKanji(t) || !notPlaceholderName(t) || !notOrgName(t) {
		return false
	}
	if dict.IsSurname(t) || dict.IsGivenName(t) || dict.IsCommonWord(t) || endsWithTitleWord(t) {
		return false
	}
	for _, s := range kunSurnameStopTails {
		if strings.HasSuffix(t, s) {
			return false
		}
	}
	return true
}
