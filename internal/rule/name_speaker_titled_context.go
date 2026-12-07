package rule

import (
	"regexp"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// personNameKunSpeakerTitledParenRe は国会の会議録の発言者ラベル「○国務大臣（<氏名>君）」
// 「○説明員（<氏名>君）」「○政府委員（<氏名>君）」のうち、括弧の前の職名が会議録の発言者の職名
// （大臣・委員・議長・説明員・参考人・長官・局長など）で終わるもの。
//
// 2026-12-07 に公開文書 1,872 件の人手確認（国会会議録 161 件）で、姓が一般語と同じ字の議員
// （「<岩屋>」型。姓の辞書に無く一般語の辞書にある）や、名が 1 字で一般語と同じ字の説明員
// （「<姓><能>」型）の発言者ラベルが、姓名辞書の分割（validKunStructuredName）を通らず全モードで
// 見逃されていた。「○<職名>（…君）」は会議録だけの定型で、括弧の中は必ず発言者の氏名なので、
// 職名の末尾を発言者の職名に限ったうえで、値を 3〜5 字の漢字・一般語や姓だけでない・組織名でない・
// 職名で終わらない、に限って辞書なしで採る（validTitledSpeakerParenName）。
var personNameKunSpeakerTitledParenRe = regexp.MustCompile(
	`^[ ]*[○〇◯][` + kanji + `]{0,12}?(?:大臣|委員|議長|委員長|説明員|参考人|公述人|証人|長官|局長|部長|課長|審議官|総裁|理事長|会長|知事|総長|次長|室長|政務官|官房長|監|議員|発議者|提出者)` +
		`[（(]([` + kanji + `]{3,5})君[）)]`,
)

// validTitledSpeakerParenName は personNameKunSpeakerTitledParenRe の値を検証する。
func validTitledSpeakerParenName(v string) bool {
	n := utf8.RuneCountInString(v)
	if n < 3 || n > 5 || !allKanji(v) || !notPlaceholderName(v) || !notOrgName(v) || endsWithTitleWord(v) {
		return false
	}
	if dict.IsCommonWord(v) || dict.IsSurname(v) {
		return false
	}
	r := []rune(v)
	for _, t := range kunSurnameStopTails {
		if t != "人" && t == string(r[n-1]) {
			return false
		}
	}
	// 一般語 2 つをつなげた語（「全会一致」）は氏名とみなさない。
	for i := 1; i < n; i++ {
		if dict.IsCommonWord(string(r[:i])) && dict.IsCommonWord(string(r[i:])) {
			return false
		}
	}
	return true
}
