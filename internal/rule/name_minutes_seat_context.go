package rule

import (
	"regexp"
	"strings"
)

// 2026-12-06 に公開文書 2,109 件（国会会議録 1980〜1992 年 160 件、裁判例 110 件を含む）の人手確認で
// 見つけた、会議録・判決書の定型の見逃し。
var (
	// personNameKunSeatRe は国会の会議録の議事の注記「〔委員長退席、理事<氏名>君着席〕」
	// 「〔理事<氏名>君退席、委員長着席〕」「〔<委員会名>委員長<氏名>君委員長席に着く〕」。
	// 会議録 28 件に 72 か所あり、全モードで 0 件だった（登壇・起立の注記 personNameKunTodanRe と同じ
	// 書式で、「君」の後ろの語だけが違う）。値は「君」を含めない氏名で、検証は登壇の注記と同じ
	// validKunStructuredName（姓名辞書の完全分割か「<辞書の姓> <名>」）なので、姓だけは通らない。
	personNameKunSeatRe = regexp.MustCompile(
		`〔(?:委員長退席、|議長退席、)?(?:[` + kanji + `]{0,12}?(?:理事|委員長|議長|委員))?([` + kanji + `][` + kanji + hiragana + `ッ ]{1,11}?)君(?:退席|着席|(?:委員長|議長)席に着く)`,
	)
	// personNameHanjiListRe は昭和の判決書の末尾の「（裁判長判事 <姓><名> 判事 <姓><名> 判事 <姓><名>）」。
	// 裁判例 5 件に 15 人あり、全モードで 0 件だった（今の判決書の「裁判官」の並び personNameJudgeListRe と同じ形で、
	// 職名が「判事」）。次の「判事」の「判」だけを消費するので、2 人目以降の「事 <氏名>」も続けて照合できる。
	// 「理事 <氏名>」のような一般の「事」と区別するため、行に「裁判長判事」があること（requireHanjiListLine）を求める。
	personNameHanjiListRe = regexp.MustCompile(
		`事[ ]+([` + kanji + `]{2,6}|[` + kanji + `]{1,4}[ ]{1,6}[` + kanji + `]{1,4})(?:[ ]+判|[ ]*[)）]|[ ]*$)`,
	)
)

// requireHanjiListLine は personNameHanjiListRe 用。行に「裁判長判事」があること。
func requireHanjiListLine(line string, start, end int) bool {
	return strings.Contains(line, "裁判長判事")
}
