package rule

import (
	"regexp"
	"strings"
)

// 2026-12-02 の公開文書の走査（1,361 件）で、最高裁判所の判決書の末尾にある裁判官の並び
// 「(裁判長裁判官 <姓><名> 裁判官 <姓><名> 裁判官 <姓><名> 裁判官」（次の行に「<姓> <名> 裁判官 <姓><名>)」）
// を全モードが取りこぼしていた（無作為 320 行の正解 73 人のうち 6 人。裁判例 120 件のうち 12 件にある形）。
// pdftotext -layout では「裁 判 長 裁 判 官」のように字間が空くことが多い。
// 既存の士業・裁判官の肩書のパターン（personNameProfessionTitleRe）は、値が次の「裁判官」まで続いて
// 「<姓><名> 裁判官」を 1 つの値として姓名辞書にかけて落としていた。裁判官の氏名も生存する個人を識別でき
// 個人情報に当たる。
var (
	// personNameJudgeListRe は「官」の後の空白区切りの氏名で、後ろに次の「裁判官」・閉じ括弧・行末が続く形。
	// 次の裁判官の「裁」だけを消費するので、並びの 2 人目以降の「判官 <氏名>」も続けて照合できる。
	// 行に「裁判官」か「裁 判 官」があること（requireJudgeListLine）を求める。
	personNameJudgeListRe = regexp.MustCompile(
		`官[ ]+([` + kanji + `]{2,6}|[` + kanji + `]{1,4}[ ]{1,6}[` + kanji + `]{1,4})(?:[ ]+裁|[ ]*[)）]|[ ]*$)`,
	)
	// personNameJudgeListHeadRe は並びが次の行に折り返したときの行頭の氏名「<姓> <名>   裁判官   <姓><名>)」。
	// 後ろに複数の空白・「裁判官」・複数の空白・漢字が続くこと（PDF の均等割付）を求める。
	personNameJudgeListHeadRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{2,6}|[` + kanji + `]{1,4}[ ]{1,6}[` + kanji + `]{1,4})[ ]{2,}裁判官[ ]{2,}[` + kanji + `]`,
	)
)

// requireJudgeListLine は personNameJudgeListRe 用。行に「裁判官」か字間の空いた「裁 判 官」があること。
// 「長官 <氏名>」のような裁判官以外の「官」は通さない。
func requireJudgeListLine(line string, start, end int) bool {
	return strings.Contains(line, "裁判官") || strings.Contains(line, "裁 判 官")
}

// validJudgeListName は personNameJudgeListRe / personNameJudgeListHeadRe の値の検証。
// 姓名辞書の完全分割（空白区切りなら 2 語に分けて照合）で、職名・組織名・見本の名でないこと。
func validJudgeListName(v string) bool {
	v = strings.TrimSpace(v)
	if !notOrgName(v) || !notPlaceholderName(v) || endsWithTitleWord(v) {
		return false
	}
	if f := strings.Fields(v); len(f) == 2 {
		// 2026-12-04: pdftotext が名の途中に空白を入れる「<姓><名の前半> <名の後半>」（PDF の字間）も、
		// 空白を除いた全体が姓名辞書で完全分割できれば通す。
		return validPersonNameFullSplit(f[0]+" "+f[1]) || validPersonNameFullSplit(f[0]+f[1])
	}
	return validPersonNameFullSplit(v)
}

// personNameJudgeDotRe は判決書の「（裁判長裁判官・<姓><名>，裁判官・<姓><名>，…）」のように、
// 「裁判官」と氏名を中黒でつなぐ表記（2026-12-04 に下級審の判決書で実測した見逃し）。
// 値は validJudgeListName（姓名辞書の完全分割）。
var personNameJudgeDotRe = regexp.MustCompile(
	`裁判官[・･]([` + kanji + `]{2,6})(?:[，,、）)]|$)`,
)

// personNamePartyPostRe は「自民党・<姓><名>政調会長に要望書を提出」のように、政党の役職名が氏名に直結する形
// （2026-12-02 に業界団体のニュースで実測した見逃し。「<氏名>会長」「<氏名>会頭」は既存のパターンが拾う）。
// 役職名は政党に固有の語に限る。値は personNameKaitoRe と同じく姓名辞書の完全分割（validLooseTitleName）で、
// 「党の政調会長」「本部幹事長」のような一般の語は分割できないので落ちる。
// 2026-12-15 に国会の会議録「我が党の<姓><名>議員会長は」の見逃しを実測し、会派の役職（議員会長・書記局長・
// 政審会長・国会対策委員長・幹事長代理）を加えた。
var personNamePartyPostRe = regexp.MustCompile(
	`(?:^|[^` + kanji + hiragana + katakana + `]|[のとは])([` + kanji + `]{3,6}?)(?:政調会長|政務調査会長|政審会長|政策審議会長|幹事長代行|幹事長代理|幹事長|総務会長|国対委員長|国会対策委員長|選対委員長|代表代行|議員会長|書記局長)(?:[ 、。・，,）)（(がはのをにともへ]|$)`,
)
