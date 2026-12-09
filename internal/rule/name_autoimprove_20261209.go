package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-09 の公開文書 1,602 件の人手確認（国会会議録 163 件・判決書 60 件を含む）で、既定モードのルールが
// 取りこぼしていた氏名の形（person-name-role-label）と、高再現率の住所の偽陽性 1 つ。
//
// 国会の会議録の「君」は議員・政府委員を呼ぶときだけに付く語で、「○<氏名>君」（発言者ラベル）・
// 「理事<氏名>君から」（理事の辞任・補欠）・「〔<氏名>君…〕」（議事の注記）・「…を許します。<氏名>君。」
// （指名）のどれも、「君」の前は必ず氏名になる。既存のパターンは姓名辞書の完全分割を要求していたため、
// 姓が辞書に無い議員（「<峰崎>」型）や名が辞書に無い議員（「<昶>」型）を全モードで見逃していた。
// 2026-12-07 の職名つき発言者ラベル（validTitledSpeakerParenName）と同じく、辞書の代わりに
// 「3〜5 字の漢字・一般語や姓 1 つだけでない・組織名でない・職名で終わらない」で採る。本文の中の形
// （理事<氏名>君から など）は発言者ラベルより手がかりが弱いので、加えて姓か名の片側が辞書にあることを要求する。

var (
	// personNameKunSpeakerBareRe は会議録の発言者ラベル「○<氏名>君　…」（行頭の○・氏名・君・空白か行末）。
	// personNameKunSpeakerRe と同じ形で、値を辞書なしの形で検証する（validKunBareSpeakerName）。
	personNameKunSpeakerBareRe = regexp.MustCompile(
		`^[ ]*[○〇◯]([` + kanji + `]{3,5})君(?:[ ]|$)`,
	)
	// personNameKunNonMemberRe は参議院の会議録の「○委員以外の議員（<氏名>君）」。
	// personNameKunSpeakerTitledParenRe は括弧の前を漢字の職名に限るので、「の」を含むこのラベルを
	// 全モードで取りこぼしていた。
	personNameKunNonMemberRe = regexp.MustCompile(
		`^[ ]*[○〇◯]委員以外の議員[（(]([` + kanji + `]{3,5})君[）)]`,
	)
	// personNameKunTitlePrefixRe は会議録の本文の「理事<氏名>君から、理事辞任の申し出があります」
	// 「理事<氏名>君同日委員辞任につき」「議員<氏名>君から辞表が提出されました」「小委員<氏名>君…」
	// 「衆議院議長<氏名>君は」のように、議会の役割の語に氏名が地続きで続き、「君」の後が助詞・読点・
	// 「同日」など（委員の異動・辞表の報告で実測）。役割の語は長いものを先に並べ、続けて現れる役割の語
	// （「委員議長<氏名>」「<法人>理事長<氏名>」）はまとめて読み飛ばす（「委員」+「長<氏名>」「委員」+「議長<氏名>」と
	// 読まないため）。
	personNameKunTitlePrefixRe = regexp.MustCompile(
		`(?:副委員長|委員長|小委員|委員|副議長|議長|理事長|理事|議員)+([` + kanji + `]{3,5})君(?:から|より|同日|同月|同目|[一二三四五六七八九十]{1,2}月|[、。はにのをが])`,
	)
	// personNameKunBracketNoteRe は議事の注記「〔<氏名>君文書を提出〕」「〔<氏名>君委員長席に着く〕」
	// （注記の先頭が氏名のもの。登壇・起立は personNameKunTodanRe が拾う）。
	personNameKunBracketNoteRe = regexp.MustCompile(
		`〔([` + kanji + `]{3,5})君`,
	)
	// personNameKunAllowCallRe は議長・委員長の指名「順次これを許します。<氏名>君。」「発言を許します。<氏名>君。」。
	personNameKunAllowCallRe = regexp.MustCompile(
		`許します。[ ]*([` + kanji + `]{3,5})君。`,
	)
	// personNameLetterSpacedWideRe は判決書の当事者欄「同訴訟代理人弁護士      <姓 1 字>      <姓 1 字>
	// <名 1 字>      <名 1 字>」「裁判官    <姓 1 字>       <姓 1 字>   <名 3 字>」のように、PDF の均等割付で
	// 字間が 9 個以上の空白に広がった氏名（personNameLetterSpacedExecRe は字間 8 個まで・1 字ずつだけだった）。
	// 行末まで氏名であることを要求し、値は既存の validLetterSpacedName（3〜5 語・1 字の語が 2 つ以上・
	// 姓名辞書で分割できる）で検証する。
	personNameLetterSpacedWideRe = regexp.MustCompile(
		`(?:弁護士|弁理士|司法書士|裁判官|判事)[ ]+([` + kanji + `](?:[ ]{1,24}[` + kanji + `]){1,4}(?:[ ]{1,24}[` + kanji + `]{2,3})?)[ ]*$`,
	)
)

// validKunBareSpeakerName は発言者ラベル「○<氏名>君」の値を検証する（辞書なし。validTitledSpeakerParenName と同じ）。
func validKunBareSpeakerName(v string) bool {
	return validTitledSpeakerParenName(v)
}

// validKunInBodyName は会議録の本文の「<役割>/〔/許します。<氏名>君」の値を検証する。発言者ラベルと同じ
// 辞書なしの形の検証に加えて、姓（先頭 1〜3 字）か名（末尾 1〜3 字）の片側が姓名辞書にあることを要求する。
func validKunInBodyName(v string) bool {
	if !validTitledSpeakerParenName(v) {
		return false
	}
	for _, p := range []string{"長", "議長", "委員", "理事", "副", "員"} {
		if strings.HasPrefix(v, p) {
			return false
		}
	}
	r := []rune(v)
	for k := 1; k <= 3 && k < len(r); k++ {
		sur, given := string(r[:k]), string(r[k:])
		if len(r)-k <= 3 && (dict.IsSurname(sur) || dict.IsGivenName(given)) {
			return true
		}
	}
	return false
}

// addressReportTitleWords は、高再現率の住所の値に含まれると、住所ではなく報告書・叢書の名前
// （「<市>文化財調査概要<年>－<n>」「<市>埋蔵文化財調査報告<n>」）になる語。
var addressReportTitleWords = []string{"調査概要", "調査報告", "文化財", "報告書", "年報", "紀要", "概報"}

// rejectAddressReportTitle は高再現率の住所のうち、値が報告書の名前の形を棄却する。
// 2026-12-09 に公開文書（発掘調査報告書の書誌のオープンデータ CSV）の人手確認で、「シリーズ名」「副書名」
// 「書名」の列の「<市>文化財調査概要<年>－<n>」を jp-address-high-recall が住所と読んでいた（130 件余り）。
// 町名の位置に報告書の語が入るので、実在の住所とは重ならない。
func rejectAddressReportTitle(line string, start, end int) bool {
	v := line[start:end]
	for _, w := range addressReportTitleWords {
		if strings.Contains(v, w) {
			return false
		}
	}
	return true
}
