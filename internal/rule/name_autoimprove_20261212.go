package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-12 の公開文書 1,812 件の人手確認（国会会議録 165 件・オープンデータ CSV 188 件・裁判例 70 件を含む）で、
// 既定モードのルールが取りこぼしていた氏名の形（person-name-role-label）と、亡くなった人の氏名の棄却。

var (
	// personNameTitleThenTextRe は「<職名> <氏名> <本文>」のように、職名・空白・空白なしの氏名のあとに空白を
	// 挟んで本文が続く見出し（「特命教授 <氏名> 展示会のお知らせ」）。職名の後ろの氏名は行末で終わる形だけを
	// 拾っていて、お知らせの題名のように本文が続く行を全モードで見逃していた。値は姓名辞書の完全分割だけ。
	personNameTitleThenTextRe = regexp.MustCompile(
		`(?:^|[ 、・「（(])(?:特命|特任|客員|名誉|招へい)?(?:准教授|教授|助教|講師|学長|校長|院長|館長|所長|理事長)[ ]{1,2}([` + kanji + `]{3,6})[ ]{1,2}[^ ` + kanji + `]?[` + kanji + hiragana + katakana + `]`,
	)
	// personNameCoopHeadRe は協同組合の「代表理事組合長 <姓> <名>」「組合長 <姓> <名>」。役員の職名のパターンは
	// 「代表理事」の直後に氏名が来る形だけを拾っていて、後ろに「組合長」が付く農協・漁協・森林組合の代表者を
	// 全モードで見逃していた。
	personNameCoopHeadRe = regexp.MustCompile(
		`(?:^|[ 、・（(:：])(?:代表理事)?(?:副)?組合長(?:理事)?[ ]{1,3}([` + kanji + `]{1,4}[ ]{0,3}[` + kanji + `]{1,3})(?:[ ]|[（(、。]|氏|$)`,
	)
	// personNameRepReadingRe は「代表 <姓> <名>（<よみ>）」のように、「代表」のあとの空白区切りの氏名に、かなの
	// 読みの括弧が続く形。「代表」だけの職名は一般語（代表 電話、代表 質問）が続くので拾っていなかったが、
	// 氏名の直後に読みがなの括弧があるときは人の紹介と分かる。
	personNameRepReadingRe = regexp.MustCompile(
		`(?:^|[ 、・（(])代表[ ]{1,2}([` + kanji + `]{1,4}[ ][` + kanji + `]{1,3})[ ]?[（(][` + hiragana + ` ]{4,16}[)）]`,
	)
	// personNameTenureListRe は歴代の役員の一覧「<姓> <名>（1987年5月28日〜1997年1月20日）」のように、空白区切りの
	// 氏名の直後に在任期間（年月日〜）の括弧が続く形。職名もラベルも同じ行に無いので全モードで見逃していた。
	// 姓・名とも辞書にあることを要求する。
	personNameTenureListRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,3})[（(](?:19|20)[0-9]{2}年[0-9]{1,2}月[0-9]{1,2}日[ ]?[〜~～-]`,
	)
	// personNameSpeakerRareSurnameKanaRe は会議録の発言者ラベル「○<漢字 1〜2 字の姓><かなの名>君 」「○<姓><かな + 子>君 」。行頭の
	// 「○」と「君」+ 空白に挟まれた発言者の欄で、姓が姓の辞書に無い議員（1 字の珍しい姓）を全モードで
	// 見逃していた。かなの部分が名の読みとして辞書にあることを要求する。
	personNameSpeakerRareSurnameKanaRe = regexp.MustCompile(
		`^[ ]*○([` + kanji + `]{1,2}[ぁ-ん]{2,4}[` + kanji + `]?)君(?:[ ]|$)`,
	)
)

// validTenureListName は在任期間の括弧の前の「<姓> <名>」（空白 1〜3 個）を確かめる。姓が姓の辞書にあり、
// 名は名の辞書にあるか、2〜3 字で一般語でないこと（「<姓と同じ形の地名> 支部（<年月日>〜」を除く）。
func validTenureListName(v string) bool {
	f := strings.Fields(strings.TrimSpace(v))
	if len(f) != 2 || !dict.IsSurname(f[0]) || spacedGivenStopwords[f[1]] {
		return false
	}
	if dict.IsGivenName(f[1]) {
		return true
	}
	n := len([]rune(f[1]))
	return n >= 2 && n <= 3 && !dict.IsCommonWord(f[1]) && !dict.IsSurname(f[1])
}

// validCoopHeadName は「組合長」の後ろの値を確かめる。空白区切りなら姓が辞書にあること（名は 1〜3 字）、
// 空白なしなら姓名辞書の完全分割。
func validCoopHeadName(v string) bool {
	if strings.Contains(strings.TrimSpace(v), " ") {
		return validSpacedSurnameGiven(v)
	}
	return validPersonNameFullSplit(v)
}

// speakerLabelNonSurnames は発言者ラベルで姓の位置に来る、姓ではない語。
var speakerLabelNonSurnames = map[string]bool{"議長": true, "委員": true, "会長": true, "座長": true, "諸": true, "同": true, "各": true}

// validSpeakerRareSurnameKanaName は「<漢字の姓><かなの名>」の、かなの部分が名の読みとして辞書にあり、
// 漢字の部分が職名などでないことを確かめる（姓の辞書は要求しない）。
func validSpeakerRareSurnameKanaName(v string) bool {
	sur, given := splitLeading(v, func(r rune) bool { return !isHiraganaRune(r) })
	if sur == "" || given == "" || speakerLabelNonSurnames[sur] {
		return false
	}
	return dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))
}

// deceasedPrefixRe は氏名の直前の「故」「故 」。前がかな・漢字でないこと（「事故 <氏名>」を除く）。
// 2026-12-13 に会議録の「先日亡くなった<氏名>環境大臣は」で実測し、直前の「亡くなった」「逝去された」なども加えた。
// 2026-12-16 に学会の賞の紹介「初代会長である故・<氏名>先生のご遺族から」で実測し、かなの直後の「故・」（中黒つき）も加えた
// （「それ故」のような接続の「故」には中黒が付かない）。同じ日に企業の訃報の「1． 故 人 <姓> <名>（<よみ>）」で
// 実測し、ラベルの「故人」「故 人」も加えた。
var deceasedPrefixRe = regexp.MustCompile(`(?:(?:^|[^` + kanji + hiragana + katakana + `])故|(?:^|[^` + kanji + `])故・|(?:^|[^` + kanji + `])故[ ]?人[ ]?[:：]?|亡くなった|亡くなられた|逝去された|逝去した|急逝された|急逝した|他界された|他界した)[ ]?$`)

// DeceasedPrefixed は line[start:end] の氏名の直前に「故」が付いているかを返す。2026-12-12 に病院の
// お知らせ「故 <姓> <名>様 ご略歴」で person-name-role-label の偽陽性として実測した。亡くなった人の氏名は、
// 個人情報保護法の個人情報（生存する個人に関する情報）ではない。
func DeceasedPrefixed(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return false
	}
	lineStart, _ := physicalLineBounds(line, start, end)
	return deceasedPrefixRe.MatchString(line[lineStart:start])
}

// RomajiNameLineRe は職員・研究者の一覧の「<姓> <名>YAMADA Taro」「<姓> <名> Taro Yamada」のように、行が
// 空白区切りの氏名とそのローマ字表記 2 語だけからなる形（正規化済みの行に当てる）。ラベルも職名も無く、
// 氏名のルールの事前フィルタの語も行に無いので、行単位のパターンではなく internal/detect の
// scanRomajiNameLines が当てる。括弧つきの「<姓> <名>（Taro Yamada）」は従来から拾える。
var RomajiNameLineRe = regexp.MustCompile(
	`^[ ]*([` + kanji + `]{1,4}[ ][` + kanji + `]{1,3})[ ]?[A-Z][A-Za-z]{1,15}[ ,]{1,2}[A-Z][A-Za-z]{1,15}[ ]*$`,
)

// ValidRomajiLineName は RomajiNameLineRe の値を確かめる。姓が姓の辞書にあり、名は名の辞書にあるか、
// 一般語でも姓でもない 2〜3 字であること（「<姓と同じ形の地名> 支店 Yamaguchi Branch」を除く）。
func ValidRomajiLineName(v string) bool { return validTenureListName(v) }
