package rule

import (
	"regexp"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2026-12-17 の公開文書 2,962 件の人手確認（国会会議録 170 件・オープンデータ CSV 220 件・裁判例 55 件・
// 公開 Q&A 130 件を含む）で、既定モードのルールが取りこぼしていた氏名・メールアドレスの形と、
// 人の氏名でないもの・亡くなった人の情報の棄却。

var (
	// personNameSenseiCloseBracketRe は記事の見出しの「【<医院名>・<姓><名>先生】」「「<姓><名>先生」」。氏名 +「先生」の
	// 直後が閉じ括弧（】」』）の形。「先生」の直後が助詞・読点・丸括弧・行末の形（personNameSenseiParticleRe）は
	// 拾っていたが、隅付き括弧・かぎ括弧で閉じる形は全モードで見逃していた。値は姓名辞書の完全分割。
	personNameSenseiCloseBracketRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|[・のでとはがにらをもへ])([` + kanji + `]{3,6}?)先生[】」』]`,
	)
	// personNameTitleSlashNameRe は連載の題名の「<大学名>名誉教授／<姓> <名>」。職名・斜線・氏名の形。
	// 「<大学名>名誉教授 <姓> <名>」（空白）は拾っていたが、斜線で区切る形は全モードで見逃していた。
	// 値は空白区切りなら姓・名とも辞書にあること、区切りなしなら姓名辞書の完全分割（validCreditName）。
	personNameTitleSlashNameRe = regexp.MustCompile(
		`(?:名誉教授|特任教授|客員教授|准教授|教授|講師|助教|研究員|弁護士|医師|作家|記者)[ ]?[／/][ ]?` +
			`(` + spacedKanjiName + `|[` + kanji + `]{3,6})(?:[ 、。（(]|$)`,
	)
	// personNameSpacedParenTitleMidRe は役員・研究会の名簿の「<姓>　<名>（<大学名>教授・<役職>、<学歴>）」。行頭の空白区切りの
	// 氏名の直後の括弧が、職名の後ろに中黒・読点で続く形。括弧が職名で閉じる形（personNameAffiliationParenLineRe）は
	// 拾っていたが、職名の後ろに別の肩書きが続く形は全モードで見逃していた。
	personNameSpacedParenTitleMidRe = regexp.MustCompile(
		`^[ ]*(` + spacedKanjiName + `)[ ]*[（(][^（()）]{2,40}?` +
			`(?:名誉教授|准教授|教授|講師|助教|研究員|弁護士|所長|会長|理事長|社長|代表)[・、／/]`,
	)
	// personNameBoardRowWideRe は PDF の役員名簿の「理事       <姓> <名>     <法人名> <職名>」。役員の職名・2 個以上の空白・
	// 空白区切りの氏名・2 個以上の空白（か行末）の形。行頭の職名の行と、タブ区切りの表は拾っていたが、本文の続きの行に
	// 表の行が並ぶ形（「…しました。     理事   <姓> <名>   <法人名>」）と、氏名の後ろに所属の列が続く形は全モードで見逃していた。
	// 値は姓・名とも辞書にあること（validTitledSpacedName。「理事  会計 監査」は通さない）。「委員   <姓> <名>」（括弧の無い委員の行）は
	// 公開評価で陰性に固定しているので、職名に「委員」は入れない。
	personNameBoardRowWideRe = regexp.MustCompile(
		`(?:^|[。 ])(?:代表理事|専務理事|常務理事|副理事長|理事長|理事|監事|評議員|幹事|副会長|会長|顧問)[ ]{2,}` +
			`(` + spacedKanjiName + `)(?:[ ]{2,}|$)`,
	)
	// emailGluedLabelRe は「Mail：<アドレス>TEL：<電話番号>」のように、アドレスの直後に区切りなしで次の項目のラベル
	// （TEL・FAX・URL）が続く形。HTML から取り出した連絡先の行で、最上位ドメインにラベルがつながって「jpTEL」となり、
	// 最上位ドメインの検証で落ちて全モードで見逃していた。最上位ドメインは小文字の jp・com・net・org に限り、
	// その直後が大文字始まりのラベルのものだけを採る（値にラベルは含めない）。
	emailGluedLabelRe = regexp.MustCompile(
		`(?:^|[^\p{L}\p{N}._%+-]|\p{Hiragana}|メール|アドレス|宛先|連絡先)([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:jp|com|net|org))` +
			`(?:TEL|Tel|FAX|Fax|URL|HP)(?:[^A-Za-z]|$)`,
	)
)

// validSenseiBracketName は personNameSenseiCloseBracketRe の値を確かめる。validBareContextName に加えて、値全体が
// 1 つの姓でないこと（「【<姓>先生】」の姓だけの形は、姓 + 名の分割が偶然通っても氏名として報告しない）。
func validSenseiBracketName(v string) bool {
	return validBareContextName(v) && !dict.IsSurname(strings.TrimSpace(v))
}

// ceremonyWordSuffixes は式典・行事の名前の語尾。
var ceremonyWordSuffixes = []string{"式", "祭", "法要", "供養"}

// donoCeremonyAfterRe は「殿」の直後の、空白を挟んだ漢字の語（「殿　立柱式。」の「立柱式」）。
var donoCeremonyAfterRe = regexp.MustCompile(`^殿[ ]{1,3}([` + kanji + `]{3,6})(?:[。、 ]|$)`)

// isCeremonyWord は w が「立柱式」「上棟式」「地鎮祭」「落慶法要」のように、3 字以上で式典・行事の語尾で終わり、
// 名の辞書に無い語かを返す。2026-12-17 に寺院の沿革の「<建物名>　立柱式。」で person-name の偽陽性として実測した
// （「<姓> <名>。」だけの行の形に一致し、2 語とも一般語の辞書に無いために通っていた）。建物と式典の名前は
// 個人の氏名ではない。
func isCeremonyWord(w string) bool {
	if len([]rune(w)) < 3 || dict.IsGivenNameExtended(w) {
		return false
	}
	for _, suf := range ceremonyWordSuffixes {
		if strings.HasSuffix(w, suf) {
			return true
		}
	}
	return false
}

// CSVBareMunicipalityCell は CSV のセルの値 v が、都道府県名（省いてもよい）+ 市区町村名だけの値（「<県><市>」）かを
// 返す。「所在地1」「所在地2」のように住所が 2 つの列に分かれ、1 つ目に市区町村まで、2 つ目に町名と番地が入る表で、
// 1 つ目の列を市区町村の列として使うために確かめる（2026-12-17 に避難所一覧のオープンデータ CSV で実測した見逃し）。
func CSVBareMunicipalityCell(v string) bool {
	v = strings.TrimSpace(strings.Trim(strings.TrimSpace(v), `"`))
	if v == "" || strings.ContainsAny(v, " 0123456789") {
		return false
	}
	if !strings.HasSuffix(v, "市") && !strings.HasSuffix(v, "区") && !strings.HasSuffix(v, "町") && !strings.HasSuffix(v, "村") {
		return false
	}
	return dict.IsMunicipalityOrPrefecture(v)
}

// deathLabelLineRe は人物の項目のうち、亡くなった日のラベルだけの行（「没年月日」「死亡年月日」「命日」）と、
// ラベルに値が続く行（「没年月日：<年月日>」）。
var deathLabelLineRe = regexp.MustCompile(`^[ ]*[■●・○◆【\[]?[ ]?(?:没年月日|死亡年月日|逝去日|没年|命日)[ ]?[】\]]?[ ]?(?:[:：]|$|[ ]{1,}\S)`)

// DeathLabelLine は line（正規化済み）が亡くなった日の項目の行かを返す。2026-12-17 に団体の顕彰者の紹介ページ
// 「生年月日 / <年月日> / 没年月日 / <年月日>」で jp-birthdate の偽陽性として実測した。没年月日の項目がある人は
// 亡くなっていて、その生年月日は個人情報保護法の個人情報（生存する個人に関する情報）ではない。
func DeathLabelLine(line string) bool {
	return deathLabelLineRe.MatchString(line)
}
