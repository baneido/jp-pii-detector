package rule

import (
	"regexp"
	"strconv"
	"strings"
)

// 2026-12-21 の公開文書 16,969 件の人手確認（国会会議録 131 件・オープンデータ CSV 212 件・公開 Q&A 147 件を含む）で、
// 既定モードのルールが取りこぼしていた氏名・電話番号の形と、マイナンバーのルールが拾っていた番号でない 12 桁の棄却。
// 氏名はどれも、姓名辞書の完全分割（空白区切りなら姓・名とも辞書）で確かめる（validBareContextName）。

var (
	// personNameColonLabel20261221Re は役員・催しの案内の「準備委員長：<姓>　<名>」「選考委員：<氏名>」
	// 「旅行業務取扱管理者：<氏名>」「代表者略歴 ： <氏名>」「会長：  <姓> <名> TEL」。「会長：<氏名>」「代表者：<氏名>」は
	// 拾っていたが、「委員長」「管理者」などの語のコロンのラベルと、コロンの前後に空白・タブが 2 個以上入る形は
	// 全モードで見逃していた。
	personNameColonLabel20261221Re = namePair20261220(
		`(?:委員長|選考委員|審査委員|審査員|管理者|責任者|アドバイザー|代表者略歴|理事長|会長|社長|校長|園長|院長|所長|館長|代表)`+
			`[ \t]{0,3}[：:][ \t]{0,6}`,
		`(?:$|`+notJP20261220+`)`,
	)
	// personNameTitleParenNote20261221Re は役員の一覧の「監査役（非常勤）　<姓>　<名>」「取締役 監査等委員（社外）<タブ><姓> <名>」。
	// 職名の後ろに勤務形態・区分の括弧が付き、空白・タブをはさんで氏名が続く形。括弧の無い「監査役　<氏名>」は
	// 拾っていたが、この形は全モードで見逃していた。
	personNameTitleParenNote20261221Re = namePair20261220(
		`(?:`+letterSpacedTitleWords+`|監査等委員|評議員|委員|顧問|講師)[（(](?:非常勤|常勤|社外|独立|新任|再任|重任|兼任|兼務|員外)[）)][ \t]{1,4}`,
		`(?:$|`+notJP20261220+`)`,
	)
	// personNameKatakanaRoleSpace20261221Re は会社・団体の紹介の「チーフアドバイザー　<姓>　<名>」「スタッフ <姓> <名> です。」。
	// カタカナの役割の語・空白・空白区切りの氏名の形。漢字の職名（「監査役　<氏名>」）は拾っていたが、カタカナの
	// 役割の語は全モードで見逃していた。
	personNameKatakanaRoleSpace20261221Re = regexp.MustCompile(
		`(?:アドバイザー|ディレクター|プロデューサー|マネージャー|マネジャー|コーディネーター|リーダー|インストラクター|トレーナー|コーチ|スタッフ)` +
			`[ ]{1,3}(` + nameSpaced20261220 + `)(?:$|` + notJP20261220 + `|です|さん|氏)`,
	)
	// personNameLetterSpacedLabelWide20261221Re は PDF から取り出した文書の「校 長    <姓>   <名>」
	// 「講   師   <姓>          <名>（<所属>）」。字間を空けた職名の後ろに、姓と名の間も大きく空いた氏名が続く形。
	// 全モードで見逃していた（「校長   <氏名>」のように職名の字間が空いていない形は拾っていた）。
	personNameLetterSpacedLabelWide20261221Re = regexp.MustCompile(
		`(?:^|[ \t])(?:校[ ]{1,4}長|園[ ]{1,4}長|講[ ]{1,4}師|司[ ]{1,4}会)[ ]{1,12}([` + kanji + `]{1,4}[ ]{1,12}[` + kanji + `]{1,4})(?:$|[^` + kanji + `])`,
	)
	// personNameTitleDash20261221Re は団体の紹介の「創設者 & 代表理事 – <姓> <名>」「代表 - <氏名>」。職名と氏名の間が
	// ダッシュの形。全モードで見逃していた（「代表理事 <氏名>」「代表理事：<氏名>」は拾っていた）。
	personNameTitleDash20261221Re = namePair20261220(
		`(?:代表理事|理事長|会長|社長|代表取締役|代表|院長|校長|園長|所長|館長|監督|講師|司会)[ ]{0,2}[-–—―‐−][ ]{0,2}`,
		`(?:$|`+notJP20261220+`)`,
	)
	// personNameSpacedParenAffil20261221Re は登壇者・執筆者の一覧の「<姓> <名>（<省庁名>　<局名><課名>）」
	// 「<姓> <名> （科学ジャーナリスト）」「<姓>　<名>　（<地名>支部）」。行頭・区切りの後ろの空白区切りの氏名に、
	// 所属（課・部・局・庁・省・室・支部・センター・研究所・事務所・協会）か職業の語で終わる括弧が続く形。
	// 括弧の中が「<大学名>教授」「株式会社…部」の形は拾っていたが、官公庁の課・団体の支部・職業の語で終わる形は
	// 全モードで見逃していた。
	personNameSpacedParenAffil20261221Re = regexp.MustCompile(
		`(?:^|[\t、,・/]|[ ]{2})[ ]?(` + nameSpaced20261220 + `)[ ]{0,2}[（(][^（()）\t]{2,60}?` +
			`(?:[課部局庁省室]|センター|研究所|事務所|協会|ジャーナリスト|弁護士|研究員|職員|議員|会員)[）)]`,
	)

	// ColonListLabel20261221Re は氏名の列が後ろに続く役割のラベル（「選考委員：<氏名>・<氏名>・<氏名>」
	// 「（ゲスト：<芸名>、<氏名>、<芸名>）」「朗読 <団体名>：<姓> <名>、<姓> <名>」）。ラベルとコロンの間に団体名が
	// 入る形（空白 + 12 字まで）も含む。値はコロンの直後の位置から始まる（internal/detect の scanColonListNames）。
	ColonListLabel20261221Re = regexp.MustCompile(
		`(?:^|[^` + kanji + `])(?:選考委員|審査委員|審査員|選者|委員|ゲスト|出演者|出演|講師|パネリスト|パネラー|登壇者|発表者|朗読|演奏|` +
			`メンバー|役員|理事|監事|幹事|世話人|執筆者|執筆|著者|編集委員|訳者|スタッフ|キャスト|司会|受賞者|共同研究員)(?:[ ][^：:、。 ]{1,12})?[：:][ ]?`,
	)
	// ColonListItem20261221Re は列の 1 人分（空白区切りの「<姓> <名>」か区切りのない漢字 3〜6 字。後ろの括弧書きと
	// 敬称は値に含めない）。
	ColonListItem20261221Re = regexp.MustCompile(
		`^[ ]?(` + nameSpaced20261220 + `|` + nameUnspaced20261220 + `)[ ]?(?:氏|さん|先生|様)?[ ]?(?:[（(][^（()）]{0,30}[）)])?[ ]?$`,
	)

	// phoneGluedRepeatFirstRe / phoneGluedRepeatSecondRe は、同じ番号が区切りなしで 2 回続く固定電話の番号
	// （「電話：<番号><番号>（代表）」）。Web ページの電話番号は、表示用の文字と発信リンク用の文字が続けて置かれ、
	// 本文を取り出すと 2 回つながる（2026-12-21 に市の庁舎案内・学校・企業の 104 文書で実測した見逃し。右の境界が
	// 数字なので、区切りあり固定電話のパターンでは 2 つとも落ちていた）。1 つ目と 2 つ目を別々に報告する
	// （マスクで片方だけ残さないため）。2 つが同じ番号であることは requirePhoneRepeatedAfter / Before で確かめる。
	phoneGluedRepeatFirstRe  = regexp.MustCompile(`(?:^|[^0-9-])(0\d{1,4}-\d{1,4}-\d{4})0\d{1,4}-\d{1,4}-\d{4}(?:[^0-9A-Za-z-]|$)`)
	phoneGluedRepeatSecondRe = regexp.MustCompile(`(?:^|[^0-9-])0\d{1,4}-\d{1,4}-\d{4}(0\d{1,4}-\d{1,4}-\d{4})(?:[^0-9A-Za-z-]|$)`)

	// Digits12Token20261221Re は前後が数字でない 12 桁の数字（internal/detect の連番の 12 桁の判定で使う）。
	Digits12Token20261221Re = regexp.MustCompile(`(?:^|[^0-9])(\d{12})(?:[^0-9]|$)`)
)

// requirePhoneRepeatedAfter は値の直後に同じ番号がもう 1 回続くことを確かめる（phoneGluedRepeatFirstRe）。
func requirePhoneRepeatedAfter(line string, start, end int) bool {
	return strings.HasPrefix(line[end:], line[start:end])
}

// requirePhoneRepeatedBefore は値の直前に同じ番号がもう 1 回あることを確かめる（phoneGluedRepeatSecondRe）。
func requirePhoneRepeatedBefore(line string, start, end int) bool {
	return strings.HasSuffix(line[:start], line[start:end])
}

// rejectTimestamp12 は jp-my-number の 12 桁の値が「年月日時分」（YYYYMMDDHHMM。2000〜2039 年）として読めるときに
// 棄却する（「Ver. <年月日時分>」。2026-12-21 に企業サイトのフッターの版番号で実測した偽陽性。検査用数字が偶然
// 一致していた。ページの版・更新時刻の番号で、個人番号ではない）。同じ行に「個人番号」「マイナンバー」の語が
// あるときは棄却しない。
func rejectTimestamp12(line string, start, end int) bool {
	v := line[start:end]
	if len(v) != 12 || strings.Contains(line, "個人番号") || strings.Contains(line, "マイナンバー") {
		return true
	}
	n := func(s string) int { x, _ := strconv.Atoi(s); return x }
	y, mo, d, h, mi := n(v[0:4]), n(v[4:6]), n(v[6:8]), n(v[8:10]), n(v[10:12])
	return !(y >= 2000 && y <= 2039 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h <= 23 && mi <= 59)
}

// ValidColonListName は役割のラベルの後ろの列の 1 人分を確かめる（validBareContextName と同じ。空白なしは
// 姓名辞書の完全分割、空白区切りは姓・名とも辞書）。
func ValidColonListName(v string) bool {
	return validBareContextName(v)
}

// letterSpacedNameTailRe は値の直後に空白をはさんで孤立した漢字 1 字が続く形（「講 師   <姓の 1 字目> <姓の 2 字目> <名の 1 字目> <名の 2 字目> 氏」）。
var letterSpacedNameTailRe = regexp.MustCompile(`^[ ]{1,12}[` + kanji + `](?:[ ]|$)`)

// rejectLetterSpacedNameHead は personNameLetterSpacedLabelWide20261221Re の値が、1 字ずつ字間を空けた氏名の先頭 2 字
// （「講 師   関 実 太 郎 氏」の「関 実」）のときに棄却する（2026-12-21 に実測した、氏名の切り出しの誤り）。
func rejectLetterSpacedNameHead(line string, start, end int) bool {
	return rejectMemorialOrRoleName(line, start, end) && !letterSpacedNameTailRe.MatchString(line[end:])
}

// validWideSpacedName は姓と名の間が大きく空いた氏名（「<姓>          <名>」）を、空白 1 つに詰めて確かめる。
func validWideSpacedName(v string) bool {
	return validBareContextName(strings.Join(strings.Fields(v), " "))
}
