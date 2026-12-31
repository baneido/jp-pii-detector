package rule

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/checksum"
	"github.com/baneido/jp-pii-detector/internal/dict"
)

// dg は数字エンティティ用の境界ガード付きパターンを生成する。
// 前後が数字でないことを保証する（RE2 は lookaround 非対応のため
// キャプチャグループで切り出す）。
func dg(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9])(` + core + `)(?:[^0-9]|$)`)
}

// dgNoAlnum は dg と同じ境界ガードに加え、前後の ASCII 英字も除外する。
// hex ハッシュや UUID など英数字トークンの内部に偶然現れた数字列を、
// 独立した番号として切り出さないために使う。
func dgNoAlnum(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9A-Za-z])(` + core + `)(?:[^0-9A-Za-z]|$)`)
}

// dgNoDigitBeforeNoAlnumHyphenAfter は左側は数字連結だけを除外し、右側は ASCII
// 英数字・ハイフン連結を除外する。電話番号のように ASCII ラベル直後へ値が続く
// "smartphone090..." は拾いつつ、UUID のようなハイフン区切りトークン内部は
// 除外するために使う。
func dgNoDigitBeforeNoAlnumHyphenAfter(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9])(` + core + `)(?:[^0-9A-Za-z-]|$)`)
}

// dgNoAlnumHyphen は英数字とハイフンで連結されたトークンの内部を除外する。
// UUID のようなハイフン区切り識別子の一部を、番号として切り出さないために使う。
func dgNoAlnumHyphen(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9A-Za-z-])(` + core + `)(?:[^0-9A-Za-z-]|$)`)
}

// dgNoSlash は dg と同じ境界ガードに加え、直前のスラッシュも除外する。
// URL のパス区切り（例: /articles/4608392522393）を数字列の一部と
// みなして誤検出するのを防ぐ。
func dgNoSlash(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9/])(` + core + `)(?:[^0-9]|$)`)
}

// dgNoSlashAlnumHyphen は dgNoSlash と dgNoAlnumHyphen を組み合わせた
// 境界ガード。URL パス直後の数字列と、英数字・ハイフン連結トークン内部を除外する。
func dgNoSlashAlnumHyphen(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9A-Za-z/-])(` + core + `)(?:[^0-9A-Za-z-]|$)`)
}

// ag は英数字エンティティ用の境界ガード付きパターンを生成する。
func ag(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^0-9A-Za-z])(` + core + `)(?:[^0-9A-Za-z]|$)`)
}

// rejectSeparatedDigitGroup は、候補の直前または直後に separators のいずれかと
// 指定桁数の数字グループが隣接する場合だけ棄却する ValidateLine を返す。共有境界
// ガードを厳しくすると、独立した別番号や年が隣接しただけでも全数値ルールが偽陰性
// になるため、長い区切り数字トークンの部分一致が問題になる新規パターンにだけ使う。
func rejectSeparatedDigitGroup(separators string, widths ...int) func(string, int, int) bool {
	hasRejectedWidth := func(width int) bool {
		for _, rejected := range widths {
			if width == rejected {
				return true
			}
		}
		return false
	}
	return func(line string, start, end int) bool {
		if start > 0 && strings.ContainsRune(separators, rune(line[start-1])) {
			i := start - 2
			last := i
			for i >= 0 && line[i] >= '0' && line[i] <= '9' {
				i--
			}
			if hasRejectedWidth(last - i) {
				return false
			}
		}

		if end < len(line) && strings.ContainsRune(separators, rune(line[end])) {
			i := end + 1
			first := i
			for i < len(line) && line[i] >= '0' && line[i] <= '9' {
				i++
			}
			if hasRejectedWidth(i - first) {
				return false
			}
		}
		return true
	}
}

// validCardGrouping は区切り（- か空白）を含むカード番号の桁の区切り方が、カードの券面・入力欄の
// 書式（先頭 4 桁、続く組が 4〜6 桁、最後の組が 2〜6 桁。4-4-4-4・4-6-5・4-6-4・4-4-4-4-3 など）に
// 合うかを返す。区切りのない値は常に true。協賛店一覧の「<町名><番地> <市外局番>-<局番>-<番号>」のように、
// 番地と電話番号が並んで偶然 Luhn を通る数字列（2026-11-11 に県の公開 PDF で 3 件実測した High の
// 偽陽性）を棄却する。
func validCardGrouping(m string) bool {
	groups := strings.FieldsFunc(m, func(r rune) bool { return r == '-' || r == ' ' })
	if len(groups) <= 1 {
		return true
	}
	if len(groups[0]) != 4 {
		return false
	}
	for i, g := range groups[1:] {
		n := len(g)
		if i == len(groups)-2 {
			if n < 2 || n > 6 {
				return false
			}
		} else if n < 4 || n > 6 {
			return false
		}
	}
	return true
}

// rejectPhoneContinuation は値の直後に「-<数字>」が続く（電話番号・番地の一部である）場合に棄却する。
// 協賛店一覧の「<町名><3 桁の番地> <4 桁の市外局番>-<局番>-<番号>」で、番地と市外局番を口座番号（3+4）として拾う偽陽性を
// 2026-11-11 に実測した（口座番号の 3+4 表記の後にハイフンで数字が続くことはない）。
func rejectPhoneContinuation(line string, start, end int) bool {
	return !(end+1 < len(line) && line[end] == '-' && line[end+1] >= '0' && line[end+1] <= '9')
}

// stripSeparators は番号表記の区切り文字（ハイフン・半角スペース・ドット・
// 丸括弧・スラッシュ）を除去する。マイナンバー・クレジットカードの呼び出しは
// これらの区切り文字を元々捕捉しない（正規表現側にハイフン・空白しか
// 含まない）ため、ドット・丸括弧・スラッシュの追加は無効化に影響しない。
// 電話番号（括弧市外局番・ドット区切り携帯）と運転免許（ハイフン区切り
// 4-4-4）の新パターンがドット・丸括弧の拡張に依存する。スラッシュは
// マイナンバーのスラッシュ区切り 6-6 と電話番号のスラッシュ区切り携帯の
// 新パターンが依存する（区切りを除いた 12 桁 / 10-11 桁でチェックディジット・
// 市外局番辞書照合が成立するようにするため）。
func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '.', '(', ')', '/', '・':
			return -1
		}
		return r
	}, s)
}

const (
	// kanji は CJK 統合漢字 + 々 に加え、人名で使われる CJK 互換漢字（U+F900–U+FAFF。
	// 「山﨑」の 﨑 U+FA11 は互換ブロックにあるが統合漢字扱いで NFKC でも変わらない）と
	// 拡張 B 以降（U+20000–U+2FA1F。「𠮷田」の 𠮷 U+20BB7 等）を含む。統合漢字の範囲だけだと
	// これらを含む氏名が値パターンの途中で切れ、全ルールモードが取りこぼす（長崎県の
	// 特定商取引法の処分公表で実測）。辞書照合は dict 側で新字体へ畳む（foldNameVariants）。
	kanji = `\x{4E00}-\x{9FFF}\x{3005}\x{F900}-\x{FAFF}\x{20000}-\x{2FA1F}`
	// hiragana はひらがなに加え、繰り返し記号「ゝ」「ゞ」（\x{309D}\x{309E}）を含む（「すゞ子」「みすゞ」）。
	// katakana の「ヽ」「ヾ」（\x{30FD}\x{30FE}）も同じ理由で含める。
	hiragana = `\x{3041}-\x{3096}\x{309D}\x{309E}`
	// katakana はカタカナ + ー に加え、結合濁点・半濁点（\x{3099}\x{309A}）を含む。
	// normalize.Line は半角カナの濁点・半濁点（ﾞﾟ）を 1 ルーン = 1 ルーンの不変条件を
	// 保つため未合成の結合文字のまま全角カナへ畳む（例: ｶﾞ → カ + \x{3099}）ため、
	// この文字クラスに含めないと半角カナ由来の濁音・半濁音を含む値
	// （フリガナ: ﾔﾏﾀﾞ 等）が氏名・住所の値パターンから漏れる。jp-pii-detector:ignore
	katakana = `\x{30A1}-\x{30FA}\x{30FC}\x{30FD}\x{30FE}\x{3099}\x{309A}`

	// hiraganaNoParticle は hiragana から助詞「で・に・は・を」を除いた文字クラス
	// （\x{3067}=で \x{306B}=に \x{306F}=は \x{3092}=を を穴あきで除外）。市区町村と
	// banchiDash（マーカーなしダッシュ連結）の間のギャップ専用。ひらがな全体を
	// 除外すると「丸の内2-1-5」「霞が関3-2-1」のような実在住所（間に「の」「が」を
	// 含む）まで棄却してしまうため、スコア表記「3-2で勝利」・ISO 日付「2025-07-02に」
	// のように市区町村へ直結しやすい助詞だけを狙って除く。「はりまや町」等ひらがなを
	// 含む町名がダッシュ表記住所の直前に来るケースの FN は許容範囲とする
	// （現状でもマーカーなしダッシュ形は取れておらず実質的後退は限定的）。
	hiraganaNoParticle = `\x{3041}-\x{3066}\x{3068}-\x{306A}\x{306C}-\x{306E}\x{3070}-\x{3091}\x{3093}-\x{3096}`

	// kanjiDigits は漢数字の位取り表現に使う文字（〇・一〜九・十・百・千）。
	kanjiDigits = `〇一二三四五六七八九十百千`

	digitRuleRequireContextWindow = 40
	// healthInsurance6DigitContextWindow は国民健康保険の 6 桁保険者番号に
	// 限定した肯定文脈窓。6 桁は日常の金額・件数・コードと衝突しやすいため、
	// 「保険者番号」ラベルが値へほぼ直結する範囲だけを許容する。
	healthInsurance6DigitContextWindow = 12

	// banchiMarked は番地表現（丁目→番地→号）のうち、丁目・番・号のいずれかの
	// マーカーが必ず含まれる形だけを最後まで捕捉する終端パターン。次を捕捉:
	//   2丁目10番7号 / 2丁目10-7 / 10番地の7 / 10番7号 / 2丁目（番地なし）
	// 構造は「N丁目」＋「任意の番地ブロック（番/号/ダッシュ連結）」、または
	// マーカー付き番地ブロック単独（丁目なし）。号は終端（号の後ろは続かない）と
	// することで、号の後ろの部屋番号・電話番号や、丁目の後ろの「階」の数字など、
	// 単位もダッシュも伴わない裸の数字列を吸収しない。RE2 は線形時間なので
	// 連鎖長による破滅的バックトラックは起きない。
	banchiMarked = `(?:` +
		`\d{1,4}丁目(?:\d{1,4}番地?(?:の?\d{1,4})?号?|\d{1,4}号|\d{1,4}(?:-\d{1,4})+)?` +
		`|\d{1,4}番地?(?:の?\d{1,4})?号?` +
		`|\d{1,4}号` +
		`)`

	// banchiDash はマーカー（丁目/番/号）を伴わない、ダッシュ連結のみの番地表現
	// （2-1-5 等）。丁目/番/号のような明示的な番地マーカーが一切ないため、
	// 市区町村名の直後に他の数字列（試合のスコア「3-2」・ISO 日付
	// 「2025-07-02」等）が来ただけの文を誤って番地とみなしやすい。そのため
	// jp-address / jp-address-high-recall では、このパターン専用に市区町村と
	// の間のギャップを hiraganaNoParticle に制限し、末尾が実在する暦日形なら
	// 棄却する Validate（notCalendarDateBanchi）を追加で必須にする。
	//
	// 「神明1の12の1」のように「の」で 3 つの数字をつなぐ番地（2026-11-28 に公開文書 1,401 件の人手確認で、
	// 市役所の所在地で全モードの見逃しを実測した）も同じ扱いにする。「の」1 つの「1の2」は本文の語
	// （第1の2つ目 等）と紛れるので、数字 3 つの形に限る。
	banchiDash = `(?:\d{1,4}(?:-\d{1,4})+|\d{1,4}の\d{1,4}の\d{1,4})`

	// banchiKanji は漢数字表記の番地（神南一丁目十九番十一号 等）。ASCII 数字は
	// 使わずダッシュ形も持たない（ダッシュ連結は漢数字では実質使われないため）。
	// 丁目・番・号のいずれかのマーカーを必ず含む。
	banchiKanji = `(?:` +
		`[` + kanjiDigits + `]{1,6}丁目(?:[` + kanjiDigits + `]{1,6}番地?(?:の?[` + kanjiDigits + `]{1,6})?号?)?` +
		`|[` + kanjiDigits + `]{1,6}番地?(?:の?[` + kanjiDigits + `]{1,6})?号?` +
		`|[` + kanjiDigits + `]{1,6}号` +
		`)`
)

// jp-address-high-recall の一部パターンは、辞書検証ありの Base High 判定と
// 従来どおりの Base Medium 判定を同一正規表現の 2 枚組（twin）で持つ
// （person-name の辞書検証 twin と同じ手法。250 行目付近のコメント参照）。twin 間で
// 正規表現オブジェクトを共有し、二重コンパイルを避けるためパッケージ変数として
// 定義する。マーカー付き番地（addressHighRecallMarkedRe）・漢数字番地
// （addressHighRecallKanjiRe）・マーカーなしダッシュ連結（addressHighRecallDashRe）の
// 3 形すべてに twin を適用する。High 側は、Rule.Validate
// （dict.MunicipalitySuffixMatch、市区町村マッチ）に加えて、市区町村マッチ直後の
// ギャップが ABR 町字マスター由来の実在町字名で始まる場合
// （dict.MunicipalityThenTownMatch）だけ Pattern.Validate を通過する。町字辞書は
// 昇格専用のエビデンスであり、不一致は棄却ではなく Medium への据え置きにしか
// ならないため recall には影響しない。
//
// ダッシュ連結（banchiDash）の High 側だけは、Pattern.Validate に
// dict.MunicipalityThenTownMatch 単体ではなく notCalendarDateBanchiAndRealTown
// （notCalendarDateBanchi との AND 合成。定義・理由は同関数のコメント参照）を使う。
// banchiDash は丁目・番・号のような明示的な番地マーカーを伴わないため、市区町村名の
// 直後に ISO 日付（2025-07-02 等）が来ただけの文を誤って番地とみなしやすく、
// Medium 側は元々 notCalendarDateBanchi でこれを棄却している（banchiDash 自体の
// コメント参照）。この日付棄却を High 側でも維持しないと、市区町村の直後がたまたま
// 実在町字名の場合に ISO 日付が無条件で High 判定になってしまう。
//
// 経緯（PR #127 で意図的に見送った既知の制限を解消）: このダッシュ形 twin は
// 当初見送られていた。TestPromotionContextWindowBoundary（detect_test.go）が
// コンテキスト窓境界の検証に使う固定サンプルの町字部分（旧サンプルの町名）が
// ABR 町字マスターの実在町字名と偶然一致しており、無条件の辞書昇格を追加すると、
// 同テストが検証する「窓のちょうど外側では昇格しない」が辞書昇格経路の混入で
// 壊れるためだった。同テストのサンプル値を、町字マスターに前方一致しない架空の
// 町名（go run で機械確認済み）へ差し替えたことでこの衝突が解消されたため、他の
// 2 形と同じ twin 方式を適用できるようになった
// （internal/detect/address_town_promotion_test.go の
// TestAddressHighRecallDashFormPromotesWithRealTown も参照）。
var (
	addressHighRecallMarkedRe = regexp.MustCompile(
		`(?:住所|所在地|勤務地|勤務先|自宅|address)?\s*[:=]?\s*(` +
			`[` + kanji + hiragana + katakana + `]{1,15}[市区町村]` +
			`[` + kanji + hiragana + katakana + `0-9-]{0,30}?` +
			banchiMarked + `)`,
	)
	// ギャップは addressHighRecallDashRe と同じく助詞（で・に・は・を）抜きにする。2026-12-07 に公開文書の
	// 本文の「<市>で一番古い城跡」「<村>でイギリス型の一号」を住所と読んでいた高再現率の偽陽性を実測した。
	addressHighRecallKanjiRe = regexp.MustCompile(
		`(?:住所|所在地|勤務地|勤務先|自宅|address)?\s*[:=]?\s*(` +
			`[` + kanji + hiragana + katakana + `]{1,15}[市区町村]` +
			`[` + kanji + hiraganaNoParticle + katakana + `0-9-]{0,30}?` +
			banchiKanji + `)`,
	)
	// addressHighRecallDashRe はマーカーなしダッシュ連結（banchiDash）用。ギャップは
	// hiraganaNoParticle（助詞抜き）に制限する（banchiDash 自体のコメント参照）。
	// High/Medium 双方の Pattern がこの Re を共有する。
	addressHighRecallDashRe = regexp.MustCompile(
		`(?:住所|所在地|勤務地|勤務先|自宅|address)?\s*[:=]?\s*(` +
			`[` + kanji + hiragana + katakana + `]{1,15}[市区町村]` +
			`[` + kanji + hiraganaNoParticle + katakana + `0-9-]{0,30}?` +
			banchiDash + `)`,
	)
)

// addressLabeledPrefix は jp-address 第 3 エントリ（都道府県なし・ラベル必須）の
// 必須プレフィクス。jp-address-high-recall（上記 addressHighRecall*Re）はここが
// `(?:…)?` の任意だが、この第 3 エントリは既定プロファイルでも安全に使えるよう
// ラベルを必須にする。語彙は既定 jp-address の Context と揃え、
// jp-address-high-recall にだけある勤務地・勤務先は含めない
// （TestHighRecallRulesDisabledByDefault 等が「勤務地: …」を jp-address 側の
// 非検出として固定しているため、この語彙差自体が既存動作の保護になる）。
// 「〒<郵便番号>」の直後もラベルとして扱う（2026-11-27 に公開文書で「〒<郵便番号> <市><町名>1番1号」
// のような都道府県を省いた所在地の見逃しを実測。郵便番号 + 実在の市区町村 + 番地の並びは住所以外にまず無い）。
// 2026-12-17 に企業の会社概要の「東京事務所：<区><町名><番地><ビル名>」（都道府県を省いた拠点の所在地）の既定モードの
// 見逃しを実測し、拠点のラベル（本社・本店・支社・支店・事務所・営業所・事業所）+ コロンを加えた。拠点のラベルは
// 本文にも出るので、コロンを必須にする。
const addressLabeledPrefix = `(?:(?:住所|所在地|自宅|居住|address)\s*[:=]?\s*|(?:本社|本店|支社|支店|事務所|営業所|事業所)[ ]?[:：][ ]?|〒\s*\d{3}-\d{4}\s*)`

// jp-address 第 3 エントリが使う部分パターン。市区町村部分・番地部分の文字
// クラス/ギャップは addressHighRecallMarkedRe / addressHighRecallDashRe の定義を
// そのまま再利用し、先頭にだけ addressLabeledPrefix（ラベル必須）を焼き込む。
// キャプチャグループ 1 にはラベルを含めない（値は市区町村から番地まで）。
var (
	// addressLabeledPrefectureAnchoredRe は値が都道府県名で始まるかどうかの判定
	// （addressLabeledMunicipalityValid 専用）。既存 2 エントリ（都道府県あり）が
	// 既に検出する値とこの第 3 エントリが重複して検出しないようにする。重複すると、
	// 同一スパンの複数候補を resolveOverlaps が集約する際にこの新エントリ
	// （Validated な分だけ内部スコアが高い）が既存エントリより優先されてしまい、
	// TestReasonNotValidatedWhenNoValidator 等「マーカー付き番地パターンに
	// Validate は無い」ことを前提にした既存テストを壊す。
	addressLabeledPrefectureAnchoredRe = regexp.MustCompile(
		`^(?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)`,
	)
	addressLabeledMarkedRe = regexp.MustCompile(
		addressLabeledPrefix + `(` +
			`[` + kanji + hiragana + katakana + `]{1,15}[市区町村]` +
			`[` + kanji + hiragana + katakana + `0-9-]{0,30}?` +
			banchiMarked + `)`,
	)
	// addressLabeledDashRe はマーカーなしダッシュ連結（banchiDash）用。ギャップは
	// addressHighRecallDashRe と同じ hiraganaNoParticle（助詞抜き）に制限する。
	// addressPostalBareNumberRe は jp-address 第 4 エントリ（〒 の直後の、番地が数字だけの住所）。
	// 2026-11-30 に「住所：<県><市><町名><字名><4 桁の数字>」（ラベルの直後、郵便番号なし）の見逃しを実測し、
	// 郵便番号の代わりに「住所：」「所在地：」のラベルが直前にある形も加えた。
	// 2026-12-03 に「〒<郵便番号>　<県><市><町名> 117」「…<字名> 748 番地」のように、町名と数字の間・数字と
	// 「番地」の間に空白が 1 つ入る所在地（大学・県の施設）の見逃しを実測し、その空白を許した。
	// 2026-12-04 に「〒<郵便番号>　<県>さいたま市<区><町名><番地>」「…<郡>東みよし町<町名><番地>」のように、
	// 市町村名にひらがなを含む所在地の見逃し（6 文書 7 か所）を実測し、市町村名にひらがなを許した。
	// 2026-12-13 に「住所         <県><市><工業団地名> <数字>」（PDF の表。ラベルの後ろがコロンでなく空白 2 個以上）と
	// 「（本社：<県><市><団地名> <数字>、代表取締役：…）」（ラベルが「本社」）の見逃しを実測し、ラベルに「本社」「本店」を、
	// 区切りに 2 個以上の空白を加えた。
	// 同じ日に、PDF の「所在地   <市><区><町名>四丁目 <n> 番 <n> 号」「所在地  <市><町名> <n> 丁目 <n>-<n>」のように数字と「番」「号」
	// 「丁目」の間に空白が入る所在地で、範囲が最初の数字で切れるのを実測し、数字の後ろの「 番 <n> 号」「 丁目 <n>-<n>」まで
	// 範囲に含めた（数字の直後に空白がある形だけ。空白の無い「<n>丁目<n>番<n>号」は従来のパターンが拾う）。
	// 2026-12-15 に「〒<郵便番号>　<県><市>松の里<数字> 法人番号…」のように、町名の途中にひらがなの「の」「が」がある
	// 所在地（「<漢字>の<漢字>」「<漢字>が<漢字>」）の見逃しを実測し、町名の末尾側に「の」「が」+ 漢字 1〜4 字を許した。
	// addressGunSpace は都道府県の直後の「<郡名>郡 」（郡と町村の間の空白 1 つ）。PDF・HTML から取り出した
	// 所在地で「鹿児島県<郡> <町><町名><番地>」のように郡の後に空白が入る形がある（2026-12-05 に公開文書
	// 1,446 件の人手確認で実測した見逃し）。郡は 1〜5 字の漢字に限り、空白の無い形は従来どおり
	// 市区町村の部分に含まれる。
	addressGunSpace           = `(?:[` + kanji + `]{1,5}郡[ 　])?`
	addressPostalBareNumberRe = regexp.MustCompile(
		`(?:〒\s*\d{3}-\d{4}|(?:住所|所在地|本社|本店)[ 　]*[:：]|(?:住所|所在地)[ 　]{2,})\s*(` +
			`(?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)?` +
			`[` + kanji + hiragana + katakana + `]{1,15}[市区町村]` +
			`[` + kanji + katakana + `]{1,20}?(?:[のが][` + kanji + `]{1,4})?[ 　]?\d{1,5}(?:[ 　]?番地|[ ]丁目[ ]?\d{1,4}(?:(?:-\d{1,4}){1,2}|[ ]?番地?(?:[ ]?\d{1,4}(?:[ ]?号)?)?)?|[ ]番[ ]?\d{1,4}(?:[ ]?号)?)?)(?:$|[\s(（,、]|代表電話|電話|TEL|Tel|FAX|Fax|ファックス|ファクス)`,
	)
	addressLabeledDashRe = regexp.MustCompile(
		addressLabeledPrefix + `(` +
			`[` + kanji + hiragana + katakana + `]{1,15}[市区町村]` +
			`[` + kanji + hiraganaNoParticle + katakana + `0-9-]{0,30}?` +
			banchiDash + `)`,
	)
)

// addressLabeledMunicipalityValid は jp-address 第 3 エントリのルールレベル
// Validate。値が都道府県名で始まる場合（既存 2 エントリの担当領域）を棄却してから
// dict.MunicipalitySuffixMatch（実在市区町村ゲート。jp-address-high-recall と
// 同じ）を適用する。
func addressLabeledMunicipalityValid(v string) bool {
	if addressLabeledPrefectureAnchoredRe.MatchString(v) {
		return false
	}
	return dict.MunicipalitySuffixMatch(v)
}

// MatchesLabeledNoPrefectureAddress は、正規化済みの行 normalizedLine が
// jp-address 第 3 エントリ（都道府県なし・ラベル必須住所。addressLabeledMarkedRe /
// addressLabeledDashRe とその Validate 群、上記参照）の検出対象になるかを返す。
// internal/corpusv2 が非公開評価コーパスの Want 帰属を決定的に移行する際、
// 「この値を第 3 エントリが検出するか」を判定する唯一の情報源として使うための
// エクスポートで、判定ロジック自体は第 3 エントリが使う正規表現・Validate を
// そのまま再利用する（ここでは再実装しない）。第 3 エントリの正規表現・辞書検証を
// 変更すれば、この関数の判定も自動的に追随する。
//
// 第 3 エントリは同一正規表現の 2 枚組（twin、addressLabeledMarkedRe /
// addressLabeledDashRe それぞれに High/Medium）を持つため、「検出対象になる」は
// twin のどちらか一方でも成立すれば true とする（呼び出し側の要件どおり）。
// 各 twin の Medium 側は Rule.Validate（addressLabeledMunicipalityValid）だけを
// 追加要求し、High 側はそれに加えてさらに厳しい Pattern.Validate
// （dict.MunicipalityThenTownMatch / notCalendarDateBanchiAndRealTown）を要求する
// 真部分集合になっている。そのため Medium 側の条件さえ満たせば twin 全体としては
// 必ず成立しており、High 側の追加検証まで重ねて評価する必要はない
// （マーカー付きは addressLabeledMunicipalityValid、ダッシュ連結はそれに加えて
// notCalendarDateBanchi を満たせば十分）。
//
// 1 行に複数の候補が含まれる場合に備え、FindAllStringSubmatch で候補を尽くす
// （internal/detect.ScanLine の各 Pattern は行全体を逐次走査するため、判定を
// 最初の 1 候補だけに限定すると挙動が食い違いうる）。
func MatchesLabeledNoPrefectureAddress(normalizedLine string) bool {
	for _, m := range addressLabeledMarkedRe.FindAllStringSubmatch(normalizedLine, -1) {
		if addressLabeledMunicipalityValid(m[1]) {
			return true
		}
	}
	for _, m := range addressLabeledDashRe.FindAllStringSubmatch(normalizedLine, -1) {
		if addressLabeledMunicipalityValid(m[1]) && notCalendarDateBanchi(m[1]) {
			return true
		}
	}
	return false
}

// 氏名ルールで共用する部分パターン。正規化済みの行を前提とする
// （全角コロン `：`・全角イコール `＝`・全角スペースは正規化で半角になる）。
var (
	// personNameLabelJP は値の前に来る氏名系の日本語ラベル（語そのものが人物を
	// 表す強いラベル）。氏名漢字 / 氏名カナ / お名前カナ 等は末尾サフィックスで吸収する。
	// 「フリガナ」は濁点未合成形（フリ(?:ガ|カ\x{3099})ナ）も許す。半角カナ由来の
	// 「ﾌﾘｶﾞﾅ」は normalize.Line で「フリカ」+ 結合濁点 + 「ナ」（ガではなくカ+結合濁点）
	// に畳まれるため、これがないと半角カナ表記のラベル行を取りこぼす。
	//
	// 「相談者氏名」「世帯主氏名」「購入者氏名」のように人物を表す語（〜者・〜人・
	// 〜主）に「氏名」が続く複合語は、前方境界 personNameBoundary が漢字直後の
	// 「氏名」を拒むため、複合語ごとラベルとして受ける。「振込先名義」「返金先名義」
	// 「口座名義」は値が法人名のこともあるが、姓名辞書を通らない値は twin の
	// Low 側（既定では非表示）に落ちる。
	personNameLabelJP = `(?:氏名|お名前|ご氏名|名前|姓名|フリ(?:ガ|カ\x{3099})ナ|ふりがな|フルネーム|` +
		`患者名|契約者名|利用者名|顧客名|会員名|申込者名|請求先名|受取人|担当者名|` +
		`お客様(?:氏名|名)|申請者(?:氏名|名)|申込者氏名|` +
		`[` + kanji + `]{1,6}?(?:者|人|主)氏名|(?:口座|振込先|振込|返金先|送金先|受取人?|預金)名義人?)(?:漢字|カナ|かな)?`
	// personNameLabelASCIIStrong は語そのものが「人」を表す ASCII キー。
	// 辞書照合なしで検出する（収録外の人名も拾う）。user_name / account_name /
	// contact_name はハンドル名・システム名でありうるため強ラベルには入れず、
	// 辞書照合つきの弱ラベル側で扱う。normalize は ASCII の大小文字を変換しない
	// ため、`(?i:...)` で FULL_NAME: / CustomerName: のような大文字・キャメル
	// ケース表記も拾う（#48）。あわせて PrefilterLiterals 側
	// （containsAnyLiteral）も大文字小文字を無視しないと、正規表現に到達する前に
	// 行がスキップされてしまう点に注意。
	personNameLabelASCIIStrong = `(?i:full_?name|customer_?name|patient_?name|applicant_?name)`
	// personNameBoundary は強・弱ラベル共通の前方境界。識別子連結文字
	// （英数字・_）に加えて漢字・かなも禁止し、登録名前 / 会社名 / 変数名前 のように
	// ラベル語が複合名詞の一部になっているケースを除外する。
	personNameBoundary = `(?:^|[^` + kanji + hiragana + katakana + `0-9A-Za-z_])`
	// personNameBareNameBoundary は裸の name ラベル専用の前方境界。上記に加えて
	// kebab-case の `-` と dotted key の `.` も禁止し、project-name / company-name /
	// project.name など末尾が name の非人物キーを誤検出しないようにする。
	personNameBareNameBoundary = `(?:^|[^-.` + kanji + hiragana + katakana + `0-9A-Za-z_])`
	// personNameSep はラベルと値の区切り。キー側の閉じ引用符（"name":）と
	// 値側の開き引用符・括弧（: "山田" / ：「山田」）の両方を許容する。
	personNameSep = `["']?\s*[:=]\s*["'「『（(]?\s*`
	// personNameSepOrBracket は personNameSep に加え、コロン・イコールなしで
	// 鉤括弧・丸括弧が値に直結するケース（ご氏名「田中美咲」等。jp-pii-detector:ignore）も区切りとして
	// 許容する。強いラベル（personNameLabelJP / personNameLabelASCIIStrong）専用。
	// 弱いラベル（姓・名 等）は日常語との衝突を避けるため personNameSep のまま
	// コロン必須とする（#48）。
	personNameSepOrBracket = `(?:` + personNameSep + `|[「『（(])`
	// personNameValue は氏名の値（漢字・かな・カナ列。任意で半角スペース
	// 区切りの 2 語）。強いラベル用に 2 文字以上を要求する。カタカナ中黒
	// （U+30FB、「ジョン・スミス」等）も値の一部として許容する（#48）。
	// 既知の軽微な限界: `氏名: 山田 様` のように値の後に敬称が続くと、敬称まで
	// マスク対象に含まれうる（検出の成否・評価には影響しない表示上の過剰取り込み）。
	// 「林 ひなた」のように 1 文字の姓（漢字）を空白で区切った形も、後ろに名が
	// 続く場合に限り許容する（1 文字だけの値は従来どおり捕捉しない）。
	personNameValue = `(?:[` + kanji + hiragana + katakana + `\x{30FB}]{2,12}` +
		`(?:[ ][` + kanji + hiragana + katakana + `\x{30FB}]{1,12})?` +
		`|[` + kanji + `][ ][` + kanji + hiragana + katakana + `\x{30FB}]{1,12})`
	// personNameValueShort は弱いラベル（姓・名の単一フィールド）用。1 文字も
	// 捕捉し、長さ・人名らしさの最終判断は validSurnameField 等の検証器に委ねる。
	personNameValueShort = `[` + kanji + hiragana + katakana + `]{1,12}` +
		`(?:[ ][` + kanji + hiragana + katakana + `]{1,12})?`
	romajiNameValue = `[A-Za-z]{2,15}[ ][A-Za-z]{2,15}`
	// romajiNameEndBoundary は 2 語の直後にさらに英数字・_ が続くケースを除外する。
	// RE2 は lookahead 非対応のため、値の外側で終端・記号・空白終端を消費する。
	romajiNameEndBoundary = `(?:$|[^0-9A-Za-z_[:space:]]|[[:space:]]+(?:$|[^0-9A-Za-z_[:space:]]))`
	// personNameValueShortFallback は弱いラベルの見逃し（FN）修正用フォールバック。
	// personNameValueShort は末尾の助詞・敬称も同じ文字クラスに含まれるため貪欲に
	// 取り込んでしまい（例: 「山田さんへ連絡」を丸ごと 1 語として捕捉）、姓名辞書に
	// 一致せず検出を落とすことがある。この派生パターンは非貪欲キャプチャ（group 1、
	// 自前で括弧を持つ。呼び出し側で personNameValueShort のように再度括弧で
	// 囲まないこと）の直後に personNameTrailingParticles のいずれかが続くことを
	// 必須にすることで、最初に助詞・敬称が現れた位置で先頭セグメントを切り出す
	// （1 回だけ剥がす）。助詞・敬称自体は non-capturing のため検出スパンには
	// 含まれない。通常どおり値の直後に助詞が続かない行では一致せず、
	// personNameValueShort 側のパターンのみが有効になる。
	personNameValueShortFallback = `([` + kanji + hiragana + katakana + `]{1,12}?)` +
		`(?:` + strings.Join(personNameTrailingParticles, "|") + `)`
)

// personNameTrailingParticles は氏名の値の直後に続きうる助詞・敬称
// （personNameValueShortFallback 専用）。値と地続きの文（「山田さんへ連絡」等）を
// 辞書照合前に切り離すために使う。
var personNameTrailingParticles = []string{
	// 敬称
	"さん", "様", "殿", "先生", "先輩", "君", "ちゃん", "氏",
	// 複合助詞（単独助詞より先に試しても結果に影響しないが、可読性のため先に置く）
	"とは", "では", "でも", "には", "からは", "までは", "より",
	// 単独助詞
	"から", "まで", "は", "が", "を", "に", "で", "と", "も", "の", "へ", "や", "な", "か",
}

// person-name ルールの一部パターンは、辞書検証ありの Medium 判定と辞書照合
// なしの Low 判定を同一正規表現の 2 枚組（twin）で持つ。twin 間で正規表現
// オブジェクトを共有し、二重コンパイルを避けるためパッケージ変数として
// 定義する。
var (
	// personNameStrongLabelRe は強いラベル（氏名系日本語ラベル / full_name 等）
	// 用パターン。personNameSepOrBracket により、コロンなしで鉤括弧が値に直結する
	// ケースにも対応する（#48、詳細は personNameSepOrBracket のコメント参照）。
	personNameStrongLabelRe = regexp.MustCompile(
		personNameBoundary +
			`(?:` + personNameLabelJP + `|` + personNameLabelASCIIStrong + `)` +
			personNameSepOrBracket +
			`(` + personNameValue + `)`,
	)
	// personNameApplicantLabelRe は「申請者」「届出人」など、氏名を付けない
	// 申請者系ラベル用パターン。区切りはコロン等（personNameSep）か空白 1 文字。
	// 様式の表組みでは「申請者      所 在 地」のように空白を並べて欄を区切るため、
	// 空白 2 文字以上の区切りは対象にしない。
	personNameApplicantLabelRe = regexp.MustCompile(
		personNameBoundary +
			`(?:申請者|申込者|申請人|届出人)` +
			`(?:` + personNameSep + `|[ 　])` +
			`(` + personNameValue + `)`,
	)
	// personNameApplicantHiraganaRe は申請者・届出人ラベルの後に、ひらがなだけの
	// 「<姓> <名>」（各 2〜5 字、半角空白 1 つ区切り）が続き、行末・句読点・敬称で
	// 終わる形。ひらがな表記の人名は姓名辞書に載らないため、personNameApplicantLabelRe
	// の辞書照合では拾えない（2026-11-01 の見逃し）。辞書の裏付けが無いので Low 版
	// だけを持ち、助詞・接続詞の並び（申請者 による もの 等）は validHiraganaFullName で除く。
	personNameApplicantHiraganaRe = regexp.MustCompile(
		personNameBoundary +
			`(?:申請者|申込者|申請人|届出人)` +
			`(?:` + personNameSep + `|[ 　])` +
			`([` + hiragana + `]{2,5} [` + hiragana + `]{2,5})` +
			`(?:$|[ 　、。,.)）」様殿]|さん)`,
	)
	// personNameUserNameRe は姓名どちらが入るか不定の ASCII キー
	// （user_name / account_name / contact_name）用パターン。
	// personNameLabelASCIIStrong と同じく `(?i:...)` で大文字・キャメルケース表記
	// （USER_NAME: / UserName: 等）も拾う。normalize は ASCII の大小文字を変換
	// しないため、これがないと同じ ASCII ラベルでも full_name 系だけが大文字表記に
	// 対応し、user_name 系だけ取りこぼすという不整合になる。
	personNameUserNameRe = regexp.MustCompile(
		personNameBoundary +
			`(?i:user_?name|account_?name|contact_?name)` +
			personNameSep +
			`(` + personNameValueShort + `)`,
	)
	// personNameBareRe は裸の name ラベル用パターン。`(?i:name)` により
	// NAME: / Name: のような大文字表記も拾う（#48）。
	personNameBareRe = regexp.MustCompile(
		personNameBareNameBoundary +
			`(?i:name)` +
			personNameSep +
			`(` + personNameValueShort + `)`,
	)
	// personNameUserNameFallbackRe / personNameBareFallbackRe は上記 2 つの
	// 見逃し修正フォールバック版（personNameValueShortFallback を使い、値の
	// 直後に助詞・敬称が続くケースを拾う）。twin と同様、Medium/Low の 2
	// Pattern で正規表現オブジェクトを共有する。
	// フォールバック版も plain 版と同じ `(?i:...)` を使う。plain 版だけ大文字対応
	// だと、大文字ラベルでは plain 形（値が単独）は拾えるのに、値の直後に助詞・
	// 敬称が続くフォールバック形だけ拾えない、という twin 内での不整合になる。
	personNameUserNameFallbackRe = regexp.MustCompile(
		personNameBoundary +
			`(?i:user_?name|account_?name|contact_?name)` +
			personNameSep +
			personNameValueShortFallback,
	)
	personNameBareFallbackRe = regexp.MustCompile(
		personNameBareNameBoundary +
			`(?i:name)` +
			personNameSep +
			personNameValueShortFallback,
	)
	// personNameRepLabelRe は代表者ラベル（字間スペース付きの「代 表 者」を含む）と、
	// 任意の役職名（代表取締役・代表理事 等）を挟んだ氏名の値を拾う
	// （person-name-role-label）。役職名は値に含めず、続く漢字列だけを捕捉する。
	// 愛媛県の処分公表で「代表者名：<姓>　<名>」（ラベル末尾に「名」が付く表記）を全ルールモードが
	// 取りこぼしたため、「代表者名」「代表者氏名」「代表者の氏名」もラベルとして許容する。
	personNameRepLabelRe = regexp.MustCompile(
		`代[ 　]?表[ 　]?者(?:の?氏名|名)?` + personNameSep +
			`(?:(?:代表取締役社長|代表取締役会長|代表取締役|代表執行役社長|代表執行役|代表理事長|代表理事|代表社員|取締役社長|理事長|社長|会長|院長|学長|組合長)[ 　]*)?` +
			`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)`,
	)
	// tantoList* は personNameTantoListRe の部品（担当ラベル、姓、読み括弧、区切り、右アンカー）。
	// 2026-11-02 20:00 に「担当者名：<姓>、<姓>、<姓>」「広報担当：<姓> / <姓>」「担当：<姓>、<姓>、<姓>（第一部）」で
	// 2 人目以降を全ルールモードが取りこぼす見逃しを実測したため、ラベル「担当者名」、区切りのスラッシュ、
	// 並びの直後の開き括弧（補足の括弧書き）を足した。各値は従来どおり姓名辞書で検証する。
	tantoListPrefix  = `担当者?名?[：:][ ]*`
	tantoListName    = `[` + kanji + `]{1,4}`
	tantoListReading = `(?:[(（][ぁ-ゖー]{1,8}[)）])?`
	tantoListItem    = tantoListName + tantoListReading
	tantoListSep     = `[ ]*[・、,･/／][ ]*`
	tantoListEnd     = `(?:[ ]*[)）]|[ ]*$|[ ]{2,}|[ ]*(?i:tel)|[ ]*電話|[ ]*[(（][^ぁ-ゖ)）])`
	// personNameSpacedValue は空白区切りのラベル（士業の肩書・役員の役職名・当事者ラベル）の
	// 後に続く氏名の値。PDF のレイアウト抽出（pdftotext -layout）では姓と名の間が複数の
	// 空白になるため 1〜3 個を許容する。値の検証（姓名辞書の完全分割）は空白の個数に
	// 依存しない（dict.SplitFullName は空白で 2 フィールドに分ける）。
	personNameSpacedValue = `([` + kanji + `]{2,8}(?:[ ]{1,3}[` + kanji + `]{1,8})?)`
	// personNameProfessionTitleRe は士業・裁判官の肩書の直後に空白区切りで続く氏名を
	// 拾う（person-name-role-label）。判決書の当事者欄「訴訟代理人弁護士　<姓><名>」
	// 「裁判長裁判官　<姓> <名>」や、登記・申請書の「司法書士　<姓><名>」で、コロンの
	// ないラベルを既定ルールが取りこぼす見逃しを公開判決文で実測した。肩書は値に
	// 含めず、空白（全角は正規化で半角になる）の直後の漢字列だけを捕捉する。
	// 「弁護士法人」「弁護士会」のように肩書に漢字が直結する語は空白を要求する
	// ことで対象外にし、値は姓名辞書の完全分割（姓+名）でのみ報告する。
	personNameProfessionTitleRe = regexp.MustCompile(
		`(?:弁護士|弁理士|司法書士|行政書士|税理士|公認会計士|社会保険労務士|裁判官)[ ]+` +
			personNameSpacedValue,
	)
	// personNameContactTitleRe は報道発表資料・お知らせの問合せ先欄に頻出する
	// 「<部署>課長　<姓>　Tel 045-xxx-xxxx」形式（役職 + 空白 + 担当者の姓 + 空白 +
	// 電話ラベル）の氏名を拾う（person-name-role-label）。自治体の記者発表 PDF で
	// 全ルールモードが取りこぼす見逃しを実測した。組織名・役職・電話番号と結合して
	// 特定の職員を識別できるため、姓のみでも個人情報に当たる。役職語と電話ラベルの
	// 両側アンカーを要求し、値は姓名辞書ゲート（姓のみ／姓+名）で検証する。
	// personNameExecTitleRe は法人の代表者の役職名（代表取締役 等）の直後に空白・「である」・
	// 開き括弧で続く氏名を拾う（person-name-role-label）。行政処分の公表文書で
	// 「同社の代表取締役である<姓><名>は」「代表取締役（<姓><名>）に対する業務禁止命令」の
	// ように「代表者：」ラベルを伴わない表記を全ルールモードが取りこぼす見逃しを実測した。
	// 法人役員の氏名も生存する個人を識別でき個人情報に当たる。役職名は代表権を示す語と、
	// 会社法上の役員で登記事項でもある取締役・監査役に限定し（社長・会長単独は含めない）、
	// 値は姓名辞書の完全分割（姓+名）でのみ報告する。市の監督処分の公表 PDF で
	// 「<法人名>   取締役   <姓>   <名>」（pdftotext -layout の複数空白）を全ルールモードが
	// 取りこぼす見逃しを実測したため、姓と名の間の空白は 1〜3 個を許容する
	// （personNameSpacedValue）。
	// 中国地方整備局の監督処分の公表 PDF で、均等割付の役職名が字間スペース付きで抽出された
	// 「<法人名> 代 表 取 締 役   <姓>   <名>」も全ルールモードが取りこぼしたため、
	// 「代 表 取 締 役」（字間の半角スペース 1 個。プリフィルタ「代 表」に一致する形）も許容する。
	personNameExecTitleRe = regexp.MustCompile(
		`(?:代表取締役社長|代表取締役会長|代表取締役副社長|代表取締役|代 表 取 締 役|代表執行役社長|代表執行役|代表理事長|代表理事|代表社員|取締役社長|取締役会長|取締役|監査役)` +
			// 2026-10-30 14:00 に、上場企業の公告・報道発表で「代表取締役社長 ＣＯＯ <姓> <名>」のように
			// 役職名と氏名の間に CEO・COO 等の略称が入る表記を全モードで取りこぼす見逃しを実測した。
			// 2026-11-02 20:00 に、会社概要の「代表取締役兼社長執行役員　<姓> <名>」のように
			// 役職を「兼」でつないだ表記を全ルールモードが取りこぼす見逃しを実測した（モデルは検出）。
			// 「兼」の後は役職語に限定し、値の検証は従来どおり姓名辞書の完全分割（または辞書にない姓＋辞書の名）。
			`(?:[ 　]*兼[ 　]*(?:社長執行役員|会長執行役員|副社長執行役員|専務執行役員|常務執行役員|執行役員社長|最高経営責任者|執行役員|副社長|社長|会長|専務|常務))?` +
			`(?:[ ]*兼?(?:CEO|COO|CFO|CTO|ＣＥＯ|ＣＯＯ|ＣＦＯ|ＣＴＯ))?` +
			`(?:[ 　]+|であった|である|[(（][ ]*)` +
			personNameSpacedValue,
	)
	// personNameOfficerShiRe 〜 personNameOfficerShi4Re は、株主総会招集通知・
	// 統合報告書の注記「取締役 <姓><名>氏、<姓><名>氏および<姓><名>氏は社外取締役です」のように、
	// 役員の役職名の後に「<姓><名>氏」が読点・「および」で続く氏名を拾う（person-name-role-label）。
	// 2026-10-31 02:00 に自動車メーカー・持株会社の IR 資料で、高再現率モードでしか拾えない見逃しを
	// 実測した。値は「氏」の手前までの最短一致とし、姓名辞書の完全分割（姓+名）でのみ報告する
	// （姓のみの「山田氏」は拾わない）。2〜4 人目は、役職名から続く並びの中でだけ拾う。
	personNameOfficerShiRe = regexp.MustCompile(
		officerShiTitle + `([` + kanji + `]{2,8}?)氏`,
	)
	personNameOfficerShi2Re = regexp.MustCompile(
		officerShiTitle + `[` + kanji + `]{2,8}?氏` + officerShiSep + `([` + kanji + `]{2,8}?)氏`,
	)
	personNameOfficerShi3Re = regexp.MustCompile(
		officerShiTitle + `[` + kanji + `]{2,8}?氏` + officerShiSep + `[` + kanji + `]{2,8}?氏` + officerShiSep + `([` + kanji + `]{2,8}?)氏`,
	)
	personNameOfficerShi4Re = regexp.MustCompile(
		officerShiTitle + `(?:[` + kanji + `]{2,8}?氏` + officerShiSep + `){3}([` + kanji + `]{2,8}?)氏`,
	)
	// personNameExecTitleAndRe は「代表取締役であった<姓><名>及び<従業員>」のように、役職名 +
	// 「である／であった」の後の氏名に漢字「及び」が直結して personNameExecTitleRe の貪欲な値に
	// 取り込まれる表記を拾う（高知県の監督処分簿で実測）。値は最短一致で「及び」の手前までとし、
	// 姓名辞書の完全分割（姓+名）でのみ報告する。
	personNameExecTitleAndRe = regexp.MustCompile(
		`(?:代表取締役社長|代表取締役会長|代表取締役副社長|代表取締役|代表執行役社長|代表執行役|代表理事長|代表理事|代表社員|取締役社長|取締役会長|取締役|監査役)` +
			`(?:であった|である)([` + kanji + `]{2,8}?)及び`,
	)
	// personNamePartyLabelRe は審査申立・訴訟の当事者ラベル（審査申立人・請求人・原告・
	// 被告 等）の直後に空白区切りで続く氏名と、「（総代）<姓> <名>」を拾う
	// （person-name-role-label）。選挙管理委員会の裁決書・公表資料の当事者欄で、私人の
	// 氏名を全ルールモードが取りこぼす見逃しを実測した。コロンのない表記のため、
	// 士業の肩書と同じく姓名辞書の完全分割（姓+名）でのみ報告する。
	personNamePartyLabelRe = regexp.MustCompile(
		`(?:(?:審査申立人|異議申立人|申立人|審査請求人|請求人|原告|被告|控訴人|上告人)[ ]+(?:[(（]総代[)）][ ]*)?|[(（]総代[)）][ ]*)` +
			personNameSpacedValue,
	)
	// personNameContractValue は契約書の当事者欄の氏名（「<姓> <名>」「<姓><名>」、名はかなも可）。
	personNameContractValue = `([` + kanji + `]{1,4}[ ]?[` + kanji + hiragana + katakana + `]{1,4})`
	// personNameContractPartyLabelRe は契約書の署名欄・当事者欄「乙: <姓> <名>」の氏名を拾う
	// （person-name-role-label）。甲・乙は法人のこともあるため、値は姓名辞書の完全分割か
	// 「<辞書の姓> <名>」（validPersonOrSpacedSurnameGiven）のときだけ報告する。
	// Nemotron-PII-Japan の雇用契約書・業務委託契約書で、既定ルールが取りこぼした氏名の
	// 1 割弱がこの形と、次の 3 つの形だった（1 万件抽出での計測）。
	personNameContractPartyLabelRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])(?:甲|乙|丙|丁|[` + kanji + `]{1,5}(?:者|人)|借主|貸主|買主|売主|雇用主|従業員)` +
			`(?:[(（](?:甲|乙|丙|丁)[)）])?[ ]*[:=][ ]*` + personNameContractValue + `[ ]*(?:[、,。(（]|$)`,
	)
	// personNameContractRoleRe は契約書の前文「従業員である<姓> <名>（以下「乙」という）」
	// 「委託者である<姓> <名>と」のように、当事者の立場を表す語 +「である」の直後の氏名を拾う。
	personNameContractRoleRe = regexp.MustCompile(
		`(?:従業員|雇用主|借主|貸主|買主|売主|[` + kanji + `]{1,6}(?:者|人)(?:本人)?)である[ ]?` +
			personNameContractValue + `[ ]*(?:[(（]以下|[、,。と様がはの]|$)`,
	)
	// personNameProseRoleHonorificRe は本文の「受講者の<姓> <名>様は」「申告者は、<姓> <名>様であり」
	// 「年齢58歳の<姓> <名>氏です」のように、人物を表す語（〜者・〜人）または年齢の「歳」に
	// 「の」「は」で続き、敬称で終わる氏名を拾う（person-name-role-label）。敬称だけを手がかりに
	// する person-name-high-recall と違い、直前の人物語と空白区切りの 2 語を要求する。
	// personNameSpacedHonorificRe は本文の「<姓> <名> 様より」「居住する<姓> <名>様であり」のように、
	// 空白で区切った「<姓> <名>」に敬称が続く形を拾う。値は片側が辞書にあることを必須にし、
	// 敬称が空白なしで続く場合は、直前の字と敬称が一般語になる形（「現行仕様」「源氏」）を
	// rejectHonorificWordTail で除く。
	personNameSpacedHonorificRe = regexp.MustCompile(
		`(?:^|[^` + kanji + katakana + `])([` + kanji + `]{1,4}[ ][` + kanji + hiragana + katakana + `]{1,4})[ ]?(?:様|氏)(?:[はのよりがとにで、,。（(]|$)`,
	)
	personNameProseRoleHonorificRe = regexp.MustCompile(
		`(?:[` + kanji + `]{1,6}(?:者|人)|歳)(?:の|は、?)[ ]?` +
			`([` + kanji + `]{1,4}[ ][` + kanji + hiragana + katakana + `]{1,4})[ ]?(?:様|氏|さん)`,
	)
	// personNameContractDefinedRe は「<姓> <名>（以下「甲」という）」の氏名を拾う。
	personNameContractDefinedRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])` + personNameContractValue + `[ ]*[(（]以下[ ]?[「『](?:甲|乙|丙|丁)[」』]`,
	)
	// personNameContractRoleDefinedRe は「従業員である<姓> <名>（以下「乙」という）」のように、立場の語 +
	// 「である」と「（以下「乙」という）」の定義が両方そろった値を拾う（辞書に無い氏名も形で採る）。
	personNameContractRoleDefinedRe = regexp.MustCompile(
		`である[ ]?` + personNameContractValue + `[ ]*[(（]以下[ ]?[「『](?:甲|乙|丙|丁)[」』]`,
	)
	// personNameContractBetweenRe は前文の「<姓> <名>と<相手方>との間で」の、行頭の氏名を拾う。
	personNameContractBetweenRe = regexp.MustCompile(
		`^[ ]*` + personNameContractValue + `と[^、。]{2,40}?との間`,
	)
	// personNameYagoKotoRe は個人事業主の「<屋号>こと<姓><名>」表記（特定商取引法に基づく
	// 行政処分の公表文書・執行事例一覧で事業者名として頻出）の氏名を拾う
	// （person-name-role-label）。屋号に続く「こと」の後は事業主本人の氏名であり、個人事業主の
	// 氏名は生存する個人を識別でき個人情報に当たる。県の処分公表で全ルールモードが取りこぼす
	// 見逃しを実測した。「すること」「大切なこと」のような一般文の「こと」と区別するため、
	// 直前に屋号末尾となる漢字・カタカナ・英数字・長音・閉じ括弧を要求し、値は姓名辞書の
	// 完全分割（姓+名）でのみ報告する。
	personNameYagoKotoRe = regexp.MustCompile(
		`[` + kanji + katakana + `A-Za-z0-9ー’')）]こと[ ]?` +
			`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)`,
	)
	// personNameKojinSuffixRe は「<姓><名>（個人）」「<姓><名>（個人事業主）」のように、行政処分の
	// 公表文書で処分対象が自然人であることを括弧書きで明示した氏名を拾う
	// （person-name-role-label）。括弧書きが人であることを示すため強い根拠になるが、
	// 値は姓名辞書の完全分割（姓+名）でのみ報告する。直前は漢字以外（行頭・読点等）に限る。
	personNameKojinSuffixRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])` +
			`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)` +
			`[ ]?[(（](?:個人|個人事業主|個人事業者)[)）]`,
	)
	// 国の地方整備局の記者発表資料では電話ラベルの代わりに「（内線2251）」が続き、
	// pdftotext -layout で姓と名の間が最大 4 個の空白になる「人事課長   <姓>    <名>   （内線…）」
	// を全ルールモードが取りこぼす見逃しを実測した。役職語と内線番号の括弧で両側が
	// アンカーされるため、姓名間の空白は 1〜4 個まで許容する。
	// 同局の記者発表で「上下水道調整官 <姓> <名>（内線…）」「契約管理官 <姓> <名> （内線…）」の
	// ように「〜官」の職名を全ルールモードが取りこぼしたため、国の機関の職名（管理官・調整官・
	// 専門官 等）も役職語に含める（右側の電話・内線アンカーは同じく必須）。氏名と「（内線」の
	// 間に空白が無い表記もあるため、右側の空白は 0 個以上とする。
	// 関東地方整備局の記者発表では問合せ先が「課長補佐   <姓>（<よみ>） （内線：…）」のように
	// 氏名の直後にひらがなの読み括弧を挟む表記で、全ルールモードが取りこぼす見逃しを実測した
	// （同一資料群で 10 件超）。読み括弧はふりがなとして人名であることをむしろ補強するため、
	// 氏名と電話・内線アンカーの間にひらがな（空白込み 1〜12 字）の括弧を 1 つだけ許容する。
	// 読み括弧はキャプチャ外のため、報告スパンは氏名のみ。あわせて「不動産業適正化推進官」の
	// ような「推進官」も役職語に含める。
	personNameContactTitleRe = regexp.MustCompile(
		`(?:課長|係長|部長|室長|所長|局長|館長|センター長|課長補佐|担当係長|担当課長|担当部長|管理官|調整官|専門官|企画官|調査官|対策官|分析官|監理官|推進官)[ ]+` +
			`([` + kanji + `]{1,4}(?:[ ]{1,4}[` + kanji + `]{1,4})?)` +
			`(?:[ ]*[(（][ぁ-ゖー ]{1,12}[)）])?` +
			`[ ]*(?:(?i:tel)|電話|[(（]内線)`,
	)
	// personNameContactTitlePhoneRe は「〜課長 <姓> <電話番号>」のように、Tel・電話の
	// 前置きなしで姓の直後に電話番号が続く問合せ先を拾う（市の報道発表で実測）。
	// personNameContactTitleRe の右アンカーに電話番号を足すと、「課長 <姓> 電話 <番号>」で
	// 値が「<姓> 電話」まで伸びて辞書検証で落ちる（RE2 は検証失敗後に短い一致へ戻らない）
	// ため、値を姓 1 語に限った別パターンにしている。
	personNameContactTitlePhoneRe = regexp.MustCompile(
		`(?:課長|係長|部長|室長|所長|局長|館長|センター長|課長補佐|担当係長|担当課長|担当部長|管理官|調整官|専門官|企画官|調査官|対策官|分析官|監理官|推進官)[ ]+` +
			`([` + kanji + `]{1,4})[ ]+[0-9]{2,5}-[0-9]{1,4}-[0-9]{3,4}`,
	)
	// personNameWithReadingRe は「<姓> <名>（<せい> <めい>）」のように、空白区切りの漢字の
	// 姓名の直後に、同じく空白区切りのひらがなの読みが括弧で続く表記を拾う
	// （person-name-role-label）。委員名簿・講演者紹介・問合せ先・知事のあいさつ文で、
	// ラベルも敬称もないため全ルールモードが取りこぼす見逃しを公開文書（県・市・国の
	// 記者発表）で実測した。姓名と読みの両方が 2 語に分かれる形に限り、先頭語が姓名辞書の
	// 姓であることを要求する（validSpacedSurnameGiven）。
	// 2026-10-30 12:00 に「立命館大学の<姓> <名>（<せい> <めい>）教授」のように、直前が助詞「の」の
	// ために取りこぼす見逃しを実測したため、直前の文字として「の」も許す。
	personNameWithReadingRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|の)` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4})[ ]*[(（][ぁ-ゖー]{1,8}[ ]{1,3}[ぁ-ゖー]{1,8}[)）]`,
	)
	// personNameWithKanaReadingRe は personNameWithReadingRe のカタカナ読み版
	// 「<姓> <名>(<セイ> <メイ>)」を拾う。2026-10-31 04:00 にアイスホッケーチームのサイトの
	// スタッフ紹介「<姓> <名>(<セイ> <メイ>)」で、全ルールモードが取りこぼす見逃しを実測した。
	// 読みの区切りは半角・全角の空白どちらも許す。検証は読みがなと同じく validSpacedSurnameGiven。
	personNameWithKanaReadingRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|の)` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4})[ ]*[(（][ァ-ヺー]{1,8}[ 　]{1,3}[ァ-ヺー]{1,8}[)）]`,
	)
	// personNameRomajiParenRe / personNameRomajiParenSpacedRe は、映画祭の審査員紹介・
	// 選手名鑑の「<姓><名>（TSUTSUI Takefumi）」「名前：<姓> <名>（TARO YAMADA）」のように、
	// 漢字の姓名の直後にローマ字の姓名が括弧で続く表記を拾う（person-name-role-label）。
	// 2026-10-31 04:00 に映画祭・ハンドボールチームのサイトで、高再現率モードでも取りこぼす
	// 見逃しを実測した。「東京駅（Tokyo Station）」のような施設の英語名と区別するため、
	// ローマ字は 2 語で少なくとも 1 語が全部大文字（姓を大文字で書く慣行）であることを要求し、
	// 漢字側は姓名辞書の完全分割（空白なし）か、先頭語が姓（空白区切り）であることで検証する。
	personNameRomajiParenRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])` +
			`([` + kanji + `]{2,6})[ ]*[(（][ ]*` + romajiNamePair + `[ ]*[)）]`,
	)
	personNameRomajiParenSpacedRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4})[ ]*[(（][ ]*` + romajiNamePair + `[ ]*[)）]`,
	)
	// personNameSenshuRe は、スポーツチームのお知らせの見出し「<姓><名>選手　退団のお知らせ」
	// 「<姓> <名>選手の活躍」のように、姓名に「選手」が直結する表記を拾う。2026-10-31 04:00 に
	// バレーボールチームのニュース一覧で全ルールモードが取りこぼす見逃しを実測した。
	// 「選手権」「選手会」を除くため直後の文字を区切り・助詞に限り、値は姓名辞書の完全分割で
	// 検証する（「代表選手」「外国人選手」のような一般語は分割できず報告しない）。
	personNameSenshuRe = regexp.MustCompile(
		// 「ロンドン五輪で<姓><名>選手が」のように助詞の直後の形も拾う（2026-11-12 に実測した見逃し）。
		`(?:^|[^` + kanji + hiragana + katakana + `]|[でがはにとものを])` +
			`([` + kanji + `]{2,6})選手(?:[ 　、。・！!（(/／がはのをにともへ]|$)`,
	)
	// personNameMemberColonRe / personNameMemberColon2Re は、大学・研究所の年報の学外活動一覧
	// 「・ <学会名> 編集委員会編集委員：<姓><名>」「<学会名> 代議員： <姓><名>、<姓><名>」のように、
	// 委員・理事などの職名 + コロンの後に続く氏名を拾う（person-name-role-label）。2026-10-31 06:00 に
	// 天文台の年報 1 文書で 20 行以上、全ルールモードが取りこぼす見逃しを実測した。職名の前は
	// 「委員会委員」のように漢字が続いてもよい。値の後に読点・閉じ括弧・2 個以上の空白・行末の
	// いずれかを要求し、姓名辞書の完全分割（空白区切りなら先頭語が姓）でのみ報告する。2 人目は
	// 「：<姓><名>、<姓><名>」の並びの 2 番目だけを personNameMemberColon2Re で拾う。
	memberColonTitle         = `(?:委員|代議員|評議員|理事|監事|幹事)[ ]*[：:][ ]*`
	memberColonName          = `([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)`
	memberColonEnd           = `(?:[ ]*[、,，)）]|[ ]{2,}|[ ]*$)`
	personNameMemberColonRe  = regexp.MustCompile(memberColonTitle + memberColonName + memberColonEnd)
	personNameMemberColon2Re = regexp.MustCompile(
		memberColonTitle + `[` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?[ ]*[、,，][ ]*` + memberColonName + memberColonEnd,
	)
	// personNameMemberColon3Re / personNameMemberColon4Re は同じ並びの 3・4 人目を拾う。2026-11-02 20:00 に
	// 学会のニュースレターの編集委員欄「編集委員：<姓><名>、<姓><名>、<姓><名>、」で 3 人目以降を
	// 全ルールモードが取りこぼす見逃しを実測した。並びの先頭がコロン付きの職名であることは 2 人目と同じ。
	memberColonPrev          = `[` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?[ ]*[、,，][ ]*`
	personNameMemberColon3Re = regexp.MustCompile(memberColonTitle + memberColonPrev + memberColonPrev + memberColonName + memberColonEnd)
	personNameMemberColon4Re = regexp.MustCompile(memberColonTitle + memberColonPrev + memberColonPrev + memberColonPrev + memberColonName + memberColonEnd)
	// personNameSpacedSamaLineRe は、寄付者・協賛者の一覧のように 1 行に「<姓>　<名>　様」だけが
	// 並ぶ表記を拾う（person-name-role-label）。2026-10-31 08:00 に運動公園のサイトの寄付者一覧で、
	// Medium と Low が全件を取りこぼす見逃しを実測した。行全体が空白区切りの姓名 + 敬称「様」で
	// あることと、先頭語が辞書の姓であることを要求する。
	personNameSpacedSamaLineRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,3})[ ]+様[ ]*$`,
	)
	// personNameParenRoleLineRe は、法人の役員名簿のように 1 行に「<姓>　<名>(理事長)」だけが
	// 並ぶ表記を拾う（person-name-role-label）。2026-10-31 08:00 に博物館の役員名簿で実測した
	// 見逃し。括弧内は役員・委員の職名だけに限り、行全体がこの形であることを要求する。
	personNameParenRoleLineRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,3}|[` + kanji + `]{2,6})[ ]*[（(][` + kanji + `]{0,4}` +
			`(?:理事長|副理事長|理事|監事|評議員|会長|副会長|館長|顧問|委員長|副委員長|委員)[）)][ ]*$`,
	)
	// personNameTantoReadingRe は「担当 <姓>(<よみ>)」のように、コロンのない担当欄で姓の
	// 直後にひらがなの読みが括弧で続く表記を拾う（市の報道発表の問合せ先で実測）。
	// 読み括弧が人名の根拠になるため、コロン必須の担当ラベル（#48）の例外として扱う。
	personNameTantoReadingRe = regexp.MustCompile(
		`担当[ ]+([` + kanji + `]{1,4})[(（][ぁ-ゖー]{1,8}[)）]`,
	)
	// personNameLetterSpacedTitleRe は「秋田県知事     <姓 1 字> <姓 1 字> <名 1 字> <名 1 字>」
	// 「〇〇県東京事務所長   <姓> <名 1 字> <名 1 字>」のように、法人の役員名簿・委員名簿で
	// 職名の後の氏名を 1 字ずつ空白で区切った（字間を空けた）表記を拾う
	// （person-name-role-label）。2026-11-01 08:00 に全国団体の事業報告書の役員名簿で、
	// 1 文書 16 人を全ルールモードが取りこぼす見逃しを実測した。職名の直後に 2 個以上の空白、
	// 値は 1〜3 字の漢字の語が空白区切りで 3〜5 個並び、行末か括弧で終わる形に限る。
	// 語をつなげた値が「辞書の姓 + 1〜3 字の名」に分けられる場合だけ報告する
	// （validLetterSpacedName）。
	personNameLetterSpacedTitleRe = regexp.MustCompile(
		`(?:知[ ]?事|市[ ]?長|町[ ]?長|村[ ]?長|区[ ]?長|所長|総長|理事長|会[ ]?長|社[ ]?長|学[ ]?長|校長|議長|局長|部長|課長|館長|委員長)[ ]{2,}` +
			`((?:[` + kanji + `]{1,3}[ ]{1,8}){2,4}[` + kanji + `]{1,3})[ ]*(?:[(（]|$)`,
	)
	// personNameAffiliationParenLineRe は委員名簿・報告書の執筆者一覧の
	// 「<姓> <名>（<大学名>教育学部教授）」「委員 <姓>  <名>（<団体名>会長・<学校名>校長）」のように、
	// 行頭の氏名の直後に所属と職名の括弧書きが続く表記を拾う（person-name-role-label）。
	// 2026-11-01 08:00 に国の事業報告書の委員名簿で、全ルールモードが取りこぼす見逃しを実測した
	// （1 文書 8 件）。括弧内は職名（教授・会長・委員長・校長 等）で終わることを要求し、値は
	// 姓名辞書の完全分割か、空白区切りで先頭語が辞書の姓であること（validAffiliationParenName）で検証する。
	personNameAffiliationParenLineRe = regexp.MustCompile(
		`^[ ]*(?:委員[ ]+)?([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,3}|[` + kanji + `]{2,6})[ ]*[（(]` +
			`[^（()）]{2,40}(?:名誉教授|准教授|教授|講師|会長|委員長|校長|園長|理事長|所長|館長|学長|院長|代表|主任研究員|研究員)[）)]`,
	)
	// personNameTantoReadingColonRe は「担当：<姓>（<せい>）」「担当者　　<姓>（<せい>）」のように、
	// 担当欄の姓の直後にひらがなの読み括弧が続く表記を拾う（person-name-role-label）。
	// 2026-11-01 08:00 に学生寮のサイトの問合せ先で、辞書にない珍しい姓を全ルールモードが取りこぼす
	// 見逃しを実測した。読み括弧はふりがなで人名であることを示すため、辞書にない姓も報告するが、
	// 部署・業務の名前（総務課・事務局・総務 等）は除く（validTantoReadingSurname）。
	personNameTantoReadingColonRe = regexp.MustCompile(
		`(?:担当|担当者)(?:[ ]*[：:][ ]*|[ ]+)([` + kanji + `]{2,4})[(（][ぁ-ゖー]{2,10}[)）]`,
	)
	// personNameTitleLineEndRe は「課長補佐 <姓> <名>」「国税庁長官 <姓> <名>」のように、
	// 行政機関の職名の直後に空白区切りの姓名が来て行が終わる表記を拾う
	// （person-name-role-label）。国の記者発表の担当者一覧・通知文の発信者欄で全ルール
	// モードが取りこぼす見逃しを実測した。行末で終わる姓名の 2 語に限り、先頭語が姓名
	// 辞書の姓であることを要求する（validSpacedSurnameGiven）。
	personNameTitleLineEndRe = regexp.MustCompile(
		`(?:課長|課長補佐|係長|部長|室長|所長|副所長|局長|館長|副館長|センター長|長官|次長|` +
			`管理官|調整官|専門官|企画官|調査官|対策官|分析官|監理官|推進官|` +
			// 団体・企業・自治体の長と、入札公告の発信者欄（2026-10-30 に実測した見逃し）。
			`理事長|会長|社長|学長|院長|校長|議長|総裁|頭取|知事|市長|町長|村長|区長|教育長|` +
			`契約責任者|契約担当役|` +
			// 講演・研修の講師紹介と社労士法人の代表者（2026-10-30 04:00 に実測した見逃し）。
			`教授|准教授|講師|施設長|代表社員)[ ]+` +
			// pdftotext -layout では姓と名の間が 4 個の空白になる表記も実測したため 1〜4 個を
			// 許容し、行末の直前に敬称（氏・様・先生）が付く「<職名> <姓> <名> 氏」も拾う。
			// 敬称は報告スパンに含めない（名は最短一致にして「<名>氏」の氏を取り込まない）。
			// 文書館のお知らせの「上席公文書専門官　<姓> <名>さん」（2026-10-31 00:00 に実測した見逃し）の
			// ように「さん」で終わる形も拾う。
			`([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,4}?)[ ]*(?:氏|様|先生|さん)?[ ]*$`,
	)
	// personNameTitleListRe は「課長補佐 <姓> <名>、」「（薬学研究院 教授 <姓> <名>）」「防災大臣 <姓> <名>」の
	// ように、職名の直後に空白区切りの姓名が来て、読点・閉じ括弧・敬称・行末のいずれかで終わる表記を
	// 拾う（person-name-role-label）。2026-11-10 に公開文書 1,927 件の人手確認で、職名つきの氏名のうち
	// 行末以外で終わる形（担当者の読点区切り列挙・括弧書きの所属職名・大臣/総長）を全ルールモードが
	// 取りこぼす見逃しを実測した（personNameTitleLineEndRe は行末で終わる形だけが対象）。
	// 姓は姓辞書、名は名辞書に一致することを要求する（validTitledSpacedName）。
	personNameTitleListRe = regexp.MustCompile(
		`(?:課長補佐|課長|係長|部長|室長|局長|次長|専門官|管理官|調整官|企画官|調査官|政務官|副大臣|大臣|総長|学長|副学長|理事長|副理事長|会長|社長|教授|准教授|助教|講師|研究員)[ ]*[：:]?[ ]*` +
			`([` + kanji + `]{1,4}[ ]{1,4}[` + kanji + `]{1,4}?)[ ]*(?:氏|様|先生|さん|[、,，)）]|$)`,
	)
	// personNameTalkPairRe / personNameTalkPair2Re は書店・映画館の催し案内の
	// 「【<日付>開催】<姓><名>さん×<姓><名>さん トークイベント」のように、2 人の登壇者を「×」で
	// つないだ氏名を拾う（person-name-role-label）。書店のイベント一覧で、高再現率モードでしか
	// 拾えない見逃しを実測した（2026-10-31 00:00、1 文書で 10 人超）。「さん」と「×」の組み合わせを
	// 必須にし、値は姓名辞書の完全分割（姓+名）を要求する。1 人目は直前が漢字以外のときだけ拾う。
	personNameTalkPairRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])([` + kanji + `]{2,8}?)さん[ ]*[×✕][ ]*[` + kanji + katakana + `]`,
	)
	personNameTalkPair2Re = regexp.MustCompile(
		`さん[ ]*[×✕][ ]*([` + kanji + `]{2,8}?)さん`,
	)
	// personNameTantoDeptSlashRe は「（担当：調査部／<姓>）」「（担当：社会情報部／<姓>、<姓>）」の
	// ように、担当欄で部署名と姓をスラッシュで区切る表記を拾う（独立行政法人の調査公表資料で
	// 実測した見逃し）。部署語尾 + スラッシュの直後という位置は担当者の姓とほぼ確実なため、
	// 姓のみの一致も Medium で報告する。2 人目（読点の後）は personNameTantoDeptSlash2Re で拾う。
	personNameTantoDeptSlashRe = regexp.MustCompile(
		`担当[：:][ ]*[` + kanji + `]{0,10}(?:部|課|係|室|班|局|センター|グループ)[／/][ ]*` +
			`([` + kanji + `]{1,4})(?:[ ]*[、,][ ]*[` + kanji + `]{1,4}){0,3}[ ]*[)）]`,
	)
	personNameTantoDeptSlash2Re = regexp.MustCompile(
		`担当[：:][ ]*[` + kanji + `]{0,10}(?:部|課|係|室|班|局|センター|グループ)[／/][ ]*` +
			`[` + kanji + `]{1,4}[ ]*[、,][ ]*([` + kanji + `]{1,4})(?:[ ]*[、,][ ]*[` + kanji + `]{1,4}){0,2}[ ]*[)）]`,
	)
	// personNameTantoListRe は「担当：<姓>・<姓>・<姓>」「（担当者：<姓>、<姓>）」のように、
	// 担当欄に複数の姓を中黒・読点で並べた表記の各姓を拾う（person-name-role-label）。
	// 既存の担当ラベルは先頭の姓しか捕捉せず、2 人目以降を全ルールモードが取りこぼす
	// 見逃しを自治体・独立行政法人の報道発表で実測した（2026-10-30 04:00、10 件超）。
	// 姓が 2 つ以上並び、閉じ括弧・行末・2 個以上の空白・電話ラベルで終わる場合に限る
	// （RE2 は繰り返しグループの各要素を捕捉できないため、位置ごとに別の正規表現にする）。
	// 姓の直後のひらがなの読み括弧（<姓>（<せい>））も許容する。各値は姓名辞書の
	// 姓（または姓+名）で検証する。並びの構造が担当者名であることを強く示すため Medium。
	personNameTantoListRe = []*regexp.Regexp{
		regexp.MustCompile(tantoListPrefix + `(` + tantoListName + `)` + tantoListReading + `(?:` + tantoListSep + tantoListItem + `){1,3}` + tantoListEnd),
		regexp.MustCompile(tantoListPrefix + tantoListItem + tantoListSep + `(` + tantoListName + `)` + tantoListReading + `(?:` + tantoListSep + tantoListItem + `){0,2}` + tantoListEnd),
		regexp.MustCompile(tantoListPrefix + `(?:` + tantoListItem + tantoListSep + `){2}(` + tantoListName + `)` + tantoListReading + `(?:` + tantoListSep + tantoListItem + `)?` + tantoListEnd),
		regexp.MustCompile(tantoListPrefix + `(?:` + tantoListItem + tantoListSep + `){3}(` + tantoListName + `)` + tantoListReading + tantoListEnd),
	}
	// orgHeadColonTitle は法人の長の職名と、コロンまでに挟まる「兼社長」「社長執行役員」「グループ」「CEO」と
	// 空白（personNameOrgHeadColonRe・personNameOrgHeadColonIkaRe で共用）。
	//
	// 2026-11-01 に、自治体・団体の連名の報道発表で「（市長：<姓><名>）」「（加東市 代表理事組合長：<姓><名>）」
	// 「（<地名> 局長：<姓><名>）」の首長・組合長・局長を全モードで取りこぼす見逃しを実測したため、
	// 市長・町長・村長・区長・知事・組合長・局長を足した。
	orgHeadColonTitle = `(?:理事長|代表取締役社長|代表取締役会長|代表取締役|代表執行役社長|取締役社長|社長執行役員|社長|会長|学長|総長|機構長|所長|代表理事|頭取|董事長|CEO|ＣＥＯ|市長|町長|村長|区長|知事|組合長|局長)` +
		`(?:[ ]*(?:兼社長|兼CEO|兼ＣＥＯ|社長執行役員|グループ|CEO|ＣＥＯ))*[ ]*`
	// personNameOrgHeadColonRe は報道発表の冒頭の法人紹介「（〇〇県〇〇市、理事長：<姓><名>、
	// 以下「機構」）」「（理事長：<姓><名>    本部：…）」のように、法人の長の職名 + コロンの
	// 後に続く氏名を拾う（person-name-role-label）。独立行政法人・企業の報道発表で全ルール
	// モードが取りこぼす見逃しを実測した（2026-10-30 04:00）。値の後に読点・閉じ括弧・
	// 2 個以上の空白・行末のいずれかを要求し、姓名辞書の完全分割（姓+名）でのみ報告する。
	//
	// 2026-10-30 12:00 に、企業の報道発表で「代表取締役社長 CEO：<姓> <名>）」「代表取締役会長兼社長CEO：
	// <姓> <名>、」「代表取締役 社長執行役員 CEO：」「董事長兼CEO：」「理事長 : <姓> <名>、」のように、
	// 職名とコロンの間に「兼社長」「社長執行役員」「グループ」「CEO」や空白が入る表記と、名が辞書に
	// ない空白区切りの「<姓> <名>」を全モードで取りこぼす見逃しを実測した（新規 1500 文書で約 70 件）。
	// 職名の後に orgHeadColonTail の語を挟むことを許し、空白で 2 語に分かれた値は姓だけ辞書で確かめる
	// （validFullSplitOrSpacedSurnameGiven）。
	personNameOrgHeadColonRe = regexp.MustCompile(
		orgHeadColonTitle + `[：:][ ]*` +
			`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)(?:[ ]*[、,)）]|[ ]{2,}|[ ]*$)`,
	)
	// personNameOrgHeadColonIkaRe は「（本社：<所在地>、代表取締役社長：<姓><名> 以下、当社）」のように、
	// 無空白の氏名の直後が空白 +「以下」になる法人紹介を拾う（2026-10-30 12:00 実測の見逃し）。
	// personNameOrgHeadColonRe は「<姓><名> 以下」を空白区切りの 2 語として取り込んでしまうため別に持つ。
	personNameOrgHeadColonIkaRe = regexp.MustCompile(
		orgHeadColonTitle + `[：:][ ]*([` + kanji + `]{2,8})[ ]+以下`,
	)
	// personNameSeatNumberRe は農業委員会・議会の会議録の出席者表「出席   委    員     1番     <姓>    <名>」
	// 「会長 ５番 <姓> <名>」のように、議席番号「N番」の直後に空白区切りの姓名が来て行が終わる表記を
	// 拾う（person-name-role-label）。役職名が均等割付で分かれ、氏名にラベルも敬称もないため全モードで
	// 取りこぼしていた（2026-10-30 12:00 に町の農業委員会の議事録 12 文書・約 90 件を実測）。
	// 姓は辞書、名は 1〜3 文字で職名でないこと（validSpacedSurnameGiven）を要求する。
	personNameSeatNumberRe = regexp.MustCompile(
		`(?:^|[ ])[0-9０-９]{1,2}[ ]*番[ ]+([` + kanji + `]{1,4}[ ]{1,6}[` + kanji + `]{1,3})[ ]*$`,
	)
	// personNameBusinessOperatorLabelRe は特定商取引法に基づく行政処分の公表資料の処分対象
	// 欄「事業者：<姓> <名>（65 歳）」（均等割付の字間スペース付き「事  業  者：」を含む）の
	// 氏名を拾う（person-name-role-label）。個人事業者が処分対象の場合、事業者欄の値は
	// 本人の氏名であり個人情報に当たる。県の処分公表 PDF で全ルールモードが取りこぼす
	// 見逃しを実測した。法人名・屋号は姓名辞書の完全分割を通らないため報告しない。
	personNameBusinessOperatorLabelRe = regexp.MustCompile(
		`事[ ]{0,2}業[ ]{0,2}者` + personNameSep +
			`([` + kanji + `]{2,8}(?:[ ]{1,3}[` + kanji + `]{1,8})?)`,
	)
	// personNameDefinedAsOperatorRe は処分公表の本文冒頭「「<姓><名>」（以下「事業者」という。）
	// に対し」のように、鉤括弧で示した処分対象者を「事業者」等と定義する表記の氏名を拾う
	// （person-name-role-label）。県の処分公表で全ルールモードが取りこぼす見逃しを実測した。
	// 定義語は処分対象を指す語に限定し、値は姓名辞書の完全分割（姓+名）でのみ報告する
	// （「株式会社〇〇」（以下「事業者」という。）等の法人名は辞書ゲートで落ちる）。
	personNameDefinedAsOperatorRe = regexp.MustCompile(
		`「([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)」[ ]?[(（]以下[ ]?「(?:事業者|当該事業者|被処分者|処分対象者|同人)」`,
	)
	// personNameRepNameSpacedRe は建設業者監督処分簿（国の様式で都道府県が公表）の表組み
	// 「代表者氏名     <姓> <名>」のように、コロンのない「代表者氏名」「代表者の氏名」「代表者名」
	// ラベルの後に空白で続く氏名を拾う（person-name-role-label）。高知県の監督処分簿 PDF で
	// 全ルールモードが取りこぼす見逃しを実測した。汎用の「氏名」ラベルはコロン必須のまま
	// （#48）とし、法人代表者を示す複合ラベルに限って空白区切りを許容する。値は姓名辞書の
	// 完全分割（姓+名）でのみ報告する。
	personNameRepNameSpacedRe = regexp.MustCompile(
		`代表者(?:の?氏名|名)[ ]+` + personNameSpacedValue,
	)
	// personNameKessanHeaderRe は決算短信・適時開示の表紙の「代表者 (役職名) 代表取締役社長 (氏名) <姓> <名>」
	// 「問合せ先責任者 (役職名) 常務取締役 (氏名) <姓> <名> (TEL) …」のように、括弧書きの「(役職名)」の後の
	// 「(氏名)」に続く氏名を拾う（person-name-role-label）。東証の決算短信の様式で、上場企業の文書では
	// ほぼ毎回この形で載るが、括弧書きのラベルにはコロンがないため全ルールモードが取りこぼす見逃しを
	// 実測した（2026-10-30 14:00、新規 1950 文書のうち 76 文書・152 行）。「(役職名)」を同じ行に要求して
	// 記入様式の単独の「(氏名)」とは区別し、値の後に 2 個以上の空白・行末・開き括弧（「(TEL)」）を要求する。
	// 空白で 2 語に分かれた値は姓だけ辞書で確かめる（validFullSplitOrSpacedSurnameGiven）。
	// 表紙の PDF 抽出では姓と名の間が均等割付で大きく空き（「（氏名）<姓>           <名>」）、
	// 1 字の姓（「岸 泰造」）もあるため、値は personNameSpacedValue より広く取り、
	// 後ろに「TEL」「ＴＥＬ」が 1 個の空白で続く形も許す。
	personNameKessanHeaderRe = regexp.MustCompile(
		`[(（]役職名[)）][^(（]{0,60}?[(（]氏名[)）][ ]*` +
			`([` + kanji + `]{1,8}(?:[ ]{1,40}[` + kanji + `]{1,8})?)` +
			`(?:[ ]{2,}|[ ]*$|[ ]*[(（]|[ ]+(?:TEL|ＴＥＬ|Tel|電話))`,
	)
	// personNameBanOrderRe は特定商取引法に基づく行政処分の公表文書の「<姓><名>に対する業務禁止命令」
	// の氏名を拾う（person-name-role-label）。業務禁止命令（特商法第 8 条の 2 等）は法人の役員等の
	// 個人を名宛人とする処分であり、この位置の値は自然人の氏名になる。愛媛県の処分公表で
	// 全ルールモードが取りこぼす見逃しを実測した。法人名（業務停止命令の名宛人）は
	// 姓名辞書の完全分割を通らないため報告しない。直前は漢字以外（行頭・読点・括弧等）に限る。
	personNameBanOrderRe = regexp.MustCompile(
		`(?:^|[^` + kanji + `])` +
			`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)` +
			`[ ]?に対する業務禁止命令`,
	)
	// officerShi* は personNameOfficerShiRe 等の部品（役員の役職名と、氏名の並びの区切り）。
	// romajiNamePair は personNameRomajiParen*Re の部品（ローマ字の姓名 2 語。どちらかが全部大文字）。
	romajiNamePair  = `(?:[A-Z]{2,15}[ ]+[A-Z][A-Za-z]{1,15}|[A-Z][a-z]{1,15}[ ]+[A-Z]{2,15})`
	officerShiTitle = `(?:社外取締役|常勤監査役|社外監査役|取締役|監査役)[ ]*`
	officerShiSep   = `(?:、|および|及び)`
	// lecturer* は personNameLecturerLabelRe / personNameLecturerLabel2Re の部品（講師等の
	// ラベル、敬称、値の後の区切り）。
	//
	// 映画館・書店の催し案内の「登壇：<姓><名>さん（<作品名>）」「聞き手：<姓><名>さん」「進行役：<姓><名>さん」
	// も同じ形として拾う（2026-10-31 00:00 に実測した Medium・Low の見逃し）。
	lecturerLabel     = `(?:講師|講演者|審査員|コーディネーター|ファシリテーター|オブザーバー|パネリスト|登壇者|登壇|聞き手|進行役)[ ]?[：:／/][ ]*`
	lecturerHonorific = `[ ]*(?:氏|先生|さん|様)?`
	lecturerEnd       = `(?:[ ]*[(（〔［【]|[ ]*[・、,]|[ ]*$|[ ]{2,})`
	lecturerValue     = `([` + kanji + `]{2,8}?(?:[ ]{1,3}[` + kanji + `]{1,8}?)?)`
	// personNameLecturerLabelRe は催し・講座の案内の「講師：<姓><名>先生」「講師／<姓><名>氏〔<所属>〕」
	// 「講師：<姓> <名>氏（<会社名>）」のように、講師・審査員等のラベルの直後に続く氏名を拾う
	// （person-name-role-label）。自治体の広報・イベント案内で、敬称の付かない形や「先生」付きの
	// 形を全ルールモードが取りこぼし、敬称付きも高再現率モードでしか拾えない見逃しを実測した
	// （2026-10-30 06:00、10 件超）。値は最短一致にして敬称（氏 は漢字）を取り込まず、直後に
	// 括弧・中黒・読点・行末・2 個以上の空白のいずれかを要求する。団体名・所属名
	// （〇〇クラブ・教育委員会主事 等）は姓名辞書の完全分割（姓+名）を通らないため報告しない。
	// 2 人目（「講師：<姓><名>先生・<姓><名>先生」）は personNameLecturerLabel2Re で拾う。
	personNameLecturerLabelRe = regexp.MustCompile(
		lecturerLabel + lecturerValue + lecturerHonorific + lecturerEnd,
	)
	// personNameLecturerTitleRe は「講師：樹木医 <姓> <名>」「講師：弁護士 <姓><名>氏」のように、講師等の
	// ラベルと氏名の間に職業名（〜医・〜士・〜師・〜家・教授 等）が空白区切りで挟まる形を拾う。
	// personNameLecturerLabelRe は職業名を値の 1 語目として取り込み、氏名の完全分割に失敗して
	// 全モードで取りこぼしていた（2026-11-01 実測）。職業名は語尾で限定し、値は姓名辞書の完全分割
	// （validPersonNameFullSplit）でのみ報告する。
	personNameLecturerTitleRe = regexp.MustCompile(
		lecturerLabel + `[` + kanji + katakana + `]{0,10}(?:医|士|師|家|教授|准教授|研究員|代表|会長|理事長|所長|館長)[ ]+` +
			lecturerValue + lecturerHonorific + lecturerEnd,
	)
	personNameLecturerLabel2Re = regexp.MustCompile(
		lecturerLabel + `[` + kanji + `]{2,8}?(?:[ ]{1,3}[` + kanji + `]{1,8}?)?` + lecturerHonorific + `[ ]*[・、,][ ]*` +
			lecturerValue + lecturerHonorific + lecturerEnd,
	)
	// personNameShiAffiliationRe は「<姓> <名> 氏 （<所属>）」「<姓><名>氏〔<肩書>〕」のように、
	// 敬称「氏」の直後に所属・肩書の括弧が続く講演者・委員紹介の氏名を拾う
	// （person-name-role-label）。自治体のシンポジウム・会議の案内で、既定のルールモードが
	// 取りこぼす（敬称アンカーの高再現率モードでしか拾えない）見逃しを実測した
	// （2026-10-30 06:00）。「氏 + 所属の括弧」は人物紹介の定型で、氏族名（<姓>氏）や
	// 一般語とは区別できる。直前は行頭・漢字と空白以外の文字・2 個以上の空白に限り
	// （字間スペース付きの「<姓> <名> 氏」の途中から拾わないため）、値は姓名辞書の
	// 完全分割（姓+名）でのみ報告する。2026-10-30 10:00 に、PDF の均等割付で姓と名の間が 5 個の
	// 空白になり、名が辞書にない「<姓>     <名>   氏（<所属>）」の見逃しを実測したため、姓と名の
	// 間の空白を 6 個まで許し、空白で 2 語に分かれた値は姓だけ辞書で確かめる
	// （validFullSplitOrSpacedSurnameGiven）。
	personNameShiAffiliationRe = regexp.MustCompile(
		`(?:^|[^` + kanji + ` ][ ]*|[ ]{2,})` +
			`([` + kanji + `]{1,4}[ ]{0,6}[` + kanji + `]{1,4}?)[ ]*氏[ ]*[(（〔［]`,
	)
	// personNameKosekiTodokeRe は広報紙の「戸籍の窓口」欄「死亡届（<姓> <名>さん）」
	// 「出生届（<姓> <名>くん）」「婚姻届（<姓> <名>さん・<姓> <名>さん）」の氏名を拾う
	// （person-name-role-label）。届出の種類 + 括弧 + 空白区切りの姓名 + 敬称は届出人・
	// 届出の本人を指す定型で、既定のルールモードが取りこぼす見逃しを町の広報 PDF で実測した
	// （2026-10-30 06:00、同一資料で 15 件超）。出生届の子の名はカタカナ・ひらがなも
	// 混じるため名側は辞書を要求せず、先頭語が姓名辞書の姓であることを要求する
	// （validSpacedSurnameGiven）。死亡届の本人は故人だが、届出の公表欄では届出人
	// （遺族）と同じ姓・住所区と結び付くため、生存する遺族を識別しうる情報として扱う。
	// 婚姻届の 2 人目は personNameKosekiTodoke2Re で拾う。
	kosekiTodokeValue        = `([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + katakana + hiragana + `]{1,4}?)[ ]*(?:さん|くん|ちゃん|様)`
	personNameKosekiTodokeRe = regexp.MustCompile(
		`(?:出生|死亡|婚姻)届[(（][ ]*` + kosekiTodokeValue,
	)
	personNameKosekiTodoke2Re = regexp.MustCompile(
		`婚姻届[(（][ ]*[` + kanji + `]{1,4}[ ]{1,3}[` + kanji + katakana + hiragana + `]{1,4}?[ ]*(?:さん|くん|ちゃん|様)[ ]*[・、][ ]*` +
			kosekiTodokeValue,
	)
	// personNameTitleHonorificWideRe は宛名・発信者欄の「<市町村>長    <姓>      <名>   様」のように、
	// pdftotext -layout の均等割付で姓と名の間が 5〜12 個の空白になり、行末が敬称「様」「殿」で
	// 終わる表記を拾う（person-name-role-label）。personNameTitleLineEndRe は空白 4 個までのため、
	// 村・町の入札公告・通知文の宛名を全ルールモードが取りこぼす見逃しを実測した
	// （2026-10-30 06:00）。行末の敬称を必須にすることで、表の列が離れて並ぶ行とは区別する。
	personNameTitleHonorificWideRe = regexp.MustCompile(
		`(?:市長|町長|村長|区長|知事|教育長|議長|理事長|会長|社長|学長|院長|所長|局長)[ ]+` +
			`([` + kanji + `]{1,4}[ ]{5,12}[` + kanji + `]{1,4})[ ]*(?:様|殿)[ ]*$`,
	)
	// personNamePostTitleRe は大学・法律事務所のニュースの「<姓><名>教授が受賞」「<姓><名>弁護士が
	// 登壇」「<姓><名>理事長・学長」「<姓><名>市長と面会」のように、氏名の直後に職名が直結する表記を
	// 拾う（person-name-role-label）。2026-11-01 20:00 に大学ニュース・法律事務所のお知らせで、
	// 1 文書 30 人以上を Medium・Low が取りこぼす見逃しを実測した。値の直前は漢字・かなでない
	// 文字か助詞「の」、職名の直後は区切り・助詞・行末に限り、値は姓名辞書の完全分割（姓+名）を
	// 要求する（「客員教授」「顧問弁護士」のような一般語は分割できず報告しない）。
	// 2026-11-13 に「…に<姓><名>准教授・<姓><名>教授が登壇」の 1 人目の見逃しを実測し、値の直前の
	// 助詞を「の」から「に・で・と・は・が・を・も・へ・や」に広げた。
	personNamePostTitleRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `]|[のにでとはがをもへや])([` + kanji + `]{3,6}?)` +
			// 2026-11-25 に研究機関のお知らせで「<氏名>招へい教授、」を実測し、招へい（招聘）教授を足した。
			`(?:招へい教授|招聘教授|招へい准教授|招聘准教授|特任准教授|特任教授|特任講師|特任助教|名誉教授|准教授|教授|講師|助教|弁護士|副理事長|理事長|副学長|学長|` +
			`副市長|市長|町長|村長|教育長|副会長|会長|教諭|センター長|候補|` +
			// 2026-11-12 に大学・県のニュースで「<姓><名>総長からのメッセージ」「<姓><名>医学部長から」を実測。
			`副総長|総長|副知事|知事|医学部長|看護部長|研究科長|学部長|病院長)` +
			`(?:[ 、。・，,！!）)（(」がはのをにともへやらか]|$)`,
	)
	// personNameTitleNameLineEndRe / personNameTitleNameParticleRe は「会長 <姓><名>」で行が終わる形と、
	// 「施設長<姓><名>へ」「プロジェクト代表<姓><名>とともに」のように、前に付く職名と氏名の間に
	// 区切りがなく助詞が続く形を拾う（person-name-role-label）。2026-11-01 20:00 に団体概要・研究所の
	// ニュースで全モードが取りこぼす見逃しを実測した。値は姓名辞書の完全分割（姓+名）を要求し、
	// 「施設長谷川<名>」のように職名の「長」が姓の一部になりうる形は rejectChoTaniPrefix で除く。
	personNameTitleNameLineEndRe = regexp.MustCompile(
		// 2026-11-12 に大学のニュースで「副学長・<学部>教授 <姓><名>」「（<所属>　教授　<姓><名>）」の
		// 見逃しを実測し、教員の職名と括弧閉じを加えた。
		// 2026-11-13 に団体の役員紹介「専務理事 <姓><名>／<団体名>」の見逃しを実測し、理事・監事と
		// スラッシュ区切りを加えた。
		`(?:会長|副会長|理事長|代表理事|専務理事|常務理事|理事|監事|施設長|所長|館長|学長|院長|園長|校長|社長|代表|委員長|センター長|教授|准教授|助教|講師)[ ]+` +
			`([` + kanji + `]{3,6})[ ]*(?:[)）]?[ ]*$|[／/])`,
	)
	personNameTitleNameParticleRe = regexp.MustCompile(
		`(?:会長|理事長|代表理事|施設長|所長|館長|学長|院長|園長|校長|社長|代表|委員長|センター長)` +
			`([` + kanji + `]{3,6}?)(?:へ|と|が|は|より|から|による|の[^` + kanji + `]|、)`,
	)
	// personNameCreditBracketRe は公演一覧の「<姓><名>［ヴァイオリン］」「<姓> <名>［指揮］」のように、
	// 出演者の氏名の直後に角括弧で楽器・役割が続く表記を拾い、personNameCreditLabelRe は
	// 「【作・演出】 <姓> <名>」のように隅付き括弧の役割の後に続く氏名を拾う（person-name-role-label）。
	// 2026-11-01 20:00 にホールの主催公演一覧で 1 文書 24 人を全モードが取りこぼす見逃しを実測した。
	personNameCreditBracketRe = regexp.MustCompile(
		`(?:^|[^` + kanji + hiragana + katakana + `])` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{3,6})[ ]*[［\[][` + kanji + katakana + `・ ]{1,12}[］\]]`,
	)
	personNameCreditLabelRe = regexp.MustCompile(
		`【(?:作|演出|作・演出|作・構成|脚本|構成|振付|指揮|出演|作曲|編曲|原作|監修|演奏|司会|朗読|語り|ピアノ|美術|照明)】[ ]*` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{3,6})(?:[ ]*$|[ ]*[、,／/【])`,
	)
	// personNameStudentRowRe は学生名簿の表の行「<学科> <学年> <姓><名>」、personNameCompanyCreditRe は
	// 受賞作品のクレジット「<社名>株式会社：<姓><名>」を拾う（person-name-role-label）。2026-11-01 20:00 に
	// 大学ニュースで実測した見逃し。いずれも値は姓名辞書の完全分割（空白区切りなら先頭語が姓）を要求する。
	personNameStudentRowRe = regexp.MustCompile(
		`(?:学科|学部|専攻|研究科|コース|学年)[ ]+[0-9０-９]{1,2}年(?:生)?[ ]+` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{3,6})[ ]*$`,
	)
	personNameCompanyCreditRe = regexp.MustCompile(
		`(?:株式会社|有限会社|合同会社|事務所)[ ]*[：:][ ]*` +
			`([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}|[` + kanji + `]{3,6})(?:[ ]*$|[ ]*[、,／/）)])`,
	)
	// personNameCommitteeListRe は会議録・議事要旨の出席者欄「出席委員 <姓><名>会長、<姓><名>委員、…」
	// のように、姓名の直後に会議内の役職（会長・副会長・委員長・副委員長・委員・議長・副議長）が
	// 続き読点で区切って並ぶ氏名を拾う（person-name-role-label）。町の審議会の議事要旨で、
	// 全モードが取りこぼす見逃しを実測した（2026-10-30 08:00）。値は直前が行頭・読点・
	// コロン・山括弧・空白のいずれかで、直後の役職のあとに読点か行末が来ること
	// （rejectCommitteeListTail）と、姓名辞書の完全分割（姓+名）を要求する。姓だけの
	// 「<姓>委員、」や「人権擁護委員、」「民生委員、」のような制度名は完全分割を通らない。
	personNameSpeakerLabelBracketRe = regexp.MustCompile(
		`【([` + kanji + `]{2,3}?)(?:副委員長|委員長|副部会長|部会長|副会長|会長|副座長|座長|副議長|議長|構成員|委員)】`,
	)
	personNameSpeakerLabelColonRe = regexp.MustCompile(
		`(?:^|[ 　])([` + kanji + `]{2,3}?)(?:構成員|委員|座長|部会長)[：:]`,
	)
	// 国会・地方議会の会議録の「<氏名>君」（2026-11-11 に公開文書 2,307 件で実測。会議録・議事速報で
	// 「君」付きの氏名を含む行が 5,897 行あり、全モードで 24 行しか検出できていなかった）。会議録では
	// 議員・国務大臣・参考人を「君」で呼ぶ書式が定型で、次の形に限って拾う。いずれも値は「君」を
	// 含めない氏名だけで、姓名辞書の完全分割か「<辞書の姓> <名>」（validKunName）を要求するため、
	// 「諸君」「光る君へ」「<姓>君、」（姓だけ）のような一般語・姓だけの呼びかけは通らない。
	//  - 発言者ラベル「○議長（<氏名>君）」「○<氏名>君　…」（行頭の○）
	//  - 登壇・起立の注記「〔国務大臣<氏名>君登壇〕」「〔<氏名>君起立〕」
	//  - 議長の指名「…君）　<氏名>君。」と、議案の提出者「（<氏名>君外二名提出）」
	//  - 出席者・投票者の名簿「<姓>　<名>君　　　<姓>　<名>君」（前後が空白か行頭・行末）
	// 姓の途中の小書きの「ッ」（「三ッ林」「三ッ矢」。辞書は「三ツ林」で収録し、dict の照合で畳む）と、名簿の
	// 「<姓><ひらがな>子君」（「<姓>とも子君」）も通す（2026-12-01 に公開文書 2,118 件の人手確認で実測した見逃し）。
	personNameKunSpeakerParenRe = regexp.MustCompile(
		`^[ ]*[○〇◯](?:[` + kanji + `]{1,15})?[（(]([` + kanji + hiragana + `][` + kanji + hiragana + `ッ ]{1,11}?)君[）)]`,
	)
	personNameKunSpeakerRe = regexp.MustCompile(
		`^[ ]*[○〇◯]([` + kanji + `][` + kanji + hiragana + `ッ ]{1,11}?)君(?:[ ]|$)`,
	)
	personNameKunTodanRe = regexp.MustCompile(
		`〔(?:[` + kanji + `]{0,12}?(?:大臣|長官|副長官|政務官|委員長|議長|参考人|総裁|局長|理事長))?([` + kanji + `][` + kanji + hiragana + `ッ ]{1,11}?)君(?:登壇|起立)`,
	)
	personNameKunCallRe = regexp.MustCompile(
		`君[）)][ ]*([` + kanji + hiragana + `][` + kanji + hiragana + `ッ ]{1,11}?)君。`,
	)
	personNameKunBillRe = regexp.MustCompile(
		`[（(]([` + kanji + `][` + kanji + hiragana + ` ]{1,11}?)君外[一二三四五六七八九十0-9]+名`,
	)
	personNameKunRosterRe = regexp.MustCompile(
		`(?:^|[ ])[ ]*([` + kanji + `]ッ?[` + kanji + `]{0,3}[ ]+[` + kanji + hiragana + `]{1,4}|[` + kanji + `]ッ?[` + kanji + `]{1,5}|[` + kanji + `]{1,3}[` + hiragana + `]{2,4}子?)君(?:[ ]|$)`,
	)
	personNameCommitteeListRe = regexp.MustCompile(
		`(?:^|[、,，：:＞>]|[ ])[ ]*([` + kanji + `]{3,8}?)(?:副委員長|委員長|副会長|会長|副議長|議長|委員)`,
	)
	// personNameLecturerSpaceRe は「（１）講師 <姓> <名>さん」「講師   <姓> <名>氏」のように、講師等の
	// ラベルと氏名の間がコロンでなく空白で、氏名の後に敬称が付く形を拾う（person-name-role-label）。
	// personNameLecturerLabelRe はコロン・スラッシュ区切りしか見ないため、市の報道資料で
	// 取りこぼしていた（2026-10-30 08:00 実測）。空白区切りは「講師 派遣事業」のような
	// 一般語とも並ぶため、敬称を必須にする。
	personNameLecturerSpaceRe = regexp.MustCompile(
		`(?:講師|講演者|審査員|パネリスト)[ ]+` + lecturerValue + `[ ]*(?:氏|先生|さん|様)`,
	)
	// personNameLecturerSpaceParenRe は「・講師 <姓> <名>（<所属><職名>）」のように、講師等のラベルと
	// 空白区切りの姓名の後に、敬称でなく所属・職名の括弧が続く講座案内の形を拾う
	// （person-name-role-label）。personNameLecturerSpaceRe は敬称を必須にしているため、
	// 県の博物館の講座一覧 PDF で敬称のない職員講師 6 人を全モードが取りこぼしていた
	// （2026-10-30 16:00 実測）。名の直後の敬称（氏・様など）は値に含めない。一般語と区別するため、値は姓と名の間に空白がある 2 語に限り、
	// 姓は辞書、名は職名でない 1〜3 文字であること（validFullSplitOrSpacedSurnameGiven）を要求する。
	//
	// 均等割付の「講 師」・スラッシュ区切りの「講 師／<姓> <名>さん（<肩書>）」と、催しのゲスト欄の
	// 「ゲスト <姓> <名>さん(<職業>)」も同じ形として拾う（2026-10-30 20:00 にプラネタリウム・財団の
	// 催し案内で実測した Medium・Low の見逃し）。
	personNameLecturerSpaceParenRe = regexp.MustCompile(
		`(?:講[ ]?師|講演者|審査員|パネリスト|ゲスト)(?:[ ]+|[ ]*[／/][ ]*)([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + `]{1,4}?)[ ]*(?:氏|様|さん|先生)?[ ]*[(（]`,
	)
	// personNameDirectorCreditRe は出演作品の一覧の「「<作品名>」監督　<姓><名>」「「<作品名>」 監督：<姓><名>」
	// のように、作品名の閉じかぎ括弧の後の「監督」に続く氏名を拾う（person-name-role-label）。
	// 芸能事務所の所属タレントの経歴ページで全モードが取りこぼす見逃しを実測した
	// （2026-10-30 16:00、1 文書で 7 人）。閉じかぎ括弧を必須にして「監督官庁」「監督 指導」
	// のような一般語と区別し、値の後は括弧・中黒・読点・注記の ※・行末・2 個以上の空白に限り、
	// 姓名辞書の完全分割（姓+名）を要求する。
	personNameDirectorCreditRe = regexp.MustCompile(
		`[」』][ ]*(?:総監督|監督)[ ]*[：:]?[ ]*([` + kanji + `]{2,8}?(?:[ ][` + kanji + `]{1,8}?)?)(?:[ ]*[(（・、,※]|[ ]*$|[ ]{2,})`,
	)
	// personNameSenseiLineRe は講座・教室の講師一覧で「<姓> <名> 先生」だけが 1 行に並ぶ形を拾う
	// （person-name-role-label）。ラベルがないため全モードが取りこぼす見逃しを、博物館の
	// 講座案内で実測した（2026-10-30 16:00、5 人）。行頭から始まる空白区切りの 2 語で、
	// 直後に「先生」と、中黒・読点・行末・2 個以上の空白が続くことを要求し、姓は辞書、名は
	// 職名でないこと（validSpacedSurnameGiven）を確かめる。名はひらがなを含む形（<姓> <ひらがな>子）も許す。
	personNameSenseiLineRe = regexp.MustCompile(
		`^[ ]*([` + kanji + `]{1,4}[ ]{1,3}[` + kanji + hiragana + `]{1,4})[ ]*先生[ ]*(?:[・、]|$|[ ]{2,})`,
	)
	// personNameTantoSpaceRe は学校・自治体の様式の「担当者 <姓> <名>」「担当者 教頭 <姓> <名>」の
	// ように、担当者ラベルと姓名の間が空白だけで、値の後に 2 個以上の空白か行末が来る形を拾う
	// （person-name-role-label）。pdftotext -layout で表の欄がコロンなしに並ぶ形を全モードが
	// 取りこぼしていた（2026-10-30 08:00 実測）。値は空白区切りの姓名で、姓名辞書の完全分割を要求する。
	personNameTantoSpaceRe = regexp.MustCompile(
		`担当者[ ]+(?:(?:教頭|校長|副校長|主任|主査|主事|係長|課長|主幹|副主幹|課長補佐)[ ]+)?` +
			`([` + kanji + `]{1,4}[ ][` + kanji + `]{1,4})(?:[ ]{2,}|[ ]*$)`,
	)
	// personNameTantoWideRe は「担当：<姓>       <名>」「担当者名：<姓>         <名>」のように、担当欄の
	// 姓と名の間が pdftotext -layout の均等割付で 2〜10 個の空白になる表記を拾う
	// （person-name-role-label）。既存の担当ラベルは空白 1 個までしか名を取り込まず、姓だけを Low で
	// 報告していた（2026-10-30 10:00 に町の報道資料・イベント案内で実測）。値の後は 2 個以上の
	// 空白か行末を要求し、姓は辞書、名は 1〜3 文字で職名でないこと（validSpacedSurnameGiven）を要求する。
	personNameTantoWideRe = regexp.MustCompile(
		`(?:担当者名|担当者|担当)[ ]*[:：][ ]*([` + kanji + `]{1,4}[ ]{2,10}[` + kanji + `]{1,3})(?:[ ]{2,}|[ ]*$)`,
	)
	// personNameExecTitleWideRe は入札結果の「<社名> 代表取締役     <姓>       <名>」のように、代表者の
	// 役職名の後で姓と名の間が 5〜8 個の空白になり行が終わる表記を拾う（person-name-role-label）。
	// personNameExecTitleRe は姓名の間の空白を 3 個までしか許さないため、町の入札結果で全モードが
	// 取りこぼしていた（2026-10-30 10:00 実測）。表の列と区別するため、行末で終わる 2 語に限る。
	personNameExecTitleWideRe = regexp.MustCompile(
		`(?:代表取締役社長|代表取締役|代表理事|代表社員|取締役社長|理事長|組合長|社長)[ ]+` +
			`([` + kanji + `]{1,4}[ ]{4,8}[` + kanji + `]{1,3})[ ]*$`,
	)
	// personNameHonorificAfterTitleRe は「<町名>町長<姓><名>様」「（委員長<姓><名>氏）」のように、職名と
	// 氏名が地続きで敬称が付く形の、職名を除いた氏名を拾う（person-name-high-recall）。無空白の敬称
	// パターンは職名まで値に含めるため rejectHonorificTitlePrefix で棄却し、ここで拾い直す。
	personNameHonorificAfterTitleRe = regexp.MustCompile(
		`(?:委員長|理事長|市長|町長|村長|区長|副会長|会長|社長|校長|園長|議長|館長|知事)([` + kanji + `]{2,6})(?:様|さん|氏|殿)`,
	)
)

// validFullSplitOrSpacedSurnameGiven は、姓名辞書の完全分割（姓+名）か、空白で 2 語に分かれた
// 「<姓> <名>」（validSpacedSurnameGiven）のどちらかが成立する値を許可する。「<姓>   <名>   氏（<所属>）」
// のように敬称と所属の括弧という強い構造がある形で、辞書にない名（2026-10-30 10:00 に実測）を拾うために使う。
// validKessanSpacedPair は決算短信の表紙の「(氏名)」欄の値が、辞書照合なしでも氏名とみなせる
// 形（空白で区切った漢字 1〜4 字の 2 語で、プレースホルダや記入説明でない）かを返す。
// 様式自体が氏名欄であることを示すため、辞書にない珍しい姓（2026-10-30 14:00 に実測）も Low で拾う。
func validKessanSpacedPair(v string) bool {
	f := strings.Fields(v)
	if len(f) != 2 || !notPlaceholderName(v) || !notFormWordValue(v) {
		return false
	}
	for _, w := range f {
		if n := len([]rune(w)); n < 1 || n > 4 {
			return false
		}
	}
	return true
}

// validUncommonNotFormWord は ValidUncommonSpacedName を満たし、様式の語でない値を許可する。
func validUncommonNotFormWord(v string) bool {
	return ValidUncommonSpacedName(v) && notFormWordValue(v)
}

// afterShimeiLabel は値の直前のラベルが「氏名」で終わるか（区切り・引用符・括弧を除いて）を返す。
func afterShimeiLabel(line string, start, _ int) bool {
	return strings.HasSuffix(strings.TrimRight(line[:start], " 　:：=\"'「『(（"), "氏名")
}

// validPersonOrSpacedOneSideDict は姓名辞書に一致する値（dict.IsPersonName）か、
// validSpacedNameOneSideDict を許可する。氏名を表す強いラベルの直後の値専用。
func validPersonOrSpacedOneSideDict(v string) bool {
	return dict.IsPersonName(v) || validSpacedNameOneSideDict(v)
}

// spacedNameSurnameRe は辞書にない姓の形（漢字 1〜3 文字か、漢字の間に「ケ」「ヶ」「ノ」「ツ」を
// 1 つ挟む形。「一ノ関」「八ツ木」「海老ケ瀬」）。漢字だけの 4 文字の語は「担当医師」のような
// 職名が多いため受けない（4 文字の姓は辞書照合で拾う）。
var (
	spacedNameSurnameRe = regexp.MustCompile(`^(?:[` + kanji + `]{1,3}|[` + kanji + `]{1,2}[ケヶノツ][` + kanji + `]{1,2})$`)
	spacedNameGivenRe   = regexp.MustCompile(`^[` + kanji + hiragana + katakana + `]{1,3}$`)
	// prefectureWordRe は「山口県 光市」のような住所の先頭の都道府県名。「<姓> <名>」の形の
	// 判定で、都道府県名 + 市区町村名を氏名とみなさないために使う。
	prefectureWordRe = regexp.MustCompile(`^(?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)$`)
)

// validSpacedNameOneSideDict は空白で 2 語に分かれた「<姓> <名>」のうち、姓か名の
// どちらか一方が辞書にあり、もう一方が氏名の形（validSpacedNameShape と同じ文字数・文字種）
// のものを許可する。見出し行・契約書の当事者欄のように、氏名ラベルより弱い手がかりの後の
// 値に使う（形だけの validSpacedNameShape は強いラベル専用）。
func validSpacedNameOneSideDict(v string) bool {
	if validSpacedSurnameGiven(v) {
		return true
	}
	v = strings.TrimSpace(v)
	f := strings.Fields(v)
	return len(f) == 2 && notOrgName(v) && notPlaceholderName(v) && !prefectureWordRe.MatchString(f[0]) &&
		spacedNameSurnameRe.MatchString(f[0]) && dict.IsGivenName(f[1]) && !spacedGivenStopwords[f[1]]
}

// validFullSplitOrSpacedOneSideDict は姓+名の完全分割（validPersonNameFullSplit）か、
// validSpacedNameOneSideDict を許可する。姓・名の単独一致（「養子」が名辞書にある 等）は
// 一般語と区別できないため受けない。
func validFullSplitOrSpacedOneSideDict(v string) bool {
	return validPersonNameFullSplit(v) || validSpacedNameOneSideDict(v)
}

// validPersonOrSpacedSurnameGiven は姓名辞書に一致する値（dict.IsPersonName）か、
// 「<辞書の姓> <名>」（validSpacedSurnameGiven）を許可する。強いラベル直後の値用。
func validPersonOrSpacedSurnameGiven(v string) bool {
	return dict.IsPersonName(v) || validSpacedSurnameGiven(v)
}

// validKunName は会議録の「<氏名>君」の値を検証する。姓名辞書の完全分割（空白を除いて判定）か、
// 空白で 2 語に分かれた「<辞書の姓> <名>」を要求する。姓だけ（「<姓>君」）や一般語（諸君・暴君）は通らない。
func validKunName(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" || !notPlaceholderName(t) {
		return false
	}
	if validPersonNameFullSplit(strings.Join(strings.Fields(t), "")) {
		return true
	}
	return validSpacedSurnameGiven(t)
}

func validFullSplitOrSpacedSurnameGiven(v string) bool {
	return validPersonNameFullSplit(v) || validSpacedSurnameGiven(v)
}

// validLetterSpacedName は personNameLetterSpacedTitleRe の値（1〜3 字の語が空白区切りで
// 3〜5 個並ぶ）を検証する。1 字の語が 2 個以上あること（字間を空けた表記であること）と、
// 語をつなげた値が先頭から「辞書の姓 + 1〜3 字の名」に分けられることを要求する。名側が
// 職名・一般語（spacedGivenStopwords）の場合は報告しない。
func validLetterSpacedName(v string) bool {
	f := strings.Fields(strings.TrimSpace(v))
	// 末尾の語が敬称（「村長    <姓>   <名>   様」）のときは報告しない。敬称まで値に含めると
	// 範囲がずれ、既存の「<姓> <名> 様」のパターンが正しい範囲で拾うため（2026-11-01 08:00 の
	// 全コーパス比較で実測した範囲のずれ）。
	if len(f) > 0 && honorificTailWords[f[len(f)-1]] {
		return false
	}
	if len(f) < 3 || len(f) > 5 {
		return false
	}
	single := 0
	for _, w := range f {
		if utf8.RuneCountInString(w) == 1 {
			single++
		}
	}
	if single < 2 {
		return false
	}
	if dict.SplitsAsFullName(strings.Join(f, "")) {
		return true
	}
	for k := 1; k < len(f); k++ {
		sur, given := strings.Join(f[:k], ""), strings.Join(f[k:], "")
		if n := utf8.RuneCountInString(given); n < 1 || n > 3 || spacedGivenStopwords[given] {
			continue
		}
		if dict.IsSurname(sur) {
			return true
		}
		// 姓が辞書にない（大井川・後藤田など）場合でも、役職名の直後で字間を空けた並びは
		// 名簿の書式なので、名の側が辞書の名で姓が 1〜3 字なら氏名とみなす。
		if utf8.RuneCountInString(sur) <= 3 && utf8.RuneCountInString(given) >= 2 && dict.IsGivenName(given) {
			return true
		}
	}
	return false
}

// honorificTailWords は字間を空けた名簿・所属括弧の値の末尾に来たとき、値に含めない敬称。
var honorificTailWords = map[string]bool{"様": true, "氏": true, "殿": true, "君": true, "さん": true}

// affiliationParenNameStopSuffixes は personNameAffiliationParenLineRe の値の語尾のうち、
// 人名ではなく組織・地名を示すもの（「<地名> 市（…会長）」のような表記の誤検出を防ぐ）。
var affiliationParenNameStopSuffixes = []string{"都", "府", "県", "市", "町", "村", "区", "郡", "会", "部", "課", "局", "室", "所", "庁", "省", "大学", "学校", "協会", "連盟", "団"}

// validAffiliationParenName は所属括弧が続く行頭の氏名を検証する。組織・地名の語尾を除き、
// 姓名辞書の完全分割か、空白区切りで先頭語が辞書の姓であることを要求する。
func validAffiliationParenName(v string) bool {
	t := strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	// 「<姓> <名>氏（<所属>）」の敬称まで値に含めない（既存の敬称のパターンが正しい範囲で拾う）。
	for w := range honorificTailWords {
		if strings.HasSuffix(t, w) {
			return false
		}
	}
	for _, suf := range affiliationParenNameStopSuffixes {
		if strings.HasSuffix(t, suf) {
			return false
		}
	}
	return validFullSplitOrSpacedSurnameGiven(v)
}

// tantoReadingStopSuffixes は「担当：<語>（<よみ>）」の語のうち部署名を示す語尾。
var tantoReadingStopSuffixes = []string{"課", "部", "係", "室", "班", "局", "所", "庁", "省", "会", "団", "店", "グループ", "センター", "窓口"}

// tantoReadingStopWords は「担当：<語>（<よみ>）」の語のうち、部署・業務の名前である一般語。
var tantoReadingStopWords = map[string]bool{
	"総務": true, "事務": true, "広報": true, "庶務": true, "経理": true, "人事": true, "営業": true,
	"受付": true, "企画": true, "管理": true, "会計": true, "教務": true, "学務": true, "代表": true,
}

// validTantoReadingSurname は personNameTantoReadingColonRe の値（担当欄の姓）を検証する。
// 読み括弧があるため姓名辞書は要求しないが、部署・業務の名前（語尾が課・部・係 等か、
// 総務・事務 等の一般語）は報告しない。
func validTantoReadingSurname(v string) bool {
	t := strings.TrimSpace(v)
	if tantoReadingStopWords[t] {
		return false
	}
	for _, suf := range tantoReadingStopSuffixes {
		if strings.HasSuffix(t, suf) {
			return false
		}
	}
	return true
}

// personNamePlaceholders は氏名の値として現れるダミー語（人名ではない）。
// 値の正規表現が末尾の仮名を貪欲に取り込む（未定 → 未定です）ため、完全一致では
// なく部分一致（strings.Contains）で棄却する。
var personNamePlaceholders = []string{
	"未定", "不明", "該当なし", "該当無し", "なし", "無し", "非公開", "匿名",
	"名無し", "未設定", "未記入", "記入例", "空欄", "テスト", "サンプル", "ダミー",
	// マイナンバーカードの見本の「氏名 番号 花子」（2026-11-28 に公開文書 1,401 件の人手確認で、
	// 省庁の案内 PDF の券面イメージで実測した既定モードの偽陽性）。「番号」を含む実在の氏名は無い。
	"番号",
}

// notPlaceholderName は氏名候補 v がプレースホルダ（未定・テスト等）を含まない
// ことを返す。氏名ルールの Validate に使い、ラベルはあるが値がダミーの行
// （氏名: 未定 / 氏名: 未定です など）を棄却する。
// personNameFormWordPrefixes / personNameFormWordParts は、申込・届出の案内文の
// 「氏名（ふりがな）」「氏名（団体名）」「氏名（法人にあっては…）」のように、氏名ラベルの
// 括弧内が記入方法の説明である値。辞書に一致しない値を Low で拾う強ラベルの片割れが、
// 自治体・国の案内ページでこれを氏名として報告する偽陽性を実測した。
var personNameFormWordPrefixes = []string{
	"ふりがな", "フリガナ", "カタカナ", "ひらがな", "漢字", "団体名", "所属", "法人", "及び", "又は",
	"複数", "代表者", "ことば", "読み", "よみ", "記入", "楷書", "社名",
	// 「氏名（敬称略）」（名簿の見出し）と「氏名(名称及び代表者職氏名)」（届出様式の記入説明）。
	"敬称略", "名称",
	// 空欄の記入様式「氏名：　　　電話番号：」で、値の位置に次の項目ラベルが来る形
	// （2026-10-30 06:00 に実測した Low の偽陽性）。
	"電話", "住所", "生年月日", "連絡先", "年齢", "性別",
	// 作品募集の応募欄「氏名（ペンネーム可）」と、半角カナの「お名前(ﾌﾘｶﾞﾅ)」（2026-10-30 18:00 に
	// 出版社・神社のサイトで実測した Low の偽陽性。どちらも記入方法の指示で氏名ではない）。
	"ペンネーム", "ﾌﾘｶﾞﾅ", "フリカ\u3099ナ", "ﾌﾘｶﾅ", "ｶﾀｶﾅ", "ｶﾅ", "ﾖﾐ",
	// 申込フォームの「お名前(必須)」「ふりがな(必須)」「お名前（ニックネーム可）」、照会の案内の
	// 「氏名（旧氏、可）」、緊急連絡先欄の「氏名：　　続柄（　）」（2026-10-30 20:00 に旅館・学会・
	// 社会福祉法人のサイトで実測した Low の偽陽性。どれも記入方法の指示か次の項目ラベル）。
	"必須", "ニックネーム", "旧氏", "旧姓", "続柄",
	// 資格試験の証明書申請の「氏名（受験時のもの）」（2026-10-31 04:00 に政府機関のサイトで実測した
	// Low の偽陽性。どの時点の氏名を書くかの指示で、氏名ではない）。
	"受験時", "婚姻前", "変更前", "変更後",
	// サーキットの走行申込の「氏名（ドライバー名）」（2026-10-31 06:00 に実測した Low の偽陽性。
	// どの人の氏名を書くかの指示で、氏名ではない）。
	"ドライバー名", "運転者名", "参加者名", "選手名",
	// 申込様式の「氏名（署名）」「氏名（代表）」「①氏名（参加人数分）」（2026-10-31 08:00 に実測した
	// Low の偽陽性。署名する欄・代表者だけ書く・人数分書くという記入の指示で、氏名ではない）。
	"署名", "代表", "参加人数",
	// 申込フォームの「氏名（英語表記で入力）」と、学校行事の申込の「氏名(学年)」（2026-10-31 20:00 に
	// 大学・学校のサイトで実測した Low の偽陽性。表記の指示と、併せて書く項目の名前で、氏名ではない）。
	"英語表記", "ローマ字", "学年",
	// 命名・姓名判断の案内の「名前（姓・名）の字画数」と、語学学校の出願案内の「お名前（パスポートの
	// 英字名）」（2026-11-01 08:00 に実測した Low の偽陽性。記入する項目と表記の指示で、氏名ではない）。
	"姓・名", "姓名", "パスポート",
}

// personNameFormWordSchoolSuffixes は「学校・氏名：<市町村>立<校名>小学校　<学年>　<姓>　<名>　さん」
// のように、氏名ラベルの値の先頭に所属校が来る入賞者一覧で、Low が学校名を氏名として報告した
// 偽陽性（2026-10-30 20:00 にテレビ局の作品コンクール結果で 10 件実測）を除くための語尾。
// 「氏名: 株式会社」のような組織名一般は従来どおり Low で報告し、学校・園の語尾だけを見る。
var personNameFormWordSchoolSuffixes = []string{"高校", "高等学校", "幼稚園", "保育園", "保育所", "こども園", "学校", "学園", "中学"}

// personNameBracketFormHints は「お名前（かな）」「氏名（カナ）」のように、氏名ラベル直後の
// 括弧内に置かれる記入方法の指示語。「かな」は名としても姓名辞書に載るため、Medium の
// 辞書照合を通ってしまう偽陽性を申込フォームの案内で実測した（2026-10-30 04:00）。
var personNameBracketFormHints = map[string]bool{
	"かな": true, "カナ": true, "よみ": true, "ヨミ": true, "ふりがな": true, "フリガナ": true,
	"読み": true, "敬称略": true,
	// 「氏名（法人の場合は名称及び代表者氏名）」が行の途中で改行され「氏名（法人」で
	// 行が終わる記入説明。「法人」が姓名辞書に一致して Medium で報告される偽陽性を
	// 実測した（2026-10-30 06:00）。
	"法人": true,
	// 申請書様式の「氏名（自署）」（本人が自筆で書く欄の指示）。「自署」を氏名として low で報告する
	// 偽陽性を大学の申請様式で実測した（2026-10-30 14:00）。
	"自署": true,
	// 申込フォームの「お名前（フルネーム、フリガナ）」（2026-10-30 16:00 に実測した low の偽陽性）。
	"フルネーム": true,
	// 半角カナの「お名前(ﾌﾘｶﾞﾅ)」（2026-10-30 18:00 に神社のお守り郵送案内で実測した low の偽陽性）。
	// 半角カナは正規化で「フリカ」+ 結合濁点（U+3099）+「ナ」になるため、その形も入れる。
	"ﾌﾘｶﾞﾅ": true, "フリカ\u3099ナ": true, "ﾌﾘｶﾅ": true, "ｶﾅ": true, "ﾖﾐ": true, "ペンネーム可": true,
	// 「お名前(必須)」「お名前（ニックネーム可）」（2026-10-30 20:00 実測の low の偽陽性）。
	"必須": true, "ニックネーム可": true, "旧氏": true,
	// 「担当者名（部署・役職等）」（2026-10-31 00:00 にソフトウェア会社の問い合わせ案内で実測した low の偽陽性）。
	"部署・役職等": true, "部署・役職": true, "役職等": true, "部署等": true,
	// 「フリガナ（全角）」（2026-10-31 02:00 に動物病院の問い合わせフォームで実測した low の偽陽性）。
	"全角": true, "半角": true, "全角カナ": true, "全角カタカナ": true,
	// 「氏名（ヨミガナ）」「名前（事業者名）」「氏名(責任者)」「ふりがな（全員分）」（2026-11-01 20:00 に
	// 申込書・募集要項で実測した low の偽陽性）。読み・事業者名・責任者・代表者・全員分の指示。
	"ヨミガナ": true, "よみがな": true, "事業者名": true, "責任者": true, "代表者": true, "代表者名": true,
	"全員分": true,
	// 「お名前（カード名義）の変更」（2026-11-02 08:00 に通販サイトの案内で実測した low の偽陽性）。
	"カード名義": true, "名義": true, "口座名義": true,
}

// validApplicantName は、申請者系ラベルの値が姓名に分割でき、かつ市区町村名
// （「<地名>市」など、様式の「申請者 <市名>」）でないことを確かめる。
// hiraganaNameStopwords は、ひらがなだけの「<語> <語>」を氏名とみなさない語。
// 申請者ラベルの後に続きやすい助詞・接続詞・指示語・補助動詞など。
var hiraganaNameStopwords = map[string]bool{
	"から": true, "まで": true, "より": true, "による": true, "について": true, "および": true,
	"または": true, "ならびに": true, "もしくは": true, "その": true, "この": true, "あの": true,
	"どの": true, "ほか": true, "など": true, "ごと": true, "とき": true, "こと": true,
	"もの": true, "ため": true, "ところ": true, "として": true, "に対し": true, "にて": true,
	"です": true, "ます": true, "でした": true, "ました": true, "される": true, "する": true,
	"した": true, "して": true, "なし": true, "あり": true, "ない": true, "いる": true,
	"ある": true, "なる": true, "では": true, "には": true, "とは": true, "への": true,
	"からの": true, "ご本人": true, "ほんにん": true, "だいりにん": true, "みてい": true,
	"みとうろく": true, "ふめい": true, "なまえ": true, "しめい": true, "ふりがな": true,
	"せい": true, "めい": true, "おなまえ": true,
}

// validHiraganaFullName は personNameApplicantHiraganaRe の値（ひらがなの
// 「<語> <語>」）が氏名として妥当かを返す。どちらかの語が停止語なら棄却する。
func validHiraganaFullName(v string) bool {
	if !notPlaceholderName(v) {
		return false
	}
	parts := strings.Fields(v)
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if hiraganaNameStopwords[p] {
			return false
		}
	}
	return true
}

func validApplicantName(v string) bool {
	t := strings.TrimSpace(v)
	for _, suf := range []string{"市", "町", "村", "区", "都", "道", "府", "県", "郡"} {
		if strings.HasSuffix(t, suf) {
			return false
		}
	}
	return dict.SplitsAsFullName(v)
}

// rejectSpacedFormWord は、値の直後に「 <漢字1字>」が続く場合（「所 在 地」
// 「住 　 所」のように字間を空けた様式の項目名）に棄却する。
func rejectSpacedFormWord(line string, start, end int) bool {
	rest := strings.TrimLeft(line[end:], " 　")
	if len(rest) == len(line[end:]) {
		return true
	}
	r, size := utf8.DecodeRuneInString(rest)
	if !unicode.Is(unicode.Han, r) || strings.ContainsRune("様殿氏印", r) {
		return true
	}
	next, _ := utf8.DecodeRuneInString(rest[size:])
	return !(size == len(rest) || next == ' ' || next == '　')
}

// rejectBracketedFormHint は、氏名ラベルの値が括弧で囲まれた記入方法の指示語
// （personNameBracketFormHints）である場合に棄却する。括弧で囲まれていない
// 値は、ひらがなの人名の可能性があるため棄却しない。
func rejectBracketedFormHint(line string, start, end int) bool {
	if !personNameBracketFormHints[strings.TrimSpace(line[start:end])] {
		return true
	}
	before := strings.TrimRight(line[:start], " ")
	after := strings.TrimLeft(line[end:], " ")
	open := strings.HasSuffix(before, "(") || strings.HasSuffix(before, "（")
	// 「（法人名、代表者名）」「（法人の場合は…）」のように「法人」で始まる括弧書きは、
	// 閉じ括弧の位置によらず記入説明とみなす（PDF の改行で次行と連結された形を含む）。
	// 「（フルネーム、フリガナ）」のように読点で次の指示語が続く形も括弧書きの指示とみなす。
	closed := strings.HasPrefix(after, ")") || strings.HasPrefix(after, "）") || after == "" ||
		strings.HasPrefix(after, "、") || strings.HasPrefix(after, ",") ||
		// 「お名前(カナ/Alphabet)」のように斜線で次の指示語が続く形（2026-11-01 20:00 実測の medium の偽陽性）。
		strings.HasPrefix(after, "/") || strings.HasPrefix(after, "／") ||
		strings.TrimSpace(line[start:end]) == "法人"
	return !(open && closed)
}

var personNameFormWordParts = []string{
	"場合", "記入", "にあっては", "担当", "証明", "整備局", "・氏名", "・職",
	// 「氏名（会員番号その他管理ID）」（2026-10-31 02:00 にスポーツクラブの個人情報の共同利用の案内で
	// 実測した low の偽陽性）と、「（全角）」「（半角）」の入力形式の指示。
	"番号", "全角", "半角",
	// 申込書の「申請者 氏名：<空欄> 当日可能連絡先（携帯）：」の次の欄名（2026-11-01 の追いつきサイクルで
	// 実測した low の偽陽性）。
	"連絡先",
}

// notFormWordValue は氏名候補 v が記入方法の説明（personNameFormWordPrefixes /
// personNameFormWordParts）でないことを返す。辞書に一致しない値を Low で拾う
// パターン専用（辞書一致の Medium には影響しない）。
func notFormWordValue(v string) bool {
	v = strings.TrimSpace(v)
	for _, s := range personNameFormWordPrefixes {
		if strings.HasPrefix(v, s) {
			return false
		}
	}
	for _, s := range personNameFormWordParts {
		if strings.Contains(v, s) {
			return false
		}
	}
	for _, s := range personNameFormWordSchoolSuffixes {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	return true
}

func notPlaceholderName(v string) bool {
	if isIslandOrDepartureWord(v) || isAreaOrDistanceWord(v) {
		return false
	}
	v = strings.TrimSpace(v)
	for _, s := range personNamePlaceholders {
		if strings.Contains(v, s) {
			return false
		}
	}
	return true
}

// personNameOrgSuffixes は組織・団体名の語尾。高再現率の敬称パターンで
// 「田中商事様」「○○株式会社様」のような組織名を棄却するために使う。
// 単漢字の語尾（部・課・店・社 等）は姓（阿部・服部 等）と衝突するため含めない。
var personNameOrgSuffixes = []string{
	"株式会社", "有限会社", "合同会社", "合資会社", "会社", "商事", "商店", "銀行",
	"信用金庫", "工業", "産業", "製作所", "事務所", "病院", "医院", "大学", "学校",
	"学園", "学院", "協会", "財団", "法人", "組合", "支店", "本店", "支社", "本社",
	// 「<市>消防庁様」「<地名>税関様」「<社名>生命保険様」「<社名>新聞様」（2026-11-02 08:00 に
	// リース会社の自治体・取引先の実績一覧で実測した高再現率モードの偽陽性。官公庁・保険会社・
	// 報道機関の名称で、個人を識別しない）。
	"庁", "税関", "保険", "生命", "新聞", "通信社",
	// 「<市名>市立さんない保育園」（2026-11-28 に公開文書 1,401 件の人手確認で、市の事業一覧で実測した
	// 高再現率モードの偽陽性。「さん」で始まる施設名の前の設置者の語で、氏名ではない）。
	"市立", "町立", "村立", "区立", "県立", "都立", "府立", "道立", "私立", "公立",
	// 契約書の当事者欄「<寺院名> 事務局（以下「甲」という）」（Nemotron-PII-Japan の評価で実測）
	// のように、団体の部局・合議体を表す語尾。名の末尾には来ない。
	"事務局", "委員会", "協議会", "連合会", "事業団", "機構", "センター", "本部", "診療所",
}

// notOrgName は氏名候補 v が組織名の語尾で終わらないことを返す。敬称（様/さん）は
// 人物を強く示すため、辞書照合（allowlist）ではなく組織語尾の除外（denylist）で
// 偽陽性を抑え、辞書未収録の実在人名を巻き添えで落とさないようにする。
func notOrgName(v string) bool {
	v = strings.TrimSpace(v)
	// 「株式会社<社名>様」（寄附の御礼・導入事例）のように法人格が前に付く組織名も棄却する
	// （2026-10-30 04:00 に自治体の寄附受納ページで実測した偽陽性）。
	for _, s := range []string{"株式会社", "有限会社", "合同会社", "合資会社", "合名会社"} {
		if strings.HasPrefix(v, s) {
			return false
		}
	}
	for _, s := range personNameOrgSuffixes {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	return true
}

// personNameRoleSuffixes は職業・役割・部署を表す語尾。敬称パターンの実測 FP
// である 本屋さん・運転手さん（職業）、取引先様・関係者様・保護者様・御中様
// （役割語）、経理部殿・総務課殿（部署）を棄却するために使う。単漢字の語尾
// （屋・部・課 等）は姓（阿部・服部・土屋・北条 等）と衝突するため、
// honorificPersonNameValid は辞書照合（dict.IsPersonName）を先に評価する順序で
// この denylist を適用し、辞書収録済みの衝突姓を巻き添えにしない。
var personNameRoleSuffixes = []string{
	"者", "員", "手", "屋", "師", "士", "長", "生", "部", "課", "係", "室", "先", "中",
}

// notRoleWord は氏名候補 v が職業・役割・部署の語尾（personNameRoleSuffixes）で
// 終わらないことを返す。
func notRoleWord(v string) bool {
	v = strings.TrimSpace(v)
	for _, s := range personNameRoleSuffixes {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	return true
}

// honorificPersonNameValid は敬称（様/さん/氏/殿）付き漢字氏名候補 v の検証器。
// 組織名の語尾（notOrgName）は常に棄却する。姓名辞書（dict.IsPersonName）に
// 一致すれば単漢字語尾の姓（阿部・土屋 等）でも許可し、辞書に無い値だけを
// 職業・役割・部署語尾（notRoleWord）で追加検証する。この評価順序により、
// 辞書未収録の実在人名（denylist 非該当）は引き続き Medium で検出される
// （detect_test.go の「敬称 + 辞書外の姓」ケースを参照）。
func honorificPersonNameValid(v string) bool {
	v = strings.TrimSpace(v)
	if !notOrgName(v) {
		return false
	}
	if dict.IsPersonName(v) {
		return true
	}
	return notRoleWord(v)
}

// 弱いラベル（姓・名・last_name 等）の値検証。1 文字の単独要素は日常語と
// 衝突しやすいため、単独要素は 2 文字以上かつラベル種別（姓/名）に一致する
// 場合のみ許可する。「姓 + 名」に分割できる完全な氏名はラベル種別を問わず許可する。
//
// 例外: 姓ラベル（姓/名字/苗字/last_name）専用の validSurnameField のみ、
// 辞書収録済みの実在 1 文字姓（林・森・原・東 等 75 件）を allow1CharSurname
// で許可する（#48）。名フィールド・姓名不定フィールドは「名: 東」のような
// 方角語等との衝突を避けるため現状どおり 1 文字を許可しない。
func validSurnameField(v string) bool { return validNameFieldOpt(v, true, false, true) }
func validGivenField(v string) bool   { return validNameFieldOpt(v, false, true, false) }

// validFullNameField は姓・名のいずれか、または姓+名に分割できる値を許可する
// （name / user_name など姓名どちらが入るか不定のフィールド用）。
func validFullNameField(v string) bool { return validNameFieldOpt(v, true, true, false) }

func validNameFieldOpt(v string, allowSurname, allowGiven, allow1CharSurname bool) bool {
	// 半角カナ由来の濁点・半濁点（結合文字のまま normalize.Line を通過している）を
	// 辞書照合前に合成する（ﾀﾞ → タ+結合濁点 → ダ）。
	v = dict.ComposeKana(strings.TrimSpace(v))
	if dict.SplitsAsFullName(v) {
		return true
	}
	if len([]rune(v)) < 2 {
		return allow1CharSurname && allowSurname && dict.IsSurname(v)
	}
	return (allowSurname && dict.IsSurname(v)) || (allowGiven && dict.IsGivenName(v))
}

// validRomajiFullName は person-name-romaji ルールの値検証。値は半角スペース
// 区切りの英単語 2 語（語順不問）で、小文字化したうえで一方がローマ字姓辞書、
// もう一方がローマ字名辞書に収録されている場合のみ true を返す（Yamada Taro /
// Taro Yamada のどちらの語順も許可する）。単語が 2 つでない場合は false。
func validRomajiFullName(v string) bool {
	fields := strings.Fields(v)
	if len(fields) != 2 {
		return false
	}
	a, b := strings.ToLower(fields[0]), strings.ToLower(fields[1])
	return (dict.IsRomajiSurname(a) && dict.IsRomajiGivenName(b)) ||
		(dict.IsRomajiGivenName(a) && dict.IsRomajiSurname(b))
}

// bankNameSuffixes は銀行名の業態サフィックス（この語の直前に実在する金融機関名が
// 続く場合のみ、bankNameCandidateRe が候補として切り出す）。
var bankNameSuffixes = []string{"銀行", "信用金庫", "信用組合", "信金", "信組", "労働金庫", "ろうきん", "農協"}

// bankNameCandidateRe は「(金融機関名候補)(業態サフィックス)」の形を切り出す
// アンカー正規表現。キャプチャグループ 1 はサフィックスを含む候補で、
// ContextPattern.ValidateSuffixes が辞書に一致する最長の接尾部分を検証する。
// これにより、銀行名の直前に助詞や熟語が空白なしで続く日本語文でも、
// 完全な金融機関名（例: "三菱UFJ銀行"）だけを回収できる。
// 数百〜千語規模の辞書を Context の線形走査に混ぜないための専用経路
// （internal/detect の ContextPattern・bankNameSuffixes の Literals ゲートを参照）。
var bankNameCandidateRe = regexp.MustCompile(
	`([` + kanji + hiragana + katakana + `A-Za-z]{1,12}(?:銀行|信用金庫|信用組合|信金|信組|労働金庫|ろうきん|農協))`,
)

// bankCodeAccountRe は「金融機関コード4桁-支店コード3桁-口座番号7桁」の
// 構造から金融機関コードだけを候補として切り出す。候補は ValidBankCode で
// 実在性を検証するため、単なる 4-3-7 桁のバージョン番号等は文脈にならない。
// 支店辞書は Issue #61 のスコープ外なので、支店コードは桁構造だけを見る。
var bankCodeAccountRe = regexp.MustCompile(
	`(?:^|[^0-9])(\d{4})[- ]\d{3}[- ]\d{7}(?:[^0-9]|$)`,
)

func isYuchoBankName(s string) bool {
	return s == "ゆうちょ銀行"
}

// validStrictFullName は姓+名の分割（dict.FullNameSplit）が成立し、かつ名側の
// 成分が 2 文字以上であることを要求する、姓名辞書検証のうち最も厳しい検証。
// 単独の姓・名一致（渋谷・大和・本田のような地名・企業名と同形の姓を含む）は
// 許可しない。person-name-structured（クロスライン、structured.go）と裸の
// name ラベルで使う（同一行の他フィールドより誤検出リスクが高いため）。
func validStrictFullName(v string) bool {
	v = strings.TrimSpace(v)
	_, given, ok := dict.SplitFullName(v)
	return ok && len([]rune(given)) >= 2
}

// validStrictFullNameExtended は高再現率用カタカナ名（org 版）まで許す
// validStrictFullName。person-name-structured / CSV 列文脈のように
// high-recall 有効時だけ走る経路から使う。
func validStrictFullNameExtended(v string) bool {
	v = strings.TrimSpace(v)
	_, given, ok := dict.SplitFullNameExtended(v)
	return ok && len([]rune(given)) >= 2
}

// validPersonNameFullSplit は姓+名の分割（dict.FullNameSplit）が成立する
// 場合のみ許可する。担当ラベル（person-name-role-label）の Medium パターンと、
// 空白入りの敬称アンカー（person-name-high-recall）で使う。
// 単独の姓一致（SurnameOnly）は validPersonNameSurnameOnly 側の Low パターンで
// 別途扱うため、ここには含めない（渋谷・大和・本田のような地名・企業名と同形の
// 姓が Medium に一律昇格するのを避ける）。
func validPersonNameFullSplit(v string) bool {
	return dict.MatchPersonName(strings.TrimSpace(v)) == dict.FullNameSplit
}

// validPersonNameSurnameOnly は単独の姓一致（dict.SurnameOnly）の場合のみ許可
// する。担当ラベル（person-name-role-label）の Low パターン用。
// validPersonNameSurnameOrFull は姓のみ、または姓+名の完全分割が成立する値を許可する。
func validPersonNameSurnameOrFull(v string) bool {
	m := dict.MatchPersonName(strings.TrimSpace(v))
	return m == dict.SurnameOnly || m == dict.FullNameSplit
}

// spacedGivenStopwords は「<職名> <姓> <語>」の 2 語目に来うる、名ではない語。
var spacedGivenStopwords = map[string]bool{
	"担当": true, "宛": true, "様": true, "殿": true, "氏": true, "外": true, "他": true,
	"以下": true, "ほか": true, "代理": true, "事務": true, "所長": true, "課長": true,
	"電話": true, "内線": true, "直通": true, "代表": true, "携帯": true,
	// 担当欄の「<姓>   主査」のように姓の後に職名だけが続く形（2026-10-30 10:00 の担当欄パターン追加時）。
	"係長": true, "主査": true, "主事": true, "主任": true, "主幹": true, "部長": true, "室長": true,
	"班長": true, "補佐": true, "係": true, "課": true, "班": true, "室": true,
	// 様式・説明文の「姓 名」「氏 名」という欄名そのもの。
	"名": true, "姓": true,
	// 記入欄の表記の指定（「全角 カナ」「漢字 かな」）。「カナ」は名の辞書にもある。
	"カナ": true, "かな": true, "カタカナ": true, "ひらがな": true, "漢字": true, "英字": true,
	// 海外拠点一覧の「<社名> 英国」「<社名> 米国」（2026-11-14 に実測した偽陽性）。国名は名ではない。
	"英国": true, "米国": true, "中国": true, "韓国": true, "独国": true, "仏国": true, "日本": true, "台湾": true, "香港": true,
}

// validTitledSpacedName は職名つきの「<姓> <名>」を検証する。validSpacedSurnameGiven に加えて
// 名が名辞書に一致することを要求し、「教授 山田 研究室、」のような職名・組織語の誤検出を避ける。
func validTitledSpacedName(v string) bool {
	if !validSpacedSurnameGiven(v) {
		return false
	}
	f := strings.Fields(strings.TrimSpace(v))
	return dict.IsGivenNameExtended(f[1])
}

// validSpacedSurnameGiven は空白で 2 語に分かれた「<姓> <名>」を検証する。先頭語が
// 姓名辞書の姓（単独の姓、または姓+名の分割が成立する語）で、2 語目が 1〜3 文字の
// 名らしい語（職名・一般語の stopword でない）なら許可する。名の辞書は収録数が
// 限られる（亮太郎・洋和 等が未収録）ため、名側は辞書を要求しない。代わりに
// 呼び出し側の正規表現で、読み括弧や職名 + 行末といった人名の構造を要求する。
func validSpacedSurnameGiven(v string) bool {
	f := strings.Fields(strings.TrimSpace(v))
	if len(f) != 2 {
		return false
	}
	if n := len([]rune(f[1])); n < 1 || n > 3 || spacedGivenStopwords[f[1]] || givenEndsWithKun(f[1]) {
		return false
	}
	return dict.IsSurname(f[0])
}

// validExecRareSurnameGiven は役員の役職名（代表取締役・取締役・監査役 等）の直後の値のうち、
// 姓が辞書にない「<姓> <名>」「<姓><名>」を検証する。会社概要の役員一覧で、辞書にない姓の役員を
// 全モードで取りこぼす見逃しを 2026-11-02 08:00 に実測した（姓が辞書にある役員は同じ表で検出
// できていた）。役職名が人名の位置を強く示すので、姓側は辞書を要求せず 2〜3 字の漢字で職名・
// 組織の語尾でないことだけを見て、名側は名の辞書に一致すること（空白なしは 2 字以上）を要求する。
func validExecRareSurnameGiven(v string) bool {
	v = strings.TrimSpace(v)
	sur, given := "", ""
	if f := strings.Fields(v); len(f) == 2 {
		sur, given = f[0], f[1]
	} else if r := []rune(v); len(f) == 1 && len(r) == 4 {
		sur, given = string(r[:2]), string(r[2:])
	} else {
		return false
	}
	n := utf8.RuneCountInString(sur)
	if n < 2 || n > 3 || !allKanji(sur) || !notOrgName(sur) || !notRoleWord(sur) || execSurnameStopwords[sur] {
		return false
	}
	if g := utf8.RuneCountInString(given); g < 1 || g > 3 || spacedGivenStopwords[given] || !dict.IsGivenName(given) {
		return false
	}
	return true
}

// execSurnameStopwords は役職名の直後に来うる、姓ではない漢字語（役職・役割の続き）。
var execSurnameStopwords = map[string]bool{
	"社外": true, "常勤": true, "非常勤": true, "常務": true, "専務": true, "執行": true, "代表": true,
	"副社": true, "筆頭": true, "独立": true, "新任": true, "退任": true, "就任": true, "選任": true,
}

func validPersonNameSurnameOnly(v string) bool {
	return dict.MatchPersonName(strings.TrimSpace(v)) == dict.SurnameOnly
}

// digitRuleNegativeContext / digitRuleUnitAdjacentNegativeContext と、各語が
// どの近接判定クラス（通貨接頭・通貨接尾・カウンタ接尾・採番ラベル接頭・
// 汎用窓語）に属するかの分類は internal/rule/negative_context.go に同居する
// （ClassifyNegativeKeyword が単一の情報源）。internal/detect 側はこの分類を
// 呼ぶだけで、語彙を独自に分類しない。

// jp-birthdate ルールで共用する部分パターン。
var (
	// birthdateLabel はラベル部（日本語 2 語 + 英語表記ゆれ）。英語ラベルは
	// "dob" のような短い略記が adobe / wardrobe 等の単語内部に現れうるため、
	// personNameBoundary と同じ前方境界（非英数字・非漢字かな）を英語側にのみ
	// 付与してスコープを絞る（`adobe:` 等は前方が英字のため境界で除外される）。
	// 日本語ラベルには前方境界を課さない。「対象者の生年月日:」のような、
	// ラベル直前に助詞・漢字が続く既存の使い方をそのまま許容するため。
	// 大小文字は英語ラベルのみ区別しない（日本語ラベルに大小文字はないため無関係）。
	birthdateLabel = `(?:生年月日|誕生日|` + personNameBoundary +
		`(?i:birth\s?date|birthday|date[_ ]of[_ ]birth|dob))`
	// birthdateLabelSep はラベルと値の区切り。ラベル直後に「(西暦)」等の注記が
	// 挟まる表記を許容してから、既存の区切り（コロン/イコール）を許容する。
	// ラベルを閉じる括弧（「【生年月日】<日付>」「[生年月日] <日付>」「＜生年月日＞<日付>」）も区切りとして許す
	// （2026-12-14 に公開文書 2,092 件の人手確認で、選手のプロフィールの「【生年月日】<西暦>年<月>月<日>日」を
	// 全モードで見逃していたのを実測した）。
	// 区切りの「/」は、選手の加入のお知らせの「■生年月日／<日付>」（2026-12-30 に公開文書の人手確認で実測した見逃し）。
	birthdateLabelSep = `[】\]>〉》］＞]?(?:[(（][^)）]{1,10}[)）])?\s*[:=/／]?\s*`
)

// phonePatternGroup は jp-phone-number のパターンを「そのパターンにマッチする
// どの文字列にも必ず含まれるリテラル」ごとに分けた 1 グループ。literals が空でない
// 場合、行がそのいずれも含まなければ internal/detect はグループ内の正規表現走査を
// まるごと省略できる（Rule.PrefilterLiterals）。
type phonePatternGroup struct {
	// literals はグループ内の全パターンについて「マッチ文字列に必ず 1 つは含まれる」
	// リテラル集合（OR 条件）。空なら常に正規表現を走査する。
	literals []string
	// patterns はこのグループのパターン（分割前の定義順を保つ）。
	patterns []Pattern
}

// phoneRules は jp-phone-number ルールを、必須リテラルごとに分割した複数の Rule
// エントリとして返す。
//
// なぜ分割するのか（性能）: 電話番号の各パターンは境界ガード
// （dgNoDigitBeforeNoAlnumHyphenAfter の `(?:^|[^0-9])` …）で始まる。Go の regexp は
// プログラム先頭が単一ルーンのリテラルでないと strings.Index による位置スキップ
// （regexp.prefix）を使えず、行の全バイト位置からバックトラッカー（tryBacktrack）を
// 起動する。実測（88 バイトの ASCII 数字行、1 パターンあたり
// FindStringSubmatchIndex 1 回）では:
//
//	(?:^|[^0-9])(zzz)                     … 3.9µs  ← 走査足場だけでこの値
//	(?:^|[^0-9])(0\d{1,4}-\d{1,4}-\d{3,4})… 4.0µs  ← 本体の寄与は 0.1µs 未満
//	(0\d{9})                              … 0.09µs ← 先頭リテラルがあると 40 倍速い
//
// つまりコストはパターン本体の複雑さ（可変長量指定子の連結や桁数の組合せ）ではなく
// 「正規表現を起動した回数」でほぼ決まる。境界ガードは検出挙動（マッチ集合と、
// キャプチャ外ルーン数から決まる internal/detect の patternBoundContext 加点）に
// 直結するため外せない。したがって高速化は正規表現の書き換えでは得られず、
// 起動そのものを省くことで得る。
//
// なぜ検出挙動が変わらないのか:
//
//  1. 正規表現は 1 文字も変えていない（分割前と同一のソース・同一の Base・
//     ValidateLine・RequireContext・NegativeContextMode）。
//  2. パターンの評価順序も分割前と同じ（グループは定義順の連続した区間で、
//     エントリも元の位置にまとめて挿入する）。同一ルール ID・同一スパン・同信頼度で
//     重なる候補の採用は先着順（internal/detect の better/resolveOverlaps は
//     同点時に RuleID でしか比較しない）ため、順序保存は等価性の前提になる。
//  3. literals は各パターンの構文から導いた必要条件で、リテラルを 1 つも含まない行は
//     そのパターンが構造的にマッチし得ない（下の各グループのコメント参照）。
//     TestPhoneScanEquivalence が生成ケース・乱数ケースで「リテラル判定を挟んでも
//     結果が変わらない」ことを固定する。
func phoneRules() []Rule {
	// base は全エントリが共有するメタデータ（Patterns / PrefilterLiterals 以外）。
	base := Rule{
		ID:          "jp-phone-number",
		Description: "電話番号（携帯・固定・IP・国際表記）",
		Prefilter:   PrefilterDigit,
		// 「ファクス番号：(<市外局番>)…」「ファックス番号」は、カタカナの語が文脈語に無いと未知の採番ラベル（〜番号）と
		// みなされて棄却されていた（2026-11-23 に町の公式サイトのフッターで実測した見逃し。「FAX番号」は拾えていた）。
		Context: []string{"電話", "携帯", "連絡先", "tel", "phone", "fax", "mobile", "denwa", "ファクス", "ファックス"},
		// 桁ベースの区切りなし固定電話パターンは業務 ID・型番等と衝突しやすいため、
		// 金額・数量・連番 ID 文脈で棄却する。区切りあり携帯・区切りなし携帯・
		// 区切りあり固定・国際表記の 4 パターンは、汎用の負文脈クラス（金額・
		// カウンタ・汎用窓語）まで適用すると既存の検出挙動を落としかねないため
		// NegativeContextAdjacentLabelOnly に限定し、採番ラベル（型番・SKU 等）が
		// 値に直接隣接する場合だけ棄却する（既知FP: 「電話機SKU: 090-...」
		// 「電話API version: 03-...」。それ以外の検出挙動は維持する）。
		NegativeContext:      digitRuleNegativeContext,
		RequireContextWindow: digitRuleRequireContextWindow,
		Validate:             validPhone,
		// PhoneKind はフリーダイヤル等のサービス番号(0120/0800/0570/0990/0180)・
		// IP電話(050)・携帯(060/070/080/090)・国際表記・固定電話を判別し、
		// Reason.Kind に記録する（内訳は internal/rule/phone_kind.go）。
		// [rules] exclude_kinds で下位種別ごとに除外できる（既定は全種別検出）。
		Kind: PhoneKind,
	}

	groups := []phonePatternGroup{
		{
			// 区切りあり携帯・IP 電話（060/070/080/090/050）。3 文字目の "0" の直後は
			// 必ずハイフンなので "0-" が必須リテラルになる。
			literals: []string{"0-"},
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0-\d{4}-\d{4}`), Base: High, NegativeContextMode: NegativeContextAdjacentLabelOnly},
			},
		},
		{
			// 空白・ドット区切り携帯・IP 電話。3 文字目の "0" の直後は必ず
			// 半角スペースかドットなので "0 " または "0." が必須リテラルになる。
			literals: []string{"0 ", "0."},
			patterns: []Pattern{
				// ValidateLine の区切り集合から半角スペースを外し、ドットだけを見る。
				// この幅 1 ガードが本来狙っているのはバージョン文字列風の長いドット
				// 連結で、実際に回帰テストで固定されているのもドット形だけである
				// （TestNumericSeparatorVariantsRejectLongTokenPrefixes）。一方
				// スペースを含めると、箇条書き番号・表のセル番号のような 1 桁の
				// 数字が値の直前に来ただけで棄却されてしまう（1-3-4-4 という数字
				// グルーピングは現実の番号体系に無く、長いトークンの部分一致である
				// 可能性は低い。TestSpaceSeparatedPhoneAllowsSingleDigitPrefix）。
				// 以下のドット区切り固定電話・混在区切り固定電話も同じ理由で
				// スペースを外す。
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0[ .]\d{4}[ .]\d{4}`), Base: Medium,
					ValidateLine: rejectSeparatedDigitGroup(".", 1)},
			},
		},
		{
			// スラッシュ区切り携帯・IP 電話。3 文字目の "0" の直後は必ずスラッシュ。
			literals: []string{"0/"},
			patterns: []Pattern{
				// スラッシュは URL パス区切りとしても一般的で桁形状だけでは判別
				// できないため（"https://.../090/1234/5678"「api/v2/090/1234/5678」等）、
				// 他の区切りあり携帯パターンと異なり RequireContext を必須にして
				// 構造的に FP を避ける。
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0/\d{4}/\d{4}`), Base: Medium, RequireContext: true,
					ValidateLine: rejectSeparatedDigitGroup("/", 1)},
			},
		},
		{
			// 区切りなし携帯・IP 電話。区切り文字を持たないため強い必須リテラルが
			// 無い（"0" だけでは事前判定の意味がほとんど無い）。代わりに
			// internal/detect の patternGate が「連続 11 桁」を要求するため、
			// 数字の短い行はリテラル判定なしでも正規表現に到達しない。
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0\d{8}`), Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly},
			},
		},
		{
			// 区切りあり固定電話（市外局番 2〜5 桁）。末尾は 3〜4 桁を許容し、
			// フリーダイヤル・ナビダイヤル等の末尾 3 桁表記も拾う。区切りは
			// ハイフン 2 個で固定なので "-" が必須リテラル。
			literals: []string{"-"},
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}-\d{1,4}-\d{3,4}`), Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly},
				// 2026-12-02 に市の問い合わせ先で「TEL：<番号>FAX：<番号><アドレス>」（電話・FAX・メールが区切りなしで
				// 続く。1 文書に 38 行）を実測した。右の境界が英字なので上のパターンでは落ちていた。直後が連絡先の
				// ラベル語（FAX・TEL・Mail）か、メールアドレスのローカル部（英字で始まり @ まで）のときだけ拾う
				// （phoneGluedLabelRe。「03-1234-5678abc」のような英数字のトークンの途中は従来どおり拾わない）。
				{Re: phoneGluedLabelRe, Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly},
				// 同じ番号が区切りなしで 2 回続く形（「電話：<番号><番号>（代表）」。name_autoimprove_20261221.go。
				// 2026-12-21 に 104 文書で実測した見逃し）。1 つ目と 2 つ目を別々に報告する。
				{Re: phoneGluedRepeatFirstRe, Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly, ValidateLine: requirePhoneRepeatedAfter},
				{Re: phoneGluedRepeatSecondRe, Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly, ValidateLine: requirePhoneRepeatedBefore},
			},
		},
		{
			// ラベルの後ろの、区切りに空白・中黒が入った番号と、フリーダイヤルの 4-4-2 の区切り
			// （name_autoimprove_20261223.go。2026-12-23 に公開文書 7,528 件の人手確認で実測した見逃し）。
			literals: []string{"- ", " -", "・", "(", "0120-", " "},
			patterns: []Pattern{
				{Re: phoneSpacedLabeled20261223Re, Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly},
				{Re: phoneTollFree42Of20261223Re, Base: Medium, NegativeContextMode: NegativeContextAdjacentLabelOnly},
			},
		},
		{
			// ドット区切り固定電話（携帯のドット区切りパターン、上の
			// 空白・ドット区切り携帯・IP 電話に倣う）。区切りはドット 2 個で固定
			// なので "." が必須リテラル。validPhone は 10 桁でハイフン・空白の
			// いずれも含まない場合、区切りなし固定電話と同じ市外局番辞書
			// （dict.ValidAreaCode）照合に落ちる（strings.ContainsAny による
			// "-"/" " 判定にドットは該当しないため）。そのため、このパターン自体には
			// 市外局番の実在性検証を追加しなくても、ドット区切り表記は自動的に
			// 市外局番の実在性検証がかかる。
			literals: []string{"."},
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}\.\d{1,4}\.\d{3,4}`), Base: Medium,
					ValidateLine: rejectSeparatedDigitGroup(".", 1)},
			},
		},
		{
			// 混在区切り固定電話（ドット+ハイフン、ハイフン+ドット）。どちらの
			// 並びでもハイフンを 1 個必ず含むため "-" が必須リテラル（ドットも必須
			// だが、OR 条件のリテラル集合は 1 つに絞るほど強く効くため、コード行で
			// より出現しにくいハイフン側を選ぶ）。上のドット単独区切りパターンに
			// 倣い RequireContext なし・Base Medium とする。ただし、上のコメントに
			// ある「ドット単独区切りは自動的に市外局番辞書照合がかかる」仕組みには
			// 乗らない: validPhone は strings.ContainsAny(m, "- ") でハイフン・空白の
			// 有無だけを見て経路を分けるため、この混在形は必ずハイフンを含み、
			// 区切りあり表記と同じ緩い判定（2 桁目が 0 でないことのみ）の経路になる
			// （dict.ValidAreaCode は通らない）。桁構造自体が既に情報量の高い
			// シグナルであるため、他の区切りあり電話パターンと同水準の検証で許容する。
			literals: []string{"-"},
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}\.\d{1,4}-\d{3,4}`), Base: Medium,
					ValidateLine: rejectSeparatedDigitGroup(".-", 1)},
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}-\d{1,4}\.\d{3,4}`), Base: Medium,
					ValidateLine: rejectSeparatedDigitGroup(".-", 1)},
			},
		},
		{
			// 括弧市外局番（市外局番の直後に市内局番を括弧書き）。開き括弧が必須。
			literals: []string{"("},
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}\(\d{1,4}\)\d{4}`), Base: Medium},
			},
		},
		{
			// 括弧市外局番（市外局番全体を括弧で囲む表記）。値は必ず "(0" で始まる。
			literals: []string{"(0"},
			patterns: []Pattern{
				// 括弧の直後にハイフンを置く「(<市外局番>)-<n>-<n>」（2026-12-05 に自治体のオープンデータ CSV の電話番号の列で
				// 実測した見逃し。1 文書に 30 行）も許す。
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`\(0\d{1,4}\)(?:\s|-)?\d{1,4}-?\d{4}`), Base: Medium},
			},
		},
		{
			// 区切りなし固定電話（10 桁）。裸の \d{10} は型番・伝票番号等との
			// 衝突が非常に多く単独では出せないため、コンテキストキーワード必須
			// （RequireContext）にした上で validPhone が市外局番辞書
			// （dict.ValidAreaCode）で先頭一致の実在性を検証する。区切り文字を
			// 持たないため、上の区切りなし携帯と同じ理由でリテラル事前判定は置かず、
			// patternGate の「連続 10 桁」要求に任せる。
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{9}`), Base: Medium, RequireContext: true},
			},
		},
		{
			// 国際表記 +81。値は必ず "+81" で始まる。
			literals: []string{"+81"},
			patterns: []Pattern{
				{Re: dgNoDigitBeforeNoAlnumHyphenAfter(`\+81[- ]?\d{1,4}[- ]?\d{1,4}[- ]?\d{3,4}`), Base: High, NegativeContextMode: NegativeContextAdjacentLabelOnly},
			},
		},
	}

	rules := make([]Rule, 0, len(groups))
	for _, g := range groups {
		r := base
		r.PrefilterLiterals = g.literals
		r.Patterns = g.patterns
		rules = append(rules, r)
	}
	return rules
}

// rejectYearSequence は「2019 2020 2021 2022」のように、グラフの軸ラベル・表の見出しの連続した
// 西暦年（1900〜2099 年が 1 年ずつ増える 3 つ組）を 4-4-4 の空白区切りの番号と読んだ一致を棄却する
// （2026-10-31 02:00 に薬局チェーンの環境報告書 PDF で実測した jp-my-number の偽陽性）。
func rejectYearSequence(line string, start, end int) bool {
	f := strings.Fields(line[start:end])
	if len(f) != 3 {
		return true
	}
	prev := -1
	for _, w := range f {
		n, err := strconv.Atoi(w)
		if err != nil || n < 1900 || n > 2099 || (prev >= 0 && n != prev+1) {
			return true
		}
		prev = n
	}
	return false
}

// myNumberContext は jp-my-number のコンテキスト語。
var myNumberContext = []string{"マイナンバー", "個人番号", "mynumber", "my number", "my_number"}

// Builtin は組み込みルール一覧を返す。
func Builtin() []Rule {
	rules := []Rule{
		{
			ID:              "jp-my-number",
			Description:     "マイナンバー（個人番号）",
			Prefilter:       PrefilterDigit,
			Context:         myNumberContext,
			NegativeContext: digitRuleUnitAdjacentNegativeContext,
			Validate:        validMyNumber,
			Patterns: []Pattern{
				// rejectDaiGoNumber は古物商許可番号「第<12 桁>号」等の許可・登録番号の棄却
				// （2026-10-30 14:00 に企業サイトの古物商許可番号で偽陽性を実測した）。
				{Re: dgNoAlnumHyphen(`\d{12}`), Base: Medium,
					ValidateLine: allValidateLine(rejectNumericTokenPart, rejectHexDumpGroup, rejectDaiGoNumber, rejectHandleDigits, rejectSerialIDList, rejectZeroLedURLParamID, rejectConsecutiveTwoDigitRun, rejectTimestamp12, rejectChinesePhoneLabel)},
				// 前後にハイフンが続く場合はクレジットカード等の
				// 4-4-4-4 グループの一部とみなして除外する。
				{Re: dgNoAlnumHyphen(`\d{4}-\d{4}-\d{4}`), Base: Medium, ValidateLine: rejectTimestampFileName},
				// 空白区切り（4-4-4 / 6-6）。stripSeparators は元々半角スペースを
				// 除去するため Validate 側の変更は不要。
				// rejectNumericTokenPart・rejectHexDumpGroup・rejectLogTimestamp66 は
				// OSS コーパスで実測した偽陽性（小数部・識別子の一部・16 進ダンプ・
				// ログのタイムスタンプ）の棄却（digit_token_guard.go）。
				{Re: dgNoAlnumHyphen(`\d{4} \d{4} \d{4}`), Base: Medium,
					ValidateLine: allValidateLine(rejectSeparatedDigitGroup(" ", 4), rejectNumericTokenPart, rejectHexDumpGroup, rejectYearSequence, rejectSpacedNumberRow, rejectTimetableNumberRow)},
				{Re: dgNoAlnumHyphen(`\d{6} \d{6}`), Base: Medium,
					ValidateLine: allValidateLine(rejectSeparatedDigitGroup(" ", 6), rejectNumericTokenPart, rejectHexDumpGroup,
						rejectLogTimestamp66(myNumberContext))},
				// ドット区切り（6-6）。「値 = 123456.000007」のような小数リテラルと
				// 区別できないため、上の空白区切りと異なり RequireContext を必須に
				// する（以下のスラッシュ・括弧区切りも同じ理由で必須にする）。Base は
				// 新表記ゆれとして Medium に据え置く。
				{Re: dgNoAlnumHyphen(`\d{6}\.\d{6}`), Base: Medium, RequireContext: true, RequireContextWindow: digitRuleRequireContextWindow,
					ValidateLine: rejectSeparatedDigitGroup(".", 6)},
				// スラッシュ区切り（6-6）。stripSeparators にスラッシュを追加済み
				// なので、区切りを除いた 12 桁でそのまま検査用数字が検証される。
				{Re: dgNoAlnumHyphen(`\d{6}/\d{6}`), Base: Medium, RequireContext: true, RequireContextWindow: digitRuleRequireContextWindow,
					ValidateLine: rejectSeparatedDigitGroup("/", 6)},
				// 括弧区切り（前半 6 桁を丸括弧書き）。dgNoAlnumHyphen の境界ガードが
				// 開き括弧の直前の英数字（"func(123456)000007" のような関数呼び出し
				// 風の表記）を除外するため、数式・関数呼び出しとの衝突は構造的に
				// 避けられる。
				{Re: dgNoAlnumHyphen(`\(\d{6}\)\d{6}`), Base: Medium, RequireContext: true, RequireContextWindow: digitRuleRequireContextWindow},
			},
		},
	}
	// jp-phone-number は「マッチに必ず含まれるリテラル」ごとに複数エントリへ
	// 分割する（理由と等価性の根拠は phoneRules のコメント）。同一 ID の複数
	// エントリは jp-address と同じ扱いで両立する。ルール間の相対順序を変えない
	// よう、元の定義位置（jp-my-number の直後）にそのまま挿入する。
	rules = append(rules, phoneRules()...)
	rules = append(rules, []Rule{
		{
			ID:              "jp-postal-code",
			Description:     "郵便番号",
			Prefilter:       PrefilterDigit,
			Context:         []string{"郵便番号", "郵便", "住所", "postal", "zipcode", "zip code", "〒"},
			NegativeContext: digitRuleUnitAdjacentNegativeContext,
			// RequireContextWindow: 未設定（行全体探索）だと、廃番の品番のような
			// NNN-NNNN 形式の数字列が、行のずっと離れた場所にある「郵便」の
			// 部分一致だけで Medium 成立してしまっていた（#54）。他の digit 系
			// RequireContext ルール（jp-bank-account 等）と同じ
			// digitRuleRequireContextWindow に揃える。
			RequireContextWindow: digitRuleRequireContextWindow,
			// 7 桁完全一致（ビットセット生成済みのとき。未生成なら上位 3 桁実在チェック）。
			Validate: dict.ValidPostalCode,
			Patterns: []Pattern{
				// 「〒<3 桁> - <4 桁>」のようにハイフンの前後に空白 1 つが入る表記も許す（2026-12-03 に企業の
				// 所在地で実測した見逃し。〒 の直後に限るので、数式・範囲の「100 - 2000」は通らない）。
				{Re: dg(`〒\s?\d{3}(?:-| - | -|- )?\d{4}`), Base: High},
				// dgNoAlnumHyphen で英数字・ハイフン連結トークンの内部を除外する
				// （型番やリビジョン番号のような、英数字とハイフンで連結された長い
				// トークンから 3-4 桁部分だけを郵便番号として切り出さないため）。
				{Re: dgNoAlnumHyphen(`\d{3}-\d{4}`), Base: Medium, RequireContext: true},
				// ハイフンなし裸 7 桁。桁数のみでは業務 ID 等と衝突しやすいため
				// コンテキストを必須とし、Validate（dict.ValidPostalCode）が
				// 7 桁完全一致でビットセットに対して実在性を検証するため、
				// パターン固有の追加検証は不要。
				{Re: dg(`\d{7}`), Base: Medium, RequireContext: true},
			},
		},
		{
			// 〒 と実在の地名にはさまれた、実在一覧に無い郵便番号（name_autoimprove_20261224.go。上のエントリは
			// 7 桁完全一致を必須にするので、同じ ID の別エントリに分ける）。
			ID:          "jp-postal-code",
			Description: "郵便番号",
			Prefilter:   PrefilterDigit,
			Patterns: []Pattern{
				{Re: postalBeforePlace20261224Re, Base: High, Validate: notDummyPostal, ValidateLine: realPlaceAfterPostal},
				// 〒もラベルも無い「<3 桁>-<4 桁> <都道府県><市区町村>」（name_autoimprove_20261227.go）。
				{Re: postalBeforePrefecture20261227Re, Base: High, Validate: dict.ValidPostalCode, ValidateLine: realPlaceAfterPostal},
			},
		},
		{
			// 数字番地（マーカー付き / ダッシュ連結のみ）。漢数字番地は Prefilter が
			// 異なる（数字を含まない行もありうる）ため、同一 ID "jp-address" の
			// 第 2 エントリとして下に分けて定義する（detect.New は ID セットで
			// disable 判定するため、同一 ID の複数エントリは両立する）。
			ID:          "jp-address",
			Description: "住所（都道府県〜番地）",
			Prefilter:   PrefilterDigit,
			Context:     []string{"住所", "所在地", "自宅", "address", "居住"},
			Patterns: []Pattern{
				// マーカー付き番地（丁目/番/号）。既存どおり緩いギャップを許す
				// （マーカー自体が強いシグナルのため誤検出リスクが低い）。
				// 町名と丁目の間の空白 1 つ（「<県><市><町名> 1丁目5-1」。2026-11-30 に市役所の所在地で
				// 実測した見逃し）も許す。丁目は強いマーカーなので、空白の後が「<数字>丁目」のときに限る。
				// 郡と町村の間の空白 1 つ（「<県><郡> <町><町名><番地>」。2026-12-05 に役場の所在地で実測した見逃し）も
				// 許す（addressGunSpace）。
				{Re: regexp.MustCompile(
					`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)` + addressGunSpace +
						`[` + kanji + hiragana + katakana + `0-9A-Za-z]{1,20}?[市区町村]` +
						`[` + kanji + hiragana + katakana + `0-9-]{0,30}?` +
						`(?:` + banchiMarked + `|[` + kanji + katakana + `][ 　]\d{1,4}丁目(?:\d{1,4}番地?(?:の?\d{1,4})?号?|\d{1,4}号|\d{1,4}(?:-\d{1,4})+)?))`,
				), Base: High},
				// マーカーなしダッシュ連結（2-1-5 等）。市区町村直後の助詞「で・に・
				// は・を」を挟んだスコア表記・ISO 日付の誤検出を避けるため、
				// ギャップを助詞抜き文字クラスに制限し、さらに末尾が実在する
				// 暦日形（YYYY-MM-DD）なら Validate で棄却する。郡と町村の間の空白 1 つも許す（addressGunSpace）。
				{Re: regexp.MustCompile(
					`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)` + addressGunSpace +
						`[` + kanji + hiragana + katakana + `0-9A-Za-z]{1,20}?[市区町村]` +
						`[` + kanji + hiraganaNoParticle + katakana + `0-9-]{0,30}?` +
						banchiDash + `)`,
				), Base: High, Validate: notCalendarDateBanchi},
				// 町名と番地の間の空白 1 つ（「<県><郡><町><町名> 360-1」「<都><市><町名> 2-2」）。2026-12-01 に
				// 公開文書 2,118 件の人手確認で、役所・大学の所在地に 31 か所あり全モードで見逃していたのを実測した。
				// 空白の前を漢字・カタカナの町名に限り、市区町村の直後が実在の町字名で始まること
				// （notCalendarDateBanchiAndRealTown）を要求する（「<区>大会 3-1」のような得点は通さない）。
				{Re: regexp.MustCompile(
					`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)` +
						`[` + kanji + hiragana + katakana + `0-9A-Za-z]{1,20}?[市区町村]` +
						`[` + kanji + katakana + `]{1,12}[ 　]` +
						banchiDash + `)(?:$|[^0-9-])`,
				), Base: High, Validate: notCalendarDateBanchiAndRealTown},
				// 〒 の直後の、ひらがなで始まる町名・番地に建物名が直結する所在地（name_autoimprove_20261224.go）。
				{Re: addressAfterPostal20261224Re, Base: Medium, Validate: dict.MunicipalityThenTownMatch},
				// 同じ形で、町名の途中に「が」「の」「ケ」「ヶ」「ツ」「ッ」を含むもの（「<都><区>霞が関 3-2-6」「<市>丸の内 1-2-3」）。
				// 2026-12-08 に公開文書 4,676 件の人手確認で、団体の所在地の PDF に 3 か所あり全モードで見逃していたのを
				// 実測した。町名の先頭と空白の直前は漢字・カタカナに限り、実在の町字名で始まることを同じ Validate で要求する。
				{Re: regexp.MustCompile(
					`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)` +
						`[` + kanji + hiragana + katakana + `0-9A-Za-z]{1,20}?[市区町村]` +
						`[` + kanji + katakana + `]{1,6}[がのケヶツッ][` + kanji + katakana + `]{1,6}[ 　]` +
						banchiDash + `)(?:$|[^0-9-])`,
				), Base: High, Validate: notCalendarDateBanchiAndRealTown},
				// 都道府県・市区町村・町名の間を空白 1 つで区切った住所（「〒<郵便番号><県> <市> <町名><番地>」。
				// name_autoimprove_20261218.go。2026-12-18 に公開文書 5,316 件の人手確認で実測した見逃し）。
				{Re: addressSpacedComponentsRe, Base: High, Validate: validSpacedComponentAddress},
				// 町名の読みがなの括弧をはさんだ住所（「<県><市><町名>（<よみ>）185-10」）と、京都市の通り名の住所
				// （「京都市<区><通り名>通<通り名>下る<町名>939」）。name_autoimprove_20261222.go。2026-12-22 に公開文書
				// 17,773 件の人手確認で実測した見逃し。
				{Re: addressTownReadingParen20261222Re, Base: High, Validate: notCalendarDateBanchi},
				{Re: addressKyotoStreet20261222Re, Base: High},
			},
		},
		{
			// 漢数字番地（神南一丁目十九番十一号 等）。ASCII 数字を含まない行にも
			// マッチさせる必要があるため、既存の PrefilterDigit ではなく
			// PrefilterCJK + 都道府県リテラルで別途プリフィルタする。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"都", "道", "府", "県"},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Patterns: []Pattern{
				{Re: regexp.MustCompile(
					`((?:北海道|東京都|京都府|大阪府|[` + kanji + `]{2,3}県)` +
						`[` + kanji + hiragana + katakana + `0-9A-Za-z]{1,20}?[市区町村]` +
						`[` + kanji + hiragana + katakana + `0-9-]{0,30}?` +
						banchiKanji + `)`,
				), Base: High},
			},
		},
		{
			// 都道府県なしラベル付き住所（jp-address 第 3 エントリ）。既定プロファイル
			// 唯一の住所 FN（例:「住所: 渋谷区神南1-2-3」）を解消する。jp-pii-detector:ignore
			// 都道府県プレフィクス必須の上記 2 エントリでは拾えず、high-recall 限定の
			// jp-address-high-recall でしか拾えなかった。jp-address-high-recall を参考にしつつ
			// ラベル必須化・市区町村辞書ゲートで既定プロファイルでも安全に使えるよう
			// 厳しくする（設計の詳細は addressLabeledPrefix 等のコメント参照）。
			//
			// twin パターン（マーカー付き番地形・ダッシュ番地形の両方に High/Medium
			// の 2 枚組）が必須である理由: high-recall プロファイルでは同じ入力に
			// jp-address-high-recall の High twin も発火しうる。resolveOverlaps の
			// 優先順位は (1)Confidence → (2)内部スコア（高再現率ルールは
			// finalizeFindingScore で -20 の prior）の順であるため、この新エントリも
			// High まで昇格できる twin にしておけば、High 同士の比較で prior の無い
			// jp-address 側が常に勝ち、low/medium/high-recall の 3 プロファイル全部で
			// ルール帰属が安定する。この新エントリが Medium 止まりだと、high-recall
			// プロファイルでの帰属が jp-address-high-recall に化けてしまい評価が壊れる
			// （corpusv2 側の対応する合成ポジティブは、この第 3 エントリと重複しない
			// ラベルなし形へ変更済み。internal/corpusv2/corpusv2.go 参照）。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterDigit,
			PrefilterLiterals: []string{"住所", "所在地", "自宅", "居住", "address", "〒", "本社", "本店", "支社", "支店", "事務所", "営業所", "事業所"},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Validate:          addressLabeledMunicipalityValid,
			Patterns: []Pattern{
				// マーカー付き番地（丁目/番/号）。High 側は市区町村マッチ直後の
				// ギャップが ABR 町字マスター由来の実在町字名で始まる場合だけ
				// Pattern.Validate を通過する（jp-address-high-recall と同じ
				// 町字辞書昇格 twin）。
				{Re: addressLabeledMarkedRe, Base: High, Validate: dict.MunicipalityThenTownMatch},
				{Re: addressLabeledMarkedRe, Base: Medium},
				// マーカーなしダッシュ連結。High/Medium 双方に notCalendarDateBanchi
				// （ISO 日付誤検出の棄却）を適用し、High 側だけはさらに
				// dict.MunicipalityThenTownMatch も満たす場合に限る
				// （notCalendarDateBanchiAndRealTown、jp-address-high-recall と
				// 同じ AND 合成。理由は同関数のコメント参照）。
				{Re: addressLabeledDashRe, Base: High, Validate: notCalendarDateBanchiAndRealTown},
				{Re: addressLabeledDashRe, Base: Medium, Validate: notCalendarDateBanchi},
			},
		},
		{
			// 「〒<郵便番号> <都道府県>?<市区町村><町名><数字>」の、番地が数字だけの形
			// （jp-address 第 4 エントリ）。2026-11-27 に公開文書の所在地で「〒<郵便番号> <県><市><町名><2 桁の数字>」
			// 「〒<郵便番号> <県><郡><町>大字<字名><2 桁の数字>」「〒<郵便番号> <市><字名><4 桁の数字>」の見逃しを実測した。
			// 丁目・番・号もダッシュも無いので、郵便番号の直後に限り、町名に助詞・ひらがなを含まず、
			// 数字の直後が行末・空白・括弧・読点のときだけ採る。実在の市区町村名を含むこと（辞書）を要求する。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterDigit,
			PrefilterLiterals: []string{"〒", "住所", "所在地", "本社", "本店"},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Validate:          dict.MunicipalitySuffixMatch,
			Patterns: []Pattern{
				{Re: addressPostalBareNumberRe, Base: Medium},
			},
		},
		{
			// 都道府県もラベルも無く、直後に電話番号が続く住所（address_autoimprove_20261225.go）。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterDigit,
			PrefilterLiterals: []string{"市", "区", "郡"},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Validate:          validBareCityAddress,
			Patterns: []Pattern{
				{Re: addressBareCityPhone20261225Re, Base: High, ValidateLine: allValidateLine(rejectPublicHousingName, rejectNumberedFacility, rejectAddressReportTitle)},
				// 「<施設名>(<市><町名><番地>)電話:…」（address_autoimprove_20261226.go）。
				{Re: addressBareCityParenPhone20261226Re, Base: High, ValidateLine: allValidateLine(rejectPublicHousingName, rejectNumberedFacility, rejectAddressReportTitle)},
			},
		},
		{
			// 北海道の農村部の、線の番号で書く住所（address_autoimprove_20261226.go）。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterDigit,
			PrefilterLiterals: []string{"北海道"},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Validate:          dict.MunicipalitySuffixMatch,
			Patterns: []Pattern{
				{Re: addressHokkaidoLine20261226Re, Base: High},
			},
		},
		{
			// 文の中の「<都道府県><市><町名><番地>です」（name_autoimprove_20261228.go）。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterDigit,
			PrefilterLiterals: []string{"です", "にて", "にある", "に所在", "にあり"},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Validate:          dict.MunicipalitySuffixMatch,
			Patterns:          []Pattern{{Re: addressSentence20261228Re, Base: High}},
		},
		{
			// 都道府県・市区町村・町名・番地を空白で区切った住所（address_autoimprove_20261230.go）。
			ID:                "jp-address",
			Description:       "住所（都道府県〜番地）",
			Prefilter:         PrefilterDigit,
			PrefilterLiterals: []string{"都 ", "道 ", "府 ", "県 "},
			Context:           []string{"住所", "所在地", "自宅", "address", "居住"},
			Validate:          validSpacedAddress20261230,
			Patterns:          []Pattern{{Re: addressSpaced20261230Re, Base: High}},
		},
		{
			ID:          "jp-address-high-recall",
			Description: "住所（都道府県なし・高再現率）",
			Prefilter:   PrefilterDigit,
			Context:     []string{"住所", "所在地", "勤務地", "勤務先", "自宅", "address"},
			// 市区町村として辞書に実在しない語（「通学区域」等の一般語尾）を
			// municipality と誤認した検出を棄却する。既定の jp-address には
			// 付けない（郡省略・表記揺れで実在住所を drop する FN リスクが
			// 高再現率でない既定ルールでは相対的に大きいため）。
			Validate: dict.MunicipalitySuffixMatch,
			Patterns: []Pattern{
				// 同一正規表現の 2 枚組（twin）: 市区町村マッチ直後のギャップが
				// ABR 町字マスター由来の実在町字名で始まれば High、そうでなければ
				// 従来どおり Medium のまま拾う（resolveOverlaps が同一スパンで
				// 信頼度の高い High を残す）。町字辞書は昇格専用のエビデンスで
				// あり、不一致は棄却ではなく Medium への据え置きにしかならない
				// ため recall には影響しない（dict.MunicipalityThenTownMatch の
				// コメント参照）。
				{Re: addressHighRecallMarkedRe, Base: High, Validate: dict.MunicipalityThenTownMatch, ValidateLine: allValidateLine(rejectAddressNonAddressNumber, rejectStatTableChome, rejectNumberedFacility, rejectChomePlaceName, rejectAddressReportTitle)},
				{Re: addressHighRecallMarkedRe, Base: Medium, ValidateLine: allValidateLine(rejectAddressNonAddressNumber, rejectStatTableChome, rejectNumberedFacility, rejectChomePlaceName, rejectAddressReportTitle)},
				// マーカーなしダッシュ連結にも同じ twin 方式を適用する。High 側の
				// Validate は notCalendarDateBanchiAndRealTown（notCalendarDateBanchi と
				// dict.MunicipalityThenTownMatch の AND 合成）を使い、ISO 日付棄却が
				// High 側でも失われないようにする（経緯・理由は
				// addressHighRecallDashRe・notCalendarDateBanchiAndRealTown 各コメント参照）。
				{Re: addressHighRecallDashRe, Base: High, Validate: notCalendarDateBanchiAndRealTown, ValidateLine: allValidateLine(rejectPublicHousingName, rejectNumberedFacility, rejectAddressReportTitle)},
				{Re: addressHighRecallDashRe, Base: Medium, Validate: notCalendarDateBanchi, ValidateLine: allValidateLine(rejectPublicHousingName, rejectNumberedFacility, rejectAddressReportTitle)},
			},
		},
		{
			// 漢数字番地・都道府県なし（神南一丁目十九番十一号 等。高再現率）。
			// 既定 jp-address が漢数字用に同一 ID の第 2 エントリを持つのと同じ
			// 手法で、ASCII 数字を含まない行にもマッチさせるため PrefilterDigit
			// ではなく PrefilterCJK + 市区町村リテラルで別途プリフィルタする。
			// ダッシュ形は持たない（漢数字表記では実質使われないため。banchiKanji
			// のコメント参照）。
			ID:                "jp-address-high-recall",
			Description:       "住所（都道府県なし・高再現率）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"市", "区", "町", "村"},
			Context:           []string{"住所", "所在地", "勤務地", "勤務先", "自宅", "address"},
			Validate:          dict.MunicipalitySuffixMatch,
			Patterns: []Pattern{
				// マーカー付き twin と同じ手法（上記コメント参照）。
				{Re: addressHighRecallKanjiRe, Base: High, Validate: dict.MunicipalityThenTownMatch, ValidateLine: allValidateLine(rejectAddressNonAddressNumber, rejectChomePlaceName, rejectAddressReportTitle)},
				{Re: addressHighRecallKanjiRe, Base: Medium, ValidateLine: allValidateLine(rejectAddressNonAddressNumber, rejectChomePlaceName, rejectAddressReportTitle)},
			},
		},
		{
			ID:          "email-address",
			Description: "メールアドレス",
			Prefilter:   PrefilterAt,
			// 「<ローカル部>[at]<ドメイン>」は「@」を含まないので、括弧付きの at がある行も走査する。
			PrefilterAtAlt: HasBracketAtToken,
			Validate:       validEmail,
			Patterns: []Pattern{
				// Unicode Letter/Number を含む右境界ガードを捕捉グループの外に置き、
				// user@gmail.com_suffix / user@gmail.com+suffix のように直後が
				// 英数字・_ % + - : で続く（メールアドレスの一部ではない）部分一致を
				// 棄却する。Unicode 文字も境界にしないため、EAI/confusable 候補の
				// ASCII 接尾部だけを通常メールとして報告しない。`:` は
				// git@github.com:owner/repo.git のような
				// scp 形式の SSH URL をメールとして切り出さないために含める。
				// `.` は除外集合に含めないため、文末ピリオド
				// （…は user@example.com.）は従来どおり検出できる。
				//
				// ValidateLine は URL のユーザー情報（"http://gopher@test.com"、
				// "ssh://git@github.com/user/repo"）を棄却する（OSS コーパスでの実測。
				// digit_token_guard.go の rejectURLUserinfo 参照）。
				{Re: emailASCIIRe, Base: High, ValidateLine: allValidateLine(rejectURLUserinfo, rejectFediverseHandle, rejectEAIDomainContinuation, rejectEmailFormExample, rejectIAMGroupMember, rejectGluedPhoneLocal)},
				// 電話番号の直後に区切りなしで続くアドレス（email_international.go の emailGluedPhoneRe）。
				{Re: emailGluedPhoneRe, Base: High, ValidateLine: allValidateLine(rejectURLUserinfo, rejectEAIDomainContinuation, rejectEmailFormExample, rejectIAMGroupMember)},
				// 「E-Mail...<アドレス>」（点の並びのリーダーの直後のアドレス。name_autoimprove_20261215.go の emailDotLeaderRe）。
				{Re: emailDotLeaderRe, Base: High, ValidateLine: allValidateLine(rejectURLUserinfo, rejectEAIDomainContinuation, rejectEmailFormExample, rejectIAMGroupMember)},
				// 「Mail：<アドレス>TEL：<電話番号>」（アドレスの直後に区切りなしで次の項目のラベルが続く形。
				// name_autoimprove_20261217.go の emailGluedLabelRe）。
				{Re: emailGluedLabelRe, Base: High, ValidateLine: allValidateLine(rejectURLUserinfo, rejectEmailFormExample, rejectIAMGroupMember)},
				// 「<ローカル部>*<ドメイン>（*を@に置き換えてください）」（email_obfuscated.go）。
				{Re: emailStarObfuscatedRe, Base: High, ValidateLine: allValidateLine(requireStarInstruction, rejectEmailFormExample)},
				// 「<ローカル部>[at]<ドメイン>」「<ローカル部>（アットマーク）<ドメイン>」（email_obfuscated.go）。
				{Re: emailBracketAtRe, Base: High, ValidateLine: rejectEmailFormExample},
				// 「<ローカル部>(a)<ドメイン>」（name_autoimprove_20261224.go。2026-12-24 に実測した見逃し）。
				{Re: emailParenA20261224Re, Base: High, ValidateLine: rejectEmailFormExample},
				// 「<ローカル部>_AT_<ドメイン>（_AT_→@）」（name_autoimprove_20261219.go。置き換えの指示がある行だけ）。
				{Re: emailUnderscoreAtRe, Base: High, ValidateLine: allValidateLine(requireUnderscoreAtInstruction, rejectEmailFormExample)},
			},
		},
		{
			// EAI（国際化メールアドレス）は高再現率モードでのみ有効。
			// 日本語を含む候補と IANA TLD 実在確認に限定し、まず安全側から導入する。
			ID:          "email-address-eai",
			Description: "メールアドレス（EAI・高再現率）",
			Prefilter:   PrefilterAt,
			Validate:    validEAIEmail,
			Patterns: []Pattern{
				{Re: emailEAIRe, Base: High, Validate: func(v string) bool { return notPlaceholderEAILocal(v) && notProseEAILocal(v) }},
			},
		},
		{
			// Unicode confusable は ASCII 中心のメール候補だけを高再現率モードで
			// 検査する。全行の汎用正規化には加えず、位置保存不変条件を維持する。
			ID:          "email-address-confusable",
			Description: "メールアドレス（Unicode confusable・高再現率）",
			Prefilter:   PrefilterAt,
			Validate:    validConfusableEmail,
			Patterns: []Pattern{
				{Re: emailConfusableRe, Base: High},
			},
		},
		{
			ID:              "credit-card",
			Description:     "クレジットカード番号（Luhn + ブランドプレフィックス + 公知テストPAN除外）",
			Prefilter:       PrefilterDigit,
			Context:         []string{"クレジット", "カード番号", "credit", "card"},
			NegativeContext: digitRuleUnitAdjacentNegativeContext,
			Validate: func(m string) bool {
				return validCardGrouping(m) && notLocalPhonePair(m) && checksum.CreditCard(stripSeparators(m))
			},
			// パターンを 2 つに分ける理由:
			//  1) 区切りなし・区切りあり両方を拾うが、直前がスラッシュの
			//     数字列（URL パスの記事 ID 等）は誤検出を避けるため除外する。
			//  2) 区切り（- または空白）を 1 つ以上含むカード番号は、直前が
			//     スラッシュでも拾う（区切り付きの数字列はまず URL ID ではない）。
			// この割り切りにより、スラッシュ直後の「区切りなし」カード番号は
			// 検出できないが、URL の記事 ID と区別できないため意図的に許容する。
			Patterns: []Pattern{
				// ValidateLine は OSS コーパスで実測した偽陽性（小数部・識別子の
				// 一部・16 進ダンプ）の棄却（digit_token_guard.go）。
				// URL の中の識別子（「https://…/<略称>.<14 桁>」。2026-12-23 に論文の注の書誌 URL で実測した偽陽性）も棄却する。
				{Re: dgNoSlashAlnumHyphen(`\d(?:[- ]?\d){12,18}`), Base: High,
					ValidateLine: allValidateLine(rejectNumericTokenPart, rejectHexDumpGroup, rejectDigitsInURL, rejectProductID)},
				{Re: dgNoAlnumHyphen(`\d(?:[- ]?\d){0,5}[- ]\d(?:[- ]?\d){6,17}`), Base: High,
					ValidateLine: allValidateLine(rejectNumericTokenPart, rejectHexDumpGroup)},
			},
		},
		{
			ID:          "jp-drivers-license",
			Description: "運転免許証番号",
			Prefilter:   PrefilterDigit,
			Context: []string{"免許", "driver_license", "drivers_license", "driver's license",
				"drivers license", "driver license", "license no", "license number", "licence"},
			NegativeContext:      digitRuleNegativeContext,
			RequireContextWindow: digitRuleRequireContextWindow,
			Validate:             validDriversLicense,
			Patterns: []Pattern{
				// rejectPermitWordPrefixed は「<県>公安委員会許可<12 桁>号」の棄却（2026-12-19 に実測）。
				{Re: dg(`\d{12}`), Base: High, RequireContext: true, ValidateLine: allValidateLine(rejectPermitNumberDaiGo, rejectPermitWordPrefixed)},
				// ハイフン区切り（4-4-4）。dgNoAlnumHyphen で UUID 等のハイフン区切り
				// トークンの内部を除外する（dg ではなく my-number と同じ境界ガード）。
				{Re: dgNoAlnumHyphen(`\d{4}-\d{4}-\d{4}`), Base: High, RequireContext: true},
				// ドット区切り（4-4-4）。このルールは Base High だが、新表記ゆれ形は
				// Base Medium に据え置き、High帯キャリブレーション（validate だけで
				// 精度が出る場合に限り High とする方針）を守る。ValidateLine は
				// 自身の内部グループと同じ幅（4 桁）の隣接ドット区切りグループが
				// あれば、より長い数字列の一部とみなして棄却する
				// （my-number の 4-4-4 空白区切りパターンと同じ手法）。
				{Re: dg(`\d{4}\.\d{4}\.\d{4}`), Base: Medium, RequireContext: true,
					ValidateLine: rejectSeparatedDigitGroup(".", 4)},
				// 半角スペース区切り（4-4-4、「免許証番号 <4桁> <4桁> <4桁>」）。
				// ドット区切りと同じく Base Medium・文脈必須とし、前後に同じ幅の
				// 空白区切りグループが続く長い数字列（カード番号など）の一部は
				// ValidateLine で棄却する。
				{Re: dg(`\d{4} \d{4} \d{4}`), Base: Medium, RequireContext: true,
					ValidateLine: allValidateLine(rejectSeparatedDigitGroup(" ", 4), rejectNumericTokenPart, rejectHexDumpGroup, rejectYearSequence)},
			},
		},
		{
			ID:              "jp-passport",
			Description:     "旅券（パスポート）番号",
			Prefilter:       PrefilterDigit,
			Context:         []string{"パスポート", "旅券", "passport"},
			NegativeContext: digitRuleUnitAdjacentNegativeContext,
			Validate:        validPassport,
			Patterns: []Pattern{
				// 英字 2 桁と数字 7 桁の間の半角スペースは任意（例: "AB 1234567"）。
				// 英字は小文字表記（ab1234567 等）も許容する（#42 プローブ FN 解消）。
				{Re: ag(`[A-Za-z]{2} ?\d{7}`), Base: High, RequireContext: true,
					ValidateLine: rejectSeparatedDigitGroup(" ", 1)},
			},
		},
		{
			ID:                   "jp-pension-number",
			Description:          "基礎年金番号",
			Prefilter:            PrefilterDigit,
			Context:              []string{"年金", "pension", "nenkin"},
			NegativeContext:      digitRuleNegativeContext,
			RequireContextWindow: digitRuleRequireContextWindow,
			Validate:             validPensionNumber,
			Patterns: []Pattern{
				// ハイフン・半角スペースいずれの区切りも許容する（Validate は
				// stripSeparators で区切り文字を除いた上で判定する）。
				{Re: dg(`\d{4}[- ]?\d{6}`), Base: High, RequireContext: true,
					ValidateLine: allValidateLine(rejectSeparatedDigitGroup(" ", 1), rejectTollNumber, rejectDigitsInURL, rejectUnderscoreJoinedDigits, rejectPhoneTopicNumber)},
				// ドット区切り（4-6）。既存のハイフン・空白区切りは書式自体の
				// 情報量が高く Base High だが、ドット区切りは小数点のようにも
				// 見えるため新表記ゆれとして Base Medium に据え置く。
				// stripSeparators は既にドットを除去するため validPensionNumber の
				// AllSame 判定はそのまま効く。
				{Re: dg(`\d{4}\.\d{6}`), Base: Medium, RequireContext: true,
					ValidateLine: rejectSeparatedDigitGroup(".", 1)},
			},
		},
		{
			ID:          "jp-residence-card",
			Description: "在留カード番号・特別永住者証明書番号",
			Prefilter:   PrefilterDigit,
			// 特別永住者証明書番号は在留カードと同一形式（英字2+数字8+英字2）のため
			// パターンは共用し、Context に特別永住者証明書関連の語を追加して拾う。
			Context: []string{"在留", "residence card", "zairyu",
				"特別永住", "特別永住者証明書", "永住者証明書", "special permanent"},
			NegativeContext: digitRuleUnitAdjacentNegativeContext,
			Validate:        validResidenceCard,
			Patterns: []Pattern{
				// 英字は小文字表記（ab12345678cd 等）も許容する（#42 プローブ FN 解消）。
				{Re: ag(`[A-Za-z]{2}\d{8}[A-Za-z]{2}`), Base: High, RequireContext: true},
			},
		},
		{
			ID:          "jp-bank-account",
			Description: "銀行口座番号",
			Prefilter:   PrefilterDigit,
			Context:     []string{"口座", "普通預金", "当座預金", "支店番号", "account number", "account_no", "bank account", "kouza"},
			// 実在の銀行・信用金庫・労働金庫名（"三菱UFJ銀行" 等）を辞書照合で
			// 検証し、既存の 8 語 Context だけでは拾えない「銀行名＋支店＋
			// 普通/当座」のような典型的な記載形式（例: [銀行名] 渋谷支店
			// 普通 [7桁の口座番号]）を検出可能にする。1,100 語規模の辞書を
			// Context の線形走査に混ぜないため、bankNameSuffixes の安価な
			// リテラルゲートを通過した行だけ bankNameCandidateRe を評価する
			// （詳細は internal/dict/bank_names.go・docs/development.md）。
			// 注: このコメント自体が dogfooding で自己検出されないよう、
			// 具体的な銀行名・口座番号の実値は書かない。
			ContextPatterns: []ContextPattern{
				{Re: bankNameCandidateRe, Validate: dict.IsBankName, ValidateSuffixes: true, Literals: bankNameSuffixes},
				{Re: bankCodeAccountRe, Validate: dict.ValidBankCode},
			},
			NegativeContext:      digitRuleNegativeContext,
			RequireContextWindow: digitRuleRequireContextWindow,
			Validate:             validBankAccount,
			Patterns: []Pattern{
				{Re: dg(`\d{7}`), Base: Medium, RequireContext: true, ValidateLine: allValidateLine(rejectYuchoAccountSuffix, rejectPagerDigits, rejectBankFeeItemRow, rejectAlnumHyphenPrefixedID, rejectDaiGoNumber)},
				// 空白・スラッシュ区切り（3+4）。normalize.Line が全角スラッシュ
				// 「／」を半角へ畳むため、この 1 パターンで両表記に対応する。
				// validBankAccount は区切り文字を含む生のマッチ文字列に対して
				// AllSame を判定するため、区切りを挟むと全桁同一ダミー
				// （"口座番号 000 0000" 等）を取りこぼす。区切りを除いてから
				// 同じ判定を行う Pattern.Validate を追加する
				// （validPensionNumber 等と同じ手法）。
				{Re: dg(`\d{3}[ /]\d{4}`), Base: Medium, RequireContext: true,
					Validate:     func(m string) bool { return !checksum.AllSame(stripSeparators(m)) },
					ValidateLine: allValidateLine(rejectSeparatedDigitGroup(" /", 3, 4), rejectPhoneContinuation)},
			},
		},
		{
			ID:          "jp-yucho-account",
			Description: "ゆうちょ銀行 記号番号",
			Prefilter:   PrefilterDigit,
			// 「通帳」「貯金」はゆうちょの公式用語（通帳記号・通帳番号・貯金
			// 記号）由来。負文脈の採番ラベル接尾辞ヒューリスティック
			// （internal/detect/negative_context.go の hasNumberingSuffixBefore）は
			// 「〜番号」ラベルを抑制対象とみなすため、これらが Context に
			// 無いと「通帳番号: [番号]」のような正当なラベル付きの値が保護規則
			// （ラベル近傍に自ルールの正文脈語があれば抑制しない）から漏れて
			// 誤って棄却される。値の形状（記号 1XXX0）と検査数字の検証が既に
			// 厳しいため、語を広げても FP リスクは小さい。
			Context: []string{"ゆうちょ", "郵便貯金", "記号", "日本郵政", "郵便局", "通帳", "貯金", "yucho", "japan post", "japan post bank"},
			// 銀行名候補の専用経路は「ゆうちょ銀行」表記だけを文脈として使う。
			// 任意の銀行名は通常の銀行口座ルール（jp-bank-account）側の文脈で扱う。
			ContextPatterns: []ContextPattern{
				{Re: bankNameCandidateRe, Validate: isYuchoBankName, ValidateSuffixes: true, Literals: bankNameSuffixes},
			},
			NegativeContext:      digitRuleNegativeContext,
			RequireContextWindow: digitRuleRequireContextWindow,
			Patterns: []Pattern{
				// 記号（5 桁、先頭 "1"・末尾 "0"）＋番号（7〜8 桁、末尾は必ず
				// "1"）をハイフンで相関させた表記。通帳の再発行時は記号と番号の
				// 間に 1 桁の再発行区分が挟まる（「記号-1桁-番号」。ゆうちょ銀行
				// 公式変換サービスが「記号と番号の間の 1 桁の数字は入力しない」と
				// 案内する、振込等で使用しない桁）ため、`\d-` を任意で許容する。
				// 記号 4 桁目は、ゆうちょ銀行公式変換サービスの公開 JavaScript に
				// ある検査式で検証する（checksum.YuchoAccount の出典コメントを
				// 参照。再発行区分は parseYuchoDashForm が読み飛ばし、検査数字の
				// 対象にならない）。
				{Re: dgNoAlnumHyphen(`1\d{3}0-(?:\d-)?\d{6,7}1`), Base: High, RequireContext: true, Validate: validYuchoAccount},
				// ハイフンの代わりに半角スペース 1 つで記号・番号を並べた表記
				// （「記号番号 [記号5桁] [番号]」のような転記形。全角スペースは
				// normalize.Line が半角へ畳む）。jp-bank-account の 3+4 桁スペース
				// 区切り対応と同じ区切り表記ゆれの吸収で、形状・検査数字は
				// ハイフン形と同一基準で検証する（数字だけを抽出して判定する
				// validYuchoLabeledAccount をそのまま使う）。
				{Re: dgNoAlnumHyphen(`1\d{3}0 \d{6,7}1`), Base: High, RequireContext: true, Validate: validYuchoLabeledAccount},
				// 記号・番号のラベルが同一行で別々に書かれる形式（"記号 11111
				// 番号 11111111" 相当の並び。ラベル直結・コロン・スペース区切り
				// いずれも許容）。JSON/YAML の同一行ペア（"記号"・"番号" キーが
				// 引用符で囲まれ、カンマ・読点で区切られる形）にも対応するため、
				// ラベル・値を囲む引用符・鉤括弧と値間の区切り（カンマ・読点）を
				// 任意で許容する（引用符等はグループ 1 に含まれうるが、
				// validYuchoLabeledAccount は数字だけを抽出して判定する）。
				// 同一行のラベル形式は対応済み。別行形式も
				// ScanContent の専用ペア走査で対応済み（internal/detect/yucho_pair.go
				// の scanCrossLineYuchoPairs。rule.CrossLineYuchoSymbolRe /
				// CrossLineYuchoNumberRe / ValidCrossLineYuchoPair を使用。diff 走査は
				// scanCrossLineYuchoPairsDiff が対応）。捕捉値（グループ1）は記号側の
				// 数字先頭から番号側の数字末尾まで（間の「番号」ラベルを含む）とし、
				// ラベル語「記号」自体はグループ外に置く。間に非数字のラベルを挟む
				// ため dg ヘルパーはグループを二重にしてしまい使えず、境界ガード
				// （前後が数字でないこと）を自前で書く。このコメント自体が
				// dogfooding で自己検出されないよう、上の例は全桁同一のダミー値
				// （Validate で棄却される形）だけを書く。
				{Re: regexp.MustCompile(
					`(?:^|[^0-9])記号["']?\s*[:=]?\s*["'「]?(1\d{3}0["'」]?\s*[,、:=]?\s*["'「]?番号["']?\s*[:=]?\s*["'「]?\d{6,7}1)(?:[^0-9]|$)`,
				), Base: High, RequireContext: true, Validate: validYuchoLabeledAccount},
			},
		},
		{
			// jp-health-insurance より前に登録する。両ルールの 8 桁パターンが
			// 同一行・同一箇所で重なった場合、resolveOverlaps は「同信頼度・
			// 同じ長さなら先勝ち」で決着するため、ラベル直結という強いシグナルを
			// 持つ jp-birthdate 側を優先させる（TestBirthdateWinsOverHealthInsuranceOverlap）。
			ID:          "jp-birthdate",
			Description: "生年月日（ラベル付き）",
			Prefilter:   PrefilterDigit,
			// 全パターンがラベル（前置の birthdateLabel、または後置の「生まれ」）を
			// 必須とするため、そのラベル語を 1 つも含まない行は正規表現走査ごと
			// スキップできる。境界ガードや文字クラスで始まる数字系ルールの正規表現は、
			// Go regexp の先頭リテラル最適化（regexp.prefix）が効かず行の全位置から
			// バックトラッカーが走るため、この事前判定が数字を含むコード行の
			// ホットパスで効く（phoneRules のコメントに実測値）。
			//
			// リテラルが必要条件である根拠（TestBirthdatePrefilterLiteralsAreMandatory）:
			// birthdateLabel の選択肢は 生年月日 / 誕生日 / birth date / birthdate /
			// birthday / date_of_birth / date of birth / dob で、英語側はすべて
			// "birth" か "dob" を部分文字列として含む（大小文字は containsAnyLiteral が
			// 行側を小文字化して吸収する）。後置ラベルのパターンは「生まれ」を必須とする。
			PrefilterLiterals: []string{"生年月日", "誕生日", "生まれ", "日生", "birth", "dob"},
			// 形式（西暦・和暦・区切りなし8桁）だけでなく、実在する暦日かを検証する。
			// 2023-99-99 や 2023-02-29（閏年でない）などを棄却する。
			Validate: validBirthdate,
			Patterns: []Pattern{
				// 区切りあり形式。西暦 4 桁、または和暦（元号の漢字表記 or
				// 明治/大正/昭和/平成/令和を表す単字アルファベット略記 M/T/S/H/R）＋
				// 年（1-2 桁の数字、または改元年を表す「元」）。
				{Re: regexp.MustCompile(
					birthdateLabel + birthdateLabelSep +
						`((?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和|[MTSHRmtshr])(?:元|\d{1,2}))[年/.-]\d{1,2}[月/.-]\d{1,2}日?)`,
				), Base: Medium, ValidateLine: allValidateLine(rejectOccurrenceDateLabel, rejectHorseBirthdate, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
				// 「年」「月」「日」の前後に空白の入った「生年月日   <西暦> 年 <月> 月 <日> 日」（PDF から取り出した
				// 経歴書の表。2026-12-05 に公開文書 1,446 件の人手確認で実測した見逃し）。空白は 1 つ以上を要求し、
				// 空白の無い形は上のパターンに任せる（同じ範囲を二重に報告しない）。
				{Re: regexp.MustCompile(
					birthdateLabel + birthdateLabelSep +
						`((?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和)(?:元|\d{1,2}))(?:[ ]+年[ ]*|年[ ]+)\d{1,2}[ ]*月[ ]*\d{1,2}[ ]*日` +
						`|(?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和)(?:元|\d{1,2}))年\d{1,2}(?:[ ]+月[ ]*|月[ ]+)\d{1,2}[ ]*日` +
						`|(?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和)(?:元|\d{1,2}))年\d{1,2}月\d{1,2}[ ]+日)`,
				), Base: Medium, ValidateLine: allValidateLine(rejectOccurrenceDateLabel, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
				// ラベル直結・区切りなしの 8 桁連結（YYYYMMDD）。DB エクスポート等で
				// 最頻出の表記。月日のレンジをパターン側で絞り込み、ラベルへの
				// 直結を必須とすることで、処理日・有効期限など無関係な 8 桁列や、
				// ラベルなしの裸 8 桁を拾わない。
				{Re: regexp.MustCompile(
					birthdateLabel + birthdateLabelSep +
						`((?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?:[^0-9]|$)`,
				), Base: Medium, ValidateLine: allValidateLine(rejectOccurrenceDateLabel, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
				// 後置ラベル「生まれ」（値→ラベル順で前置ラベルが無いケース。
				// 実測 FN「1985年1月2日生まれ」相当）。jp-pii-detector:ignore
				// 上の区切りあり値パターン（第 1 パターン）の捕捉本体をそのまま
				// 流用し、前方に数字境界ガード（(?:^|[^0-9])）、後方に「生まれ」を
				// 必須とする。区切りなし8桁の後置ラベル形は実測未確認のため対象外。
				{Re: regexp.MustCompile(
					`(?:^|[^0-9])((?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和|[MTSHRmtshr])(?:元|\d{1,2}))[年/.-]\d{1,2}[月/.-]\d{1,2}日?)生まれ`,
				), Base: Medium, ValidateLine: allValidateLine(rejectBirthdateRangeOrExample, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
				// 地の文で区切りが助詞「は」の形（「生年月日は1980年1月29日、」）。 jp-pii-detector:ignore
				// 案内文の「生年月日は平成17年4月2日から」「〜以前の方」のような対象期間の
				// 端も同じ形になるため、後置ラベルのパターンと同じ範囲・記入例の棄却を掛ける。
				{Re: regexp.MustCompile(
					birthdateLabel + `\s*は\s*` +
						`((?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和|[MTSHRmtshr])(?:元|\d{1,2}))[年/.-]\d{1,2}[月/.-]\d{1,2}日?)`,
				), Base: Medium, ValidateLine: allValidateLine(rejectBirthdateRangeOrExample, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
				// 後置ラベル「生」（「泉 悠晴氏（昭和44年2月26日生、55歳）」の略記）。 jp-pii-detector:ignore
				// 「日生命」「日生産」のような語の一部を拾わないよう、「生」の直後は
				// 読点・括弧・空白・行末に限り、日付は「日」で終わる形だけを受ける。
				{Re: regexp.MustCompile(
					`(?:^|[^0-9])((?:(?:19|20)\d{2}|(?:明治|大正|昭和|平成|令和|[MTSHRmtshr])(?:元|\d{1,2}))[年/.-]\d{1,2}[月/.-]\d{1,2}日)生(?:[、,)）\s/・。]|身長|$)`,
				), Base: Medium, ValidateLine: allValidateLine(rejectBirthdateRangeOrExample, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
				// 「<年月日>、<地名>生まれ」（name_autoimprove_20261223.go。2026-12-23 に公開文書 7,528 件の人手確認で
				// 実測した見逃し）。
				{Re: birthdatePlace20261223Re, Base: Medium, ValidateLine: allValidateLine(rejectBirthdateRangeOrExample, rejectKyonenAfterDate, rejectDeceasedBirthdate, rejectNonBirthdateDate, rejectPetOrPostDate)},
			},
		},
		{
			ID:                   "jp-health-insurance",
			Description:          "健康保険 保険者番号・被保険者番号",
			Prefilter:            PrefilterDigit,
			Context:              []string{"保険者番号", "被保険者", "保険証", "health insurance", "hokensha"},
			NegativeContext:      digitRuleNegativeContext,
			RequireContextWindow: digitRuleRequireContextWindow,
			Validate:             validHealthInsurance,
			Patterns: []Pattern{
				// 英字で始まるハイフン区切りコード（「出荷番号 A-20261105-0042」）の
				// 一部は、隣の行に被保険者番号があっても拾わない。
				// 「患者ID: N9U23025380」のような英数字 ID の末尾 8 桁も拾わないよう、
				// 左側は ASCII 英字の連結も除外する。
				{Re: regexp.MustCompile(`(?:^|[^0-9A-Za-z])(\d{8})(?:[^0-9]|$)`), Base: Medium, RequireContext: true,
					// rejectDecimalFraction: 統計 CSV の「18.<8 桁>」のような小数部（2026-11-25 に市のオープンデータで実測）。
					// rejectInsuredCategoryOnlyRow: 事業概要の「第 1 号被保険者」（区分の語）だけが文脈の行（2026-12-14 に実測）。
					ValidateLine: allValidateLine(rejectLetterLedCodePart, rejectDecimalFraction, rejectHealthBudgetItemRow, rejectInsuredCategoryOnlyRow)},
				// 空白区切り8桁（4+4）。8桁連結時と同じ RequireContext・窓
				// （ルール既定の 40 ルーン）を使う。validHealthInsurance は区切り
				// 文字を含む生のマッチ文字列に対して AllSame を判定するため、
				// 空白を挟むと全桁同一ダミー（"保険者番号 0000 0000" 等）を
				// 取りこぼす。区切りを除いてから同じ判定を行う Pattern.Validate を
				// 追加する。
				{Re: dg(`\d{4} \d{4}`), Base: Medium, RequireContext: true,
					Validate:     func(m string) bool { return !checksum.AllSame(stripSeparators(m)) },
					ValidateLine: allValidateLine(rejectSeparatedDigitGroup(" ", 4), rejectBetweenPhoneNumbers)},
				// 国民健康保険の保険者番号は 6 桁。日常的な数字との衝突が大きい
				// ため、既存の広い文脈語（「保険証」「被保険者」等）だけでは
				// 発火させず、正規表現自体にも強ラベル「保険者番号」と通常の
				// 区切りだけを埋め込む。「被保険者番号」は別の番号なので、直前の
				// 「被」から始まる部分一致を除外する。RequireContextWindow も 12
				// ルーンへ狭め、長い説明を挟んだ受付 ID・金額等を拾わない。
				// 検査用数字は厚生省通知（昭和49年9月20日 保険発第104号）の
				// M10W21 算式を validHealthInsurance で検証する。
				{Re: regexp.MustCompile(
					`(?:^|[^被])保険者番号[[:space:]　]*[:：=]?[[:space:]　]*(\d{6})(?:[^0-9A-Za-z-]|$)`,
				), Base: Medium, RequireContext: true, RequireContextWindow: healthInsurance6DigitContextWindow},
				// 帳票等の「値→ラベル」順と、値行の次にラベル行が来る表記も
				// 同じ強ラベル・狭い窓で扱う。
				{Re: regexp.MustCompile(
					`(?:^|[^0-9A-Za-z-])(\d{6})[[:space:]　]*[:：=]?[[:space:]　]*保険者番号(?:[^0-9]|$)`,
				), Base: Medium, RequireContext: true, RequireContextWindow: healthInsurance6DigitContextWindow},
				// 被保険者証の記号・番号（「被保険者証記号・番号: <記号>-<番号>」）。記号は
				// 英数字、番号は数字で、両者をハイフン・中点・スラッシュ・空白で区切る。
				// 記号・番号の形自体は社内コードや型番と区別できないため、正規表現に
				// 「被保険者証／被保険者／保険証」＋「記号・番号」のラベルを直結で
				// 埋め込み、ラベルの無い値は拾わない（healthInsuranceSymbolNumberLabeledRe）。
				{Re: healthInsuranceSymbolNumberLabeledRe, Base: Medium, RequireContext: true,
					Validate: validHealthInsuranceSymbolNumber},
				// 記号と番号に別々のラベルが付く形（「保険証 記号: <記号> 番号: <番号>」）。
				// ゆうちょの記号番号と同じく、捕捉値は記号の先頭から番号の末尾まで
				// （間の「番号」ラベルを含む）とする。
				{Re: healthInsuranceSymbolNumberSplitRe, Base: Medium, RequireContext: true,
					Validate: validHealthInsuranceSymbolNumber},
			},
		},
		{
			ID:                   "jp-employment-insurance",
			Description:          "雇用保険被保険者番号",
			Prefilter:            PrefilterDigit,
			Context:              []string{"雇用保険", "被保険者番号", "koyou hoken", "employment insurance"},
			NegativeContext:      digitRuleNegativeContext,
			RequireContextWindow: digitRuleRequireContextWindow,
			Validate:             validEmploymentInsurance,
			Patterns: []Pattern{
				// 区切りあり（4桁-6桁-1桁）は当初、書式自体が固有の形状のため
				// コンテキストなしで High としていたが、実測でリビジョン表記
				// （「リビジョン 2024-123456-7 をデプロイ」）・業務ロット番号
				// （「部品ロット 8907-654321-3」）と衝突することが確認されたため、
				// 他の桁ベースパターンと同様にコンテキスト必須（RequireContext）へ
				// 変更した。
				{Re: dg(`\d{4}-\d{6}-\d`), Base: High, RequireContext: true},
				// 区切りなし 11 桁は桁数のみが手がかりのため周辺語を必須にする。
				// rejectDigitLetterPrefixedCode は文書の分類コード「<2 桁><英字><11 桁>」の一部の棄却（2026-12-18 に実測）。
				{Re: dg(`\d{11}`), Base: Medium, RequireContext: true, ValidateLine: rejectDigitLetterPrefixedCode},
			},
		},
		{
			ID:          "jp-kaigo-insurance",
			Description: "介護保険被保険者番号",
			Prefilter:   PrefilterDigit,
			Context:     []string{"介護保険", "要介護", "被保険者証", "kaigo hoken"},
			// 「介護保険事業所番号」「介護保険事業者 <県>指定№」は事業所の番号で、個人の被保険者番号ではない
			// （2026-11-17 に市のオープンデータ CSV と企業サイトで実測した偽陽性）。
			NegativeContext: append(append([]string{}, digitRuleNegativeContext...), "介護保険事業者", "指定№", "指定No",
				// 2026-11-25 に病院の重要事項説明書「介護保険指定番号 <県名> <10 桁> 号」で実測（事業所の番号）。
				// 2026-12-06: 事業所の一覧の誤字「事業所番所<10 桁>」も事業所の番号（公開文書で実測した偽陽性）。
				"指定番号", "事業所番号", "事業所番所",
				// 2026-12-07: オープンデータのカタログ CSV の「NO」列の 10 桁の番号が、同じ行のデータ名称
				// 「【<県>】介護保険指定事業所・施設一覧」で文脈ありと判定されていた（公開文書で実測した偽陽性）。
				"指定事業所"),
			RequireContextWindow: digitRuleRequireContextWindow,
			Validate:             validKaigoInsurance,
			Patterns: []Pattern{
				// 10 桁は基礎年金番号（4桁-6桁、区切りなしでも同じ 10 桁形状）と
				// 桁数が衝突するが、両ルールとも RequireContext:true のため
				// 「介護保険」「年金」いずれか異なるキーワードが同一 40 ルーン窓に
				// 共存しない限り同時発火しない。
				{Re: dg(`\d{10}`), Base: Medium, RequireContext: true, ValidateLine: allValidateLine(rejectDigitsInURL, rejectUnderscoreJoinedDigits, rejectKaigoProviderNumber, rejectKaigoDocumentNumber)},
			},
		},
		{
			ID:          "jp-juminhyo-code",
			Description: "住民票コード",
			Prefilter:   PrefilterDigit,
			Context:     []string{"住民票コード", "住民票", "juminhyo"},
			// 検査数字の公式算式を一次資料から独立検証できていないため、
			// 未検証の算式で実在値を棄却せず、11 桁の形状と周辺語を必須にする。
			// 全桁同一のみ、明らかなダミー値として除外する。
			//
			// 裏取り調査の結果（2026-07-12 時点）: 算式は住民基本台帳法施行規則
			// （平成11年自治省令第35号）第1条第2号が「総務大臣が定める算式」として
			// 平成14年総務省告示第436号へ委任する。国立国会図書館「日本法令索引」は
			// 告示の題名・公布日・現行有効を確認できるが、本文リンクを「該当する情報は
			// ありません」としている。e-Gov・官報発行サイトの無料公開範囲・総務省公開
			// 資料でも原文に到達できなかったため、官報原本を確認するまで形状＋文脈のみを
			// 維持する（出典 URL は docs/detection-methods.md 4.1 節）。
			Validate: func(m string) bool {
				return !checksum.AllSame(m)
			},
			Patterns: []Pattern{
				// rejectDigitLetterPrefixedCode は文書の分類コード「<2 桁><英字><11 桁>」の一部の棄却（2026-12-18 に実測）。
				{Re: dg(`\d{11}`), Base: High, RequireContext: true, ValidateLine: rejectDigitLetterPrefixedCode},
			},
		},
		{
			ID:          "jp-invoice-number",
			Description: "適格請求書発行事業者登録番号（インボイス登録番号）",
			Prefilter:   PrefilterDigit,
			Context:     []string{"登録番号", "適格請求書", "インボイス", "invoice number", "invoice registration"},
			// T + 13 桁の末尾 13 桁を法人番号の検査用数字（checksum.CorporateNumber）
			// で検証する。個人事業主分の登録番号も法人番号と同一の採番体系
			// （検査用数字を含む 13 桁）のため同じ検証式が使える。
			Validate: func(m string) bool {
				return checksum.CorporateNumber(strings.TrimPrefix(m, "T"))
			},
			// 登録番号は国税庁の適格請求書発行事業者公表サイトで公開される情報のため
			// kind=public-business を付与する（PublicBusinessKind、identifier_kind.go）。
			// ノイズになる場合は [rules] exclude_kinds = ["public-business"] で除外可能。
			Kind: PublicBusinessKind,
			Patterns: []Pattern{
				// T + 13 桁（法人は法人番号と同一の 13 桁、個人事業主等は
				// 別途 13 桁が採番される）。
				{Re: ag(`T\d{13}`), Base: Medium, RequireContext: true},
			},
		},
		{
			ID:          "person-name",
			Description: "氏名（ラベル付き）",
			Prefilter:   PrefilterCJK,
			// ラベル語を 1 つも含まない行（日本語コメント等）は正規表現走査を
			// まるごとスキップする（ホットパス最適化）。"フリガナ" は半角カナ
			// 「ﾌﾘｶﾞﾅ」が normalize.Line で濁点未合成のまま畳まれた形
			// （フリ・カ・結合濁点・ナ。"フリガナ" の合成済み ガ ではない）。
			PrefilterLiterals: []string{
				"名", "姓", "苗字", "フリガナ", "フリガナ", "ふりがな", "フルネーム", "受取人", "name",
				"申請者", "申込者", "申請人", "届出人",
			},
			// プレースホルダ（未定・該当なし・テスト等）の値はすべてのパターンで
			// 棄却する。非人物キー（project_name 等）はラベルの前方境界で除外する。
			Validate: notPlaceholderOrSampleName,
			Patterns: []Pattern{
				// 強いラベル: 氏名系の日本語ラベルと、語そのものが「人」を表す
				// 複合 ASCII キー（full_name / customer_name 等）。前方境界
				// personNameBoundary で漢字・かな直後（登録名前: 等）を除外する。
				// JSON/YAML のキー引用符（"氏名":）と値の引用符・括弧にも対応。
				// personNameSepOrBracket により、コロンなしで鉤括弧が値に直結する
				// ケースにも対応する（#48、詳細は personNameSepOrBracket のコメント参照）。
				// 同一正規表現の 2 枚組（twin）: 値が姓名辞書に一致すれば Medium
				// （既定 min_confidence=medium で報告）、一致しない収録外の実在
				// 人名は Low のまま拾う。resolveOverlaps が同一スパンで信頼度の
				// 高い Medium を残す。
				// 辞書に完全には一致しない「<姓> <名>」も、空白で 2 語に分かれ姓か名の片側が辞書にあれば
				// Medium にする（validSpacedNameOneSideDict。姓名辞書は収録外の姓名が多く、Nemotron-PII-Japan の
				// 1 万件抽出では正解の姓の約 1 割、名の約 2 割が辞書になかった）。形だけの判定は
				// 「名前: 開発 環境」「口座名義: 普通 預金」のような一般語を拾うため使わない。
				{Re: personNameStrongLabelRe, Base: Medium, Validate: validPersonOrSpacedOneSideDict, ValidateLine: rejectBracketedFormHint},
				{Re: personNameStrongLabelRe, Base: Low, Validate: notFormWordValue, ValidateLine: allValidateLine(rejectBracketedFormHint, rejectOrgValueTail)},
				// ラベルが「氏名」で終わる場合（氏名・申請者氏名・世帯主氏名 等）に限り、姓名辞書に無い
				// 「<姓> <名>」も、2 語のどちらも一般語でなければ Medium にする（ValidUncommonSpacedName）。
				{Re: personNameStrongLabelRe, Base: Medium, Validate: validUncommonNotFormWord, ValidateLine: allValidateLine(rejectBracketedFormHint, rejectOrgValueTail, afterShimeiLabel)},
				// 書類の「申請者 <姓> <名>」のように、氏名を付けない申請者・届出人
				// ラベルの後にコロンまたは空白だけを挟んで氏名が続く形。ラベルが
				// 一般語でもあるため、姓＋名に分割できる値（dict.SplitsAsFullName）
				// だけを Medium で拾い、辞書照合なしの Low 版は持たない。
				{Re: personNameApplicantLabelRe, Base: Medium, Validate: validApplicantName, ValidateLine: allValidateLine(rejectBracketedFormHint, rejectSpacedFormWord)},
				// 同じラベルの後の、ひらがなだけの氏名（辞書に載らない）。Low のみ。
				{Re: personNameApplicantHiraganaRe, Base: Low, Validate: validHiraganaFullName},
				// 弱いラベル: 姓側（姓・名字・苗字・last_name）。validSurnameField が
				// 姓名辞書で検証済み（単独要素は 2 文字以上の姓、または姓+名に
				// 分割できる氏名のみ許可）のため、Base は Medium。
				{Re: regexp.MustCompile(
					personNameBoundary +
						`(?:(?:[` + kanji + `]{1,6}?(?:者|人|主))?姓|名字|苗字|(?i:last_?name))` +
						personNameSep +
						`(` + personNameValueShort + `)`,
				), Base: Medium, Validate: validSurnameField},
				// 姓側の見逃し修正フォールバック: 値の直後に助詞・敬称が続き辞書照合に
				// 失敗するケース（姓: 山田さんへ連絡 jp-pii-detector:ignore）で、
				// 先頭セグメントだけを切り出して再照合する
				// （personNameValueShortFallback を参照）。plain パターンと
				// 同じ validSurnameField で検証されるため Base も同じ Medium。
				{Re: regexp.MustCompile(
					personNameBoundary +
						`(?:(?:[` + kanji + `]{1,6}?(?:者|人|主))?姓|名字|苗字|(?i:last_?name))` +
						personNameSep +
						personNameValueShortFallback,
				), Base: Medium, Validate: validSurnameField},
				// 弱いラベル: 名側（名・first_name）。validGivenField が姓名辞書で
				// 検証済み（単独要素は 2 文字以上の名、または姓+名に分割できる
				// 氏名のみ許可。1 文字名（学・実 等）と姓（名: 田中）は棄却）
				// のため、Base は Medium。
				{Re: regexp.MustCompile(
					personNameBoundary +
						`(?:名|(?i:first_?name))` +
						personNameSep +
						`(` + personNameValueShort + `)`,
				), Base: Medium, Validate: validGivenField},
				// 名側の見逃し修正フォールバック（姓側と同様）。
				{Re: regexp.MustCompile(
					personNameBoundary +
						`(?:名|(?i:first_?name))` +
						personNameSep +
						personNameValueShortFallback,
				), Base: Medium, Validate: validGivenField},
				// 弱いラベル: 姓名どちらが入るか不定の ASCII キー
				// （user_name / account_name / contact_name）。ハンドル名・システム名
				// （管理者・共有アカウント 等）は姓名辞書で棄却する。同一正規表現の
				// 2 枚組: 姓+名に分割できる値のみ Medium（dict.SplitsAsFullName）。
				// name フィールドの値が単独の姓（大和 等、地名・一般名詞と同形になり
				// やすい）のみの場合は Low のまま昇格させない。
				{Re: personNameUserNameRe, Base: Medium, Validate: dict.SplitsAsFullName},
				{Re: personNameUserNameRe, Base: Low, Validate: validFullNameField},
				// 姓名不定 ASCII キーの見逃し修正フォールバック（姓側と同様）。plain
				// パターンと同じ 2 枚組の判定基準（dict.SplitsAsFullName /
				// validFullNameField）に揃える。
				{Re: personNameUserNameFallbackRe, Base: Medium, Validate: dict.SplitsAsFullName},
				{Re: personNameUserNameFallbackRe, Base: Low, Validate: validFullNameField},
				// 裸の name ラベル。kebab-case / dotted key（project-name /
				// project.name 等）の末尾 name を誤検出しないよう前方境界で `-` `.`
				// も禁止し、値は姓名辞書で検証する（name: 株式会社 等を棄却）。
				// `(?i:name)` により NAME: / Name: のような大文字表記も拾う（#48）。
				// user_name 系と同様、姓+名に分割できる値のみ Medium とし、
				// 値が単独の姓（大和 等）のみの場合は Low のまま昇格させない。
				{Re: personNameBareRe, Base: Medium, Validate: dict.SplitsAsFullName},
				{Re: personNameBareRe, Base: Low, Validate: validFullNameField},
				// 裸の name ラベルの見逃し修正フォールバック（user_name 系と同様）。
				{Re: personNameBareFallbackRe, Base: Medium, Validate: dict.SplitsAsFullName},
				{Re: personNameBareFallbackRe, Base: Low, Validate: validFullNameField},
			},
		},
		{
			// 担当者・宛名・連絡先ラベルは既定で有効にする（高再現率オプトイン
			// 不要）。日本語の業務文書では「担当:」「宛名:」は「氏名:」と同等の
			// 頻度で使われるアンカーであり、既定で取りこぼすと初見の利用者が
			// 「氏名が検出されない」と受け取るため。敬称アンカー
			// （person-name-high-recall）と分離したのは、敬称の側が「現行仕様」
			// 「非一様」「実在氏名」のように日常語の内部と衝突して既定に置けない
			// のに対し、こちらは姓名辞書ゲートだけで実測の誤検出を抑えられる
			// ため（判定根拠が違うので信頼度プロファイルも別になる）。
			ID:          "person-name-role-label",
			Description: "氏名（担当者・宛名ラベル付き）",
			Prefilter:   PrefilterCJK,
			PrefilterLiterals: []string{"主宰", "党の", "会の", "派の", "組の", "社の", "無所属の", "クラブの", "フォーラムの", "グループの", "©", "Ⓒ", "(c)", "(C)", "（c）", "（C）", "by", "By", "BY", "メイク", "スタイリ", "デザイ", "イラスト", "カメラ", "漫画", "マンガ", "衣装", "装丁", "インタビュアー", "オフィシャル", "公式", "作家、", "画家、", "写真家、", "建築家、", "彫刻家、", "陶芸家、", "書家、", "詩人、", "歌人、", "俳人、", "作曲家、", "指揮者、", "漫画家、", "演出家、", "脚本家、", "が所属して", "が在籍して", "生の", "員の", "舞台監督", "音楽監督", "振付", "作詞", "作曲", "編曲", "指揮", "会長", "大使", "公使", "総領事", "委員", "議長", "君", "担当", "宛名", "連絡先", "貫主", "貫首", "管長", "門主", "法主", "著", "訳", "監修", "文:", "写真", "絵:", "作:", "画:", "編:", "文/", "絵/", "作/", "画/", "編/", "構成", "取材", "研究室", "医長", "務め", "拝命", "左", "右", "中央", "役員", "薬剤師", "看護師", "代表", "代 表", "取締役", "監査役", "弁護士", "弁理士", "司法書士", "行政書士", "税理士", "公認会計士", "社会保険労務士", "裁判官", "長 ", "申立人", "請求人", "原告", "被告", "控訴人", "上告人", "総代", "こと", "個人", "業者", "業 者", "業  者", "内線", "（以下「", "(以下「", "官 ", "業務禁止", "(", "（", "長 ", "官", "責任者", "担当役", "知事", "知 事", "教授", "講師", "長：", "長:", "頭取：", "CEO", "ＣＥＯ", "番", "長 :", "講演者", "審査員", "コーディネーター", "ファシリテーター", "オブザーバー", "パネリスト", "氏", "届", "監督", "先生", "講 師", "ゲスト", "登壇", "聞き手", "進行役", "さん×", "さん ×", "選手", "議員", "理事", "監事", "幹事", "様", "館長", "顧問", "［", "[", "】", "年 ", "会社：", "会社:", "事務所：", "事務所:", "教諭", "助教", "候補", "学長", "市長", "町長", "村長", "施設長", "所長", "院長", "園長", "校長", "社長", "センター長", "教育長", "補佐", "大臣", "総長", "研究員", "助教", "甲", "乙", "丙", "丁", "である", "との間", "さん", "部長", "科長", "長官", "頭取", "院生", "就任", "選任", "再任", "託者", "任者", "借主", "貸主", "買主", "売主", "賃借人", "賃貸人", "雇用主", "従業員", "労働者", "者の", "者は", "人の", "人は", "歳の", "者:", "者：", "人:", "人：", "者 :", "人 :", " 様", " 氏", "次長", "局長", "室長", "審議官", "統括官", "参事官", "代理", "代行", "相談役", "課長", "TEL", "Tel", "電話", "メール", "作者", "著者", "撮影", "司会", "モデレーター", "文責", "演者", "発表者", "受賞者", "報告者", "執筆者", "会員", "首相", "総理", "大統領", "区長", "党首", "県議", "市議", "学芸員", "医師", "職員", "主事", "主査", "主任", "役の", "住職", "宮司", "禰宜",
				// 2026-11-23 に足したパターン（name_selforg_context.go）の必須リテラル。
				"監修", "執筆", "取材", "翻訳", "対談", "鼎談", "座談会", "トーク", "紹介", "スタッフ", "メンバー", "師長", "士長", "係長", "主幹",
				// 2026-11-30 に足したパターン（name_chair_judge_context.go）の必須リテラル。
				"会頭",
				// 2026-12-15 に足したパターン（name_autoimprove_20261215.go）の必須リテラル。
				"博士", "助手", "協力者", "インストラクター", "アシスタント", "作詞", "作曲", "編曲", "作画", "脚本", "演出", "設計", "指揮", "題字", "揮毫", "・元", "・前", "書記局長", "執行役員", "窓口", "問合せ先", "問い合わせ先", "補欠", "辞任", "質疑",
				// 2026-12-16 に足したパターン（name_autoimprove_20261216.go）の必須リテラル。
				"録音", "照明", "編集", "音楽", "美術", "衣装", "ナレー", "プロデューサー", "ディレクター", "予報士", "防災士", "弁護士", "税理士", "会計士", "書士",
				"労務士", "弁理士", "建築士", "栄養士", "薬剤師", "看護師", "保健師", "助産師", "療法士", "アナウンサー", "ジャーナリスト", "カメラマン", "写真家",
				"漫画家", "建築家", "作曲家", "ピアニスト", "デザイナー", "イラストレーター", "研究家", "評論家", "落語家", "学芸員", "代校長", "代園長", "代学長",
				"代総長", "代院長", "代館長", "代所長", "代社長", "代理事長", "代委員長", "代支部長", "代部長", "代市長", "代町長", "代村長", "代表）", "代表)",
				"再任", "新任", "重任", "留任", "昇任", "評議員", "監事", "顧問", "参与", "相談役",
				// 2026-12-20 に足したパターン（name_autoimprove_20261220.go）の必須リテラル。
				"出演", "主演", "原作", "原案", "編者", "ナビゲーター", "MC", "プロ", "記者", "政務官",
				// 2026-12-21 に足したパターン（name_autoimprove_20261221.go）の必須リテラル。
				"管理者", "責任者", "アドバイザー", "マネージャー", "マネジャー", "コーディネーター", "リーダー", "トレーナー", "コーチ",
				"理事長", "社長", "校長", "園長", "院長", "所長", "館長", "校 ", "園 ", "講 ", "司 ", "講師", "司会", "審査員", "監督",
				"課）", "部）", "局）", "庁）", "省）", "室）", "ー）", "所）", "会）", "員）", "課)", "部)", "局)", "庁)", "省)", "室)", "ー)", "所)", "会)", "員)"},
			Validate: notPlaceholderName,
			Patterns: []Pattern{
				// 担当者・宛名・連絡先ラベル。敬称のような強い人物シグナルが無いため、
				// 組織名・部署名（営業部 等）の誤検出を姓名辞書（allowlist）で抑える。
				// 収録外の実在人名は取りこぼす（コンパクト辞書による再現率の上限）。
				//
				// 同一正規表現に対し、判定根拠（dict.MatchPersonName）ごとに信頼度を
				// 作り分ける 2 Pattern に分割する（Medium 一括を回避）。姓+名の分割
				// （FullNameSplit）は強い根拠として Medium のまま。単独の姓一致
				// （SurnameOnly）は地名・企業名と同形の姓（渋谷・大和・本田 等）を
				// 含みうるため Low に降格する。単独の名一致（GivenOnly）は根拠が弱く
				// 誤検出リスクが高いためどちらのパターンにも含めない（取りこぼす）。
				{Re: regexp.MustCompile(
					`(?:担当|担当者|宛名|連絡先)` + personNameSep +
						`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)`,
				), Base: Medium, Validate: validPersonNameFullSplit},
				{Re: regexp.MustCompile(
					`(?:担当|担当者|宛名|連絡先)` + personNameSep +
						`([` + kanji + `]{2,8}(?:[ ][` + kanji + `]{1,8})?)`,
				), Base: Low, Validate: validPersonNameSurnameOnly},
				// 代表者ラベル（行政処分・登記・特定商取引法表示で法人代表者を示す）。
				// 法人の役員の氏名も生存する個人を識別できる情報であり個人情報に当たる。
				// 「代表者：代表取締役 姓 名」のように役職名を挟む表記と、PDF 抽出で
				// 生じる「代 表 者」の字間スペースを許容する。値の検証は担当者ラベルと
				// 同じ姓名辞書ゲート（姓+名は Medium、単独の姓は Low）。
				{Re: personNameRepLabelRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameRepLabelRe, Base: Low, Validate: validPersonNameSurnameOnly},
				// 士業・裁判官の肩書 + 空白 + 氏名（判決書の当事者欄・登記の申請代理人欄）。
				// 弁護士・裁判官等の氏名も生存する個人を識別でき個人情報に当たる。
				// コロンのない表記のため、単独の姓（Low）は報告せず姓+名の完全分割のみ
				// Medium で報告する（「弁護士 費用」等の一般語は辞書ゲートで落ちる）。
				{Re: personNameProfessionTitleRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 問合せ先欄の「役職 + 姓 + Tel」。役職と電話ラベルで挟まれた位置は担当者名で
				// あることがほぼ確実なため、姓のみの一致も Medium で報告する（地名と同形の姓
				// でもこの位置では人名として読む）。
				{Re: personNameContactTitleRe, Base: Medium, Validate: validPersonNameSurnameOrFull},
				{Re: personNameContactTitlePhoneRe, Base: Medium, Validate: validPersonNameSurnameOrFull},
				// 読み括弧付きの「<姓> <名>（<せい> <めい>）」、コロンなしの「担当 <姓>（<よみ>）」、
				// 職名 + 空白区切りの姓名で終わる行。いずれも人名の構造（読み・職名 + 行末）を
				// 要求したうえで姓名辞書の姓で検証する。
				{Re: personNameWithReadingRe, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameTantoReadingRe, Base: Medium, Validate: validPersonNameSurnameOrFull},
				// カタカナ読み・ローマ字の括弧が続く姓名と、「<姓><名>選手」（2026-10-31 04:00 に実測した見逃し）。
				{Re: personNameWithKanaReadingRe, Base: Medium, Validate: validSpacedSurnameGiven},
				// 「福岡大学（FUKUOKA UNIVERSITY）」のような組織名の英語表記は notOrgName で棄却する
				// （2026-11-12 に大学のトップページで実測した偽陽性）。
				{Re: personNameRomajiParenRe, Base: Medium, Validate: func(v string) bool { return notOrgName(v) && validPersonNameFullSplit(v) }},
				{Re: personNameRomajiParenSpacedRe, Base: Medium, Validate: func(v string) bool { return notOrgName(v) && validSpacedSurnameGiven(v) }},
				{Re: personNameRomajiParenTitleCaseRe, Base: Medium, Validate: validTitleContextName, ValidateLine: rejectRomajiParenNonName},
				{Re: personNameSenshuRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameMemberColonRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameMemberColon2Re, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameMemberColon3Re, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameMemberColon4Re, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameSpacedSamaLineRe, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameParenRoleLineRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameTitleLineEndRe, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameTitleListRe, Base: Medium, Validate: validTitledSpacedName},
				// 字間を空けた役員名簿の氏名、所属括弧が続く委員名簿の氏名、読み括弧付きの担当欄の
				// 姓（2026-11-01 08:00 に実測した見逃し）。
				{Re: personNameLetterSpacedTitleRe, Base: Medium, Validate: validLetterSpacedName},
				{Re: personNameAffiliationParenLineRe, Base: Medium, Validate: validAffiliationParenName},
				{Re: personNameTantoReadingColonRe, Base: Medium, Validate: validTantoReadingSurname},
				{Re: personNameTantoDeptSlashRe, Base: Medium, Validate: validPersonNameSurnameOrFull},
				{Re: personNameTantoDeptSlash2Re, Base: Medium, Validate: validPersonNameSurnameOrFull},
				{Re: personNameTantoListRe[0], Base: Medium, Validate: validPersonNameSurnameOrFull},
				{Re: personNameTantoListRe[1], Base: Medium, Validate: validPersonNameSurnameOrFull},
				{Re: personNameTantoListRe[2], Base: Medium, Validate: validPersonNameSurnameOrFull},
				{Re: personNameTantoListRe[3], Base: Medium, Validate: validPersonNameSurnameOrFull},
				// 2026-11-13 に「代表取締役社長：<辞書にない姓> <辞書の名>、」の見逃しを実測し、空白区切りの値は
				// 姓か名の片側が辞書にあればよいことにした（validFullSplitOrSpacedOneSideDict）。
				{Re: personNameOrgHeadColonRe, Base: Medium, Validate: func(v string) bool {
					return validFullSplitOrSpacedSurnameGiven(v) || validFullSplitOrSpacedOneSideDict(v)
				}},
				{Re: personNameOrgHeadColonIkaRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 「（会長：<姓> <名>・<会社名> <支店>長）」、「代表取締役社長 <姓><1 字の名>）」、名簿の行
				// 「委員  <姓> <名>  <部署名>課長」、会議録の「ただいま<氏名>君より」
				// （name_autoimprove_20261208.go。2026-12-08 に公開文書 4,676 件の人手確認で実測した見逃し）。
				{Re: personNameOrgHeadColonDotAffilRe, Base: Medium, Validate: validOrgHeadColonDotAffilName},
				{Re: personNameExecTitleShortGivenRe, Base: Medium, Validate: validExecShortGivenName},
				{Re: personNameRosterRoleTitleRowRe, Base: Medium, Validate: validTitledSpacedName},
				{Re: personNameKunTadaimaRe, Base: Medium, Validate: validKunTadaimaName},
				// 会議録の「○<氏名>君」「○委員以外の議員（<氏名>君）」「理事<氏名>君から」「〔<氏名>君…〕」「許します。<氏名>君。」の
				// 辞書に無い姓・名の氏名と、判決書の字間の広い氏名（name_autoimprove_20261209.go。2026-12-09 に公開文書
				// 1,602 件の人手確認で実測した見逃し）。
				{Re: personNameKunSpeakerBareRe, Base: Medium, Validate: validKunBareSpeakerName},
				{Re: personNameKunNonMemberRe, Base: Medium, Validate: validKunBareSpeakerName},
				{Re: personNameKunTitlePrefixRe, Base: Medium, Validate: validKunInBodyName},
				{Re: personNameKunBracketNoteRe, Base: Medium, Validate: validKunInBodyName},
				{Re: personNameKunAllowCallRe, Base: Medium, Validate: validKunInBodyName},
				{Re: personNameLetterSpacedWideRe, Base: Medium, Validate: validLetterSpacedName},
				// 会議録の「<職業の語><氏名>君、」（参考人の紹介）と、寺社の概要の「住職：<氏名>」
				// （name_autoimprove_20261210.go。2026-12-10 に公開文書 2,804 件の人手確認で実測した見逃し）。
				{Re: personNameKunOccupationPrefixRe, Base: Medium, Validate: validKunInBodyName},
				{Re: personNameTempleHeadColonRe, Base: Medium, Validate: validTempleHeadName},
				// 会議録の「○<かなの姓><漢字の名>君」と、議員の「衆議院議員 <漢字の姓><かなの名>」
				// （name_autoimprove_20261211.go。2026-12-11 に公開文書 1,735 件の人手確認で実測した見逃し）。
				{Re: personNameKunKanaSurnameRe, Base: Medium, Validate: validKunKanaSurnameName},
				{Re: personNameLegislatorKanaGivenRe, Base: Medium, Validate: validLegislatorKanaGivenName},
				// 「<職名> <氏名> <本文>」、「代表理事組合長 <姓> <名>」、「代表 <姓> <名>（<よみ>）」、歴代の一覧の
				// 「<姓> <名>（<年月日>〜」、会議録の「○<辞書に無い姓><かなの名>君」
				// （name_autoimprove_20261212.go。2026-12-12 に公開文書 1,812 件の人手確認で実測した見逃し）。
				{Re: personNameTitleThenTextRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameCoopHeadRe, Base: Medium, Validate: validCoopHeadName},
				{Re: personNameRepReadingRe, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameTenureListRe, Base: Medium, Validate: validTenureListName},
				{Re: personNameSpeakerRareSurnameKanaRe, Base: Medium, Validate: validSpeakerRareSurnameKanaName},
				// 「<氏名>厚生労働大臣」、「代表幹事<氏名>（」、「代表役員 <氏名>就任」、「著：<氏名>」、「<氏名>･著(」、
				// 「<漢字の姓><かなの名>・<大学>…教授」、「<氏名> 研究室」
				// （name_autoimprove_20261213.go。2026-12-13 に公開文書 3,412 件の人手確認で実測した見逃し）。
				{Re: personNameMinisterSuffixRe, Base: Medium, Validate: validMinisterSuffixName},
				{Re: personNameGluedTitleParenRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameReligiousHeadRe, Base: Medium, Validate: validCreditName},
				{Re: personNameShortCreditLabelRe, Base: Medium, Validate: validShortCreditName},
				{Re: personNameCreditSuffixRe, Base: Medium, Validate: validCreditName},
				{Re: personNameKanaGivenAffilTitleRe, Base: Medium, Validate: validKanaGivenAffilName},
				{Re: personNameLabRe, Base: Medium, Validate: validCreditName},
				// 委員名簿の「委員  <姓> <名>（<所属の略称>）」、歴代の大会の表の「実行委員長   <氏名>   <年>」、
				// 沿革の「<氏名>、代表取締役社長に就任」、「<学部>3年 <姓><かなの名>さん」、出席者の行「<氏名>（<機関名>局長）」
				// （name_autoimprove_20261214.go。2026-12-14 に公開文書 2,092 件の人手確認で実測した見逃し）。
				{Re: personNameRoleSpacedAffilParenRe, Base: Medium, Validate: validRoleSpacedAffilParenName},
				{Re: personNameEventRoleGapRe, Base: Medium, Validate: validEventRoleGapName},
				{Re: personNameCommaAppointRe, Base: Medium, Validate: validCreditName},
				{Re: personNameSchoolYearKanaGivenRe, Base: Medium, Validate: validKanaGivenAffilName},
				{Re: personNameLineParenPostRe, Base: Medium, Validate: validAffiliationParenName},
				// 「<大学名> <氏名>博士」、「<氏名>先生をお迎えして」、「<氏名>・元参議院議員」、
				// 謝辞の「助手<氏名>と」、「作曲は<氏名>氏」、行全体が「園長 <姓><辞書に無い名>」
				// （name_autoimprove_20261215.go。2026-12-15 に公開文書 2,046 件の人手確認で実測した見逃し）。
				{Re: personNameOrgThenHakaseRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameSenseiWelcomeRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameDotFormerPostRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameHelperPrefixRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameCreditWaRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameFacilityHeadLineRe, Base: Medium, Validate: validFacilityHeadLineName},
				// 会議録の委員の異動「<氏名>君辞任、<氏名>君補欠」、役員一覧の行「執行役員 <姓> <名>」、「広報窓口:<姓> <名>（」
				// （2026-12-15 にモデル同梱版だけが拾った検出の確認で実測した見逃し）。
				{Re: personNameKunResignRe, Base: Medium, Validate: validKunInBodyName},
				{Re: personNameShikkoLineRe, Base: Medium, Validate: validTitledSpacedName},
				{Re: personNameWindowColonParenRe, Base: Medium, Validate: validTitledSpacedName},
				// 書誌の「（<氏名>著）」、スタッフ欄の「撮影監督：<氏名>」、「気象予報士の<氏名>への」、沿革の「三代校長 <姓> <名> 就任」
				// 「第4代会長に、<氏名>が就任」、委員名簿の「、<氏名>（地域住民代表）」、役員の異動の表の「<職名>   （再任）   <姓>    <名>」、
				// 「評議員<姓> <名>」（name_autoimprove_20261216.go。2026-12-16 に公開文書 3,372 件の人手確認で実測した見逃し）。
				{Re: personNameGluedAuthorRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameStaffColonRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameQualNoNameRe, Base: Medium, Validate: validQualNoName},
				{Re: personNameNthPostAppointRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameCommaParenRepRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameTitleStatusWideRe, Base: Medium, Validate: validStatusTableName},
				{Re: personNameGluedRoleSpacedRe, Base: Medium, Validate: validTitledSpacedName},
				// 見出しの「【<医院名>・<氏名>先生】」、連載の題名の「<大学名>名誉教授／<姓> <名>」、名簿の「<姓>　<名>（<大学名>教授・<役職>、…）」、
				// PDF の役員名簿の「理事       <姓> <名>     <法人名>」（name_autoimprove_20261217.go。2026-12-17 に公開文書 2,962 件の
				// 人手確認で実測した見逃し）。
				{Re: personNameSenseiCloseBracketRe, Base: Medium, Validate: validSenseiBracketName, ValidateLine: rejectSenseiFragment},
				{Re: personNameTitleSlashNameRe, Base: Medium, Validate: validCreditName},
				{Re: personNameSpacedParenTitleMidRe, Base: Medium, Validate: validAffiliationParenName},
				{Re: personNameBoardRowWideRe, Base: Medium, Validate: validTitledSpacedName},
				// 対談の題名の「代表・<姓><かなの名>さん」「<氏名>さん×<英字の団体名><氏名>さん」、「<役職>のご紹介 <姓> <名> 教授」、
				// 「<県>在住の<氏名>氏」、「（<大学名>学長）<氏名> の任期満了」、表のセルの「⇥<氏名>（<団体名>会長）」
				// （name_autoimprove_20261218.go。2026-12-18 に公開文書 5,316 件の人手確認で実測した見逃し）。
				{Re: personNameRoleNakaguroKanaSanRe, Base: Medium, Validate: validRoleKanaGivenSanName},
				{Re: personNameTaidanLatinOrgSanRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameSpacedNameSpaceTitleRe, Base: Medium, Validate: validTitledSpacedName},
				{Re: personNameZaijuNoHonorificRe, Base: Medium, Validate: validZaijuName},
				{Re: personNameParenRoleCloseNameRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameAffiliationParenCellRe, Base: Medium, Validate: validAffiliationParenName},
				// 「校長   <氏名>（<読みがな>）です」、行頭の「<姓> <名>（<学部名>准教授）」、「<氏名> 選手プロフィール」、
				// 「作家、<氏名>。」、「<氏名>などが所属していた」、「トークゲスト：<氏名>（監督）、<氏名>」の 2 人目
				// （name_autoimprove_20261219.go。2026-12-19 に公開文書 5,457 件の人手確認で実測した見逃し）。
				{Re: personNameTitleSpacedReadingRe, Base: Medium, Validate: validSurnamePrefixName, ValidateLine: rejectTitleReadingPair},
				{Re: personNameLineHeadParenFacultyRe, Base: Medium, Validate: validFacultyParenSpacedName},
				{Re: personNameSenshuProfileRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameProfessionCommaNameRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameNadoBelongRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameGuestListSecondRe, Base: Medium, Validate: validBareContextName},
				// 「卒業生の<氏名> さんを」、「代表取締役の<氏名>氏は」、PDF の表の「<課名>課長      <氏名>」「部長      <姓> <名>      <日付>」、
				// 「舞台監督：<氏名>」、「選考委員、<氏名>、<氏名>、<氏名>、<氏名>」の列、「<姓>    <名> 准教授」
				// （name_autoimprove_20261219.go。同じ確認の、手がかり語があるのに検出の無い行 130 行の読み取りで実測した見逃し）。
				{Re: personNameAlumNoSpaceSanRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameRoleNoNameShiRe, Base: Medium, Validate: validRoleNoShiName, ValidateLine: rejectDeceasedParenAfter},
				{Re: personNameTitleWideGapNameRe, Base: Medium, Validate: validWideGapName},
				{Re: personNameTitleWideGapSpacedNameRe, Base: Medium, Validate: validWideGapSpacedName},
				{Re: personNameStageStaffColonRe, Base: Medium, Validate: validBareContextName},
				{Re: personNameCommaRunRe, Base: Medium, ValidateLine: requireCommaNameRun},
				{Re: personNameWideSpacedNameTitleRe, Base: Medium, Validate: validTitledSpacedName},
				// 会議録の出席者表の議席番号 + 姓名（2026-10-30 12:00 に実測した見逃し）。
				{Re: personNameSeatNumberRe, Base: Medium, Validate: validSpacedSurnameGiven},
				// 代表権のある役職名 + 空白/「である」/括弧 + 氏名（行政処分の公表文書の本文）。
				// 「代表者：」ラベルを伴わないため、姓+名の完全分割のみ Medium で報告する。
				// 姓が辞書にない役員（「取締役 <珍しい姓> <名>」）は validExecRareSurnameGiven で拾う。
				// 姓も名も辞書にない空白区切りの役員名（「代表取締役社長　<姓>　<名>」）は、2 語とも一般語・
				// 部署名でないこと（ValidUncommonSpacedName）で採る（2026-11-12 に会社概要で実測した見逃し）。
				{Re: personNameExecTitleRe, Base: Medium, Validate: func(v string) bool {
					return validPersonNameFullSplit(v) || validExecRareSurnameGiven(v) ||
						(strings.Contains(strings.TrimSpace(v), " ") && ValidUncommonSpacedName(v))
				}},
				{Re: personNameExecTitleAndRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 当事者ラベル（審査申立人・原告 等）+ 空白 + 氏名と「（総代）氏名」。
				// 「原告 主張」「被告 会社」等の一般語は姓名辞書ゲートで落ちる。
				{Re: personNamePartyLabelRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 契約書の当事者欄「乙: <姓> <名>」、前文の「従業員である<姓> <名>」「<姓> <名>（以下「甲」
				// という）」「<姓> <名>と<相手方>との間で」。
				{Re: personNameContractPartyLabelRe, Base: Medium, Validate: validFullSplitOrSpacedOneSideDict},
				{Re: personNameContractRoleRe, Base: Medium, Validate: validFullSplitOrSpacedOneSideDict},
				// 「（以下「乙」という）」で当事者と定義される値は、その定義自体が手がかりのため、辞書に
				// 無い「<姓> <名>」も形で採る（ValidSectionNameShape）。
				{Re: personNameContractDefinedRe, Base: Medium, Validate: func(v string) bool {
					return validFullSplitOrSpacedOneSideDict(v) || ValidSectionNameShape(v)
				}},
				{Re: personNameContractBetweenRe, Base: Medium, Validate: validFullSplitOrSpacedOneSideDict},
				{Re: personNameContractRoleDefinedRe, Base: Medium, Validate: ValidSectionNameShape},
				{Re: personNameProseRoleHonorificRe, Base: Medium, Validate: validSpacedNameOneSideDict},
				{Re: personNameSpacedHonorificRe, Base: Medium, Validate: validSpacedNameOneSideDict, ValidateLine: rejectHonorificWordTail},
				// 個人事業主の「<屋号>こと<姓><名>」と、「<姓><名>（個人）」の括弧書き。
				{Re: personNameYagoKotoRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameKojinSuffixRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 処分対象欄「事業者：<姓> <名>」と「「<姓><名>」（以下「事業者」という。）」。
				{Re: personNameBusinessOperatorLabelRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameDefinedAsOperatorRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 監督処分簿の「代表者氏名  <姓> <名>」（コロンなし）と「<姓><名>に対する業務禁止命令」。
				{Re: personNameRepNameSpacedRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 決算短信・適時開示の表紙の「(役職名) <役職> (氏名) <姓> <名>」（2026-10-30 14:00 に実測した見逃し）。
				{Re: personNameKessanHeaderRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				// 同じ表紙で、姓が辞書にない（珍しい姓の）空白区切りの 2 語は Low で報告する。
				{Re: personNameKessanHeaderRe, Base: Low, Validate: validKessanSpacedPair},
				{Re: personNameBanOrderRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 講師・審査員等のラベル + 氏名、「<姓><名>氏（<所属>）」、戸籍の届出欄、
				// 宛名欄の均等割付の姓名 + 様（いずれも 2026-10-30 06:00 に実測した見逃し）。
				{Re: personNameLecturerLabelRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameLecturerTitleRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameLecturerLabel2Re, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameShiAffiliationRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven, ValidateLine: rejectShiInsideGivenName},
				{Re: personNameKosekiTodokeRe, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameKosekiTodoke2Re, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameTitleHonorificWideRe, Base: Medium, Validate: validSpacedSurnameGiven},
				// 会議録の出席者欄「<姓><名>会長、<姓><名>委員、」、空白区切りの「講師 <姓> <名>さん」、
				// 様式の「担当者 <姓> <名>」（いずれも 2026-10-30 08:00 に実測した見逃し）。
				// 氏名の直後の職名、職名に直結する氏名、出演者表記、学生名簿の行、受賞クレジット
				// （2026-11-01 20:00 に実測した見逃し）。
				// rejectGradePrefix は「昭和<数字>年<姓>教諭が」の「年<姓>」を氏名として拾わないための棄却（2026-12-18 に学校の
				// 部活動の沿革で実測した偽陽性。「年」+ 姓が姓名辞書の分割に偶然通っていた）。
				{Re: personNamePostTitleRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: allValidateLine(rejectPostTitleFragment, rejectUniversityAssistantFragment, rejectGradePrefix, rejectTownAssocTitle, rejectDeceasedParenAfter)},
				// 職名・敬称・就任が氏名に直結する本文の表記（name_title_context.go。2026-11-12 に実測した見逃し）。
				{Re: personNameDotAffiliationTitleRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectDotAffiliationFragment},
				{Re: personNameAffiliationTitleRe, Base: Medium, Validate: validTitleContextName},
				{Re: personNameAffiliationTitleUnspacedRe, Base: Medium, Validate: validTitleContextName},
				{Re: personNameParenOfficeLineRe, Base: Medium, Validate: validTitleContextName},
				{Re: personNameAppointedRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectPostTitleFragment},
				{Re: personNameStrictHonorificRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: allValidateLine(rejectStrictHonorificFragment, rejectShiInsideGivenName)},
				// 会議録の指名・当選・発言者ラベル・名乗り、「<氏名>先生に」、「<職名>の<氏名>が、」、
				// 「<姓> <名> 議員」の行（name_minutes_context.go。2026-11-13 に実測した見逃し）。
				{Re: personNameKunNominateRe, Base: Medium, Validate: validKunName},
				{Re: personNameKunInlineRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameJudgeInlineRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameJudgeSameRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: requireJudgeLine},
				{Re: personNameSenseiParticleRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectSenseiFragment},
				{Re: personNameSpeakerParenRe, Base: Medium, Validate: validSpeakerParenName, ValidateLine: rejectTrailingKun},
				// 衆議院の会議録の「○<姓>（<名の頭の字>）委員」（name_minutes_context.go。2026-12-01 に実測した見逃し）。
				{Re: personNameMinutesInitialSpeakerRe, Base: Medium, Validate: validMinutesInitialSpeaker},
				// 〔理事<氏名>君退席、委員長着席〕・〔<氏名>君委員長席に着く〕（name_minutes_seat_context.go。2026-12-06 に実測した見逃し）。
				{Re: personNameKunSeatRe, Base: Medium, Validate: validKunStructuredName(true)},
				{Re: personNameTitleNoNameRe, Base: Medium, Validate: validSelfIntroName, ValidateLine: rejectPostTitleFragment},
				{Re: personNameGiinLineRe, Base: Medium, Validate: validSpeakerParenName},
				{Re: personNameSelfIntroRe, Base: Medium, Validate: validSelfIntroName},
				{Re: personNameTitleNameLineEndRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectChoTaniPrefix},
				{Re: personNameTitleNameParticleRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectChoTaniPrefix},
				{Re: personNameCreditBracketRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven, ValidateLine: rejectNavBracketOrMunicipality},
				{Re: personNameCreditLabelRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameStudentRowRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameCompanyCreditRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameCommitteeListRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectCommitteeListTail},
				// 会議録の「<氏名>君」（personNameKun* のコメント参照。2026-11-11 に実測した見逃し）。
				{Re: personNameKunSpeakerParenRe, Base: Medium, Validate: validKunStructuredName(true)},
				// 職名つきの発言者ラベルで姓名辞書を通らない氏名（name_speaker_titled_context.go。2026-12-07 に実測した見逃し）。
				{Re: personNameKunSpeakerTitledParenRe, Base: Medium, Validate: validTitledSpeakerParenName},
				{Re: personNameKunSpeakerRe, Base: Medium, Validate: validKunOrKanaGivenName},
				// 「○<氏名>君（続）」と漢字 2 字の氏名の発言者ラベル（name_speaker_short_context.go。2026-12-05 に実測した見逃し）。
				{Re: personNameKunSpeakerContRe, Base: Medium, Validate: validKunOrKanaGivenName},
				{Re: personNameKunSpeakerTwoKanjiRe, Base: Medium, Validate: validTwoKanjiSpeakerName},
				{Re: personNameKunSpeakerParenTwoKanjiRe, Base: Medium, Validate: validTwoKanjiSpeakerName},
				// 登壇の注記は発言者ラベルと同じく強い形なので、同じ検証を使う（2026-11-26 に実測した見逃し）。
				{Re: personNameKunTodanRe, Base: Medium, Validate: validKunStructuredName(true)},
				{Re: personNameKunCallRe, Base: Medium, Validate: validKunOrKanaGivenName},
				// 「<氏名>君外<n>名提出」はひらがなの名（「<姓>みどり君外」）も通す（2026-12-03 に実測した見逃し）。
				{Re: personNameKunBillRe, Base: Medium, Validate: validKunOrKanaGivenName},
				// 請願の「（<氏名>君紹介）」、「これにて<氏名>君の質疑」、官職名に地続きの「審議官<氏名>君、」
				// （name_minutes_context.go。2026-12-03 に実測した見逃し）。
				{Re: personNameKunShokaiRe, Base: Medium, Validate: validKunOrKanaGivenName},
				{Re: personNameKunQuestionEndRe, Base: Medium, Validate: validKunOrKanaGivenName},
				{Re: personNameKunPartyTimeRe, Base: Medium, Validate: validKunOrKanaGivenName},
				{Re: personNameOfficialGluedKunRe, Base: Medium, Validate: validKunName},
				// 「副社長<氏名>君に」「研究代表者 <氏名>（」（name_minutes_context.go。2026-11-28 に実測した見逃し）。
				{Re: personNameTitleGluedKunRe, Base: Medium, Validate: validKunName},
				{Re: personNameResearchLeadRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameKunRosterRe, Base: Medium, Validate: validKunRosterName},
				// 会議録の「<漢字の姓><カタカナの名>君」（name_kana_given_kun.go。2026-11-29 に実測した見逃し）。
				{Re: personNameKunKanaSpeakerParenRe, Base: Medium, Validate: validKunKanaGivenName},
				{Re: personNameKunKanaSpeakerRe, Base: Medium, Validate: validKunKanaGivenName},
				{Re: personNameKunKanaTodanRe, Base: Medium, Validate: validKunKanaGivenName},
				{Re: personNameKunKanaRosterRe, Base: Medium, Validate: validKunKanaGivenName},
				{Re: personNameLecturerSpaceRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameTantoSpaceRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 担当欄・代表者欄で姓と名の間が広く空いた表記（2026-10-30 10:00 に実測した見逃し）。
				{Re: personNameTantoWideRe, Base: Medium, Validate: validSpacedSurnameGiven},
				{Re: personNameExecTitleWideRe, Base: Medium, Validate: validSpacedSurnameGiven},
				// 敬称のない「講師 <姓> <名>（<所属>）」、作品一覧の「「<作品名>」監督 <姓名>」、
				// 講師一覧の「<姓> <名> 先生」の行（いずれも 2026-10-30 16:00 に実測した見逃し）。
				{Re: personNameLecturerSpaceParenRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameDirectorCreditRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameSenseiLineRe, Base: Medium, Validate: validSpacedSurnameGiven},
				// 催し案内の「<姓><名>さん×<姓><名>さん」（2026-10-31 00:00 に実測した見逃し）。
				{Re: personNameTalkPairRe, Base: Medium, Validate: validPersonNameFullSplit},
				{Re: personNameTalkPair2Re, Base: Medium, Validate: validPersonNameFullSplit},
				// IR 資料の「取締役 <姓><名>氏、<姓><名>氏および<姓><名>氏」（2026-10-31 02:00 に実測した見逃し）。
				{Re: personNameOfficerShiRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectShiInsideGivenName},
				{Re: personNameOfficerShi2Re, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectShiInsideGivenName},
				{Re: personNameOfficerShi3Re, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectShiInsideGivenName},
				{Re: personNameOfficerShi4Re, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectShiInsideGivenName},
				// 空白区切りの姓名 + 敬称・職名・所属、決算短信の欄がつながった表紙、構成員名簿の行、
				// 役割のラベル + コロン（name_spaced_honorific.go。2026-11-14 に実測した見逃し）。
				{Re: personNameSpacedHonorificAnyRe, Base: Medium, Validate: validSpacedHonorificName, ValidateLine: rejectSpacedHonorificTail},
				{Re: personNameSpacedTitleLineRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameKessanGluedRe, Base: Medium, Validate: validFullSplitOrSpacedSurnameGiven},
				{Re: personNameRosterOrgTitleRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameSpacedParenOrgRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameColonCreditRe, Base: Medium, Validate: validColonCreditName},
				// 「発表者：<氏名>、<氏名>、」の 2 人目以降（name_credit_list_context.go。2026-12-07 に実測した見逃し）。
				{Re: personNameCreditListItemRe, Base: Medium, Validate: validColonCreditName, ValidateLine: requireCreditListLabel},
				{Re: personNameDietMemberRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: rejectPostTitleFragment},
				// 活用語尾・接続の語・カタカナ語に直結する氏名、氏名と職名の間に空白が入る形、名がひらがなの
				// 氏名 + さん、委員長 + 氏名 + 君（name_prefix_context.go。2026-11-15 に実測した見逃し）。
				{Re: personNameLoosePrefixTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: allValidateLine(rejectLoosePrefixFragment, rejectDeceasedParenAfter)},
				{Re: personNameTitleConjRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectPostTitleFragment},
				{Re: personNameAthleteRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectAthleteTail},
				{Re: personNameAthleteSpacedRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectAthleteTail},
				{Re: personNameSpaceTitleRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameSpaceTitleSpacedRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleSpaceParticleRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameKanaGivenSanRe, Base: Medium, Validate: validKanaGivenName},
				{Re: personNameChairKunRe, Base: Medium, Validate: validKunName},
				{Re: personNameColonOrgTitleRe, Base: Medium, Validate: validSpacedHonorificName},
				// 会議録の指名「次に、<氏名>君。」、括弧の中の「（<氏名>社長）」、活用語尾に続く
				// 「<氏名>町長」（name_call_context.go。2026-11-16 に実測した見逃し）。
				{Re: personNameKunCallPunctRe, Base: Medium, Validate: validKunOrKanaGivenName},
				{Re: personNameParenTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectParenTitleFragment},
				{Re: personNameParenTitleSpacedRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameLoosePrefixLocalTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: allValidateLine(rejectLoosePrefixFragment, rejectLocalTitleFragment)},
				// 職名に直結した「<氏名>君。」、名乗り「<職名>の<氏名>です。」、「<氏名>・党代表」「<氏名>前首相」、
				// 行の途中の「<氏名>（<所属><職名>）」、「<職名><氏名>さん」（name_post_context.go。
				// 2026-11-17 に実測した見逃し）。
				{Re: personNameTitleKunCallRe, Base: Medium, Validate: validKunOrKanaGivenName},
				{Re: personNameTitleNoDesuRe, Base: Medium, Validate: validSelfIntroName},
				{Re: personNameDotPartyTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectFormerTitleFragment},
				{Re: personNameFormerTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectFormerTitleFragment},
				{Re: personNameMidParenAffiliationRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleHonorificRe, Base: Medium, Validate: validLooseTitleName},
				// 読みがなの括弧、職名に続く字間を空けた氏名、所属 + 職名の行、「<役割>の<氏名>氏」、
				// 「<氏名>代表が」、かぎ括弧の氏名 + 敬称、「<氏名>さん主演」、「<職名> <姓><ひらがなの名>氏」、
				// 決算短信の「問合せ先責任者 <部署> <姓> <名>」（name_reading_context.go。2026-11-18 に実測した見逃し）。
				{Re: personNameReadingPairRe, Base: Medium, Validate: validSurnamePrefixName, ValidateLine: rejectTitleReadingPair},
				{Re: personNameReadingHonorificRe, Base: Medium, Validate: validSurnamePrefixName},
				{Re: personNameLetterSpacedExecRe, Base: Medium, Validate: validLetterSpacedName},
				{Re: personNameRosterDeptTitleRe, Base: Medium, Validate: validSpacedNameOneSideDict},
				{Re: personNameSpaceDeptTitleRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameRoleNoShiRe, Base: Medium, Validate: validSurnamePrefixName, ValidateLine: rejectShiInsideGivenName},
				{Re: personNameDaihyoParticleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectDaihyoFragment},
				{Re: personNameQuotedHonorificRe, Base: Medium, Validate: validSpacedNameOneSideDict},
				{Re: personNameHonorificCreditRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectShiInsideGivenName},
				{Re: personNameTitleKanaGivenRe, Base: Medium, Validate: validTitleKanaGivenName},
				{Re: personNameContactDeptRe, Base: Medium, Validate: validSpacedNameOneSideDict},
				// 氏名に直結する職名（栄誉教授・診療講師・技師・課長など）、空白区切りの氏名 + 職名、職名 + 氏名 + 括弧、
				// 「社長・<氏名>）」、「CEO <氏名>」の行末、「<所属>の<氏名>教授が」（name_rank_context.go。2026-11-19 に実測した見逃し）。
				{Re: personNameRankTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectRankTitleFragment},
				{Re: personNameSpacedAttachedTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectSpacedAttachedTitleFragment},
				{Re: personNameTitleNameParenRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleDotNameRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameCEOLineEndRe, Base: Medium, Validate: validLooseTitleName},
				// 問い合わせ先の「<部署名> <姓> <名> TEL：」（name_rank_context.go。2026-11-28 に実測した見逃し）。
				{Re: personNameDeptContactRe, Base: Medium, Validate: validDeptContactName},
				{Re: personNameAffiliationNoTitleRe, Base: Medium, Validate: validSurnamePrefixName, ValidateLine: rejectPostTitleFragment},
				// 括弧の役職の見出し + 読点区切りの氏名、「理事 <氏名>（<本務>）」、「<氏名><県名>知事」「<氏名><市名>市長」、
				// 「理事長に<氏名>が就任」、「<職名> <姓> <名>...」、「<催し> <氏名>氏」の行末
				// （name_list_context.go。2026-11-20 に実測した見逃し）。
				{Re: personNameBracketRoleListRe, Base: Medium, Validate: validPersonNameFullSplit, ValidateLine: requireBracketRoleListLine},
				{Re: personNameDirectorParenRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNamePrefectureGovernorRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameMunicipalMayor3Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: requireMunicipalityBeforeMayor},
				{Re: personNameMunicipalMayor4Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: requireMunicipalityBeforeMayor},
				{Re: personNameMunicipalMayor5Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: requireMunicipalityBeforeMayor},
				{Re: personNameMunicipalMayor6Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: requireMunicipalityBeforeMayor},
				{Re: personNameAppointedAsRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleEllipsisRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameEventShiLineEndRe, Base: Medium, Validate: validLooseTitleName},
				// 「<氏名>さん」「<氏名> 氏」「<氏名>様」の行末・空白・括弧の閉じ・かなや英数字に直結する形、
				// 「<職名> <氏名>が」、「<職名>・<氏名>の」、「<職業><氏名>さん」の氏名だけの範囲
				// （name_honorific_context.go。2026-11-21 に実測した見逃し）。値は姓名辞書の完全分割を要求する。
				{Re: personNameWideHonorificRe, Base: Medium, Validate: validLooseTitleName,
					ValidateLine: allValidateLine(rejectWideHonorificFragment, rejectYouCompound, rejectHonorificCommonNoun, rejectShimeiCompound, rejectHonorificWordCompound, rejectHistoricalUjiName, rejectUjiReadingName, rejectShrineHall, rejectSansanHonorific, rejectHonorificOrgOrPlace, rejectHonorificOrgOrSample, rejectHonorificOrgAbbrevOrOaza, rejectHonorificFishShoshiShop, rejectHonorificOrgWide)},
				{Re: personNameTitleSpaceNameParticleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameTitleDotNameParticleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNamePrefixedHonorificRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectWideHonorificFragment},
				// 「（<氏名><学科名>教授）」、会議録の「委員<氏名>君辞任につき」「補欠として<氏名>君及び<氏名>君が」、
				// 「<姓> <名>( <所属> 教授 )」、「<職名> <氏名>）」、「当社 <姓> <名>が」、「社長の<氏名>の」、
				// 「<氏名>常務理事」、「理事（理事長） <姓> <名>（重任）」、名簿の行「◎<姓> <名> （元 <機関名>所長）」
				// （name_affil_context.go。2026-11-22 に実測した見逃し）。値は姓名辞書の完全分割を要求する。
				{Re: personNameParenAffilTitle3Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectParenAffilFragment},
				{Re: personNameParenAffilTitle4Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectParenAffilFragment},
				{Re: personNameParenAffilTitle5Re, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectParenAffilFragment},
				{Re: personNameKunSubstituteRe, Base: Medium, Validate: validKunName},
				{Re: personNameKunAndRe, Base: Medium, Validate: validKunName},
				{Re: personNameSpacedParenAffilTitleRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleSpaceNameCloseRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTrailingShiName},
				{Re: personNameSelfOrgSpacedRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameTitleNoNameParticleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectFounderTitleName},
				{Re: personNameDirectorAttachedRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectRankTitleFragment},
				{Re: personNameDirectorStatusRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameMarkedAffilLineRe, Base: Medium, Validate: validSpacedNameOneSideDict},
				// 2026-11-23 の公開文書の確認で実測した見逃し（name_selforg_context.go）。
				{Re: personNameSelfOrgAttachedTitleRe, Base: Medium, Validate: validSurnamePlusShortGiven, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameKessanShimeiRe, Base: Medium, Validate: ValidSectionName},
				{Re: personNameCrossTalkRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameAttachedDoctorRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectRankTitleFragment},
				{Re: personNameBreadcrumbRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameMobileParenRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameChairLineEndRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameStaffTitleLineEndRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameCreditLineEndRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameThenDeptTitleLineRe, Base: Medium, Validate: validLooseTitleName},
				// 2026-11-24 の公開文書の確認で実測した見逃し（name_event_context.go）。
				{Re: personNameSenseiEventRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameSpacedThenStaffLineEndRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameSenseiListRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameThenCommitteeParenRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameOrgAttachedTitleRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameHeadColonLineEndRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleDesuRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectRankTitleFragment},
				{Re: personNameParenOrgRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameSpacedAttachedDoctorRe, Base: Medium, Validate: validSpacedHonorificName},
				{Re: personNameTitleNameThenParenRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameSpacedThenCoachLineRe, Base: Medium, Validate: validSpacedHonorificName},
				// 2026-11-25 の公開文書の確認で実測した見逃し（name_appoint_context.go）。
				{Re: personNameGaAppointRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameTitleAppointRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectRankTitleFragment},
				{Re: personNameAppointedDesuRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameHeadColonHonorificRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameProgramLabelUjiLineRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNamePhotoCaptionRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNameSelfOrgAttachedExecRe, Base: Medium, Validate: validLooseTitleName, ValidateLine: rejectTitleSpaceNameFragment},
				{Re: personNameHeadSpacedLineRe, Base: Medium, Validate: validHeadSpacedName},
				// 2026-11-26 の公開文書の確認で実測した見逃し（name_signature_context.go）。
				{Re: personNameJudgeSignatureSpacedRe, Base: Medium, Validate: validJudgeSignatureName},
				// 行頭の氏名 + 所属 + 職名で終わる教員一覧の行（name_affil_context.go。2026-12-03 に実測した見逃し）。
				{Re: personNameLeadingAffilTitleRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 名がひらがなの署名（name_signature_context.go。2026-12-03 に実測した見逃し）。
				{Re: personNameJudgeSignatureKanaGivenRe, Base: Medium, Validate: validJudgeSignatureKanaGiven},
				// 2026-11-30 の公開文書の確認で実測した見逃し（name_chair_judge_context.go）。
				{Re: personNameCommitteeChairSanRe, Base: Medium, Validate: validChairSanName},
				{Re: personNameJudgeUnableToSignRe, Base: Medium, Validate: validJudgeUnableToSignName},
				{Re: personNameKaitoRe, Base: Medium, Validate: validLooseTitleName},
				// 最高裁判所の判決書の末尾の裁判官の並びと、政党の役職名が直結する氏名（2026-12-02 に実測した見逃し）。
				{Re: personNameJudgeListRe, Base: Medium, Validate: validJudgeListName, ValidateLine: requireJudgeListLine},
				{Re: personNameJudgeListHeadRe, Base: Medium, Validate: validJudgeListName},
				// 旧い判決書の「（裁判長判事 <氏名> 判事 <氏名> 判事 <氏名>）」（name_minutes_seat_context.go。2026-12-06 に実測した見逃し）。
				{Re: personNameHanjiListRe, Base: Medium, Validate: validJudgeListName, ValidateLine: requireHanjiListLine},
				{Re: personNameJudgeDotRe, Base: Medium, Validate: validJudgeListName},
				{Re: personNameDiplomatRe, Base: Medium, Validate: validLooseTitleName},
				{Re: personNamePartyPostRe, Base: Medium, Validate: validLooseTitleName},
				// 「<氏名>教授【…】」「<氏名>記者の」「<氏名>プロが」、「出演：<氏名>」「著者　<氏名>」「コーディネーター<氏名> 氏」、
				// 「初代会長　<氏名>（…）」、「<氏名>（フルート）」「<氏名>（准教授）」、「<氏名> プロフィール」、「<氏名>著」、
				// 「<氏名>さんお話会」（name_autoimprove_20261220.go。2026-12-20 に公開文書 9,608 件の人手確認で実測した見逃し）。
				// 既存のパターンと同じ値を拾ったときに既存の側を残すため、一覧の最後に置く。
				{Re: personNameGluedTitleSymbolTailRe, Base: Medium, Validate: validBareContextName, ValidateLine: rejectGluedTitleFragment},
				{Re: personNameCreditColonLabelRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditColonLabelRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditSpaceLabelRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditSpaceLabelRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameRoleWordGluedHonorificRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameRoleWordGluedHonorificRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTitleSpaceNameParenRe, Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenPerformerPartRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenPerformerPartRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenBareTitleRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenBareTitleRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSpaceProfileRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSpaceProfileRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameAuthorChoRe[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameAuthorChoRe[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSanTopicTailRe, Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				// 「準備委員長：<氏名>」「監査役（非常勤）　<氏名>」「チーフアドバイザー　<姓> <名>」「校 長    <姓>   <名>」
				// 「代表理事 – <姓> <名>」「<姓> <名>（<省庁名> <課名>）」（name_autoimprove_20261221.go。2026-12-21 に公開文書
				// 16,969 件の人手確認で実測した見逃し）。
				{Re: personNameColonLabel20261221Re[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameColonLabel20261221Re[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTitleParenNote20261221Re[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTitleParenNote20261221Re[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameKatakanaRoleSpace20261221Re, Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameLetterSpacedLabelWide20261221Re, Base: Medium, Validate: validWideSpacedName, ValidateLine: rejectLetterSpacedNameHead},
				{Re: personNameTitleDash20261221Re[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTitleDash20261221Re[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSpacedParenAffil20261221Re, Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				// 「音楽監督 <氏名>×<…>」「司会　<氏名>」（行末）、「担当：<資格名>　<姓>　<名>」（name_autoimprove_20261222.go。
				// 2026-12-22 に公開文書 17,773 件の人手確認で実測した見逃し）。
				{Re: personNameCreditSpaceCross20261222Re[0], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditSpaceCross20261222Re[1], Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTantouQualified20261222Re, Base: Medium, Validate: validBareContextName, ValidateLine: rejectMemorialOrRoleName},
				// 「<会派>の<氏名>です」、「©<氏名>・」「Photos by <氏名>」、「「<氏名>」さん」、「ヘアメイク：<氏名>」、「<氏名> オフィシャルサイト」、
				// 「映画監督の<氏名>。」、姓だけ字間の空いた「教授  <姓>   <名>」（name_autoimprove_20261223.go。
				// 2026-12-23 に公開文書 7,528 件の人手確認で実測した見逃し）。
				{Re: personNamePartySelfIntro20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNamePartySelfIntro20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCopyright20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCopyright20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameByCredit20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameByCredit20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameQuotedHonorific20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameQuotedHonorific20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditColon20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditColon20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOfficialSite20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOfficialSite20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOccupation20261223Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOccupation20261223Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameLetterSpacedSurname20261223Re, Base: Medium, Validate: validLetterSpacedSurnameName, ValidateLine: rejectMemorialOrRoleName},
			},
		},
		{
			// 2026-12-24 に足した氏名の形（name_autoimprove_20261224.go）。手がかりの語（「です」「#」「×」・タブなど）が
			// 上のエントリの PrefilterLiterals より広く、同じエントリに入れると約 300 本の既存のパターンまで動く行が
			// 増えて走査が 3 割ほど遅くなったので、同じ ID の別エントリに分ける。
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"(", "CV", ":", "ディレクター", "プロデュ", "プランナー", "エンジニア", "マネージャー", "社民の", "の会、", "新選組、", "党、", "クラブ、", "インタビュー", "による", "です", "さんで", "と申します", "Official", "official", "OFFICIAL", "#", "【", "×", "教授 ", "助教 ", "講師 ", "\t", "@"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				// 「<氏名>(Pf)」「<氏名>(<大学名>大)」「<氏名>(映画監督)」「CV:<氏名>」「プロデューサー:<氏名>」「社民の<氏名>です」「<氏名>プロデュース」
				// 「理学療法士の<氏名>です。」「#<氏名>」「【<氏名>】」「×<氏名>」など（name_autoimprove_20261224.go。2026-12-24 に
				// 公開文書 10,744 件の人手確認で実測した見逃し）。
				{Re: personNamePartEnglish20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNamePartEnglish20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenPlayer20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenPlayer20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenUniv20261224Re[0], Base: Medium, Validate: validParenUnivName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenUniv20261224Re[1], Base: Medium, Validate: validParenUnivName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenJob20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenJob20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameVoiceCast20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameVoiceCast20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditLabel20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditLabel20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameProducerSpace20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameProducerSpace20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNamePartyIntro20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNamePartyIntro20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameProduced20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameProduced20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSelfIntro20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSelfIntro20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameMoushimasu20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameMoushimasu20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameEnglishOfficial20261224Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameEnglishOfficial20261224Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameHashtag20261224Re[0], Base: Medium, Validate: validMarkedName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameHashtag20261224Re[1], Base: Medium, Validate: validMarkedName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameBracketed20261224Re[0], Base: Medium, Validate: validMarkedName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameBracketed20261224Re[1], Base: Medium, Validate: validMarkedName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCross20261224Re[0], Base: Medium, Validate: validMarkedName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCross20261224Re[1], Base: Medium, Validate: validMarkedName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameProfessorSpaced20261224Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTabRole20261224Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTitleMail20261224Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
			},
		},
		{
			// 2026-12-25 に足した氏名の形（name_autoimprove_20261225.go）。手がかりの語で動く行を絞れるように 3 つのエントリに分ける。
			// 1 つ目は括弧の中の年齢・学年・所属と、大会の結果の「〇<姓> <名>(<所属>)」。
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"歳", "年)", "年・", "年、", "回)", "回・", "株式会社", "有限会社", "(株)", "㈱", "消防", "保育士)", "植物画家", "(B", "(M", "(D", "〇", "○", "◯", "✕", "×", "●"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				{Re: personNameParenAttr20261225Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameParenAttr20261225Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameBout20261225Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
			},
		},
		{
			// 2 つ目は「責任著者:<氏名>」「監督/<氏名>」「<姓> <名> 弁護士」。
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{":", "/", " 弁護士", " 司法書士", " 税理士", " 公認会計士", " 社会保険労務士", " 行政書士", " 弁理士", " 中小企業診断士", " 理学療法士", " 作業療法士", " 管理栄養士", " 看護師", " 薬剤師"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				{Re: personNameCreditLabel20261225Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditLabel20261225Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSlashLabel20261225Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameSlashLabel20261225Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameQualified20261225Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
			},
		},
		{
			// 3 つ目は行頭に固定した「<…>大学 <姓> <名>」「9代 <姓> <名> 平成…」「<氏名> (<読みがな>)」「<氏名> Taro Yamada」。
			// 読みがな・ローマ字の隣の行を手がかりにする経路（scanAdjacentCueNames）と同じ ID にして、報告の種類を揃える。
			ID:          "person-name",
			Description: "氏名（ラベル付き）",
			Prefilter:   PrefilterCJK,
			Validate:    notPlaceholderName,
			Patterns: []Pattern{
				{Re: personNameAffilHead20261225Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameGeneration20261225Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameReading20261225Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameReading20261225Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameRomajiAfter20261225Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: allValidateLine(rejectMemorialOrRoleName, requireRomajiAfter)},
				{Re: personNameRomajiAfter20261225Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: allValidateLine(rejectMemorialOrRoleName, requireRomajiAfter)},
			},
		},
		{
			// 2026-12-26 に足した氏名の形（name_autoimprove_20261226.go）。1 つ目は職業・役職・催し・配役の語が手がかりの形。
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"シェフ", "トレーナー", "ガバナー", "オーナー", "パティシエ", "さんで", "氏", "の", "・", "演じる", "監督は", "主演は", "脚本は", "演出は", "講師は", "ゲストは", "司会は", "役", "トーク", "サイン会", "リサイタル", "個展", "ライブ", "バースデー", "ディナーショー", "カルテット", "BD20", "公演", "理事", "長", "取締役"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				{Re: personNameShop20261226Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameShop20261226Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOccupationOf20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOccupationOf20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOccupationDot20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialTopic},
				{Re: personNameOccupationDot20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialTopic},
				{Re: personNamePartyIntro20261226Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNamePartyIntro20261226Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameActs20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameActs20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTopicLabel20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameTopicLabel20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCastParen20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCastParen20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameEvent20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialTopic},
				{Re: personNameEvent20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialTopic},
				{Re: personNameViceTitle20261226Re, Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
			},
		},
		{
			// 2 つ目は制作の表示・記事の末尾の括弧・研究室の題名の形。
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"/", ":", "(事務局", "(文責", "(取材", "(記", "研究室"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				{Re: personNameCreditSlash20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditSlash20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditEnglish20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameCreditEnglish20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOfficeParen20261226Re[0], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameOfficeParen20261226Re[1], Base: Medium, Validate: validLongName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameLab20261226Re[0], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameLab20261226Re[1], Base: Medium, Validate: validNonMunicipalityName, ValidateLine: rejectMemorialOrRoleName},
			},
		},
		{
			// 3 つ目は「<漢字の姓><かなの名>さん」と、会派の名乗りの、名がかなの形。
			ID:                "person-name-role-label",
			Description:       "氏名（担当者・宛名ラベル付き）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"さん", "先生", "氏", "ちゃん", "選手", "監督", "議員", "です", "でございます", "であります"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				{Re: personNamePartyIntroKana20261226Re, Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectMemorialOrRoleName},
				{Re: personNameKanaHonorific20261226Re, Base: Medium, Validate: validKanaGivenName20261226, ValidateLine: rejectMemorialTopic},
			},
		},
		{
			// 2026-12-27 に足した、手がかりが弱い氏名の形（name_autoimprove_20261227.go）。
			ID:          "person-name-role-label",
			Description: "氏名（担当者・宛名ラベル付き）",
			Prefilter:   PrefilterCJK,
			Validate:    notPlaceholderName,
			Patterns:    weakCueNamePatterns20261227(),
		},
		{
			// 2026-12-28 に足した、手がかりが弱い氏名の形（name_autoimprove_20261228.go）。
			ID:          "person-name-role-label",
			Description: "氏名（担当者・宛名ラベル付き）",
			Prefilter:   PrefilterCJK,
			Validate:    notPlaceholderName,
			Patterns:    weakCueNamePatterns20261228(),
		},
		{
			ID:                "person-name-high-recall",
			Description:       "氏名（敬称アンカー付き・高再現率）",
			Prefilter:         PrefilterCJK,
			PrefilterLiterals: []string{"様", "さん", "氏", "殿", "委員", "構成員", "会長", "座長", "議長"},
			Validate:          notPlaceholderName,
			Patterns: []Pattern{
				// 会議録の発言者ラベル「【<姓>会長】」「<姓>構成員：」のように、姓だけに会議内の役職が続く形
				// （2026-11-10 の実測: 官公庁の会議録で Sumi が拾い OSS が全モードで取りこぼす最大の見逃し群）。
				// 姓だけでは日常語と衝突しうるため、発言者ラベルの形（山括弧で閉じる／直後がコロン）に限り、
				// 値は姓辞書一致（dict.IsSurname）を必須にする。「委員会」「専門委員」「事務局長」は
				// 山括弧・コロンの条件と姓辞書で落ちる。
				{Re: personNameSpeakerLabelBracketRe, Base: Medium, Validate: dict.IsSurname},
				{Re: personNameSpeakerLabelColonRe, Base: Medium, Validate: dict.IsSurname},
				// 敬称アンカー（氏名の漢字表記 + 様/さん/氏/殿）。組織語尾
				// （notOrgName）は常に棄却し、辞書一致（dict.IsPersonName）を
				// 優先しつつ、辞書に無い値は職業・役割・部署の語尾 denylist
				// （notRoleWord）でも検証する（honorificPersonNameValid）。
				// これにより辞書未収録の実在人名（denylist 非該当）は Medium の
				// まま検出しつつ、職業語・役割語・部署語を伴う実測 FP を追加で
				// 棄却する。
				{Re: regexp.MustCompile(
					`(?:^|[^` + kanji + hiragana + katakana + `])` +
						`([` + kanji + `]{2,8})(?:様|さん|氏|殿)`,
				), Base: Medium, Validate: honorificPersonNameValid,
					// 「新品同様」「構文仕様」のような一般語の「様」と、
					// 「初見さん」「常連さん」「社員皆さん」のような一般語 + 敬称を棄却する。
					ValidateLine: allValidateLine(rejectYouCompound, rejectHonorificCommonNoun, rejectShimeiCompound, rejectHonorificWordCompound, rejectHistoricalUjiName, rejectUjiReadingName, rejectGradePrefix, rejectShrineHall, rejectHonorificTitlePrefix, rejectSansanHonorific, rejectHonorificOrgOrPlace, rejectHonorificOrgOrSample, rejectHonorificOrgAbbrevOrOaza, rejectHonorificFishShoshiShop, rejectHonorificOrgWide, rejectHonorificNamePrefix, rejectHonorificRoleOrClan, rejectHonorificLeadIn, rejectHonorificGenericOrCount, rejectHonorificShopOrClan)},
				// 「今<姓>さん」「<金額>円<姓>さん」「課長代理<姓>様」のように、氏名でない語に地続きの氏名。上の
				// 無空白パターンは前の語まで値に含めるため rejectHonorificLeadIn で棄却し、ここで氏名だけの
				// 範囲を拾い直す（2026-11-23 に国会の会議録と高校のお知らせで実測した範囲の誤り）。
				{Re: personNameHonorificAfterLeadInRe, Base: Medium, Validate: validHonorificAfterLeadIn,
					ValidateLine: allValidateLine(rejectLeadInNotSplit, rejectYouCompound, rejectHonorificCommonNoun, rejectShimeiCompound, rejectHonorificWordCompound, rejectHistoricalUjiName)},
				// 「<町名>町長<姓><名>様」のように職名に地続きの氏名。上の無空白パターンは職名まで値に
				// 含めるため rejectHonorificTitlePrefix で棄却し、ここで職名を除いた範囲を拾い直す
				// （2026-10-30 10:00 に実測した範囲の誤り）。
				{Re: personNameHonorificAfterTitleRe, Base: Medium, Validate: honorificPersonNameValid,
					ValidateLine: allValidateLine(rejectKaishaChoPrefix, rejectYouCompound, rejectHonorificCommonNoun, rejectShimeiCompound, rejectHonorificWordCompound, rejectHistoricalUjiName)},
				// 「<修了生><姓><名>さん研究発表」のように職業・立場の語に地続きの氏名。上の無空白パターンは
				// rejectHonorificNamePrefix で棄却し、ここで氏名だけの範囲を拾い直す（既定モードの
				// personNamePrefixedHonorificRe は敬称の後の形を絞るので、高再現率ではその制限なしで拾う）。
				{Re: personNamePrefixedHonorificRe, Base: Medium, Validate: validPersonNameFullSplit},
				// 「6年生<姓><名>さん」「2年<姓><名>さん」のように学年の直後に続く氏名。上の無空白
				// パターンは「年生<姓><名>」まで値に含めてしまうため rejectGradePrefix で棄却し、
				// ここで学年を除いた範囲を拾い直す（2026-10-30 08:00 に実測した範囲の誤り）。検証は
				// 上の無空白パターンと同じ honorificPersonNameValid（辞書にない子どもの名も残す）。
				{Re: regexp.MustCompile(
					`[0-9]年生?([` + kanji + `]{3,8})(?:さん|くん|ちゃん|様|氏)`,
				), Base: Medium, Validate: honorificPersonNameValid,
					// 学年の後の値も上の無空白パターンと同じ一般語・団体名の棄却を通す。
					ValidateLine: allValidateLine(rejectYouCompound, rejectHonorificCommonNoun, rejectShimeiCompound, rejectHonorificWordCompound, rejectHistoricalUjiName)},
				// 「ゆかりのある<姓><名>氏より寄贈」のように、ひらがな（助詞・活用語尾）に地続きの
				// 氏名 + 敬称。上の無空白パターンは直前がひらがなのとき一致しないため、文中の人名を
				// 全モードで取りこぼしていた（2026-10-31 20:00 に寺院のサイトで実測した見逃し）。
				// 直前の語と地続きのぶん一般語を拾いやすいので、姓 + 名の完全分割
				// （validPersonNameFullSplit）が成立する 3〜6 字の値だけを許可する。
				{Re: regexp.MustCompile(
					`[` + hiragana + `]([` + kanji + `]{3,6})(?:様|さん|氏|殿)`,
				), Base: Medium, Validate: validPersonNameFullSplit,
					ValidateLine: allValidateLine(rejectYouCompound, rejectHonorificCommonNoun, rejectShimeiCompound, rejectHonorificWordCompound, rejectHistoricalUjiName, rejectShrineHall, rejectHonorificTitlePrefix)},
				// 敬称の直前に空白が入る形（「鈴木一郎 様」）と、姓名の間に空白が
				// 入る形（「山田 太郎様」）。上の無空白パターンは値と敬称が地続きの jp-pii-detector:ignore
				// ときしか一致しないため、フォーム・宛名書きで一般的なこの表記を
				// 取りこぼしていた。
				//
				// 空白入りは「対応 様」「現行 仕様」のようなテンプレート断片・
				// 分かち書きとも衝突しうるため、辞書未収録値を通す
				// honorificPersonNameValid（notRoleWord フォールバック）は使わず、
				// 姓+名の分割が成立する値だけを許可する（validPersonNameFullSplit）。
				// 無空白パターンより検証を厳しくするのは、区切りが増えるぶん
				// 「たまたま敬称の前に置かれた 2 文字漢字」の可能性が上がるため。
				{Re: regexp.MustCompile(
					`(?:^|[^` + kanji + hiragana + katakana + `])` +
						`([` + kanji + `]{1,8}[ ][` + kanji + `]{1,8})[ ]?(?:様|さん|氏|殿)`,
				), Base: Medium, Validate: validPersonNameFullSplit},
				{Re: regexp.MustCompile(
					`(?:^|[^` + kanji + hiragana + katakana + `])` +
						`([` + kanji + `]{2,8})[ ](?:様|さん|氏|殿)`,
				), Base: Medium, Validate: validPersonNameFullSplit},
				// 敬称アンカー（ひらがな・カタカナの氏名 + 様/さん/氏/殿）。この
				// 文字種には notRoleWord のような語尾 denylist が効かないほど
				// 日常語との衝突が多いため、辞書一致必須の allowlist 方式
				// （dict.IsPersonNameExtended）で検証する。既定の opti 辞書に加え、
				// org 版カタカナ名はこの高再現率経路だけで許可する。辞書収録済みのひらがな名
				// （例: さくら）は敬称付きでも検出され、日常語（例: たくさん・
				// みなさん）は辞書不在で棄却される。
				{Re: regexp.MustCompile(
					`(?:^|[^` + kanji + hiragana + katakana + `])` +
						`([` + hiragana + katakana + `]{2,8})(?:様|さん|氏|殿)`,
				), Base: Medium, Validate: dict.IsPersonNameExtended,
					// 「サンタさん」のような一般語 + 敬称を棄却する（honorificCommonNouns）。
					// 「カナ氏名」の「氏」は項目名「氏名」の一部（2026-11-02 08:00 に実測した偽陽性）。
					ValidateLine: allValidateLine(rejectHonorificCommonNoun, rejectShimeiCompound)},
			},
		},
		{
			ID:          "person-name-structured",
			Description: "氏名（構造化・ラベルと値が別行・高再現率）",
			Prefilter:   PrefilterCJK,
			// このルールは単一行パターンを持たない。フォーム形式で氏名ラベルと値が
			// 別の行に分かれるケース（氏名:\n山田太郎 等）を、detect.ScanContent の
			// クロスライン走査（scanCrossLineNames）が CrossLineNameLabelRe /
			// CrossLineNameValueRe / ValidCrossLineName を使って検出する。
			// 高再現率モードでのみ有効（HighRecallRuleIDs）。
		},
		{
			ID:          "person-name-roster",
			Description: "氏名（名簿ファイル・オプトイン）",
			Prefilter:   PrefilterCJK,
			// このルールも単一行パターンを持たない。ラベルも敬称も無く氏名だけが
			// 改行区切りで並ぶファイル（名簿・宛名リスト）を、
			// detect.scanNameRosterFile がファイル全体の統計（行全体が氏名の形を
			// していて、かつ ValidRosterName を通る行の割合）から判定する。
			// 行単位の手がかりが一切無いため、既定でも --high-recall でも無効で、
			// 専用の opt-in（[rules] name_roster / --name-roster）でのみ有効になる
			// （NameRosterRuleIDs）。
		},
		{
			ID:          "person-name-romaji",
			Description: "氏名（ローマ字表記・高再現率）",
			// 値が ASCII 文字（[A-Za-z]）のみのため PrefilterCJK は使えない
			// （person-name ルールは CJK 前提でこの行を素通りする）。代わりに
			// PrefilterLiterals の "name" だけでホットパスを絞る。
			Prefilter:         PrefilterNone,
			PrefilterLiterals: []string{"name"},
			// 姓辞書・名辞書の共起（語順不問）を必須にする。長音省略ヘボン式
			// （Ito/Saito）と OH 表記（Itoh/Ohno）は辞書読み込み時の機械派生で
			// 併録済み（internal/dict の loadRomaji 参照）。マクロン付き表記
			// （Itô/Itō 等）や、辞書外の英単語（Ken/Kai/Mori 等）との衝突は
			// 網羅できないため、初期実装は高再現率モード限定（既定オフ、
			// HighRecallRuleIDs）とする。
			Validate: validRomajiFullName,
			Patterns: []Pattern{
				// 強い ASCII ラベル（full_name / customer_name 等）。
				{Re: regexp.MustCompile(
					personNameBoundary +
						personNameLabelASCIIStrong +
						personNameSep +
						`(` + romajiNameValue + `)` + romajiNameEndBoundary,
				), Base: Medium},
				// 裸の name ラベル。kebab-case / dotted key は除外する
				// （personNameBareNameBoundary、person-name ルールと同様）。
				// 大文字表記（NAME: / Name:）も person-name の同ラベルと同様に拾う。
				{Re: regexp.MustCompile(
					personNameBareNameBoundary +
						`(?i:name)` +
						personNameSep +
						`(` + romajiNameValue + `)` + romajiNameEndBoundary,
				), Base: Medium},
			},
		},
	}...)
	// スタッフ欄・署名の氏名（name_autoimprove_20261229.go）。
	rules = append(rules, staffCreditRules20261229()...)
	rules = append(rules, creditRules20261230()...)
	// 数字列ルールに共通の周辺文脈ガード（小数・16 進トークン・URL の ID・
	// Firebase アプリ ID）を合成する（numeric_context_guard.go）。
	return withNumericContextGuard(rules)
}

// validMyNumber はマイナンバー（個人番号）の検査用数字に加え、ダミー値で
// よく使われる「先頭ゼロ埋め連番」（0000001 等）を棄却する。マイナンバーは
// 日付を符号化しないため、先頭 8 桁が暦日に見えることだけでは棄却しない。
func validMyNumber(m string) bool {
	d := stripSeparators(m)
	if !checksum.MyNumber(d) {
		return false
	}
	if checksum.IsZeroPaddedSequential(d) {
		return false
	}
	return true
}

// validDriversLicense は運転免許証番号（12 桁）のダミー値を棄却する。
// 検査用数字アルゴリズムは公式に非公開のためリバースエンジニアリング由来の
// 実装は採用せず、先頭桁（公安委員会コードは 10 以上 = 先頭桁が 0 でない）と、
// 全桁同一・ゼロ埋め連番のみを見る。
func validDriversLicense(m string) bool {
	// ハイフン区切り（4-4-4）はセパレータを除去してから判定する（区切り文字は
	// チェックディジットではないため、AllSame 判定がハイフンに惑わされて
	// "0000-0000-0000" のようなプレースホルダを通過させないようにする）。連続
	// 12 桁は元々区切りを含まないため stripSeparators は無害（no-op）。
	d := stripSeparators(m)
	return d != "" && d[0] != '0' && !checksum.AllSame(d) && !checksum.IsZeroPaddedSequential(d)
}

// validBankAccount は銀行口座番号（7 桁）の全桁同一のダミー値を棄却する。
// 口座番号自体は検査用数字を持たず、連番も実在しうるため、それ以上の
// ヒューリスティックは適用しない。
func validBankAccount(m string) bool {
	return !checksum.AllSame(m)
}

// validPensionNumber は基礎年金番号（4 桁-6 桁）の全桁同一のダミー値を棄却する。
// マッチはハイフン・半角スペースいずれの区切りも含みうるため、AllSame 判定が
// 区切り文字に惑わされて "0000-000000" のようなプレースホルダを通過させない
// よう stripSeparators で除去してから判定する。年金番号自体は検査用数字を
// 持たず、連番も実在しうるため、それ以上のヒューリスティックは適用しない。
func validPensionNumber(m string) bool {
	return !checksum.AllSame(stripSeparators(m))
}

// validEmploymentInsurance は雇用保険被保険者番号（4桁-6桁-1桁 または区切りなし
// 11桁）の全桁同一のダミー値を棄却する。区切りあり表記のハイフンに AllSame 判定が
// 惑わされないよう stripSeparators で除去してから判定する。検査用数字を持たず、
// 連番も実在しうるため、それ以上のヒューリスティックは適用しない。
func validEmploymentInsurance(m string) bool {
	return !checksum.AllSame(stripSeparators(m))
}

// validKaigoInsurance は介護保険被保険者番号（10 桁）の全桁同一のダミー値を
// 棄却する。検査用数字を持たず、連番も実在しうるため、それ以上の
// ヒューリスティックは適用しない。
func validKaigoInsurance(m string) bool {
	return !checksum.AllSame(m)
}

// rejectYuchoAccountSuffix は、通常の 7 桁口座番号パターンが
// 「ゆうちょ記号5桁-番号7桁」（再発行区分 1 桁が挟まる「記号-1桁-番号」、および
// 半角スペース区切りの「記号 番号」を含む）の番号部分だけを拾う隣接汚染を防ぐ。
// ゆうちょ形式全体は jp-yucho-account が専用の文脈と境界で判定する。
// スペース区切りはハイフンより偶発的な隣接（独立した別番号が並ぶだけ）が
// 起きやすいため、記号の完全な形状（先頭 "1"・末尾 "0"）と番号末尾 "1" まで
// 要求して、正当な 7 桁口座番号の巻き添え棄却を避ける。
func rejectYuchoAccountSuffix(line string, start, end int) bool {
	// yuchoSymbolBefore は line[sepIdx] の区切り文字の直前 5 バイトが
	// ゆうちょ記号の候補（数字 5 桁・先頭 "1"。requireTrailingZero なら
	// さらに末尾 "0"）かを返す。
	yuchoSymbolBefore := func(sepIdx int, requireTrailingZero bool) bool {
		if sepIdx < 5 {
			return false
		}
		symbol := line[sepIdx-5 : sepIdx]
		if symbol[0] != '1' || (requireTrailingZero && symbol[4] != '0') {
			return false
		}
		for i := 1; i < len(symbol); i++ {
			if symbol[i] < '0' || symbol[i] > '9' {
				return false
			}
		}
		return true
	}
	if start < 1 {
		return true
	}
	switch line[start-1] {
	case '-':
		// 記号-番号（従来形）。
		if yuchoSymbolBefore(start-1, false) {
			return false
		}
		// 記号-再発行区分1桁-番号（parseYuchoDashForm と同じ読み飛ばし）。
		if start >= 3 && line[start-3] == '-' && line[start-2] >= '0' && line[start-2] <= '9' &&
			yuchoSymbolBefore(start-3, false) {
			return false
		}
	case ' ':
		// 記号 番号（スペース区切り形）。
		if end > start && line[end-1] == '1' && yuchoSymbolBefore(start-1, true) {
			return false
		}
	}
	return true
}

// validHealthInsurance は健康保険の 8 桁番号では全桁同一ダミー値だけを棄却し、
// 国民健康保険の 6 桁保険者番号ではさらに M10W21 の検証番号を確認する。算式は
// 厚生省保険局国民健康保険課長通知「診療報酬明細書等に記載される保険者番号の
// 設定について」（昭和49年9月20日 保険発第104号）を一次資料とする。
func validHealthInsurance(m string) bool {
	if checksum.AllSame(m) {
		return false
	}
	// M10W21 は数字 6 桁の保険者番号だけに適用する。被保険者証の記号・番号
	// （「AB-123」のように英字や区切りを含む）は 6 文字でも対象外。
	return len(m) != 6 || !isASCIIDigits(m) || checksum.Modulus10Weight21(m)
}

// healthInsuranceSymbolNumberLabel は被保険者証の記号・番号のラベル（区切りの前まで）。
// 「被保険者証記号・番号」「被保険者証の記号番号」「保険証 記号及び番号」
// 「被保険者記号・番号（枝番）」などを受ける。normalize.Line は全角英数字・
// ハイフン類を半角へ寄せるが、括弧・中点・スラッシュはそのままの場合があるため
// 全角も並べる。
const healthInsuranceSymbolNumberLabel = `(?:被保険者証|被保険者|保険証)[[:space:]　]*の?[[:space:]　]*` +
	`記号[・･/／、,]?(?:及び|および|と)?番号` +
	`(?:[・･/／、,]?枝番(?:号)?|[(（]枝番(?:号)?[)）])?`

// healthInsuranceSymbolNumberSep はラベルと値の間（空白・助詞「は」・コロン・等号・
// 開き引用符）。
const healthInsuranceSymbolNumberSep = `[[:space:]　]*(?:は|[:：=])?[[:space:]　]*["'「]?`

var (
	// healthInsuranceSymbolNumberLabeledRe は「<ラベル><区切り><記号><区切り><番号>
	// [<区切り><枝番>]」。記号は英数字 1〜10 文字、番号は数字 1〜10 桁、枝番は
	// 数字 1〜3 桁。値の直後が英数字・ハイフンなら（より長いコードの一部）拾わない。
	healthInsuranceSymbolNumberLabeledRe = regexp.MustCompile(
		healthInsuranceSymbolNumberLabel + healthInsuranceSymbolNumberSep +
			`([0-9A-Za-z]{1,10}[-/／・･ 　]\d{1,10}(?:[-/／・･ 　]\d{1,3})?)(?:[^0-9A-Za-z-]|$)`,
	)
	// healthInsuranceSymbolNumberSplitRe は「<被保険者証|保険証>[の] 記号 <記号>
	// [、] 番号 <番号>」。記号側のラベルの直前に被保険者証・保険証を必須にし、
	// ゆうちょの「記号 … 番号 …」とは衝突させない。
	healthInsuranceSymbolNumberSplitRe = regexp.MustCompile(
		`(?:被保険者証|保険証)[[:space:]　]*の?[[:space:]　]*記号[[:space:]　]*[:：=]?[[:space:]　]*["'「]?` +
			`([0-9A-Za-z]{1,10}["'」]?[[:space:]　]*[,、]?[[:space:]　]*番号[[:space:]　]*[:：=]?[[:space:]　]*["'「]?\d{1,10})(?:[^0-9A-Za-z-]|$)`,
	)
)

// validHealthInsuranceSymbolNumber は被保険者証の記号・番号のうち、番号が 2 桁
// 以上の全桁同一（「AB-0000」「12-9999」等の記入例・ダミー）を棄却する。捕捉値を
// ASCII 英数字の並びに切ると、両パターンとも 2 つ目が番号になる（1 つ目が記号、
// 3 つ目があれば枝番。分割形の間の「番号」ラベルは英数字ではないので数えない）。
// 枝番は「00」が普通にあるため判定に使わない。
func validHealthInsuranceSymbolNumber(m string) bool {
	tokens := strings.FieldsFunc(m, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z')
	})
	if len(tokens) < 2 {
		return false
	}
	number := tokens[1]
	return len(number) < 2 || !checksum.AllSame(number)
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validPassport は旅券（パスポート）番号（英字 2 + 数字 7）の末尾 7 桁が
// 全桁同一の明らかなダミー値（0000000 等）を棄却する。ICAO Doc 9303 Part 4
// 4.2.2.2 は旅券番号を発行国が定める最大 9 文字としており、日本の冊子記号の
// 発行範囲（先頭 T/M 等）は規定しない。外務省の公開資料にもその割当規則はない
// ため、標本から推測した先頭文字制限は導入しない（2026-07 再調査）。
// https://www.icao.int/publications/Documents/9303_p4_cons_en.pdf
// https://www.mofa.go.jp/mofaj/ca/pss/page23_003544.html
func validPassport(m string) bool {
	if len(m) < 7 {
		return false
	}
	return !checksum.AllSame(m[len(m)-7:])
}

// validResidenceCard は在留カード番号（英 2 + 数 8 + 英 2）のうち、数字 8 桁が
// 全桁同一のダミー値を棄却する。出入国在留管理庁「第2世代在留カード等仕様書」
// Ver 1.1（3.3.4.3、2026-04）は、番号を JIS X 0201 の「英字＋数字」12 バイト、
// 詳細を「年度/発行組織/年齢区分/その他」とだけ公開し、検査式も I/O 除外も
// 規定していない。したがって、未公開の割当・検査式を推測して棄却しない。
// https://www.moj.go.jp/isa/content/001460711.pdf
func validResidenceCard(m string) bool {
	if len(m) != 12 {
		return false
	}
	return !checksum.AllSame(m[2:10])
}

func validPhone(m string) bool {
	d := stripSeparators(strings.TrimPrefix(m, "+"))
	if checksum.AllSame(d) {
		return false
	}
	// 昇順・降順の連番のみ（0123456789 等）はプレースホルダとして棄却する。
	// 市外局番辞書の完全化（総務省一次データ 387 件）で 0123（恵庭・千歳）の
	// ような連番プレフィックスも実在局番として一致するようになり、辞書照合
	// だけではこの種のダミー値を弾けなくなったため、マイナンバー・運転免許と
	// 同じ棄却基準に揃える。実在の加入者番号が偶然完全な連番になるケースは
	// 棄却されるが、プレースホルダとの区別は値からは付かないため許容する。
	if checksum.IsZeroPaddedSequential(d) {
		return false
	}
	if strings.HasPrefix(d, "81") {
		// 国番号を除いた市外局番以下は、固定 9 桁 / 携帯・IP 10 桁
		// （先頭 0 なし）。10 桁は携帯・IP のプレフィックス X0 のみ。
		rest := d[2:]
		switch len(rest) {
		case 9:
			return rest[0] != '0'
		case 10:
			return rest[0] >= '5' && rest[0] <= '9' && rest[1] == '0'
		}
		return false
	}
	// 国内表記は先頭 0。固定電話は計 10 桁、11 桁は携帯・IP（0[5-9]0）のみ。
	if len(d) == 0 || d[0] != '0' {
		return false
	}
	switch len(d) {
	case 10:
		if strings.ContainsAny(m, "- ") {
			return d[1] != '0'
		}
		// 区切りなし固定電話は市外局番辞書（dict.ValidAreaCode）で先頭一致の
		// 実在性を検証する。区切りあり表記にはこの辞書を必須にしない
		// （区切りあり表記は形状自体の情報量が高く、市外局番の新設・統合など
		// 辞書の鮮度リスクで FN を出さないため）。
		_, ok := dict.ValidAreaCode(d)
		return ok
	case 11:
		return d[1] >= '5' && d[1] <= '9' && d[2] == '0'
	}
	return false
}

// parseYuchoDashForm はゆうちょ銀行の記号（5 桁・先頭 "1"・末尾 "0"）・番号
// （7〜8 桁・末尾 1）がハイフンで相関した表記（jp-yucho-account 第 1 パターンの
// 捕捉値、例「1XXX0-XXXXXXX1」）を記号・番号へ分解する。通帳の再発行時は記号と
// 番号の間に 1 桁の再発行区分が挟まる（「1XXX0-X-XXXXXXX1」。ゆうちょ銀行公式
// 変換サービスが「記号と番号の間の 1 桁の数字は入力しない」と案内する、振込等で
// 使用しない桁）ため、「数字 1 桁＋ハイフン」を任意で読み飛ばす。桁数・先頭/末尾
// だけを見る形状検証で、検査数字・全桁同一の判定は行わない（呼び出し側が
// yuchoAccountChecksumOK で行う。再発行区分は検査数字の対象にならない）。
//
// 記号 5 桁目 = 0 を要求するのは、あくまで「振込可能な口座」（通常貯金・通常貯蓄
// 貯金・振替）に限った制約であって、ゆうちょの記号一般の性質ではない。この制約は
// 国税庁が配布する納付書記載要領
// （https://www.nta.go.jp/taxes/nozei/nofu/pdf/24100030_5.pdf）と、ゆうちょ銀行
// 公式変換サービスの公開 JavaScript が入力チェック（validate()）で記号の末尾 0 を
// 要求することで裏付けられる。ただし後者はあくまで「このツールの対象外」を弾く
// 入力サニティガードであり、変換ロジック本体（checkdigit）は 5 桁目を読んでいない。
//
// 二次情報では、記号 5 桁目は全体としては 0 以外（3・4・7 等）も取り、先頭 1 かつ
// 5 桁目 ≠0 の甲種団体貯金、先頭 2〜5 の定額・定期・財形といった記号体系が実在
// する。本実装はこれらの商品に未対応であり、既知の検出漏れである。誤って「実在
// しない形状」と決めつけて無効判定へ倒すと、本物の PII を取りこぼすうえに
// internal/corpusv2 が評価コーパスの陽性を陰性へ読み替えてしまうため、未対応の
// 記号体系はここでパース不能（YuchoChecksumUnparseable = 判定不能）に留め、
// コーパスの帰属を勝手に変えないようにしている。
func parseYuchoDashForm(m string) (symbol, number string, ok bool) {
	symbol, number, ok = strings.Cut(m, "-")
	if !ok {
		return "", "", false
	}
	if len(number) >= 2 && number[0] >= '0' && number[0] <= '9' && number[1] == '-' {
		number = number[2:]
	}
	if len(symbol) != 5 || symbol[0] != '1' || symbol[4] != '0' ||
		(len(number) != 7 && len(number) != 8) || number[len(number)-1] != '1' {
		return "", "", false
	}
	return symbol, number, true
}

// parseYuchoLabeledForm はゆうちょ銀行の記号・番号ラベルが同一行で別々に
// 書かれた表記（jp-yucho-account 第 2 パターンの捕捉値、例:「記号 11111
// 番号 11111111」相当の並びから前置ラベル「記号」を除いた部分。dogfooding
// での自己検出を避けるため全桁同一のダミー値で例示する）を記号・番号へ
// 分解する。捕捉値にはラベル文字「番号」や区切り文字（空白・コロン等）が
// 混じるため、まず数字だけを抽出し、先頭 5 桁を記号・残りを番号とみなした上で
// parseYuchoDashForm と同じ形状検証（桁数・先頭/末尾）を行う。記号 5 桁目 = 0 を
// 要求する根拠と、それが「振込可能な口座」限定の制約であること（未対応の記号体系は
// 判定不能に留めること）は parseYuchoDashForm のコメントを参照。
func parseYuchoLabeledForm(m string) (symbol, number string, ok bool) {
	digits := make([]byte, 0, len(m))
	for i := 0; i < len(m); i++ {
		if m[i] >= '0' && m[i] <= '9' {
			digits = append(digits, m[i])
		}
	}
	if len(digits) != 12 && len(digits) != 13 {
		return "", "", false
	}
	symbol, number = string(digits[:5]), string(digits[5:])
	if symbol[0] != '1' || symbol[4] != '0' || number[len(number)-1] != '1' {
		return "", "", false
	}
	return symbol, number, true
}

// yuchoAccountChecksumOK は形状検証済み（parseYuchoDashForm /
// parseYuchoLabeledForm 通過済み）の記号・番号について、全桁同一の
// ダミー値でないことと、checksum.YuchoAccount（記号 4 桁目の公式検査数字。
// ゆうちょ銀行公式変換サービスの公開 JavaScript による）を満たすことを返す。
//
// ここでは形状（記号 5 桁目 = 0 等）を再検査しない。5 桁目 = 0 は「振込可能な
// 口座」限定の制約にすぎず、記号 5 桁目 ≠0 の商品（甲種団体貯金・財形等）も実在
// するため、それを「実在しない形状」として無効（Invalid）へ倒すのは誤りである
// （公式変換サービスの JS が validate() で末尾 0 を要求するのは、変換対象外の
// 入力を弾くサニティガードであって実在性の否定ではない）。未対応の記号体系は
// 形状検証側でパース不能（＝判定不能）に留める。詳細は parseYuchoDashForm の
// コメントを参照。
func yuchoAccountChecksumOK(symbol, number string) bool {
	return !checksum.AllSame(symbol) && !checksum.AllSame(number) && checksum.YuchoAccount(symbol, number)
}

// validYuchoAccount はゆうちょ銀行の記号・番号がハイフンで相関した表記
// （parseYuchoDashForm）かを検証し、形状が正しければ検査数字・全桁同一を
// yuchoAccountChecksumOK で判定する。
func validYuchoAccount(m string) bool {
	symbol, number, ok := parseYuchoDashForm(m)
	return ok && yuchoAccountChecksumOK(symbol, number)
}

// validYuchoLabeledAccount はゆうちょ銀行の記号・番号ラベルが同一行で別々に
// 書かれた表記（parseYuchoLabeledForm）かを検証し、形状が正しければ検査数字・
// 全桁同一を yuchoAccountChecksumOK で判定する。
func validYuchoLabeledAccount(m string) bool {
	symbol, number, ok := parseYuchoLabeledForm(m)
	return ok && yuchoAccountChecksumOK(symbol, number)
}

// YuchoChecksumStatus は、ある候補文字列がゆうちょ銀行の記号・番号としてパース
// できたか、パースできた場合に公式検査数字（checksum.YuchoAccount）を満たすかを
// 表す。ゼロ値は YuchoChecksumUnparseable（パース不能）にしてあり、判定を
// 忘れた呼び出し側が誤って「成立」「不成立」のどちらかに倒れないようにしている。
//
// internal/corpusv2 が非公開評価コーパスの陽性ケースを移行する際、「値そのものが
// 客観的に検査数字を満たさない」ケースだけを狙い撃ちし、想定外の表記（パース
// 不能）は判定不能として一切変更しないために、bool 1 つではなくこの 3 値を使う
// （bool 1 つだと「パース不能」と「検査数字不成立」を区別できず、想定外の表記を
// 誤って「不成立」扱いしてしまう）。
type YuchoChecksumStatus int

const (
	// YuchoChecksumUnparseable は、ハイフン形（parseYuchoDashForm）・ラベル形
	// （parseYuchoLabeledForm）のどちらの形状にも一致しなかったことを表す。
	// 呼び出し側はこれを「判定不能」として扱い、何も変更しないこと。
	//
	// 本実装が形状として受け付ける記号 5 桁目 = 0 は「振込可能な口座」（通常貯金・
	// 通常貯蓄貯金・振替）限定の制約であり、記号 5 桁目 ≠0 の甲種団体貯金や先頭
	// 2〜5 の定額・定期・財形といった記号体系も実在する（二次情報）。これらは本実装
	// が未対応なだけで実在しないわけではないため、Invalid（客観的に無効）ではなく
	// この Unparseable に落ちる。呼び出し側は「無効」と読み替えてはならない。
	YuchoChecksumUnparseable YuchoChecksumStatus = iota
	// YuchoChecksumValid は記号・番号として解釈でき、かつ公式検査数字（4桁目）を
	// 満たすことを表す。
	YuchoChecksumValid
	// YuchoChecksumInvalid は記号・番号として解釈できたが、公式検査数字を
	// 満たさない（全桁同一の明らかなダミー値を含む）ことを表す。形状が未対応な
	// だけの値はここに含めない（YuchoChecksumUnparseable のコメントを参照）。
	YuchoChecksumInvalid
)

func (s YuchoChecksumStatus) String() string {
	switch s {
	case YuchoChecksumValid:
		return "valid"
	case YuchoChecksumInvalid:
		return "invalid"
	}
	return "unparseable"
}

// YuchoValueChecksumStatus は、jp-yucho-account が検出したスパン文字列
// （呼び出し側で normalize.Line 済みであること）を、validYuchoAccount /
// validYuchoLabeledAccount と同じパース規則（ハイフン形→ラベル形の順に試す）で
// 記号・番号へ分解し、公式検査数字の成立可否を返す。jp-yucho-account の
// Validate が使う判定ロジックの唯一の情報源で、ここでは再実装しない
// （parseYuchoDashForm / parseYuchoLabeledForm / yuchoAccountChecksumOK を
// そのまま共有する）。
func YuchoValueChecksumStatus(value string) YuchoChecksumStatus {
	symbol, number, ok := parseYuchoDashForm(value)
	if !ok {
		symbol, number, ok = parseYuchoLabeledForm(value)
	}
	if !ok {
		return YuchoChecksumUnparseable
	}
	if yuchoAccountChecksumOK(symbol, number) {
		return YuchoChecksumValid
	}
	return YuchoChecksumInvalid
}

// birthdateRe は jp-birthdate の区切りあり捕捉値（西暦 4 桁 or 和暦元号＋年・月・日）
// を分解する。グループ: 1=西暦年 / 2=元号（漢字 or 単字アルファベット略記）/
// 3=和暦年（数字、または改元年を表す「元」）/ 4=月 / 5=日。区切りはルールの
// 正規表現と同じ（年→月は [年/.-]、月→日は [月/.-]、末尾 日?）。
var birthdateRe = regexp.MustCompile(
	`^(?:((?:19|20)\d{2})|(明治|大正|昭和|平成|令和|[MTSHRmtshr])(元|\d{1,2}))[年/.-](\d{1,2})[月/.-](\d{1,2})日?$`)

// birthdateDigitsRe は jp-birthdate の「ラベル直結・区切りなし8桁」捕捉値
// （YYYYMMDD）を分解する。月日のレンジは検出側の正規表現で既に絞り込み済み
// なので、ここでは西暦年/月/日への分解のみを行う。グループ: 1=西暦年 / 2=月 / 3=日。
var birthdateDigitsRe = regexp.MustCompile(`^((?:19|20)\d{2})(\d{2})(\d{2})$`)

// birthdateEraAbbrev は運転免許証・保険証等の転記で一般的な元号の単字
// アルファベット略記を正式名称へ変換する。キーは大文字で、参照側が
// strings.ToUpper してから引くことで小文字表記（s63.1.2 等）にも対応する
// （漢字の元号名は ToUpper で変化しないため、同じ経路を通しても影響しない）。
var birthdateEraAbbrev = map[string]string{
	"M": "明治",
	"T": "大正",
	"S": "昭和",
	"H": "平成",
	"R": "令和",
}

// warekiEraInfo は元号 1 つの換算基準と有効期間。
type warekiEraInfo struct {
	// startYear は元年に対応する西暦年。西暦 = startYear + 和暦年 - 1 で換算する。
	startYear int
	// maxYear はその元号で取りうる最大の和暦年（令和は終期がないため、
	// 正規表現側の上限である 2 桁いっぱいまで許容する）。
	maxYear int
	// firstDay / lastDay は改元日・元号最終日（西暦）。年の上限だけでは弾けない
	// 実在しない日付（昭和64年3月1日 = 昭和は1989年1月7日まで、平成31年5月1日 =
	// 平成は2019年4月30日まで 等）を棄却するために使う。ゼロ値は「その側の境界を
	// 検証しない」ことを表す。
	firstDay, lastDay time.Time
}

// contains は西暦日付 t が元号の有効期間内かを返す（ゼロ値の境界は検証しない）。
func (e warekiEraInfo) contains(t time.Time) bool {
	if !e.firstDay.IsZero() && t.Before(e.firstDay) {
		return false
	}
	return e.lastDay.IsZero() || !t.After(e.lastDay)
}

// warekiEra は元号の換算基準と有効期間を返す。改元年を元年（1 年）とする。
// 改元日は前元号の最終日と同日になることがある（明治45年7月30日＝大正元年7月30日、
// 大正15年12月25日＝昭和元年12月25日）ため、その日はどちらの元号でも有効とする。
//
// 明治の firstDay だけはゼロ値（開始側を検証しない）にする。明治1〜5年は太陰太陽暦
// （改暦は明治5年12月3日＝1873年1月1日）で、startYear からの単純な年換算が西暦日付と
// 一致しないため、開始境界を課すとかえって実在する表記を落とす。終了側（明治45年
// 7月30日）は改暦後で西暦と一対一に対応するため検証できる。
func warekiEra(era string) (warekiEraInfo, bool) {
	switch era {
	case "明治": // 〜1912年7月30日（明治45年7月30日まで）
		return warekiEraInfo{startYear: 1868, maxYear: 45,
			lastDay: gregorianDate(1912, 7, 30)}, true
	case "大正": // 1912年7月30日〜1926年12月25日
		return warekiEraInfo{startYear: 1912, maxYear: 15,
			firstDay: gregorianDate(1912, 7, 30), lastDay: gregorianDate(1926, 12, 25)}, true
	case "昭和": // 1926年12月25日〜1989年1月7日
		return warekiEraInfo{startYear: 1926, maxYear: 64,
			firstDay: gregorianDate(1926, 12, 25), lastDay: gregorianDate(1989, 1, 7)}, true
	case "平成": // 1989年1月8日〜2019年4月30日
		return warekiEraInfo{startYear: 1989, maxYear: 31,
			firstDay: gregorianDate(1989, 1, 8), lastDay: gregorianDate(2019, 4, 30)}, true
	case "令和": // 2019年5月1日〜（終期なし）
		return warekiEraInfo{startYear: 2019, maxYear: 99,
			firstDay: gregorianDate(2019, 5, 1)}, true
	}
	return warekiEraInfo{}, false
}

// gregorianDate は西暦の年月日を UTC の time.Time にする（元号境界の比較用）。
func gregorianDate(year, month, day int) time.Time {
	return time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
}

// validBirthdate は捕捉した生年月日が実在する暦日かを検証する。形式上は
// 成立しても暦として無効な値（2023-99-99 / 2023-02-29 / 昭和65年… 等）を棄却する。
// 和暦は年の上限（昭和65年）だけでなく元号の有効期間（昭和64年3月1日・平成31年
// 5月1日のように、年としては成立するが改元をまたいで実在しない日付）も検証する
// （warekiEraInfo.contains）。未来日や年齢の妥当性までは判定しない（信頼度では
// なく検出可否のみを扱うため）。まず区切りなし8桁（YYYYMMDD）として解釈を試み、
// ダメなら区切りあり形式（西暦 or 和暦、単字アルファベット略記・元年を含む）と
// して解釈する。
func validBirthdate(m string) bool {
	// 「1965 年 12 月 11 日」のように年・月・日の前後に空白の入った値は空白を除いて検証する。
	m = strings.ReplaceAll(m, " ", "")
	if sub := birthdateDigitsRe.FindStringSubmatch(m); sub != nil {
		year, _ := strconv.Atoi(sub[1])
		month, _ := strconv.Atoi(sub[2])
		day, _ := strconv.Atoi(sub[3])
		return year >= birthdateOldestYear && validCalendarDate(year, month, day)
	}
	sub := birthdateRe.FindStringSubmatch(m)
	if sub == nil {
		return false
	}
	month, _ := strconv.Atoi(sub[4])
	day, _ := strconv.Atoi(sub[5])
	if sub[1] != "" {
		year, _ := strconv.Atoi(sub[1])
		return year >= birthdateOldestYear && validCalendarDate(year, month, day)
	}
	// 単字アルファベット略記は大小文字を問わない（正規表現側が両方許容する）。
	// 漢字の元号名は ToUpper で変化しないため、同じ経路を通してよい。
	era := sub[2]
	if full, ok := birthdateEraAbbrev[strings.ToUpper(era)]; ok {
		era = full
	}
	eraYear := 1
	if sub[3] != "元" {
		eraYear, _ = strconv.Atoi(sub[3])
	}
	info, ok := warekiEra(era)
	if !ok || eraYear < 1 || eraYear > info.maxYear {
		return false
	}
	year := info.startYear + eraYear - 1
	if year < birthdateOldestYear || !validCalendarDate(year, month, day) {
		return false
	}
	return info.contains(gregorianDate(year, month, day))
}

// validCalendarDate は西暦の年月日が実在する日付かを time.Date の
// ラウンドトリップで検証する（閏年・月ごとの日数を含む）。
func validCalendarDate(year, month, day int) bool {
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}
	t := gregorianDate(year, month, day)
	return t.Year() == year && int(t.Month()) == month && t.Day() == day
}

// addressTailDashRe は住所候補の末尾にあるダッシュ連結の番地ブロック
// （マーカーなし。banchiDash と同じ形）を切り出す。
var addressTailDashRe = regexp.MustCompile(`(\d{1,4}(?:-\d{1,4})+)$`)

// notCalendarDateBanchi は banchiDash（マーカーなしダッシュ連結）で終わる住所候補
// v の末尾が「YYYY-MM-DD」形の 3 成分で、かつ先頭が西暦として妥当な範囲
// （1900〜2100）かつ実在する暦日のときだけ棄却する（ISO 日付の誤検出対策）。
// 2 成分（例: 大字直番地の「1993-1」）は年月とも解釈できてしまい、その形の FN が
// 大きいため意図的に棄却しない（助詞除外のギャップ制限で実質カバーする）。
func notCalendarDateBanchi(v string) bool {
	m := addressTailDashRe.FindStringSubmatch(v)
	if m == nil {
		return true
	}
	parts := strings.Split(m[1], "-")
	if len(parts) != 3 {
		return true
	}
	year, err1 := strconv.Atoi(parts[0])
	month, err2 := strconv.Atoi(parts[1])
	day, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || year < 1900 || year > 2100 {
		return true
	}
	return !validCalendarDate(year, month, day)
}

// notCalendarDateBanchiAndRealTown は notCalendarDateBanchi（ISO 日付誤検出の
// 棄却）と dict.MunicipalityThenTownMatch（市区町村直後が ABR 町字マスター由来の
// 実在町字名で始まるかの昇格専用チェック）の両方を満たす場合だけ true を返す
// 合成 Validate。jp-address-high-recall のマーカーなしダッシュ連結
// （banchiDash）用 High 側 twin 専用（addressHighRecallDashRe のコメント参照）。
//
// dict.MunicipalityThenTownMatch 単体を High 側の Pattern.Validate にすると、
// 市区町村の直後がたまたま実在町字名で始まり、かつ番地部分が ISO 日付形
// （2025-07-02 等）のケースで、notCalendarDateBanchi による日付棄却が High 側
// だけ効かなくなってしまう（Medium 側は変わらず notCalendarDateBanchi 単体で
// 棄却されるため、その場合 Medium にも昇格せず完全に非検出になり、ISO 日付が
// 誤って住所として報告されることはない＝リグレッションにはならないが、
// 「両方満たす場合だけ True」という twin の設計原則からは外れる）。ここで
// 明示的に AND 合成することで、日付棄却の意図を High 側でも保つ。
func notCalendarDateBanchiAndRealTown(v string) bool {
	return notCalendarDateBanchi(v) && dict.MunicipalityThenTownMatch(v)
}

// emailDummySubstringWords / emailDummyTokenWords はメールのダミー値でよく使われる
// ローカル部・ドメイン第 1 ラベルの語（denylist で棄却）。照合の厳しさを語の
// 弁別力で 2 段に分ける。
//
//   - emailDummySubstringWords は部分一致で棄却する。いずれも実在の人名・企業名に
//     偶然現れることがまず無い弁別力の高い語なので、dummyuser のような合成形
//     （ダミー語 + 一般語）まで広く抑制できる部分一致が有効に働く。
//   - emailDummyTokenWords は 3 文字と短く、実在の語の一部として頻出するため
//     （barry / barbara / barclays / foodservice 等）、部分一致だと実在アドレスを
//     巻き添えで落としてしまう。こちらはトークン一致に留める。
var (
	emailDummySubstringWords = []string{"hoge", "fuga", "dummy", "hogehoge", "sample"}
	emailDummyTokenWords     = []string{"foo", "bar"}
	// emailPlaceholderDomainLabels は、ドキュメント・テストで「任意のドメイン」の
	// 意味で使われるドメイン（domain.com・test.com・somewhere.org 等）の第 1 ラベル。
	// ラベル 2 つのドメイン（<label>.<TLD>）のときだけ棄却する。OSS コーパスで
	// 実測した、例示用アドレスの偽陽性の上位（docs/development.md 参照）。
	emailPlaceholderDomainLabels = []string{"domain", "yourdomain", "mydomain", "somewhere", "test"}
)

// emailNonPersonalDomains は、個人ではなくプロトコルの拡張名・機械アカウントに
// 使われるドメイン。ドメインそのものか、そのサブドメインのときに棄却する。
//   - openssh.com / libssh.org: SSH の暗号・拡張名（"chacha20-poly1305@openssh.com"、
//     "curve25519-sha256@libssh.org"）。RFC 4251 の命名規則で、設定ファイル・
//     ライブラリに頻出する。
//   - gserviceaccount.com: Google Cloud のサービスアカウント
//     （"*.iam.gserviceaccount.com"、"*@developer.gserviceaccount.com"）。
//     個人ではなくワークロードの ID（秘密情報の検出は対象外）。
//   - noreply.github.com: GitHub の送信専用アドレス（"<ID>+<ユーザー名>@users.noreply.github.com"、
//     Actions の commit 用 "<名前>@users.noreply.github.com"）。実アドレスを隠すために
//     GitHub が発行するもので受信できず、含まれるのは公開済みのユーザー名だけ。
//   - noreply.gitlab.com / noreply.codeberg.org: 同じ目的で GitLab・Codeberg が発行する
//     commit 用アドレス（"<ID>-<ユーザー名>@users.noreply.gitlab.com"、アクセストークンの bot の
//     "project_<ID>_bot@noreply.gitlab.com"、"<ユーザー名>@noreply.codeberg.org"）。
//   - bots.bitbucket.org: Bitbucket のアクセストークンに自動で割り当てられる bot のアドレス。
//   - reply.github.com: GitHub の通知メールへの返信用アドレス（"reply+<トークン>@reply.github.com"）。
//   - group.calendar.google.com / resource.calendar.google.com: Google カレンダーの
//     共有カレンダー・会議室などのリソースの ID（個人のカレンダーの ID は本人のアドレスで、
//     これらのドメインにはならない）。
var emailNonPersonalDomains = []string{
	"openssh.com", "libssh.org", "gserviceaccount.com", "noreply.github.com",
	"noreply.gitlab.com", "noreply.codeberg.org", "bots.bitbucket.org", "reply.github.com",
	"group.calendar.google.com", "resource.calendar.google.com",
}

// emailNonPersonalLocals は、個人を指さないシステムのローカル部（完全一致、大文字小文字は
// 区別しない）。人が窓口として読む info・support・admin・webmaster などは、個人事業主の
// 連絡先にもなるので含めない。
//   - mailer-daemon / postmaster / hostmaster / bounce(s): 配送エラーの差出人・RFC 2142 の
//     メール・DNS の管理用アドレス。
//   - root / daemon / nobody: cron などが差出人にする UNIX のシステムアカウント。
//   - notification(s): サービスの自動通知の差出人（"notifications@github.com"）。
//   - github-actions: CI で commit の作成者に設定する bot のアドレス
//     （"git config user.email 'github-actions@github.com'"）。
var emailNonPersonalLocals = []string{
	"mailer-daemon", "postmaster", "hostmaster", "bounce", "bounces",
	"root", "daemon", "nobody", "notification", "notifications", "github-actions",
}

// emailNonPersonalAddresses は、ローカル部が一般的な語で、人のアドレスもあるドメインの
// 機械用アドレス（完全一致）。action@github.com・actions@github.com は CI の commit の
// 作成者に広く使われる。
var emailNonPersonalAddresses = []string{"action@github.com", "actions@github.com"}

// emailNoReplyWords は送信専用を表す語（区切り文字 . _ % + - を取り除いた形）。
var emailNoReplyWords = []string{"noreply", "donotreply"}

// nonPersonalEmail は、local@domain（domain は小文字）が個人を指さない
// プロトコル名・機械アカウント・送信専用アドレスであるかを返す。
func nonPersonalEmail(local, domain string) bool {
	for _, d := range emailNonPersonalDomains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	local = strings.ToLower(local)
	if slices.Contains(emailNonPersonalLocals, local) || slices.Contains(emailNonPersonalAddresses, local+"@"+domain) {
		return true
	}
	// ローカル部を区切り文字で分けた末尾が、送信専用の語（noreply・no-reply・do_not_reply）か
	// bot である形（"drive-shares-noreply"、"project_123_bot"、"renovate-bot"）。先頭や途中に
	// 含むだけの形（"noreply.taro"）は、後ろに人の名前が続くことがあるので対象にしない。
	tokens := strings.FieldsFunc(local, isEmailLocalSeparator)
	if len(tokens) > 0 && tokens[len(tokens)-1] == "bot" {
		return true
	}
	for k := 1; k <= 3 && k <= len(tokens); k++ {
		if slices.Contains(emailNoReplyWords, strings.Join(tokens[len(tokens)-k:], "")) {
			return true
		}
	}
	return false
}

// containsEmailDummyWord は s（ローカル部またはドメイン第 1 ラベル）がダミー語を
// 含むかを返す。emailDummySubstringWords は部分一致、emailDummyTokenWords は
// トークン一致（s を区切り文字 . _ % + - で分割し、各トークンの前後に付いた連番を
// 取り除いてから完全一致）で判定する。
func containsEmailDummyWord(s string) bool {
	s = strings.ToLower(s)
	for _, w := range emailDummySubstringWords {
		if strings.Contains(s, w) {
			return true
		}
	}
	for _, token := range strings.FieldsFunc(s, isEmailLocalSeparator) {
		if slices.Contains(emailDummyTokenWords, strings.Trim(token, "0123456789")) {
			return true
		}
	}
	return false
}

// isEmailLocalSeparator はローカル部・ドメインラベル内のトークン区切り文字かを返す
// （emailASCIIRe が許容する記号のうち、語を区切りうるもの）。
func isEmailLocalSeparator(r rune) bool {
	switch r {
	case '.', '_', '%', '+', '-':
		return true
	}
	return false
}

// validEmail は予約済みドメイン（RFC 2606/6761）・ダミー値でよく使われる
// ローカル部/ドメイン語等を除外する。長さ上限（アドレス全体 254 文字・ローカル部
// 64 文字・ドメインラベル 63 文字。RFC 5321 4.5.3.1 / RFC 1035 2.3.4）も検証し、
// EAI 版（validEAIEmail）と判定基準を揃える。ASCII 版だけ上限が無いと、長大な
// 英数字列にたまたま "@" が挟まったトークンをメールアドレスとして報告しうる。
func validEmail(m string) bool {
	m = unobfuscateStarEmail(m)
	if len(m) > 254 {
		return false
	}
	at := strings.LastIndexByte(m, '@')
	if at <= 0 || at == len(m)-1 {
		return false
	}
	local := m[:at]
	if len(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") {
		return false
	}
	if !containsASCIIAlnum(local) {
		return false
	}
	domain := strings.ToLower(m[at+1:])
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	if containsEmailDummyWord(local) || containsEmailDummyWord(labels[0]) {
		return false
	}
	if len(labels) == 2 && slices.Contains(emailPlaceholderDomainLabels, labels[0]) {
		return false
	}
	// 様式・記入例の「xxxxx@yyyyy.jp」のように、ローカル部とドメインの先頭ラベルがそれぞれ同じ英字の
	// 繰り返しだけでできた伏せ字（2026-11-11 に市の申請様式で実測した偽陽性。実在の宛先ではない）。
	if repeatedSingleLetter(local) && repeatedSingleLetter(labels[0]) {
		return false
	}
	if nonPersonalEmail(local, domain) {
		return false
	}
	tld := labels[len(labels)-1]
	switch tld {
	case "test", "invalid", "localhost", "example", "local":
		return false
	}
	return !slices.Contains(labels, "example") && dict.ValidTLD(tld)
}

// repeatedSingleLetter は s が同じ英字 1 種類の 3 文字以上の繰り返しかを返す（大文字小文字は区別しない）。
func repeatedSingleLetter(s string) bool {
	if len(s) < 3 {
		return false
	}
	c := s[0] | 0x20
	if c < 'a' || c > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i]|0x20 != c {
			return false
		}
	}
	return true
}

// containsASCIIAlnum はローカル部に英数字が 1 文字以上あるかを返す。
// ローカル部はパターンの文字クラス上 ASCII のみのためバイト走査でよい。
func containsASCIIAlnum(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			return true
		}
	}
	return false
}

// rejectOrgValueTail は、値から次の区切り（空白・読点・句点）までの語が組織名（法人格・
// 組織語尾）なら棄却する。値の正規表現は長さで切れるため（「ヤマタ流通サービス株式会」）、
// 値そのものではなく行の続きまで見る。名義欄（「振込先名義: 大和屋建設株式会社」）の法人名を
// 氏名の low 候補にしないため（Nemotron-PII-Japan の 1 万件抽出で 259 件）。
// honorificWordHeads は、直後に空白なしで「様」「氏」が続くと一般語になる字（仕様・模様・
// 同様・皆様・源氏・彼氏・同氏 等）。名の末尾によく使う字（健一様・修平氏・直貴様・美華氏の
// 「一」「平」「貴」「華」）は、氏名を落とすため入れない。
var honorificWordHeads = map[string]string{
	"様": "仕模同多異王神皆各両殿奥今",
	"氏": "源彼同両各諸某摂姓",
}

// rejectHonorificWordTail は、値の直後に空白なしで敬称が続き、値の最後の字と敬称が
// 一般語（honorificWordHeads）になる場合に false を返す。
func rejectHonorificWordTail(line string, start, end int) bool {
	last, _ := utf8.DecodeLastRuneInString(line[start:end])
	for h, heads := range honorificWordHeads {
		if strings.HasPrefix(line[end:], h) && strings.ContainsRune(heads, last) {
			return false
		}
	}
	return true
}

func rejectOrgValueTail(line string, start, end int) bool {
	tail := line[start:]
	if i := strings.IndexAny(tail, " \t\n、,。"); i >= 0 {
		tail = tail[:i]
	}
	return notOrgName(tail)
}

// rejectShiInsideGivenName は、値の直後の「氏」が敬称ではなく名の一部である場合
// （「足利尊氏」の「尊氏」）を棄却する。「<姓><名>氏」の形を敬称付きの氏名として
// 拾うパターンは、名の部分に「氏」を足した語が名辞書にあれば、氏族名・歴史上の人物の
// 表記（姓 + 「〜氏」で終わる名）とみなして報告しない。
func rejectShiInsideGivenName(line string, start, end int) bool {
	if !strings.HasPrefix(strings.TrimLeft(line[end:], " "), "氏") {
		return true
	}
	_, given, ok := dict.SplitFullName(line[start:end])
	return !ok || !dict.IsGivenName(given+"氏")
}

// rejectBirthdateRangeOrExample は後置ラベル「生まれ」の値のうち、入園・入学・受験資格の
// 「<日付>～<日付>生まれ」「<日付>生まれ～<日付>生まれ」のような対象期間の端と、記入例の
// 「例：<日付>生まれの場合」を棄却する（2026-10-30 22:00 に幼稚園・学習塾・自動車教習所の
// サイトで実測した偽陽性。期間の端や記入例は特定の個人の生年月日ではない）。
// 「1985年1月2日生まれ。」のような単独の日付はこれまでどおり報告する。 jp-pii-detector:ignore
func rejectBirthdateRangeOrExample(line string, start, end int) bool {
	before := strings.TrimRight(line[:start], " \t　（(")
	// 「例）<日付>生まれの方」（2026-11-02 08:00 に申込案内で実測した偽陽性）のように、例の後に
	// 閉じ括弧が来る記入例も棄却する（行は正規化済みなので全角の「）」は「)」になっている）。
	for _, s := range []string{"~", "〜", "～", "から", "例:", "例：", "例", "例)", "例）"} {
		if strings.HasSuffix(before, s) {
			return false
		}
	}
	after := strings.TrimLeft(strings.TrimPrefix(line[end:], "生まれ"), " \t　")
	// 「<日付>以前の方」「<日付>生まれ以降」のような期間の端も同様に棄却する。
	// 「パスワード（<日付>生まれの場合）」は初期パスワードの作り方の例示（2026-11-16 に実測した偽陽性）。
	for _, s := range []string{"~", "〜", "～", "から", "以前", "以降", "以後", "まで", "より", "の場合"} {
		if strings.HasPrefix(after, s) {
			return false
		}
	}
	return true
}
