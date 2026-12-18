// Package normalize は日本語テキスト特有の表記ゆれを正規化する。
//
// 正規化はルーン単位の 1:1 変換に限定している。これにより正規化後の
// ルーン位置が常に元テキストのルーン位置と一致し、検出位置の逆引きが
// 不要になる。
package normalize

import "golang.org/x/text/unicode/norm"

// hyphens は「-」に正規化するハイフン類似文字（数字隣接を問わず無条件に変換する）。
// 全角ハイフンマイナス (U+FF0D) は ASCII オフセット変換で処理される。
// 不可視文字は \u エスケープで明示し、ソース・diff 上で見分けられるようにする。
var hyphens = map[rune]bool{
	'‐':      true, // HYPHEN
	'‑':      true, // NON-BREAKING HYPHEN
	'‒':      true, // FIGURE DASH
	'–':      true, // EN DASH
	'—':      true, // EM DASH
	'―':      true, // HORIZONTAL BAR
	'−':      true, // MINUS SIGN
	'﹣':      true, // SMALL HYPHEN-MINUS
	'\u00AD': true, // SOFT HYPHEN。意味的にハイフンであり、空白ではなく '-' へ
	// 写像する。マイナンバー・電話番号・郵便番号など空白区切りを許さない
	// パターンでも、この写像により不可視ハイフン挿入によるすり抜けを塞げる。
	'⁃': true, // HYPHEN BULLET
	'﹘': true, // SMALL EM DASH
	'⸺': true, // TWO-EM DASH
}

// isProlongedSoundMark は、数字に隣接する場合のみハイフン扱いする長音記号類か
// を返す。単独では片仮名語・人名区切りとして意味を持つため無条件変換はしない
// （波ダッシュ U+301C は意図的に対象外のまま）。要素数が小さく固定のため、
// map ではなく switch で判定する（ハッシュ計算を避け、ホットパスで安い）。
//   - 'ー' KATAKANA-HIRAGANA PROLONGED SOUND MARK
//   - 'ｰ' HALFWIDTH KATAKANA-HIRAGANA PROLONGED SOUND MARK（半角カナ IME 由来の
//     「0X0ｰXXXXｰXXXX」のような携帯電話番号形の区切りを数字隣接時のみ変換する
//     一方、半角カナ語「ﾃﾞｰﾀ」等は隣接判定により保持する）
//   - '゠' KATAKANA-HIRAGANA DOUBLE HYPHEN（無条件変換にはしない。片仮名人名の
//     区切り「アンリ゠ベルクソン」用途があるため、他の長音記号類と同様に
//     数字隣接時のみハイフン扱いする）
func isProlongedSoundMark(r rune) bool {
	switch r {
	case 'ー', 'ｰ', '゠':
		return true
	}
	return false
}

// halfwidthKatakanaStart/End は半角カナブロック（JIS X 0201 カナ）の範囲。
// U+FF61-FF9F はすべて halfwidthKatakanaFold で 1 対 1 に変換できるため、
// 常に変換対象（isConvTarget）とする。
const (
	halfwidthKatakanaStart = 0xFF61
	halfwidthKatakanaEnd   = 0xFF9F
)

// halfwidthKatakanaFold は半角カナ（U+FF61-FF9F）を対応する全角文字へ写像する
// テーブル（インデックス = コードポイント - halfwidthKatakanaStart）。Unicode の
// 互換分解（NFKD）と同じ対応だが、濁点・半濁点（U+FF9E/FF9F）は結合文字
// （U+3099/U+309A）に写像し、直前の仮名と合成しない。NFKC 相当の合成（ｶﾞ 2ルーン
// → ガ 1ルーン）はルーン数を変えてしまい、internal/normalize の 1 ルーン = 1 ルーンの
// 位置不変条件（正規化後の位置が元テキストの位置と一致する）を破るため、意図的に
// 未合成のまま返す。合成が必要な照合（辞書引きなど）は internal/dict.ComposeKana を
// 呼び出し側で使う。
var halfwidthKatakanaFold = [halfwidthKatakanaEnd - halfwidthKatakanaStart + 1]rune{
	'。', '「', '」', '、', '・', // U+FF61-FF65 句読点・中点
	'ヲ',                                         // U+FF66
	'ァ', 'ィ', 'ゥ', 'ェ', 'ォ', 'ャ', 'ュ', 'ョ', 'ッ', // U+FF67-FF6F 小書き
	'ー',                     // U+FF70 半角プロロング記号
	'ア', 'イ', 'ウ', 'エ', 'オ', // U+FF71-FF75
	'カ', 'キ', 'ク', 'ケ', 'コ', // U+FF76-FF7A
	'サ', 'シ', 'ス', 'セ', 'ソ', // U+FF7B-FF7F
	'タ', 'チ', 'ツ', 'テ', 'ト', // U+FF80-FF84
	'ナ', 'ニ', 'ヌ', 'ネ', 'ノ', // U+FF85-FF89
	'ハ', 'ヒ', 'フ', 'ヘ', 'ホ', // U+FF8A-FF8E
	'マ', 'ミ', 'ム', 'メ', 'モ', // U+FF8F-FF93
	'ヤ', 'ユ', 'ヨ', // U+FF94-FF96
	'ラ', 'リ', 'ル', 'レ', 'ロ', // U+FF97-FF9B
	'ワ', 'ン', // U+FF9C-FF9D
	'゙', '゚', // U+FF9E-FF9F 濁点・半濁点（結合文字。未合成）
}

// 部首ブロック（CJK 部首補助 U+2E80-2EFF・康熙部首 U+2F00-2FDF）の範囲。
// Word 等で作成された官公庁 PDF をテキスト抽出すると、「⽉」「⼊」「⾏」「⽬」
// 「⼤」「⻑」のように通常の漢字（CJK 統合漢字）ではなく見た目が同じ部首文字が
// 出力されることがある（フォントの ToUnicode 対応表が部首ブロックを指すため）。
// そのままでは「⼤阪市…丁⽬」の住所や「鈴⽊」の姓が辞書・正規表現に一致せず
// 全ルールで見逃すため、対応する統合漢字へ 1:1 で写像する。
const (
	radicalStart = 0x2E80
	radicalEnd   = 0x2FDF
)

// radicalFold は部首文字 → 統合漢字の写像表（インデックス = コードポイント -
// radicalStart。0 は写像なし）。康熙部首 214 字と部首補助の U+2E9F/U+2EF3 は
// NFKC の互換分解（いずれも 1 文字）に従う。部首補助のうち NFKC 分解を持たない
// 日本語の常用字形（⻑ 長・⻄ 西・⻘ 青 等）は PDF 抽出で実際に現れるため明示的に
// 追加する。偏旁専用の字形（⺅ 亻・⻖ 阝 等）は単独で語を構成しないため対象外。
var radicalFold = buildRadicalFold()

// radicalSupplementExtra は NFKC 分解を持たない部首補助のうち、日本語で通常の
// 漢字と同じ字形として使われるものと、NFKC の写像先を日本語の字形で上書きする康熙部首。
var radicalSupplementExtra = map[rune]rune{
	'⺠': '民', '⻁': '虎', '⻄': '西', '⻑': '長', '⻘': '青', '⻝': '食', '⻤': '鬼',
	'⻨': '麦', '⻩': '黄', '⻫': '斉', '⻭': '歯', '⻯': '竜', '⻲': '亀',
	// 康熙部首のうち NFKC が日本語の通常の字形ではない旧字（JIS X 0208 外）になる 4 字。
	// PDF では日本語の字形（戸・青・黄・黒）の代わりに出るので、その字に寄せる。⼾ が 戶 に
	// なると「江⼾川区様」が市区町村の辞書に一致せず、敬称付き氏名と誤検出していた
	// （2026-11-02 08:00 にリース会社の自治体実績一覧の PDF で実測した高再現率モードの偽陽性）。
	'⼾': '戸', '⾭': '青', '⿈': '黄', '⿊': '黒',
}

func buildRadicalFold() [radicalEnd - radicalStart + 1]rune {
	var t [radicalEnd - radicalStart + 1]rune
	for r := rune(radicalStart); r <= radicalEnd; r++ {
		rs := []rune(norm.NFKC.String(string(r)))
		if len(rs) == 1 && rs[0] != r {
			t[r-radicalStart] = rs[0]
		}
	}
	for r, to := range radicalSupplementExtra {
		t[r-radicalStart] = to
	}
	return t
}

// isRadical は r が統合漢字へ写像する部首文字かを返す。
func isRadical(r rune) bool {
	return r >= radicalStart && r <= radicalEnd && radicalFold[r-radicalStart] != 0
}

func mapRune(r rune) rune {
	switch {
	case r >= '！' && r <= '～': // 全角 ASCII → 半角
		return r - 0xFEE0
	case r == '　': // 全角スペース
		return ' '
	case hyphens[r]:
		return '-'
	case r >= halfwidthKatakanaStart && r <= halfwidthKatakanaEnd: // 半角カナ → 全角
		return halfwidthKatakanaFold[r-halfwidthKatakanaStart]
	case isSpaceLike(r), isInvisible(r), isPageBreak(r):
		return ' '
	case isRadical(r): // 部首文字 → 統合漢字（PDF 抽出由来）
		return radicalFold[r-radicalStart]
	case isColonVariant(r):
		return ':'
	case isCompatIdeograph(r): // CJK 互換漢字 → 統合漢字
		return compatIdeographFold[r-compatIdeographStart]
	}
	return r
}

// isCompatIdeograph は r が統合漢字へ写像する CJK 互換漢字（U+F900〜U+FAFF のうち写像のある字）かを返す。
// 古い文字コードから変換した Web ページでは、氏名の「塚」「神」「福」などが見た目の同じ互換漢字
// （U+FA10・U+FA19・U+FA1B）になっていることがある。姓名辞書・漢字の文字クラスは統合漢字で引くので、
// 互換漢字を 1 字含むだけで氏名の検証に通らなかった（2026-12-14 に公開文書 2,092 件の人手確認で、対談の
// 出席者の行の氏名の見逃しを実測した）。写像は Unicode の正規化（NFKC）と同じで、1 文字が 1 文字のまま。
func isCompatIdeograph(r rune) bool {
	return r >= compatIdeographStart && r <= compatIdeographEnd && compatIdeographFold[r-compatIdeographStart] != 0
}

// isColonVariant は半角コロンへ正規化するコロンの異体（縦書き用の「︓」U+FE13、小字形の「﹕」U+FE55）かを返す。
// PDF から取り出したプレスリリースで「代表取締役社長︓<氏名>」「本社︓<所在地>」のようにラベルの区切りが
// 縦書き用のコロンになり、ラベルつきのパターンが全部外れていた（2026-12-13 に公開文書 3,412 件の人手確認で、
// 企業のお知らせの代表者名の見逃しを実測した）。
func isColonVariant(r rune) bool { return r == '\uFE13' || r == '\uFE55' }

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// isSpaceLike は半角スペースへ正規化する Unicode 空白類（無条件）かを返す。
// NO-BREAK SPACE (U+00A0)、EN QUAD〜HAIR SPACE (U+2000-U+200A)、
// NARROW NO-BREAK SPACE (U+202F)、MEDIUM MATHEMATICAL SPACE (U+205F) が対象。
// PDF/Office からのコピペで単純な半角/全角スペースの代わりに紛れ込みやすい。
func isSpaceLike(r rune) bool {
	switch r {
	case '\u00A0', '\u202F', '\u205F':
		return true
	}
	return r >= '\u2000' && r <= '\u200A'
}

// isInvisible は半角スペースへ正規化する不可視文字（無条件）かを返す。
// ZERO WIDTH SPACE (U+200B)、WORD JOINER (U+2060)、
// ZERO WIDTH NO-BREAK SPACE / BOM (U+FEFF) が対象。
// これらをスペースへ写像すると、区切りを許さないパターン（メールアドレス等）
// ではトークンが分断されうるが、現状もこれらの文字を含む行は非マッチのため
// 検出精度が悪化することはない。効果があるのは区切り文字として空白を許す
// パターン（クレジットカード番号、+81 表記の電話番号）に限られ、国内電話番号や
// マイナンバーなど空白区切りを許さないパターンへの効果は、空白区切りパターン
// 自体の対応（別issue）が前提になる。
func isInvisible(r rune) bool {
	switch r {
	case '\u200B', '\u2060', '\uFEFF':
		return true
	}
	return isBidiControl(r)
}

// isBidiControl は書字方向の制御文字（LRM・RLM U+200E/U+200F、埋め込み・上書き U+202A〜U+202E、
// 分離 U+2066〜U+2069）かを返す。PDF から取り出したテキストでは、表のセルの値が「U+202D <値> U+202C」の
// ように制御文字で包まれていることがあり、行頭に固定したパターン・空白区切りのパターンが外れていた
// （2026-12-18 に公開文書 5,316 件の人手確認で、団体の役員名簿の PDF の「<姓> <名>   <法人名> 理事長」の
// 氏名の見逃しを実測した）。画面には出ない文字なので、ほかの不可視文字と同じく半角スペースに写す。
func isBidiControl(r rune) bool {
	return r == '\u200E' || r == '\u200F' || (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069')
}

// isPageBreak は半角スペースへ正規化する改ページ・垂直タブ（U+000C・U+000B）かを返す。pdftotext などで
// PDF から取り出したテキストは各ページの先頭行が改ページ文字で始まるため、行頭に固定したパターン（判決書の
// 末尾の署名「裁判官 <姓> <名>」など）がページの先頭行だけ外れていた（2026-11-29 に公開文書 1,469 件の
// 人手確認で、判決書の裁判官の署名の見逃しを実測した）。
func isPageBreak(r rune) bool { return r == '\f' || r == '\v' }

// isConvTarget は mapRune が別の文字へ写像する文字（全角 ASCII・全角スペース・
// ハイフン類・半角カナ・Unicode 空白類・不可視文字）かを返す。長音記号類
// （「ー」「ｰ」「゠」）は数字隣接時のみ変換するため、ここには含めず
// needsConversion 側で隣接判定する（半角プロロング記号 U+FF70 は全角「ー」へ
// 無条件変換したうえで、写像後の値に対して同じ隣接判定を適用する）。
func isConvTarget(r rune) bool {
	// 変換対象の最小コードポイントは U+00A0（NBSP）のため、それ未満（ASCII を
	// 含む大半の文字）は残りの判定をすべて省略できる。ソースコード行の大半を
	// 占める純 ASCII 文字のファストパスを高速化するための早期リターン
	// （hyphens のマップ引きと isSpaceLike/isInvisible の呼び出しを回避する）。
	if r < '\u00A0' {
		return isPageBreak(r)
	}
	return (r >= '！' && r <= '～') || r == '　' || hyphens[r] || isSpaceLike(r) || isInvisible(r) ||
		(r >= halfwidthKatakanaStart && r <= halfwidthKatakanaEnd) || isRadical(r) || isColonVariant(r) || isCompatIdeograph(r)
}

// needsConversion は s に変換対象が 1 つでも含まれるかを 1 パスで判定する
// （割り当てなし）。全角 ASCII・全角スペース・ハイフン類・Unicode 空白類・
// 不可視文字のいずれか、または数字に隣接する長音記号類があれば true。
// 漢字・かな・数字非隣接の長音記号類だけの行（通常の日本語文）は false となり、
// Line のファストパスで元文字列を返せる。
//
// 旧実装は「U+2010 以上の文字があれば変換が要る」と広く判定していたため、
// 漢字・かな（いずれも U+2010 以上）を含むほぼ全ての日本語行が遅いパスへ入り、
// 変換が不要でも []rune を 2 本割り当てていた。今回追加した対象もすべて
// U+00A0 以上のため、純 ASCII 行のファストパスには影響しない。
func needsConversion(s string) bool {
	prev := rune(-1)
	for _, r := range s {
		switch {
		case isConvTarget(r):
			return true
		case isProlongedSoundMark(r) && isDigit(prev):
			return true
		case isDigit(r) && isProlongedSoundMark(prev):
			return true
		}
		prev = r
	}
	return false
}

// Line は 1 行を正規化する。ルーン数は変化しない。
//   - 全角英数字・記号 → 半角
//   - 全角スペース、Unicode 空白類（NBSP 等）→ 半角スペース
//   - ハイフン類似文字（SOFT HYPHEN 含む）→ '-'
//   - 不可視文字（ZERO WIDTH SPACE 等）→ 半角スペース
//   - 長音記号類「ー」「ｰ」「゠」は数字に隣接する場合のみ '-'（カタカナ語・
//     人名区切りとしての用法は保持する）
//   - 半角カナ（U+FF61-FF9F）→ 対応する全角カナ・句読点（濁点・半濁点は
//     結合文字 U+3099/U+309A のまま。1 ルーン = 1 ルーンを保つため合成しない）
//   - 部首文字（康熙部首・部首補助の一部。PDF 抽出由来の「⽉」「⼤」「⻑」等）→
//     対応する統合漢字
//   - コロンの異体（縦書き用の「︓」・小字形の「﹕」）→ ':'
//   - CJK 互換漢字（U+F900〜U+FAFF。「塚」U+FA10 など）→ 対応する統合漢字
func Line(s string) string {
	// 変換対象を厳密に判定する。対象がなければ（純 ASCII でも、変換対象を
	// 含まない通常の日本語文でも）割り当てなしで元文字列をそのまま返す。
	if !needsConversion(s) {
		return s
	}
	// 変換が必要な場合のみ []rune を 1 回だけ確保し、その場で書き換える。
	// 入力用と出力用に 2 本のルーン列を持たない（割り当てを 2→1 に削減）。
	rs := []rune(s)
	for i, r := range rs {
		rs[i] = mapRune(r)
	}
	// 長音記号類の数字隣接判定は写像後の値で行う。mapRune は長音記号類を
	// 変えないため写像後も位置・値はそのまま残り、全角数字は既に半角化済みである。
	//
	// 連続する長音記号類（例:「1ーーー2」）は、この前方 in-place 走査により
	// 内側の要素が変換済みの隣接値（'-'）を見て非数字と判定され、両端だけが
	// '-' になり内側は「ー」のまま残る（「1ーーー2」→「1-ー-2」）。連鎖全体を
	// 変換してもマイナンバー等の固定桁数パターンはどのみち数字境界ガード
	// （dg()）でマッチしないため、検出上の意味を持たない仕様として固定する
	// （normalize_test.go 参照）。
	for i, r := range rs {
		if !isProlongedSoundMark(r) {
			continue
		}
		prevDigit := i > 0 && isDigit(rs[i-1])
		nextDigit := i+1 < len(rs) && isDigit(rs[i+1])
		if prevDigit || nextDigit {
			rs[i] = '-'
		}
	}
	return string(rs)
}
