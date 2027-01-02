package rule

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 数値ルール（マイナンバー・クレジットカード）の、OSS コーパスで実測した
// 偽陽性の型を棄却する ValidateLine 群（docs/development.md「OSS コーパスでの
// 偽陽性率計測」）。共有の境界ガード（dgNoAlnumHyphen 等）を厳しくすると全数値
// ルールの再現率に波及するため、実測で偽陽性が集中したルールのパターンにだけ使う。

// allValidateLine は、すべての ValidateLine が true を返すときだけ true を返す。
func allValidateLine(fs ...func(string, int, int) bool) func(string, int, int) bool {
	return func(line string, start, end int) bool {
		for _, f := range fs {
			if !f(line, start, end) {
				return false
			}
		}
		return true
	}
}

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

func isASCIILetter(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }

// rejectLetterLedCodePart は、数字列が「A-20261105-0042」のような英字で
// 始まるハイフン区切りコード（出荷番号・伝票番号・型番など）の一部である
// 場合に棄却する。直前がハイフンのときだけ、英数字とハイフンの連なりを
// さかのぼり、その先頭が英字なら棄却する。「1234-12345678」のように数字から
// 始まる連なりや、直後の枝番（「12345678-01」）には影響しない。
func rejectLetterLedCodePart(line string, start, end int) bool {
	if start == 0 || line[start-1] != '-' {
		return true
	}
	i := start - 1
	for i > 0 {
		b := line[i-1]
		if b != '-' && !isASCIIDigit(b) && !isASCIILetter(b) {
			break
		}
		i--
	}
	return !isASCIILetter(line[i])
}

// rejectNumericTokenPart は、数字列が独立した番号ではなく、より大きな数値・
// 識別子トークンの一部である場合に棄却する。
//   - 小数の一部: 直前が「数字 + .」（"29.7062300000000015" の小数部、
//     "0.968994140625"）、または直後が「. + 数字」（"148966367200.372"）。
//   - 識別子の一部: 直前・直後がアンダースコア（"blk_3550669278239526374"）。
//     英数字・ハイフンの連結は境界ガードが既に除外しており、それと同じ扱い。
func rejectNumericTokenPart(line string, start, end int) bool {
	if start > 0 {
		switch line[start-1] {
		case '_':
			return false
		case '.':
			if start > 1 && isASCIIDigit(line[start-2]) {
				return false
			}
		}
	}
	if end < len(line) {
		switch line[end] {
		case '_':
			return false
		case '.':
			if end+1 < len(line) && isASCIIDigit(line[end+1]) {
				return false
			}
		}
	}
	return true
}

// hexDumpNeighborTokens は、前後それぞれ何トークンまで 16 進ダンプの判定に見るか。
const hexDumpNeighborTokens = 8

// rejectHexDumpGroup は、空白区切りの 16 進ダンプ（"ffff 54cd 7484 9797 9999"、
// "00000130  64 67 69 74 73 20 50 74  79 20 4c 74"、PNG テストデータの
// 12 桁ずつの 16 進の並び等）の中で、たまたま英字 a-f を含まない
// グループの並びを棄却する。マッチの前後 hexDumpNeighborTokens 個以内に、
// マッチの先頭グループと同じ幅で英字 a-f を含む 16 進トークンが空白区切りで
// 連続して並んでいれば 16 進ダンプとみなす（途中に 16 進でないトークンがあれば
// そこで打ち切る）。
func rejectHexDumpGroup(line string, start, end int) bool {
	width := 0
	for i := start; i < end && isASCIIDigit(line[i]); i++ {
		width++
	}
	if width == 0 {
		return true
	}
	return !hexNeighbor(strings.Fields(line[:start]), width, true) &&
		!hexNeighbor(strings.Fields(line[end:]), width, false)
}

// hexNeighbor は、tokens（reverse なら末尾から）を最大 hexDumpNeighborTokens 個
// 見て、幅 width で英字 a-f を含む 16 進トークンがあるかを返す。
func hexNeighbor(tokens []string, width int, reverse bool) bool {
	for k := 0; k < len(tokens) && k < hexDumpNeighborTokens; k++ {
		t := tokens[k]
		if reverse {
			t = tokens[len(tokens)-1-k]
		}
		letter, ok := hexToken(t)
		if !ok {
			return false
		}
		if letter && len(t) == width {
			return true
		}
	}
	return false
}

// hexToken は、t が 16 進数字だけからなるか（ok）と、英字 a-f を含むか（letter）を返す。
func hexToken(t string) (letter, ok bool) {
	if t == "" {
		return false, false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case isASCIIDigit(c):
		case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			letter = true
		default:
			return false, false
		}
	}
	return letter, true
}

// rejectLogTimestamp66 は、マイナンバーの 6-6 空白区切り形のうち、ログの
// タイムスタンプ（YYMMDD HHMMSS。Hadoop 等のログで行頭に並ぶ）と
// 同形のものを、行にマイナンバーのラベル（context）が無い場合に限り棄却する。
// 6-6 形はチェックディジットで約 1/11 しか絞れず、ログ 1 行ごとに偽陽性を生んでいた。
func rejectLogTimestamp66(context []string) func(string, int, int) bool {
	return func(line string, start, end int) bool {
		m := line[start:end]
		if len(m) != 13 || m[6] != ' ' || !yymmdd(m[:6]) || !hhmmss(m[7:]) {
			return true
		}
		lower := strings.ToLower(line)
		for _, c := range context {
			if strings.Contains(lower, strings.ToLower(c)) {
				return true
			}
		}
		return false
	}
}

func twoDigits(s string) int { return int(s[0]-'0')*10 + int(s[1]-'0') }

func yymmdd(s string) bool {
	m, d := twoDigits(s[2:4]), twoDigits(s[4:6])
	return m >= 1 && m <= 12 && d >= 1 && d <= 31
}

func hhmmss(s string) bool {
	return twoDigits(s[0:2]) <= 23 && twoDigits(s[2:4]) <= 59 && twoDigits(s[4:6]) <= 59
}

// youCompoundStems は、「様」と続けて敬称ではない一般語（同様・仕様・模様・
// 異様・多種多様）を作る直前の文字列。
var youCompoundStems = []string{"同", "仕", "模", "異", "種多"}

// youCompoundTails は、「様」の直後に続いて敬称ではない一般語（様式・様相・様態）を
// 作る文字。行政文書の「申請書様式」「共通様式」「別添様式２」で、直前の漢字列
// （申請書・共通・別添）を敬称付き氏名として切り出す偽陽性を公開文書で実測した
// （様式は書式を指す一般名詞で、個人情報保護法上の個人情報に当たらない）。
//
// 「5年間様子を見た」の「様子」も 2026-10-30 08:00 に実測した（直前の「年間」を氏名として報告していた）。
// 「症」は「感冒様症状」「インフルエンザ様疾患」の「〜様症状」（2026-11-12 に保健所の届出制度の
// ページで実測した高再現率モードの偽陽性）。
var youCompoundTails = []string{"式", "相", "態", "子", "々", "症", "疾"}

// rejectYouCompound は、敬称アンカーの「様」が一般語の一部（「新品同様」
// 「従来同様」「構文仕様」「多種多様」「申請書様式」）である場合に棄却する。日本語ドキュメントの
// コーパスで、敬称の直前の漢字 2〜8 文字（「新品同」「構文仕」）を氏名として
// 切り出す偽陽性を実測した。「本多様」のような姓 + 様や、1 文字名「一」+ 様は棄却しない。
func rejectYouCompound(line string, start, end int) bool {
	if !strings.HasPrefix(line[end:], "様") {
		return true
	}
	// 「鳳凰文様」「唐草文様」の「文様」は模様を指す一般語で、「<名>文」+ 敬称「様」ではない
	// （2026-10-31 20:00 に美術館の収蔵品解説で実測した高再現率モードの偽陽性）。「<姓><名>文様」の
	// ように値が姓名に分割できる形と、「<姓>　<名>様」の名だけが値になる 2 字の形（寄付者名簿の
	// 「<姓>　美文様」を同じ回に実測）は、名の末字が「文」の人名とみなして棄却しない。
	if v := line[start:end]; utf8.RuneCountInString(v) >= 3 && strings.HasSuffix(v, "文") && !dict.SplitsAsFullName(v) && !dict.IsPersonName(v) {
		return false
	}
	// 「この絵柄は「菊文様」と」のように、かぎ括弧で囲んだ 2 字 + 「文様」は模様の名前
	// （2026-11-15 に記念品の案内で実測した高再現率モードの偽陽性）。
	if strings.HasSuffix(line[start:end], "文") && strings.HasSuffix(line[:start], "「") && strings.HasPrefix(line[end+len("様"):], "」") {
		return false
	}
	after := line[end+len("様"):]
	for _, t := range youCompoundTails {
		if strings.HasPrefix(after, t) {
			return false
		}
	}
	for _, s := range youCompoundStems {
		if strings.HasSuffix(line[start:end], s) {
			return false
		}
	}
	return true
}

// rejectShimeiCompound は、敬称アンカーの「氏」が一般語「氏名」の一部である場合に棄却する。
// 個人情報漏えいの公表文書の「生徒氏名、学年」「職員氏名」で、直前の一般語（生徒・職員）を
// 敬称付き氏名として切り出す偽陽性を公開文書で実測した（「氏名」は項目名で、直前の語は
// 人を特定しない）。「<姓>氏名義の口座」のように「氏」+「名義」と読む形は棄却しない。
func rejectShimeiCompound(line string, start, end int) bool {
	rest := line[end:]
	if !strings.HasPrefix(rest, "氏名") {
		return true
	}
	return strings.HasPrefix(rest, "氏名義")
}

// rejectHonorificWordCompound は、敬称アンカーの「様」「さん」「氏」「殿」が一般語の一部で
// ある場合に棄却する。県・市の公開ページで「生物多様性」「総合企画部多様性社会推進課」
// （多様）、「県史編さん」「野外炊さん」（編さん・炊さん）、「皇族各殿下」「女王殿下」（名を含まない殿下）、
// 「選択的夫婦別氏制度」（別氏）、「朝倉氏遺跡」「西山氏庭園」（史跡名）を
// 敬称付き氏名として切り出す偽陽性を実測した。2026-10-30 には自治体名 + 様/さん、
// 殿を含む建物・地名（社殿・本殿・御殿・紫宸殿・沈殿・殿ケ谷・御殿場）、さんぽ、
// 故人（故・〜氏）も実測したため棄却する。
func rejectHonorificWordCompound(line string, start, end int) bool {
	val := line[start:end]
	rest := line[end:]
	switch {
	case strings.HasSuffix(val, "多") && (strings.HasPrefix(rest, "様性") || strings.HasPrefix(rest, "様化") || strings.HasPrefix(rest, "様な")):
		// 「本多様」「喜多様」のような姓 + 様は残し、多様性・多様化・多様な だけを棄却する。
		return false
	case strings.HasSuffix(val, "多") && strings.HasPrefix(rest, "様") && !dict.IsPersonName(val) && !dict.SplitsAsFullName(val):
		// 催し名の「～超多様～」のように、人名でない語 + 多様（2026-11-11 に大学の催し案内で実測した
		// 高再現率モードの偽陽性。「超多」を氏名として報告していた）。「本多様」のような姓 + 様は残す。
		return false
	case (strings.HasSuffix(val, "編") || strings.HasSuffix(val, "炊")) && strings.HasPrefix(rest, "さん"):
		return false
	case strings.HasPrefix(rest, "殿下") && (strings.HasSuffix(val, "両") || strings.HasSuffix(val, "各") ||
		val == "女王" || val == "親王" || val == "内親王"):
		// 「両殿下」「各殿下」「女王殿下」のように名を含まない敬称だけを棄却する。
		// 「<名>女王殿下」「<宮家>妃<名>殿下」は特定の個人を指すため残す。
		return false
	case strings.HasSuffix(val, "夫婦別") && strings.HasPrefix(rest, "氏"):
		return false
	case strings.HasSuffix(val, "彼") && strings.HasPrefix(rest, "氏"):
		// 「溺愛彼氏」の「彼氏」（2026-10-31 08:00 にウェブコミックのサイトで実測した偽陽性）。
		return false
	case strings.HasSuffix(val, "鎌倉") && strings.HasPrefix(rest, "殿"):
		// 大河ドラマの題名「鎌倉殿の13人」の「鎌倉殿」（鎌倉幕府の将軍を指す呼び名。2026-11-01 08:00 に
		// 寺院・観光案内のサイトで実測した高再現率モードの偽陽性）。
		return false
	case strings.HasPrefix(rest, "殿下") && utf8.RuneCountInString(val) == 2 && allKanji(val) &&
		!dict.IsPersonName(val) && !dict.IsSurname(val) && !dict.SplitsAsFullName(val):
		// ウェブ漫画の題名「ピュア姫×高慢殿下」のように、殿下の前が人名ではない 2 字の一般語の場合
		// （2026-11-01 08:00 に実測した高再現率モードの偽陽性）。「<名>殿下」は名が姓名辞書に載るため残す。
		return false
	case strings.HasSuffix(val, "態") && strings.HasPrefix(rest, "様"):
		// 不動産広告の「取引態様」の「態様」（2026-10-31 08:00 に賃貸住宅のサイトで実測した偽陽性）。
		return false
	}
	for _, w := range []string{"氏遺跡", "氏庭園", "氏館跡", "氏城跡", "氏城館"} {
		if strings.HasPrefix(rest, w) {
			return false
		}
	}
	// 「荒川さんぽ」「新宿桜さんぽ」（散歩の催し名）と、「<地名>乃木さん通り商店街」（通りの名前。
	// 2026-10-31 08:00 に商店街のサイトで実測した高再現率モードの偽陽性）。
	if strings.HasPrefix(rest, "さんぽ") || strings.HasPrefix(rest, "さん通り") {
		return false
	}
	// 「地球さんご賞」（さんご＝珊瑚）と、「発達凸凹さんフェスタ」のように「さん」の直後にカタカナ語が
	// 続く催し名（2026-11-02 08:00 に実測した高再現率モードの偽陽性）。後者は「<姓>さんフェスタ」を
	// 巻き添えにしないよう、値が姓名辞書（姓・名・姓名）のどれにも当たらない場合だけ棄却する。
	if strings.HasPrefix(rest, "さんご") {
		return false
	}
	if r, _ := utf8.DecodeRuneInString(strings.TrimPrefix(rest, "さん")); strings.HasPrefix(rest, "さん") &&
		unicode.Is(unicode.Katakana, r) && r != 'ー' &&
		!dict.IsPersonName(val) && !dict.IsSurname(val) && !dict.SplitsAsFullName(val) {
		return false
	}
	// 「北九州市様」「兵庫県様」「横須賀市さん」（導入事例・取引先としての自治体）。
	// 自治体名は個人を識別しないため、市区町村名・都道府県名との完全一致だけを棄却する。
	if (strings.HasPrefix(rest, "様") || strings.HasPrefix(rest, "さん")) && dict.IsMunicipalityOrPrefecture(val) {
		return false
	}
	if strings.HasPrefix(rest, "殿") {
		// 「瑞穂町殿ケ谷」「同町殿ヶ谷」（地名の 殿ケ谷）と「御殿場」。
		if strings.HasPrefix(rest, "殿ケ") || strings.HasPrefix(rest, "殿ヶ") || strings.HasPrefix(rest, "殿場") {
			return false
		}
		// 「東照宮社殿」「神社本殿」「本丸御殿」「紫宸殿」「沈殿池」のように、殿が建物・
		// 一般語の一部である場合。「山本殿」「御手洗殿」のように候補全体が姓名辞書に
		// 一致する値は宛名の敬称として残す。
		// 「地下神殿コース」「平城宮第一次大極殿」「宮殿」「霊殿」（2026-10-31 08:00 に治水施設・
		// 遺跡のサイトで実測した高再現率モードの偽陽性）も同じ扱いにする。
		for _, w := range []string{"社", "本", "御", "宸", "寓", "沈", "拝", "寝", "宝", "仏", "神", "極", "宮", "霊"} {
			if strings.HasSuffix(val, w) && !dict.IsPersonName(val) && !dict.SplitsAsFullName(val) {
				return false
			}
		}
		// 「瑞鳳殿では」「善応殿副葬品」のように、殿が霊屋・建物の名前の一部である場合
		// （2026-10-31 08:00 に霊屋・寺院のサイトで実測した高再現率モードの偽陽性。1 回の収集で
		// 高再現率の人名候補の半数以上を占めた）。宛名の「<姓><名>殿」「<姓>殿」は姓名辞書に
		// 一致するので、漢字だけの値が辞書の姓・名・姓名のどれにも当たらない場合だけ棄却する。
		// 「<名>女王殿下」のような殿下は上の switch で扱うため対象外にする。
		// ただし「代表取締役   <姓><名>殿」のように直前が職名の宛名は、姓が旧字体などで辞書に
		// 無くても個人の氏名なので残す（2026-10-31 20:00 の全体比較で実測した見逃し）。
		if !strings.HasPrefix(rest, "殿下") && !precededByAddresseeTitle(line[:start]) {
			v := strings.ReplaceAll(strings.ReplaceAll(val, " ", ""), "　", "")
			if allKanji(v) && !dict.IsPersonName(v) && !dict.SplitsAsFullName(v) && !startsWithSurnameName(v) {
				return false
			}
			// 「一乗寺払殿町」「大聖寺殿町」「東新殿」のように、値から「殿」の先までが実在の町字名
			// である場合。姓名辞書に SudachiDict の姓（一乗寺、大聖寺、東新）を加えたことで、値が
			// 姓 1 語に一致するか startsWithSurnameName を通るようになった町名を落とす（2026-11-11 に
			// towns.txt の走査で実測）。姓と名に分けられる値（<姓><名>殿）は宛名として残す。
			if n, ok := dict.TownPrefixMatch(val + rest); ok && n > len(val) && !dict.SplitsAsFullName(v) {
				return false
			}
		}
	}
	// 文書館の目録の「<院号>院様御法事」「<戒名>院殿<道号>居士」（2026-10-31 00:00 に文書館の
	// 近世文書目録で実測した高再現率モードの偽陽性）。「院」で終わる値は将軍・大名家の夫人の院号や
	// 戒名の院殿号で、生存する個人の氏名ではない。「主殿頭」（官職名）・「<姓>殿内文庫」（沖縄の
	// 家の呼び名）の「殿」と、「新撰姓氏録」の「姓氏」も敬称ではない。値が「様」で始まるのは
	// 「<院号>様<院号>様」の 2 つ目の敬称を跨いだ範囲の誤り。
	if strings.HasSuffix(val, "院") && (strings.HasPrefix(rest, "様") || strings.HasPrefix(rest, "殿")) {
		return false
	}
	// 「競艇殿堂入り」「<分野>殿堂選考委員会」の「殿堂」も敬称ではない（2026-10-31 06:00 に競艇場の
	// サイトで実測した高再現率モードの偽陽性）。
	if strings.HasPrefix(rest, "殿頭") || strings.HasPrefix(rest, "殿内") || strings.HasPrefix(rest, "殿堂") {
		return false
	}
	if strings.HasSuffix(val, "姓") && strings.HasPrefix(rest, "氏") {
		return false
	}
	if strings.HasPrefix(val, "様") {
		return false
	}
	// 「故・<姓><名>氏」「故 <姓><名>様」は亡くなった人を指す。個人情報保護法の個人情報は
	// 生存する個人に関する情報なので、故人の表記は氏名として報告しない。
	// 「交通事故 <姓>様」の「事故」は故人の意味ではないため、故の直前が漢字なら残す。
	before := strings.TrimRight(line[:start], " 　・")
	if b, ok := strings.CutSuffix(before, "故"); ok && !endsWithKanji(b) {
		return false
	}
	if v, ok := strings.CutPrefix(val, "故"); ok && v != "" && !strings.HasPrefix(v, "郷") && !strings.HasPrefix(v, "障") {
		return false
	}
	return true
}

// rejectURLUserinfo は、メールアドレス形の候補が URL のユーザー情報
// （"http://gopher@test.com"、"ssh://git@github.com/user/repo"、
// "http://user:pass@host"）である場合に棄却する。候補を含む空白・引用符区切りの
// トークンで、候補より前に "://" があれば URL とみなす（mailto: は "://" を
// 含まないので棄却しない）。
func rejectURLUserinfo(line string, start, end int) bool {
	i := start
	for i > 0 {
		c := line[i-1]
		if c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '`' || c == '(' || c == '<' || c == '[' || c == '=' || c == ',' {
			break
		}
		i--
	}
	return !strings.Contains(line[i:start], "://")
}

// honorificCommonNouns は、「さん」「様」を付けて人を指すが氏名ではない一般語
// （客・常連・初見・大家 等）。敬称アンカーの直前の漢字列がこれと完全一致する
// 場合に棄却する。初見・大家・奥 のように同表記の姓が辞書にある語も含むが、
// 「さん」「様」付きではまず一般語として使われるため、姓としての再現率より
// 偽陽性の抑制を優先する（「初見太郎さん」のように名が続く値は完全一致しないので jp-pii-detector:ignore（架空の氏名の例）
// 引き続き検出する）。
// oldProvinceNames は「<旧国名>源氏」の判定に使う旧国名（姓の辞書と同形のもの）。
var oldProvinceNames = map[string]bool{
	"近江": true, "甲斐": true, "河内": true, "摂津": true, "大和": true, "美濃": true, "信濃": true, "常陸": true,
	"下野": true, "上野": true, "武蔵": true, "陸奥": true, "出羽": true, "越後": true, "越前": true, "若狭": true,
	"三河": true, "尾張": true, "播磨": true, "伊勢": true, "石見": true, "伊予": true, "土佐": true, "多田": true,
}

var honorificCommonNouns = map[string]bool{
	// 2026-11-25 に大学・博物館・団体のサイトで実測（未就園児さん向け・大工さんの記録・寮長寮母さんが・幹事様向け・詩人さん）。
	"未就園児": true, "園児": true, "大工": true, "寮長寮母": true, "寮母": true, "寮長": true, "幹事": true, "詩人": true,
	// 2026-11-29 に国会会議録で実測（車掌さんですね）。鉄道の職名で、姓の辞書と同形の語。
	"車掌": true, "運転士": true, "駅員": true,
	// 2026-12-12 に個人サイトで実測（貴女様と触れ合って）。二人称の代名詞で、氏名ではない。
	"貴女": true, "貴方": true, "貴殿": true, "貴男": true,
	"初見": true, "常連": true, "新規": true, "古参": true, "新参": true, "新人": true, "一見": true,
	"旦那": true, "親御": true, "大家": true, "家主": true, "地主": true, "運営": true, "相方": true,
	"奥方": true, "女将": true, "親方": true, "坊主": true, "和尚": true, "住職": true, "神主": true,
	"皆": true, "皆皆": true, "各位": true, "常連客": true, "乗客": true, "顧客": true, "来店客": true,
	"御客": true, "親父": true, "母親": true, "父親": true, "隣人": true, "近所": true, "御近所": true,
	// 企業 IR の「株主様向けイベント」「個人投資家様向け説明会」と、自治体の「里親さんを知る日」
	// （2026-10-30 04:00 に実測した偽陽性。いずれも立場を表す一般語で特定の個人を指さない）。
	"株主": true, "個人投資家": true, "投資家": true, "里親": true,
	// 自治体の広報紙名「広報さんむ」等（「広報」+ ひらがなの紙名の先頭が「さん」）と、
	// 「子供さん」「サンタさん」（2026-10-30 06:00 に実測した高再現率モードの偽陽性）。
	"広報": true, "子供": true, "サンタ": true,
	// 「妊婦さん」「産婦さん」「農家さん」「宮司さん」「花嫁さん」（2026-10-30 08:00 に実測した
	// 高再現率モードの偽陽性。母子保健・催しの案内で立場を指す一般語）。
	"妊婦": true, "産婦": true, "妊産婦": true, "経産婦": true, "農家": true, "宮司": true, "花嫁": true,
	// 県の会議録の「市町村さんの方から」（2026-10-30 10:00 に実測した高再現率モードの偽陽性）。
	"市町村": true,
	// 企業サイトの「法人・事業主様」「販売店様向けサービス」と、テレビ CM の題名「義姉さんの家」
	// （2026-10-30 14:00 に実測した高再現率モードの偽陽性。立場・続柄を指す一般語）。
	"事業主": true, "販売店": true, "義姉": true, "義兄": true, "義妹": true, "義弟": true, "義母": true, "義父": true,
	// 不動産買取の案内の「売主様」「買主様」（2026-10-30 14:00 に実測した高再現率モードの偽陽性）。
	"売主": true, "買主": true,
	// 宗教団体のサイトの「教主様のお言葉」、道の駅・温泉の「お1家族様につき」、住宅会社の「施工店様」
	// （2026-10-31 02:00 に実測した高再現率モードの偽陽性。立場を指す一般語で特定の個人ではない）。
	"教主": true, "家族": true, "施工店": true, "工務店": true,
	// 「企業様・団体様」「放送局様」「神父様」「声優さん」「代理人様の場合は」「将軍様の」
	// （2026-10-30 16:00 に企業・団体・図書館のサイトで実測した高再現率モードの偽陽性。
	// いずれも立場・職業・組織を指す一般語で、特定の個人の氏名ではない）。
	"企業": true, "団体": true, "放送局": true, "神父": true, "声優": true, "代理人": true, "将軍": true,
	// 神社・寺院のサイトの「氏神様」「天神様」「聖天様」「大神様」「菅公様」「楠公さん」「孝徳天皇様」
	// 「王太子様」と、「檀家さん」「叔父さん」「店舗様」「書店様」「個人様」（2026-10-30 18:00 に
	// 神社・寺院・出版社のサイトで実測した高再現率モードの偽陽性。神仏・歴史上の人物の尊称や、
	// 立場・続柄・取引先を指す一般語で、生存する特定の個人の氏名ではない）。
	"氏神": true, "天神": true, "聖天": true, "大神": true, "菅公": true, "楠公": true, "王太子": true,
	"檀家": true, "叔父": true, "叔母": true, "伯父": true, "伯母": true, "店舗": true, "書店": true, "個人": true,
	"神様": true, "仏様": true, "明神": true,
	// 「加盟店さんこんにちは」「息子さんが通い」「黄門様も会員の」（2026-10-30 20:00 にラジオ局・
	// 社会福祉法人・鉄道会社のサイトで実測した高再現率モードの偽陽性。取引先・続柄を指す一般語と
	// 時代劇の登場人物の通称で、特定の個人の氏名ではない）。
	"加盟店": true, "息子": true, "娘": true, "黄門": true,
	// 「観音様のお年夜」「大黒様のお歳夜」「教皇様にお会いできる」「職人さんの謡曲教室」
	// 「飲食店様からのお問い合わせ」「作家様への申請」（2026-10-30 22:00 に商業施設・教会・
	// 温泉・レコード会社のサイトで実測した高再現率モードの偽陽性。神仏・聖職の尊称と、
	// 職業・取引先を指す一般語で、特定の個人の氏名ではない）。
	"観音": true, "大黒": true, "教皇": true, "職人": true, "飲食店": true, "作家": true,
	// 「同業他社さんとのお付き合い」「大国様と八幡様」「親王様はその句を」（2026-10-31 04:00 に
	// 和菓子店・祭りのサイトで実測した高再現率モードの偽陽性。取引先を指す一般語と、神・皇族の尊称）。
	"同業他社": true, "他社": true, "同業者": true, "大国": true, "親王": true, "内親王": true,
	// 「教育機関様専用ご注文用紙」「取扱店様一覧」「各社様」「生徒さんがデザインした」「風邪様症状」
	// （2026-10-31 06:00 に天文台・企業・キャンプ場のサイトで実測した高再現率モードの偽陽性。取引先・
	// 立場を指す一般語と、「〜のような」の意味の「様」で、特定の個人の氏名ではない）。
	"教育機関": true, "取扱店": true, "各社": true, "生徒": true, "風邪": true,
	// 「竜神様に」「魔王様の」「王子様専用」「女王様の忠犬」「住人さんたち」「人間さん」「御愁傷様です」
	// 「地方自治体様」「一休さん」（2026-10-31 08:00 に博物館・ウェブコミック・賃貸住宅・企業の
	// サイトで実測した高再現率モードの偽陽性。神・物語の登場人物の呼び名と、立場を指す一般語・
	// 挨拶の言葉で、特定の個人の氏名ではない）。
	"竜神": true, "龍神": true, "魔王": true, "王子": true, "女王": true, "住人": true, "人間": true,
	"御愁傷": true, "地方自治体": true, "自治体": true, "一休": true,
	// 電子掲示板の「分析さんの投稿」（2026-10-31 20:00 に実測した高再現率モードの偽陽性。投稿の
	// 内容から付けた呼び名で、氏名ではない）。
	"分析": true,
	// 葬儀社の口コミの「長男様」「長女様」「支配人さん」「担当さんが的確で」と、神社の由緒の
	// 「御眷属様」（2026-11-01 08:00 に実測した高再現率モードの偽陽性。続柄・職名・神の使いを
	// 指す一般語で、特定の個人の氏名ではない）。
	"長男": true, "長女": true, "次男": true, "次女": true, "三男": true, "三女": true,
	"支配人": true, "担当": true, "眷属": true, "御眷属": true,
	// 寺社のサイトの「庚申さんの縁結び」「地蔵様に」「仁王像様」「御堂さんの屋根」「皆々様を幸せに」と、
	// 企業のサイトの「小売店様やホームセンター様」（2026-11-01 の追いつきサイクルで実測した高再現率
	// モードの偽陽性。神仏・仏像・寺院の呼び名、呼びかけの言葉、取引先を指す一般語で、個人ではない）。
	"庚申": true, "地蔵": true, "お地蔵": true, "仁王": true, "仁王像": true, "御堂": true, "皆々": true, "小売店": true,
	// 寺社・祭りのサイトの「大仏様に歌を奉納」「福娘さんの選考」「弁天さんと言えば」「オキツネさん、」と、
	// 茶道の流派の「裏千家様」（2026-11-01 20:00 に実測した高再現率モードの偽陽性。神仏・神の使いの呼び名、
	// 祭りの役名、流派名で、特定の個人の氏名ではない）。
	"大仏": true, "福娘": true, "弁天": true, "オキツネ": true, "お狐": true, "お稲荷": true, "稲荷": true,
	"裏千家": true, "表千家": true,
	// 本人確認・契約書類の案内の「本人様の確認書類」「連帯保証人様必要書類」と、記者会見録の
	// 「【知事】産経さん。」「日刊工さん、」（2026-11-02 08:00 に実測した高再現率モードの偽陽性。
	// 書式の語と、報道機関の略称で、特定の個人の氏名ではない）。
	"本人": true, "ご本人": true, "御本人": true, "保証人": true, "連帯保証人": true,
	"産経": true, "日経": true, "読売": true, "日刊工": true, "共同通信": true, "時事通信": true,
}

// honorificCommonNounSuffixes は、「社員皆さん」「来場者皆様」「常連客様」の
// ように、一般語 + 敬称の前に別の語が付いた形の語尾。
//
// 「出荷農家さん」「潮来花嫁さん」「<神社名>宮司さん」「<市名>災害協力会様」「旧<姓>印刷さん」
// （2026-10-30 08:00 に実測した偽陽性）のように、立場を指す一般語や団体・店の名称の
// 語尾も含める。団体・店は個人を識別しない（代表者名を含まない）。
// 「対象株主様」「<社名> <地名>工場様」（2026-10-30 14:00 に企業の IR・事業所案内で実測した偽陽性）の
// 「株主」「工場」「販売店」「事業主」と、業界団体の「<業界>連合会様」も語尾に含める。
var honorificCommonNounSuffixes = []string{
	// 「喪主様名義の口座」「施主様」「<劇団名>王様」（2026-11-13 に市の手続き案内・催し案内で実測した偽陽性）。
	"喪主", "施主", "当主", "劇団王",
	// 「指導主事さん」「知事さん」「<政党名>党さん」「<組合名>支所様」「恐竜さんと行く」（2026-11-14 に国会の
	// 会議録・生協の一覧・市の動画案内で実測した偽陽性。職名・政党・拠点・生き物で、特定の個人を指さない）。
	"主事", "知事", "党", "支所", "恐竜",
	// 「日銀さんの意見は」（2026-11-15 に国会の会議録で実測した偽陽性。中央銀行の略称）。
	"日銀",
	"皆", "客", "農家", "花嫁", "宮司", "妊婦", "産婦", "協力会", "自治会", "町内会", "生徒会", "児童会", "保護者会", "組合", "印刷", "株主", "工場", "販売店", "事業主", "連合会", "企業", "団体", "放送局",
	// 「<諡号>天皇様」「秘仏毘沙門天様」「不動明王様」「<地名>大明神様」（2026-10-30 18:00 に神社・寺院の
	// 由緒の案内で実測した偽陽性。神仏と歴史上の天皇の尊称）。
	"天皇", "毘沙門天", "弁財天", "弁才天", "大黒天", "明王", "菩薩", "如来", "権現", "明神", "大神", "檀家", "書店", "店舗",
	// 「別途作家様」「<地名>職人さん」「<地名>刑務所さんとの連携」「<神社名>下社様」「<色・花>組さん」
	// （2026-10-30 22:00 にレコード会社・専門学校・建設会社・幼稚園のサイトで実測した偽陽性。
	// 職業・施設・神社の名称と、幼稚園のクラス名で、個人を識別しない）。
	"作家", "職人", "飲食店", "刑務所", "観音", "神社", "下社", "上社", "大社", "組",
	// 「<人名>記念館さんのご協力により」「<市>博物館様」（2026-10-31 00:00 に音楽ホール・文書館の
	// サイトで実測した偽陽性。施設の名称で、個人を識別しない）。「古館さん」のような姓を巻き添えに
	// しないよう、「館」1 字ではなく施設の種類を表す語尾だけを入れる。
	"記念館", "博物館", "美術館", "資料館", "文学館", "図書館", "文書館", "公民館", "会館",
	// 宗教団体のサイトの「月日御両神様」（2026-10-31 02:00 に実測した偽陽性。神の尊称で個人ではない）。
	"両神",
	// 寺院のサイトの「檀信徒様へのお知らせ」と、由緒の「水神様をお祀り」（2026-10-31 20:00 に実測した
	// 高再現率モードの偽陽性。寺の信者の総称と神の尊称で、個人を識別しない）。
	"信徒", "水神",
	// 「<中学校名>生徒さん制作のポスター」「<地域>教育機関様」（2026-10-31 06:00 に実測した偽陽性）。
	"生徒", "教育機関", "取扱店",
	// 「<地域>地方自治体様」「<建物>住人さん」（2026-10-31 08:00 に実測した偽陽性）。
	"自治体", "住人",
	// 「<地名>石材店様より」「<地名>小売店様」「<寺名>地蔵様」（2026-11-01 の追いつきサイクルで実測した偽陽性）。
	"石材店", "小売店", "地蔵",
	// 「<寺名>大仏様」「<地名>弁天さん」（2026-11-01 20:00 に実測した偽陽性。仏像・神の呼び名）。
	"大仏", "弁天"}

// countNameRe は「二名」「３名」「数名」のような人数の表記に一致する。
var countNameRe = regexp.MustCompile(`^[一二三四五六七八九十百千数何0-9０-９]+名$`)

// rejectHonorificCommonNoun は、敬称（さん・様）の直前の漢字列が一般語
// （honorificCommonNouns・honorificCommonNounSuffixes）である場合に棄却する。
// 「氏」「殿」は一般語に付くことがほぼ無いので対象外にする。
func rejectHonorificCommonNoun(line string, start, end int) bool {
	rest := line[end:]
	// 「白描源氏絵」「源氏物語」の「源氏」は氏族・作品名で、「<姓>氏」の敬称ではない
	// （2026-10-30 16:00 に美術館の講演会案内で実測した高再現率モードの偽陽性）。
	// ただし「<姓>源氏」のように「源」の前が 2 文字以上の辞書の姓なら、名「源」+ 敬称「氏」とみなす。
	if v := line[start:end]; strings.HasPrefix(rest, "氏") && strings.HasSuffix(v, "源") {
		if sur := strings.TrimSuffix(v, "源"); utf8.RuneCountInString(sur) < 2 || dict.MatchPersonName(sur) != dict.SurnameOnly {
			return false
		}
		// 「近江源氏」「甲斐源氏」は旧国名を冠した源氏の一族（2026-11-25 に浄瑠璃の外題と寺院の由緒で実測。
		// 旧国名は姓の辞書にもある）。
		if oldProvinceNames[strings.TrimSuffix(v, "源")] {
			return false
		}
	}
	// 「<氏名>、<氏名>各氏に師事」「<姓>・<姓>両氏の発見」の「各」「両」は名の一部ではない（2026-11-25 に
	// 演奏家の紹介と研究機関の記事で実測。値が「各」「両」まで含んでいた）。
	if v := line[start:end]; strings.HasPrefix(rest, "氏") && utf8.RuneCountInString(v) >= 3 && (strings.HasSuffix(v, "各") || strings.HasSuffix(v, "両")) {
		return false
	}
	// 「南部杜氏の技」「越後杜氏」の「杜氏」は酒造りの職人を指す一般語で、「<姓>氏」の敬称ではない
	// （2026-10-30 18:00 に新聞社サイトの広告文で実測した高再現率モードの偽陽性）。
	if strings.HasPrefix(rest, "氏") && strings.HasSuffix(line[start:end], "杜") {
		return false
	}
	// 「<神社>氏子青年会」「<地区>氏子が」の「氏子」は神社の信者を指す一般語で、「<名>氏」の敬称ではなく、
	// 「横浜港大さん橋」の「さん橋」は桟橋（2026-10-31 04:00 に祭り・アリーナのサイトで実測した
	// 高再現率モードの偽陽性）。
	// 「<姓><名>氏子育て講演会」は「<姓><名>氏」+「子育て」なので、「氏子育」は除外しない。
	if (strings.HasPrefix(rest, "氏子") && !strings.HasPrefix(rest, "氏子育")) || strings.HasPrefix(rest, "さん橋") {
		return false
	}
	if !strings.HasPrefix(rest, "さん") && !strings.HasPrefix(rest, "様") && !strings.HasPrefix(rest, "さま") {
		return true
	}
	v := line[start:end]
	// 「二名様からのご利用」「一名様でのご利用」（2026-10-31 06:00 にキャンプ場のサイトで実測した
	// 偽陽性）。人数 + 「名様」は利用人数で、氏名ではない。
	if countNameRe.MatchString(v) {
		return false
	}
	if honorificCommonNouns[v] {
		return false
	}
	for _, s := range honorificCommonNounSuffixes {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	return true
}

// historicalUjiSurnames / historicalUjiGiven は、名の末字が「氏」の歴史上の人物
// （足利尊氏・足利直義の一族 等）の姓と、「氏」の直前の 1 字。敬称アンカーは
// 「足利尊氏」の「氏」を敬称と読んで「足利尊」を氏名として報告していた
// （2026-10-30 06:00 に自治体の歴史講座の案内で実測した偽陽性）。歴史上の人物は
// 生存する個人ではないため報告しない。現代の「<姓><1 字名>氏」を巻き添えにしないよう、
// 武家の姓と通字に限定する。
var historicalUjiSurnames = []string{"足利", "北条", "今川", "新田", "上杉"}
var historicalUjiGiven = "尊高直義頼泰貞満基"

// rejectHistoricalUjiName は「<武家の姓><通字>氏」を棄却する（historicalUjiSurnames 参照）。
func rejectHistoricalUjiName(line string, start, end int) bool {
	if !strings.HasPrefix(line[end:], "氏") {
		return true
	}
	v := line[start:end]
	for _, s := range historicalUjiSurnames {
		if g, ok := strings.CutPrefix(v, s); ok && utf8.RuneCountInString(g) == 1 && strings.Contains(historicalUjiGiven, g) {
			return false
		}
	}
	return true
}

// rejectGradePrefix は、敬称アンカーの値が「6年生<姓><名>」「2年<姓><名>」のように数字の後の
// 学年表記から始まる場合に棄却する（学年を除いた範囲は専用パターンで拾い直す）。
func rejectGradePrefix(line string, start, end int) bool {
	v := line[start:end]
	if !strings.HasPrefix(v, "年") || start == 0 {
		return true
	}
	c := line[start-1]
	return !(c >= '0' && c <= '9')
}

// shrineHallWords は「中央殿・右脇殿・左脇殿の 3 棟」のように、神社の社殿の名前で「殿」の前に
// 来る語。敬称アンカーは「殿」を敬称と読んで「右脇」を氏名として報告していた（2026-10-30 10:00 に
// 町の文化財の案内で実測した高再現率モードの偽陽性）。「西脇」「東脇」は実在の姓なので含めない。
//
// 「祖霊殿」「参集殿」「宝物殿」「神楽殿」「儀式殿」「極楽殿」「日想殿」「神能殿」「立志殿」「<寺名>霊明殿」
// のような社殿・堂の名前も同じく「殿」の前に来る（2026-10-30 18:00 に神社・寺院のサイトで実測した
// 高再現率モードの偽陽性。新規分の神社・寺院の文書で「殿」の誤検出の大半を占めた）。
var shrineHallWords = map[string]bool{"右脇": true, "左脇": true, "中央": true,
	"祖霊": true, "参集": true, "宝物": true, "神楽": true, "儀式": true, "極楽": true, "日想": true,
	"神能": true, "立志": true, "拝": true, "本": true, "幣": true, "舞": true, "社": true, "客": true,
	"御": true, "宮": true, "寝": true, "仏": true, "祈祷": true, "祈願": true, "授与": true, "能楽": true,
	"斎": true, "祭儀": true, "霊明": true, "舎利": true,
	// 時代小説の紹介文の「伏魔殿」（2026-10-31 00:00 に出版社のサイトで実測した高再現率モードの偽陽性）。
	"伏魔": true,
	// 宗教団体のサイトの「御神殿」（2026-10-31 02:00 に実測した高再現率モードの偽陽性）。
	"御神": true,
	// 神社のサイトの「御本殿」「紅梅殿」（2026-12-05 に公開文書 1,446 件で実測した高再現率モードの偽陽性。
	// 5 か所。「本」だけは登録済みだったが、「御」が付くと値が「御本」になり外れていた）。
	"御本": true, "紅梅": true}

// publicFounderSuffixes は学校・施設名の設置者を表す「市立」「県立」などの語尾。
var publicFounderSuffixes = []string{"市立", "町立", "村立", "区立", "県立", "都立", "府立", "道立", "国立", "私立", "公立"}

// shrineHallSuffixes は「<寺名>霊明殿」「<神社名>祖霊殿」のように、前に寺社名が付いた社殿名の語尾。
var shrineHallSuffixes = []string{"祖霊", "霊明", "参集", "宝物", "神楽", "儀式", "祈祷", "祈願", "授与"}

// rejectShrineHall は「<社殿の位置・名前>殿」（shrineHallWords・shrineHallSuffixes 参照）を棄却する。
func rejectShrineHall(line string, start, end int) bool {
	if !strings.HasPrefix(line[end:], "殿") {
		return true
	}
	v := line[start:end]
	// 「<市名>市立殿田小学校」のように、設置者の「<市町村・都道府県>立」の直後に「殿」で始まる
	// 地名が来る学校名（2026-10-30 20:00 に大学のニュース一覧で実測した高再現率モードの偽陽性）。
	for _, s := range publicFounderSuffixes {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	if shrineHallWords[v] {
		return false
	}
	// 「<建物名>殿　立柱式。」のように、「殿」の後ろに式典・行事の名前が続くものは建物の名前
	// （name_autoimprove_20261217.go の isCeremonyWord。2026-12-17 に寺院の沿革で実測した高再現率モードの偽陽性）。
	if m := donoCeremonyAfterRe.FindStringSubmatch(line[end:]); m != nil && isCeremonyWord(m[1]) {
		return false
	}
	for _, s := range shrineHallSuffixes {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	return true
}

// honorificTitlePrefixes は、敬称アンカーの値の途中に現れたとき、その後ろだけが氏名になる職名。
// 「<町名>町長<姓><名>様」「（委員長<姓><名>氏）」のように職名と氏名が地続きのとき、無空白の
// 敬称パターンは職名まで値に含めていた（2026-10-30 10:00 に実測した範囲の誤り）。
var honorificTitlePrefixes = []string{"委員長", "理事長", "市長", "町長", "村長", "区長", "副会長", "会長", "社長", "校長", "園長", "議長", "館長", "知事"}

// rejectHonorificTitlePrefix は、値が「…<職名><2 字以上>」の形（honorificTitlePrefixes 参照）なら
// 棄却する。職名を除いた範囲は personNameHonorificAfterTitleRe で拾い直す。値が職名で
// 終わる「<姓>社長様」や、職名を含まない値はそのまま通す。
func rejectHonorificTitlePrefix(line string, start, end int) bool {
	v := line[start:end]
	for _, t := range honorificTitlePrefixes {
		if i := strings.Index(v, t); i >= 0 && utf8.RuneCountInString(v[i+len(t):]) >= 2 {
			return false
		}
	}
	return true
}

// addressNonAddressNumberRe は、jp-address-high-recall の値が番地ではなく番号で終わる形。
// 「<市>告示第 12 号」「<年><町>条例第 3 号」「<人名>選手を<町>ふるさと大使第 1 号」のような
// 公文書・称号の番号（第〜号）と、「<町名>112 号線」のような道路の路線名（直後が「線」）。
// 町の入札結果・例規の一覧で、新規分の住所（高再現率）の 15% がこの形だった（2026-10-30 10:00 実測）。
var (
	addressDaiGoTailRe = regexp.MustCompile(`第(?:[0-9０-９]{1,4}|[` + kanjiDigits + `]{1,6})号$`)
	addressGoTailRe    = regexp.MustCompile(`(?:[0-9０-９]{1,4}|[` + kanjiDigits + `]{1,6})号$`)
)

// rejectAddressNonAddressNumber は addressNonAddress* の形（上記参照）を棄却する。丁目・番を含む
// 値（「1 丁目第 2 号」のような実在の番地）は棄却しない。
func rejectAddressNonAddressNumber(line string, start, end int) bool {
	v := line[start:end]
	if !rejectPublicHousingName(line, start, end) {
		return false
	}
	if strings.Contains(v, "丁目") || strings.Contains(v, "番") {
		return true
	}
	if addressDaiGoTailRe.MatchString(v) {
		return false
	}
	if addressGoTailRe.MatchString(v) && strings.HasPrefix(line[end:], "線") {
		return false
	}
	return true
}

// numberedFacilityRe は「<市>第<n>－<n>号公共緑地」のように、市区町村名の直後に「第<n>-<n>号」が続く
// 施設の番号（2026-12-04 にオープンデータの公園一覧 CSV で 60 か所を実測した高再現率モードの偽陽性）。
// 実在の住所では市区町村名の直後に「第<n>-<n>号」は来ない（岩手の「第<n>地割」は町名の後に続き、号で終わらない）。
var numberedFacilityRe = regexp.MustCompile(`[市区町村]第[0-9０-９]+[-－‐ー][0-9０-９]+号?$`)

// rejectNumberedFacility は numberedFacilityRe に当たり、値か直後が「号」で終わるものを棄却する。
func rejectNumberedFacility(line string, start, end int) bool {
	v := line[start:end]
	if !numberedFacilityRe.MatchString(v) {
		return true
	}
	return !strings.HasSuffix(v, "号") && !strings.HasPrefix(line[end:], "号")
}

// rejectPublicHousingName は「<地名>市営住宅<棟>-<号室>他空室改修工事」「<地名>町営住宅<n>号」のように、
// 公営住宅の名前と棟・号室の番号を住所とした値を棄却する（2026-11-30 に市の入札結果で実測した高再現率
// モードの偽陽性。「深津市営住宅」は「津市」に後方一致して市区町村の検証を通っていた）。
func rejectPublicHousingName(line string, start, end int) bool {
	v := line[start:end]
	for _, w := range []string{"市営住宅", "町営住宅", "村営住宅", "区営住宅", "県営住宅", "都営住宅", "府営住宅", "道営住宅"} {
		if strings.Contains(v, w) {
			return false
		}
	}
	return true
}

// addressChomeTailRe は値が「<n>丁目」（算用数字・漢数字）で終わり、番地・号を持たない形。
var addressChomeTailRe = regexp.MustCompile(`[0-9一二三四五六七八九十]{1,4}丁目$`)

// chomePlaceNameTails は「<町名><n>丁目」の直後に続くと、住所ではなく施設・区域の名前になる語。
var chomePlaceNameTails = []string{"の一部", "児童館", "児童センター", "公園", "集会所", "公民館", "自治会", "町内会", "町会", "会館", "地内", "外"}

// rejectChomePlaceName は高再現率の住所のうち、番地の無い「<町名><n>丁目」が住所でない形を棄却する。
// 2026-12-08 に公開文書 4,676 件の人手確認（高再現率だけで出る住所の無作為 14 件のうち 4 件）で実測した偽陽性:
//   - 施設の名前「<町名>二丁目児童館」、工事の区域「<町名>五丁目外<n>か町地内」（直後が chomePlaceNameTails）
//   - 通学区域の町丁の並び「…;<町名>三丁目の一部;<町名>四丁目;<町名>五丁目;…」（前後がセミコロン）
//   - 公営の団地の棟「市営<町名>団地<n>号棟」（値が「団地<n>号」で終わり直後が「棟」）
//
// どれも町丁・施設の名前で、特定の人・施設の所在地（番地まである住所）ではない。
func rejectChomePlaceName(line string, start, end int) bool {
	v, before, after := line[start:end], line[:start], line[end:]
	if strings.Contains(v, "団地") && strings.HasSuffix(v, "号") && strings.HasPrefix(after, "棟") {
		return false
	}
	if !addressChomeTailRe.MatchString(v) {
		return true
	}
	for _, w := range chomePlaceNameTails {
		if strings.HasPrefix(after, w) {
			return false
		}
	}
	semi := func(s string) bool { return s == ";" || s == "；" }
	prevSemi := before != "" && (strings.HasSuffix(before, ";") || strings.HasSuffix(before, "；"))
	r, _ := utf8.DecodeRuneInString(after)
	nextSemi := after != "" && semi(string(r))
	return !(prevSemi && nextSemi)
}

// rejectCommitteeListTail は personNameCommitteeListRe の一致の直後（役職の後）が読点か
// 行末であることを確かめる。「<姓><名>委員会」「<姓><名>会長賞」のように役職語が別の語の
// 一部になる形を棄却する。
func rejectCommitteeListTail(line string, start, end int) bool {
	rest := line[end:]
	for _, t := range []string{"副委員長", "委員長", "副会長", "会長", "副議長", "議長", "委員"} {
		if r, ok := strings.CutPrefix(rest, t); ok {
			r = strings.TrimLeft(r, " ")
			return r == "" || strings.HasPrefix(r, "、") || strings.HasPrefix(r, ",") || strings.HasPrefix(r, "，")
		}
	}
	return false
}

// endsWithKanji は s の最後のルーンが漢字（CJK 統合漢字・々）かを返す。
func endsWithKanji(s string) bool {
	r, _ := utf8.DecodeLastRuneInString(s)
	return r == '々' || unicode.Is(unicode.Han, r)
}

// rejectKaishaChoPrefix は、personNameHonorificAfterTitleRe が「株式会社長江電機様」のような
// 「会社」に続く社名の「社長」を職名と取り違えた値を棄却する（値の直前が「会社長」）。
// 2026-10-30 10:00 の全文書比較で実測した誤検出。
func rejectKaishaChoPrefix(line string, start, end int) bool {
	return !strings.HasSuffix(line[:start], "会社長")
}

// rejectDaiGoNumber は「第491150107800号」のように「第」と「号」で囲まれた数字列を棄却する。
// 古物商許可番号（公安委員会の 12 桁）や各種の許可・登録番号はこの書き方で載り、マイナンバーの
// 検査用数字を偶然満たすと jp-my-number の偽陽性になる。マイナンバーを「第…号」で書く様式はない。
// 「第」「号」と数字の間の空白は許容する。運転免許証の見本の画像から取り出した文字のように「号」が
// 次の行に分かれ、「第 <12 桁>」で行が終わる形も棄却する（2026-11-30 に公開文書の免許証の見本で実測した
// 偽陽性）。
func rejectDaiGoNumber(line string, start, end int) bool {
	before := strings.TrimRight(line[:start], " 　")
	after := strings.TrimLeft(line[end:], " 　")
	// 隣の行との組（「\n」でつないだ 2 行）では、値と同じ行の残りだけを見る。
	sameLine, _, _ := strings.Cut(after, "\n")
	return !(strings.HasSuffix(before, "第") && (strings.HasPrefix(after, "号") || strings.TrimSpace(sameLine) == ""))
}

// addresseeTitleSuffixes は、宛名の「<職名> <姓><名>殿」の職名として扱う語。
var addresseeTitleSuffixes = []string{"取締役", "代表者", "代表", "社長", "会長", "理事長", "理事", "監事",
	"部長", "課長", "所長", "支店長", "店長", "院長", "校長", "園長", "館長", "組合長", "委員長", "議長",
	"知事", "市長", "町長", "村長", "区長"}

// precededByAddresseeTitle は before（値の直前までの行）が空白を除いて職名で終わるかを返す。
func precededByAddresseeTitle(before string) bool {
	b := strings.TrimRight(before, " 　\t")
	for _, t := range addresseeTitleSuffixes {
		if strings.HasSuffix(b, t) {
			return true
		}
	}
	return false
}

// allKanji は s が 1 文字以上で、すべて漢字（CJK 統合漢字・々）かを返す。
func allKanji(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r != '々' && !unicode.Is(unicode.Han, r) {
			return false
		}
	}
	return true
}

// startsWithSurnameName は s が「辞書の 2 文字以上の姓 + 1〜3 文字の名」に分けられるかを返す。
// 名が辞書に無い宛名「<姓><名>殿」を残すために使う。
func startsWithSurnameName(s string) bool {
	rs := []rune(s)
	for i := 2; i <= 4 && i < len(rs); i++ {
		if n := len(rs) - i; n >= 1 && n <= 3 && dict.IsSurname(string(rs[:i])) {
			return true
		}
	}
	return false
}

// rejectChoTaniPrefix は、職名に直結する氏名の値が「谷」で始まり、直前が「長」で終わる
// （「施設長谷川<名>」の「長谷川」「長谷部」のように職名の「長」が姓の一部になりうる）場合に棄却する。
func rejectChoTaniPrefix(line string, start, end int) bool {
	return !(strings.HasSuffix(line[:start], "長") && strings.HasPrefix(line[start:end], "谷"))
}

// rejectPostTitleFragment は personNamePostTitleRe の値が「北澤准教授」の「北澤准」のように、
// 肩書きの一部（准・副・特任・名誉・客員）まで取り込んだ形を落とす。姓だけでは姓名辞書の
// 分割を通らないため、正規表現の最短一致が肩書きの頭の 1〜2 字を名として取り込んでしまう。
func rejectPostTitleFragment(line string, start, end int) bool {
	v := line[start:end]
	// 「栄誉」「特別」「主任」「上席」は 2026-11-15 に「<姓>栄誉教授」「<姓>主任研究員」の形で実測した。
	for _, s := range []string{"准", "副", "特任", "名誉", "客員", "元", "前", "栄誉", "特別", "主任", "上席"} {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	// 値全体が 1 つの姓のときは、姓名の分割が偶然通っただけ。
	if dict.IsSurname(v) {
		return false
	}
	// 「（<県名>大学名誉教授）」のように値が大学・学校の名前のときは、「<県名>」+「大学」が姓 + 名に
	// 見えただけ（2026-11-22 に団体の委員の名簿で実測した偽陽性。所属の名前で、個人の氏名ではない）。
	for _, s := range []string{"大学", "大学院", "学院", "学園", "高校", "高専"} {
		if strings.HasSuffix(v, s) {
			return false
		}
	}
	title := strings.TrimPrefix(line[end:], "副")
	// 「長岡京市長」「田原本町長」「設楽町町長」は自治体の長で、値は自治体名。
	for _, h := range []string{"市長", "町長", "村長", "区長"} {
		if strings.HasPrefix(title, h) {
			unit := h[:len(h)-len("長")]
			if dict.IsMunicipalityOrPrefecture(v+unit) || dict.IsMunicipalityOrPrefecture(v) {
				return false
			}
		}
	}
	// 「神戸大学長」は大学の長で、値は大学の略称。
	if strings.HasPrefix(title, "学長") && strings.HasSuffix(v, "大") {
		return false
	}
	return true
}

// addressChomeOnlyTailRe は値が「<n>丁目」で終わり、番地・号を持たない形。
var addressChomeOnlyTailRe = regexp.MustCompile(`[0-9]{1,4}丁目$`)

// rejectStatTableChome は統計表の CSV の行「<地域コード>,<n>,<市><町名><n>丁目,<人口>,<世帯>,…」の
// 町丁の名前を棄却する。2026-11-28 に公開文書（市のオープンデータの町丁別人口）で実測した
// 高再現率モードの偽陽性（町丁の名前で、特定の人・施設の所在地ではない）。値がカンマ・タブ区切りの
// 1 フィールドまるごとで、番地の無い「<n>丁目」で終わり、前後のフィールドがどちらも数字だけ
// （地域コード・件数・人口）のときに限る。施設一覧の「札幌市中央区北1条西2丁目,011-…」のように
// 隣が電話番号（ハイフン入り）・緯度経度（小数点入り）・文字のフィールドなら棄却しない。
func rejectStatTableChome(line string, start, end int) bool {
	v := line[start:end]
	if !addressChomeOnlyTailRe.MatchString(v) {
		return true
	}
	before, after := line[:start], line[end:]
	if before == "" || after == "" {
		return true
	}
	sep := before[len(before)-1]
	if (sep != ',' && sep != '\t') || after[0] != sep {
		return true
	}
	prev := before[:len(before)-1]
	if i := strings.LastIndexByte(prev, sep); i >= 0 {
		prev = prev[i+1:]
	}
	next := after[1:]
	if i := strings.IndexByte(next, sep); i >= 0 {
		next = next[:i]
	}
	return !(allASCIIDigits(strings.TrimSpace(prev)) && allASCIIDigits(strings.TrimSpace(next)))
}

func allASCIIDigits(s string) bool {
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
