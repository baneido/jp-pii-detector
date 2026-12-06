package rule

import (
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// emailGluedOrgLabels は、アドレスの直前に空白なしで付く窓口の名前の語尾（「<村名>役場<アドレス>」
// 「<課名>課<アドレス>」）。人名の末尾には来ない語に限る（漢字の直後は EAI のローカル部の途中でありうる）。
// 2026-11-25 に大学の連絡先一覧「ライブラリー<アドレス>」で実測し、ライブラリー・図書館・部・室を足した。
const emailGluedOrgLabels = `役場|役所|事務局|事務所|窓口|担当|センター|ライブラリー|図書館|課|係|部|室`

// 2026-12-02 に市の問い合わせ先で「TEL：<市外局番>-<局番>-<番号><ローカル部>@<ドメイン>」（電話番号とアドレスが
// 区切りなしで続く。1 文書に 38 か所）を実測した。emailASCIIRe はローカル部に電話番号まで含めて報告していた
// （範囲のずれ）。電話番号の形の直後に英字で始まるローカル部が続くときは、emailGluedPhoneRe が電話番号を
// 除いたアドレスを報告し、emailASCIIRe 側の値は rejectGluedPhoneLocal で棄却する。
// 「03-1234-56789@…」のように電話番号の形の後ろが数字のものは従来どおり emailASCIIRe が拾う。
var (
	emailGluedPhonePrefixRe = regexp.MustCompile(`^0\d{1,4}-\d{1,4}-\d{4}[A-Za-z]`)
	emailGluedPhoneRe       = regexp.MustCompile(`(?:^|[^0-9A-Za-z._%+-])0\d{1,4}-\d{1,4}-\d{4}([A-Za-z][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?:[^\p{L}\p{N}_%+:-]|[\p{Han}\p{Hiragana}\p{Katakana}]|$)`)
)

// rejectGluedPhoneLocal は emailASCIIRe の値のうち、ローカル部が「電話番号の形 + 英字」で始まるもの
// （emailGluedPhoneRe が電話番号を除いて報告する）を棄却する。
func rejectGluedPhoneLocal(line string, start, end int) bool {
	return !emailGluedPhonePrefixRe.MatchString(line[start:end])
}

var (
	// ASCII メールの境界には全Unicode Letter/Numberを含める。高再現率モードが
	// 無効でも、EAI/confusable候補のASCII接尾部だけを通常メールとして
	// 切り出す部分一致を防ぐ。
	//
	// ただし右境界は、漢字・ひらがな・カタカナを例外として許す。「hanako@<ドメイン>宛に」
	// 「<アドレス>までご連絡ください」のように和文が空白なしで直後に続く形を全モードで取りこぼす
	// 見逃しを 2026-11-01 20:00 に実測したため。日本語のドメインラベルの途中（EAI の
	// 「user@abc.co例.jp」の ASCII 部分）は rejectEAIDomainContinuation で棄却する。
	// 左側は、「電子メール<アドレス>」「各施設とも<アドレス>」のように、ラベルの語（メール・アドレス・
	// 宛先・連絡先）かひらがなが空白なしで直前に付く形だけを拾う（2026-11-14 に市の催し案内で実測した
	// 全モードの見逃し）。漢字・カタカナの直後は EAI のローカル部（<姓>taro@…）の途中でありうるので拾わない。
	// 2026-11-15 に村役場の問い合わせ先で「<村名>役場<アドレス>」の全モードの見逃し（高再現率では
	// 組織名ごとローカル部に取り込む範囲のずれ）を実測し、窓口を指す組織の語尾（emailGluedOrgLabels）を加えた。
	emailASCIIRe = regexp.MustCompile(`(?:^|[^\p{L}\p{N}._%+-]|\p{Hiragana}|メール|アドレス|宛先|連絡先|` + emailGluedOrgLabels + `)([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?:[^\p{L}\p{N}_%+:-]|[\p{Han}\p{Hiragana}\p{Katakana}]|$)`)
	// EAI はローカル部・ドメインとも Unicode Letter/Number を許す。左境界を
	// 空白・引用符・構造区切りへ限定し、日本語本文がローカル部へ吸着するのを防ぐ。
	emailEAIRe = regexp.MustCompile(`(?:^|[\s"'(<\[{=:,;|、])([\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+)(?:[^\p{L}\p{N}_%+:-]|$)`)
	// confusable 候補は広めに切り出し、文字集合・混入率・ASCII スケルトンの
	// 妥当性を validConfusableEmail で厳密に検証する。
	emailConfusableRe = regexp.MustCompile(`(?:^|[^\p{L}\p{N}._%+-])([\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+)(?:[^\p{L}\p{N}_%+:-]|$)`)
)

// validEAIEmail は日本語を含む EAI 候補を検証する。高再現率ルールの初期導入で
// 他言語本文まで対象を広げないよう、漢字・ひらがな・カタカナのいずれかを必須とする。
// ドメインは許容文字を Punycode 化し、既存の IANA TLD 辞書へ照合する。
// 正規化結果は検証だけに使うため、報告位置は常に原文と一致する。
func validEAIEmail(m string) bool {
	if len(m) > 254 {
		return false
	}
	at := strings.LastIndexByte(m, '@')
	if at <= 0 || at == len(m)-1 {
		return false
	}
	local, domain := m[:at], m[at+1:]
	if len(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") || hasEAILabelPrefix(local) || !validEAILocal(local) {
		return false
	}
	// GCP のサービスアカウント・SSH の拡張名などのドメインは ASCII 版の
	// email-address と同じく個人のアドレスとして扱わない。
	if nonPersonalEmail(local, strings.ToLower(domain)) {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	hasJapanese := containsJapanese(local)
	encodedDomainLen := len(labels) - 1
	for _, label := range labels {
		if !validEAIDomainLabel(label) {
			return false
		}
		if strings.EqualFold(label, "example") {
			return false
		}
		ascii, ok := punycodeDomainLabel(label)
		if !ok || len(ascii) > 63 {
			return false
		}
		encodedDomainLen += len(ascii)
		hasJapanese = hasJapanese || containsJapanese(label)
	}
	if !hasJapanese || encodedDomainLen > 253 ||
		containsEmailDummyWord(local) || containsEmailDummyWord(labels[0]) {
		return false
	}
	tld, ok := punycodeDomainLabel(labels[len(labels)-1])
	if !ok {
		return false
	}
	switch tld {
	case "test", "invalid", "localhost", "example", "local":
		return false
	}
	return dict.ValidTLD(tld)
}

// hasEAILabelPrefix は行頭の日本語ラベルが区切りなしでローカル部へ吸着した候補を
// 棄却する。EAI では日本語本文とローカル部の文字種だけでは境界を判定できないため、
// 高頻度ラベルに限定した安全側のガードを置く。
func hasEAILabelPrefix(local string) bool {
	for _, prefix := range []string{"メールアドレス", "メール", "連絡先", "連絡"} {
		if strings.HasPrefix(local, prefix) {
			return true
		}
	}
	return hasEAIAbsorbedText(local)
}

// eaiPlaceholderTails は、アドレスの例示でローカル部の位置に置かれる語（「学籍番号@<ドメイン>」
// 「Mail用アカウント＠<ドメイン>」）。実在のアドレスではない。
var eaiPlaceholderTails = []string{"番号", "アカウント", "ユーザー名", "ユーザ名", "氏名", "ID", "ＩＤ"}

// hasEAIAbsorbedText は、和文の本文やラベルがローカル部に吸着した候補を返す（2026-11-14 に
// 公開文書で実測した高再現率モードの偽陽性）。次の 3 つの形を棄却する。
//   - 「電子メール<ASCII のローカル部>」「E-mailの場合は各施設とも<ASCII のローカル部>」のように、
//     和文の後ろに 2 字以上の ASCII が続き、和文が「メール」「アドレス」を含むか、ひらがなで終わる形
//     （ASCII の部分は email-address が単独で検出する）
//   - 「学籍番号」「Mail用アカウント」のような例示の語で終わる形
//   - 「本システムにおいてご登録いただいた」のように、漢字とひらがなが混じる 10 字以上の文の断片
func hasEAIAbsorbedText(local string) bool {
	for _, t := range eaiPlaceholderTails {
		if strings.HasSuffix(local, t) {
			return true
		}
	}
	// 末尾の ASCII の並びと、その前の部分に分ける。
	i := len(local)
	for i > 0 && local[i-1] < 0x80 {
		i--
	}
	head, tail := local[:i], local[i:]
	if head == "" {
		return false
	}
	// 「<村名>役場<ASCII のローカル部>」のように窓口の名前が吸着した形（ASCII の部分は email-address が検出する）。
	if len(tail) >= 2 {
		for _, l := range strings.Split(emailGluedOrgLabels, "|") {
			if strings.HasSuffix(head, l) {
				return true
			}
		}
	}
	lastHead, _ := utf8.DecodeLastRuneInString(head)
	if len(tail) >= 2 && containsJapanese(head) &&
		(strings.Contains(head, "メール") || strings.Contains(head, "アドレス") || unicode.In(lastHead, unicode.Hiragana)) {
		return true
	}
	hasHan, hasHira, n := false, false, 0
	for _, r := range local {
		n++
		hasHan = hasHan || unicode.In(r, unicode.Han)
		hasHira = hasHira || unicode.In(r, unicode.Hiragana)
	}
	return n >= 10 && hasHan && hasHira
}

func validEAILocal(local string) bool {
	hasLetterOrNumber := false
	for _, r := range local {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			hasLetterOrNumber = true
			continue
		}
		switch r {
		case '.', '_', '%', '+', '-':
		default:
			return false
		}
	}
	return hasLetterOrNumber
}

func validEAIDomainLabel(label string) bool {
	if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		return false
	}
	for _, r := range label {
		if r != '-' && !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			return false
		}
	}
	return true
}

func containsJapanese(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) ||
			unicode.Is(unicode.Katakana, r) {
			return true
		}
	}
	return false
}

// validConfusableEmail は既知 confusable を 1〜2 文字だけ含む ASCII 中心候補を
// 検証する。英数字の 80% 以上かつ最低 6 文字が ASCII であることを要求し、
// ギリシャ語・キリル語の通常の EAI アドレスを難読化として扱わない。
func validConfusableEmail(m string) bool {
	var skeleton strings.Builder
	skeleton.Grow(len(m))
	asciiAlnum, identifierAlnum, confusables := 0, 0, 0
	for _, r := range m {
		if mapped, ok := emailConfusableASCII(r); ok {
			skeleton.WriteByte(mapped)
			identifierAlnum++
			confusables++
			continue
		}
		if r > unicode.MaxASCII {
			return false
		}
		skeleton.WriteByte(byte(r))
		if isASCIIAlnumByte(byte(r)) {
			asciiAlnum++
			identifierAlnum++
		}
	}
	if confusables == 0 || confusables > 2 || asciiAlnum < 6 ||
		asciiAlnum*5 < identifierAlnum*4 {
		return false
	}
	return validEmail(skeleton.String())
}

func isASCIIAlnumByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func emailConfusableASCII(r rune) (byte, bool) {
	switch r {
	case 'Α', 'А':
		return 'A', true
	case 'Β', 'В':
		return 'B', true
	case 'Ε', 'Е':
		return 'E', true
	case 'Η', 'Н':
		return 'H', true
	case 'Ι':
		return 'I', true
	case 'Κ', 'К':
		return 'K', true
	case 'Μ', 'М':
		return 'M', true
	case 'Ν':
		return 'N', true
	case 'Ο', 'О':
		return 'O', true
	case 'Ρ', 'Р':
		return 'P', true
	case 'С':
		return 'C', true
	case 'Τ', 'Т':
		return 'T', true
	case 'Υ':
		return 'Y', true
	case 'Χ', 'Х':
		return 'X', true
	case 'α', 'а':
		return 'a', true
	case 'ε', 'е':
		return 'e', true
	case 'ι', 'і':
		return 'i', true
	case 'κ':
		return 'k', true
	case 'ν':
		return 'v', true
	case 'ο', 'о':
		return 'o', true
	case 'ρ', 'р':
		return 'p', true
	case 'с':
		return 'c', true
	case 'τ':
		return 't', true
	case 'υ', 'у':
		return 'y', true
	case 'χ', 'х':
		return 'x', true
	case 'ѕ':
		return 's', true
	case 'ј':
		return 'j', true
	}
	return 0, false
}

// punycodeDomainLabel は RFC 3492 の Punycode 符号化を行う。呼び出し元が
// Letter/Number/ハイフンへ制限するため、IDNA の互換写像や正規化は行わない。
func punycodeDomainLabel(label string) (string, bool) {
	label = strings.ToLower(label)
	if label == "" || !utf8.ValidString(label) {
		return "", false
	}
	input := []rune(label)
	var out strings.Builder
	basic := 0
	for _, r := range input {
		if r < utf8.RuneSelf {
			out.WriteByte(byte(r))
			basic++
		}
	}
	if basic == len(input) {
		return out.String(), true
	}
	if basic > 0 {
		out.WriteByte('-')
	}
	n, delta, bias, handled := 128, 0, 72, basic
	for handled < len(input) {
		m := math.MaxInt
		for _, r := range input {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if m == math.MaxInt || m-n > (math.MaxInt-delta)/(handled+1) {
			return "", false
		}
		delta += (m - n) * (handled + 1)
		n = m
		for _, r := range input {
			v := int(r)
			if v < n {
				if delta == math.MaxInt {
					return "", false
				}
				delta++
			}
			if v != n {
				continue
			}
			q := delta
			for k := 36; ; k += 36 {
				t := k - bias
				if t < 1 {
					t = 1
				} else if t > 26 {
					t = 26
				}
				if q < t {
					break
				}
				out.WriteByte(punycodeDigit(t + (q-t)%(36-t)))
				q = (q - t) / (36 - t)
			}
			out.WriteByte(punycodeDigit(q))
			bias = adaptPunycodeBias(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		if delta == math.MaxInt || n == math.MaxInt {
			return "", false
		}
		delta++
		n++
	}
	return "xn--" + out.String(), true
}

func punycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func adaptPunycodeBias(delta, points int, first bool) int {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > 455 {
		delta /= 35
		k += 36
	}
	return k + 36*delta/(delta+38)
}

// rejectEAIDomainContinuation は、ASCII メール候補の直後に和文の文字が続き、その連なりの後に
// 「.」+ 文字が来る（「user@abc.co例.jp」のように日本語を含むドメインラベルの途中で切れている）
// 場合に棄却する。「<アドレス>宛に」「<アドレス>まで。」のような和文の続きは通す。
func rejectEAIDomainContinuation(line string, start, end int) bool {
	rest := line[end:]
	r, size := utf8.DecodeRuneInString(rest)
	if size == 0 || !(unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r)) {
		return true
	}
	i := 0
	for i < len(rest) {
		r, size = utf8.DecodeRuneInString(rest[i:])
		if !(unicode.IsLetter(r) || unicode.IsNumber(r) || r == '-') {
			break
		}
		i += size
	}
	if i < len(rest) && rest[i] == '.' {
		next, _ := utf8.DecodeRuneInString(rest[i+1:])
		if unicode.IsLetter(next) || unicode.IsNumber(next) {
			return false
		}
	}
	return true
}

// rejectIAMGroupMember は、Google Cloud IAM のメンバー指定 "group:<アドレス>"
// （Terraform の member / principal 等）のアドレスを棄却する。宛先は個人ではなく
// Google グループ。"user:" は個人を指すので棄却しない。直前が英数字・_ - . の
// "mygroup:" "owner_group:" "user-group:" のような語の一部は対象外。
func rejectIAMGroupMember(line string, start, end int) bool {
	before := line[:start]
	if !strings.HasSuffix(before, "group:") {
		return true
	}
	before = strings.TrimSuffix(before, "group:")
	if before == "" {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(before)
	return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || r == '-' || r == '.'
}

// rejectEmailFormExample は、入力欄の説明の「入力例：<アドレス>」「記入例:<アドレス>」のように、
// 例示のラベルに直結するアドレスを棄却する（2026-11-15 に市のメール配信の登録案内で実測した偽陽性。
// 入力の形を示す例で、特定の個人の連絡先ではない）。「例：」だけの形は、本文の実例にも使われるので棄却しない。
func rejectEmailFormExample(line string, start, end int) bool {
	before := strings.TrimRight(line[:start], " \t　")
	before = strings.TrimRight(before, ":：")
	before = strings.TrimRight(before, " ")
	for _, l := range []string{"入力例", "記入例", "記載例"} {
		if strings.HasSuffix(before, l) {
			return false
		}
	}
	// 2026-12-06 に公開文書（大学・団体の申込案内）で実測した偽陽性: 書式の見本として行頭に置いた
	// 「例：abc@<ドメイン>」「例）abc@<ドメイン>」「（例）abc@<ドメイン>」。「例」の前が行頭の空白・括弧・
	// 記号だけのときに限る。「連絡先（例：<アドレス>）」のように本文の途中の「例：」は従来どおり報告する。
	// 隣接行の結合（detect.scanAdjacentLines は 2 行を改行でつなぐ）では、値の行の行頭から見る。
	b := before
	if i := strings.LastIndex(b, "\n"); i >= 0 {
		b = b[i+1:]
	}
	b = strings.TrimRight(b, "）)")
	if strings.HasSuffix(b, "例") && strings.Trim(strings.TrimSuffix(b, "例"), " \t　（(【[［※・") == "" {
		return false
	}
	return true
}

// phoneGluedLabelRe は区切りなしで連絡先のラベル語・メールアドレスが直後に続く固定電話の番号
// （jp-phone-number。builtin.go の区切りあり固定電話のパターンを参照）。
var phoneGluedLabelRe = regexp.MustCompile(`(?:^|[^0-9])(0\d{1,4}-\d{1,4}-\d{4})(?:FAX|Fax|fax|TEL|Tel|tel|E-?[Mm]ail|e-?mail|MAIL|Mail|[A-Za-z][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+\.)`)
