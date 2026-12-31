package rule

import (
	"regexp"
	"strings"
)

// 迷惑メール対策で「@」を「*」「＊」に置き換えて載せるアドレス（「E-mail: <ローカル部>*<ドメイン>
// （*を@に置き換えてください）」）。2026-11-28 に公開文書 1,401 件の人手確認で、大学・官公庁の
// 問い合わせ先に多い表記として、全モードの見逃しを実測した。「*」は箇条書き・注記・伏せ字にも
// 使うので、同じ行に「*を@に」「＊を＠に」のような置き換えの指示がある行に限る。値の検証は
// validEmail が「*」を「@」に戻して通常のアドレスと同じく行う（TLD の実在・ダミー語の棄却など）。
var (
	emailStarObfuscatedRe = regexp.MustCompile(`(?:^|[^\p{L}\p{N}._%+*＊●★◎☆※■◆-]|\p{Hiragana}|メール|アドレス|宛先|連絡先)([A-Za-z0-9._%+-]+[*＊●★◎☆※■◆][A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?:[^\p{L}\p{N}_%+:*＊●★◎☆※■◆-]|[\p{Han}\p{Hiragana}\p{Katakana}]|$)`)
	// emailStarInstructionRe は置き換えの指示「*を@に」「「＊」を「＠」に」「* は @ に」「●の部分を@に」「☆→@」
	// 「（★は半角＠）」「[★]を@に」。捕捉グループ 1 が置き換える記号。
	emailStarInstructionRe = regexp.MustCompile(`([*＊●★◎☆※■◆])[」』"”\]］]?(?:の部分)?[ 　]*(?:[をは]|→|⇒|=)[ 　]*(?:半角|全角)?の?[「『"“]?[@＠]`)
	// emailStarInverseInstructionRe は逆向きの書き方「「@」を「＊」に置換しています」「＠は★に」。
	emailStarInverseInstructionRe = regexp.MustCompile(`[@＠][」』"”]?[ 　]*[をは][ 　]*[「『"“\[［]?([*＊●★◎☆※■◆])[」』"”\]］]?[ 　]*に`)

	// emailBracketAtRe は「@」を「[at]」「［at］」「(at)」「（アットマーク）」のような括弧付きの語に置き換えた
	// アドレス（「<ローカル部>[at]<ドメイン>」）。括弧付きの at は記号の置き換えと違って箇条書き・伏せ字に
	// 使わないので、置き換えの指示が無くても拾う（2026-11-29 に公開文書 1,469 件の人手確認で、大学・官公庁の
	// 問い合わせ先の見逃しを実測した）。値の検証は validEmail が「@」に戻して行う。
	emailBracketAtRe = regexp.MustCompile(`(?:^|[^\p{L}\p{N}._%+-]|\p{Hiragana}|メール|アドレス|宛先|連絡先)([A-Za-z0-9._%+-]+[ 　]?` + bracketAtToken + `[ 　]?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?:[^\p{L}\p{N}_%+:-]|[\p{Han}\p{Hiragana}\p{Katakana}]|$)`)
	// parenATokenRe は「(a)」「[a]」（emailParenA20261224Re。name_autoimprove_20261224.go）。
	parenATokenRe    = regexp.MustCompile(`[\[(（]a[\])）]`)
	bracketAtTokenRe = regexp.MustCompile(`[ 　]?` + bracketAtToken + `[ 　]?`)
)

// bracketAtToken は「@」の代わりに書く括弧付きの語（[at]・［ＡＴ］・(at)・（アットマーク）・[@] など）と、
// 「@」の位置に括弧書きで置いた置き換えの指示（「<ローカル部>（ここに@を入れてください）<ドメイン>」
// 「<ローカル部>★(@に変換)<ドメイン>」。「【at】」は 2026-12-31 に編集部の連絡先で実測した見逃し。2026-11-30 に公開文書 1,489 件の人手確認で、大学の入試・
// 市役所の問い合わせ先の見逃しを実測した。指示は「ここに@を入れて」「@に変換」「@に置き換え」に限る）。
const bracketAtToken = `(?:[\[［(（【](?i:at|ａｔ|アットマーク|あっとまーく|アット|あっと)[\]］)）】]|\[[@＠]\]|［[@＠]］|\([@＠]\)|（[@＠]）|` +
	`[*＊●★◎☆※■◆]?[(（](?:ここに[@＠]を(?:入れて|いれて)(?:ください|下さい)?|[@＠]に(?:変換|置き?換え)(?:してください|てください|して下さい|て下さい)?)[)）])`

// emailObfuscationSymbols は「@」の代わりに置く記号。
const emailObfuscationSymbols = "*＊●★◎☆※■◆"

// requireStarInstruction は、値の記号（「*」「●」など）を「@」に置き換える指示が行にあるときだけ候補を
// 通す。指示の記号と値の記号が違う行（「※」の注記と「●」入りの並び）は通さない。「*」と「＊」は同じ扱い。
func requireStarInstruction(line string, start, end int) bool {
	sym := obfuscationSymbol(line[start:end])
	if sym == "" {
		return false
	}
	for _, re := range []*regexp.Regexp{emailStarInstructionRe, emailStarInverseInstructionRe} {
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			if sameObfuscationSymbol(m[1], sym) {
				return true
			}
		}
	}
	return false
}

// obfuscationSymbol は値に含まれる置き換えの記号（ちょうど 1 つのときだけ）を返す。
func obfuscationSymbol(v string) string {
	found := ""
	for _, r := range v {
		if strings.ContainsRune(emailObfuscationSymbols, r) {
			if found != "" {
				return ""
			}
			found = string(r)
		}
	}
	return found
}

func sameObfuscationSymbol(a, b string) bool {
	star := func(s string) bool { return s == "*" || s == "＊" }
	return a == b || (star(a) && star(b))
}

// HasBracketAtToken は行に括弧付きの at（[at]・（アットマーク）など）があるかを返す。「@」を含まない行の
// メールアドレスの事前判定（PrefilterAt）を、この語のある行だけ通すために使う。
func HasBracketAtToken(line string) bool {
	if !strings.Contains(line, "アットマーク") && !strings.Contains(line, "あっとまーく") &&
		!strings.ContainsAny(line, "]）)］】") {
		return false
	}
	return bracketAtTokenRe.MatchString(line) || parenATokenRe.MatchString(line)
}

// unobfuscateStarEmail は「@」を含まない値の、置き換えの記号（ちょうど 1 つ）または括弧付きの at を「@」に
// 戻す。通常のアドレスのパターンはこれらを捕捉しないので、それ以外の値はそのまま返す。
func unobfuscateStarEmail(m string) string {
	if strings.ContainsAny(m, ")）") {
		if loc := bracketAtTokenRe.FindStringIndex(m); loc != nil {
			return m[:loc[0]] + "@" + m[loc[1]:]
		}
	}
	if strings.Contains(m, "@") && !strings.Contains(m, "[@]") && !strings.Contains(m, "(@)") {
		return m
	}
	if loc := bracketAtTokenRe.FindStringIndex(m); loc != nil {
		return m[:loc[0]] + "@" + m[loc[1]:]
	}
	if strings.Contains(m, "@") {
		return m
	}
	if loc := parenATokenRe.FindStringIndex(m); loc != nil {
		return m[:loc[0]] + "@" + m[loc[1]:]
	}
	sym := obfuscationSymbol(m)
	if sym == "" {
		// 「<ローカル部>_AT_<ドメイン>」（emailUnderscoreAtRe。name_autoimprove_20261219.go）。
		for _, t := range []string{"_AT_", "_at_"} {
			if i := strings.LastIndex(m, t); i > 0 {
				return m[:i] + "@" + m[i+len(t):]
			}
		}
		return m
	}
	return strings.Replace(m, sym, "@", 1)
}
