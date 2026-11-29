package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 会議録の「<漢字の姓><カタカナの名>君」（「○<姓>タケ子君　…」「○委員長（<姓>スミ君）」
// 「　　<姓>　トミ子君　　<姓>　<名>君」「〔<姓>ギン子君登壇〕」）。2026-11-29 に公開文書 1,469 件の
// 人手確認で、昭和・平成初期の国会会議録の発言者ラベル・出席者の名簿にある名がカタカナ（＋「子」）の
// 議員・政府委員の氏名を全モードで落としていたのを実測した（会議録 130 件中 124 か所、5 人）。
// personNameKun* の各パターンは名を漢字・ひらがなに限っているので、カタカナの名の形だけを別に足す。
// 姓は 1〜3 字の漢字で姓の辞書に一致、名はカタカナ 1〜3 字（「子」で終わるときは 2〜4 字）に限る
// （validKunKanaGivenName）。「<姓>サン君」のような一般語・長音だけの並びは通さない。
var (
	kunKanaGivenName = `[` + kanji + `]{1,3}[ ]{0,3}[\x{30A1}-\x{30FA}][\x{30A1}-\x{30FA}\x{30FC}]{0,2}子?`

	personNameKunKanaSpeakerParenRe = regexp.MustCompile(
		`^[ ]*[○〇◯](?:[` + kanji + `]{1,15})?[（(](` + kunKanaGivenName + `)君[）)]`,
	)
	personNameKunKanaSpeakerRe = regexp.MustCompile(
		`^[ ]*[○〇◯](` + kunKanaGivenName + `)君(?:[ ]|$)`,
	)
	personNameKunKanaTodanRe = regexp.MustCompile(
		`〔(?:[` + kanji + `]{0,12}?(?:大臣|長官|副長官|政務官|委員長|議長|参考人|総裁|局長|理事長))?(` + kunKanaGivenName + `)君(?:登壇|起立)`,
	)
	personNameKunKanaRosterRe = regexp.MustCompile(
		`(?:^|[ ])[ ]*(` + kunKanaGivenName + `)君(?:[ ]|$)`,
	)
)

// kunKanaGivenStop は名の位置に来ても名ではないカタカナ（敬称の書き換え）。
var kunKanaGivenStop = map[string]bool{"サン": true, "チャン": true, "クン": true, "サマ": true, "ドノ": true, "シ": true, "サイ": true}

// validKunKanaGivenName は「<漢字の姓><カタカナの名>」の値を検証する。姓（先頭の漢字の並び）が姓の辞書に
// 一致し一般語ではないこと、名がカタカナ 2 字以上（「子」で終わるときはカタカナ 1 字以上）で長音で
// 終わらないことを要求する。
func validKunKanaGivenName(v string) bool {
	t := strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	i := 0
	for i < len(t) {
		r, size := utf8.DecodeRuneInString(t[i:])
		if r >= 0x30A1 && r <= 0x30FC {
			break
		}
		i += size
	}
	sur, given := t[:i], t[i:]
	if sur == "" || given == "" || !dict.IsSurname(sur) || dict.IsCommonWord(sur) || dict.IsCommonWord(t) {
		return false
	}
	if kunKanaGivenStop[given] {
		return false
	}
	kana := strings.TrimSuffix(given, "子")
	n := utf8.RuneCountInString(kana)
	if n == 0 || strings.HasSuffix(kana, "ー") || strings.HasPrefix(kana, "ー") {
		return false
	}
	if kana == given && n < 2 {
		return false
	}
	return notPlaceholderName(sur+" "+given) && notOrgName(t)
}
