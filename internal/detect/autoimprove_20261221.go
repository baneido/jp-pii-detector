package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// colonListMaxItems は役割のラベルの後ろの列でたどる人数の上限。
const colonListMaxItems = 16

// scanColonListNames は、役割のラベルとコロンの後ろに区切り（読点・中黒・カンマ・スラッシュ）で並ぶ氏名を拾う
// （既定モード）。
//
// 2026-12-21 に公開文書 16,969 件の人手確認で実測した見逃し: 文芸賞の「選考委員：<氏名>・<氏名>・<氏名>」、
// 公演の「（ゲスト：<芸名>、<氏名>、<芸名>）」、催しの「朗読 <団体名>：<姓> <名>、<姓> <名>、<姓> <名>」は、
// ラベルの直後の 1 人が区切りで終わる形・2 人目以降の形とも全モードで 0 件だった。選考委員・出演者・講師として
// 挙がる氏名は生存する個人を識別でき、個人情報に当たる。
//
// ラベル（rule.ColonListLabel20261221Re）の後ろを区切りで分け、1 人分の形（rule.ColonListItem20261221Re）で
// 姓名辞書の完全分割（rule.ValidColonListName）に通るものだけを報告する。通らない項目（芸名・団体名）は飛ばして
// 続け、長い項目（文）に当たったところで止める。区切りの無い 1 人だけの行は対象にしない（既存のラベルの
// パターンの範囲）。ほかの経路がすでに拾った範囲は足さない。
func (d *Detector) scanColonListNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var out []Finding
	for i, line := range lines {
		if !strings.ContainsAny(line, ":：") || len(line) > 2000 {
			continue
		}
		norm := normalize.Line(line)
		labels := rule.ColonListLabel20261221Re.FindAllStringIndex(norm, -1)
		if labels == nil || d.lineIgnored(line) {
			continue
		}
		for _, lb := range labels {
			pos := lb[1]
			rest := norm[pos:]
			// 列は閉じ括弧・句点・タブまで。
			if cut := strings.IndexAny(rest, "）)。\t"); cut >= 0 {
				// 項目の括弧書き（「<氏名>（<所属>）、<氏名>」）は列を切らない。開き括弧より前の閉じ括弧だけで切る。
				if open := strings.IndexAny(rest, "（("); open < 0 || cut < open {
					rest = rest[:cut]
				}
			}
			items := splitColonListItems(rest)
			if len(items) < 2 {
				continue
			}
			for n, it := range items {
				if n >= colonListMaxItems {
					break
				}
				text := rest[it[0]:it[1]]
				if utf8.RuneCountInString(text) > 40 {
					break
				}
				m := rule.ColonListItem20261221Re.FindStringSubmatchIndex(text)
				if m == nil {
					continue
				}
				entity := text[m[2]:m[3]]
				if !rule.ValidColonListName(entity) || d.allowlisted(entity) {
					continue
				}
				rs := utf8.RuneCountInString(norm[:pos+it[0]+m[2]])
				re := rs + utf8.RuneCountInString(entity)
				overlap := false
				for _, e := range existing {
					if e.Line == i+1 && e.start < re && rs < e.end {
						overlap = true
						break
					}
				}
				if !overlap {
					out = append(out, d.sectionNameFinding(file, lines, i, rs, re))
				}
			}
		}
	}
	return out
}

// splitColonListItems は列を区切り（読点・中黒・カンマ・スラッシュ）で分け、各項目のバイト範囲を返す。
// 括弧の中の区切りでは分けない。
func splitColonListItems(s string) [][2]int {
	var out [][2]int
	start, depth := 0, 0
	for i, r := range s {
		switch r {
		case '（', '(':
			depth++
		case '）', ')':
			if depth > 0 {
				depth--
			}
		case '、', '・', ',', '，', '/', '／':
			if depth == 0 {
				out = append(out, [2]int{start, i})
				start = i + utf8.RuneLen(r)
			}
		}
	}
	return append(out, [2]int{start, len(s)})
}

// serialMyNumberMinTokens は、連番の 12 桁とみなすのに要る、先頭 3 桁が同じ 12 桁の数字の個数（異なる値）。
const serialMyNumberMinTokens = 6

// serialMyNumberPrefixes は、ファイルの中の 12 桁の数字が連番・許可番号の一覧だと分かるときに、その先頭 3 桁の集合を返す。
//
// 2026-12-21 に公開文書 16,969 件の人手確認で実測した偽陽性: 県の公安委員会の古物商の一覧は、12 桁の許可番号
// （先頭 2 桁が公安委員会、次の 2 桁が警察署）を 1 行に 1 つずつ数百個並べていて、検査用数字が偶然合う 11 個に 1 個を
// jp-my-number として報告していた（2 文書で 76 件）。許可番号は事業者の番号で、個人番号ではない。
//
// 個人番号は無作為に近い 12 桁なので、先頭 3 桁が同じ値がファイルの 12 桁の数字の 5% 以上（かつ 6 個以上）を占めることは
// まずない。ファイルに「個人番号」「マイナンバー」の語があるときは判定しない。jp-my-number の候補が無いファイルでは
// 何もしない。
func serialMyNumberPrefixes(candidates []Finding, lines []string) map[string]bool {
	has := false
	for _, f := range candidates {
		if f.RuleID == "jp-my-number" {
			has = true
			break
		}
	}
	if !has {
		return nil
	}
	seen := map[string]bool{}
	byPrefix := map[string]int{}
	for _, line := range lines {
		if strings.Contains(line, "個人番号") || strings.Contains(line, "マイナンバー") {
			return nil
		}
		norm := normalize.Line(line)
		for rest := norm; ; {
			m := rule.Digits12Token20261221Re.FindStringSubmatchIndex(rest)
			if m == nil {
				break
			}
			v := rest[m[2]:m[3]]
			if !seen[v] {
				seen[v] = true
				byPrefix[v[:3]]++
			}
			rest = rest[m[3]:]
		}
	}
	var out map[string]bool
	for p, n := range byPrefix {
		if n >= serialMyNumberMinTokens && n*20 >= len(seen) {
			if out == nil {
				out = map[string]bool{}
			}
			out[p] = true
		}
	}
	return out
}

// serialMyNumber は、jp-my-number の検出 f が連番・許可番号の一覧の 12 桁（serialMyNumberPrefixes）かを返す。
func serialMyNumber(f Finding, prefixes map[string]bool) bool {
	if prefixes == nil || f.RuleID != "jp-my-number" {
		return false
	}
	v := normalize.Line(f.Match)
	return len(v) == 12 && prefixes[v[:3]]
}
