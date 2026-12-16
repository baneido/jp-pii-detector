package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanThanksListNames は、謝辞の結び「…、<氏名>、<氏名>、<氏名>に、心から感謝いたします」の直前に読点で並ぶ氏名を
// 拾う（既定モード）。
//
// 2026-12-15 に公開文書 2,046 件の人手確認で実測した見逃し: 大学のアーカイブの謝辞は、協力した学生・助手の氏名を
// ラベルも敬称も付けずに読点で並べ、「に、心から感謝いたします」で結んでいて、全モードで 0 件だった（1 行で 8 人）。
// 謝辞に挙がる協力者の氏名は生存する個人を識別でき、個人情報に当たる。
//
// 結びの語（rule.ThanksAnchorRe）から前へ、読点・「と」で区切られた漢字 3〜6 字（敬称つきでもよい）をたどり、
// 姓名辞書の完全分割（rule.ValidThanksListName）に通るものだけを報告する。通らない語（「関係者」「皆様」「学生」）に
// 当たったところで止める。ほかの経路がすでに拾った範囲は足さない。
func (d *Detector) scanThanksListNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var out []Finding
	for i, line := range lines {
		if !strings.Contains(line, "感謝") && !strings.Contains(line, "礼") && !strings.Contains(line, "謝意") {
			continue
		}
		norm := normalize.Line(line)
		anchors := rule.ThanksAnchorRe.FindAllStringIndex(norm, -1)
		if anchors == nil || d.lineIgnored(line) {
			continue
		}
		for _, a := range anchors {
			end := a[0] // 結びの「に」の位置（バイト）
			for n := 0; n < 12; n++ {
				m := rule.ThanksListKanjiRunRe.FindStringSubmatchIndex(norm[:end])
				if m == nil {
					break
				}
				ns, ne := m[2], m[3]
				// 漢字の並びが 6 字より長い語の末尾を切り出したものは氏名ではない。
				if prev, _ := utf8.DecodeLastRuneInString(norm[:ns]); isKanjiRune(prev) {
					break
				}
				entity := norm[ns:ne]
				if !rule.ValidThanksListName(entity) || d.allowlisted(entity) {
					break
				}
				rs := utf8.RuneCountInString(norm[:ns])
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
				// 直前の区切り（読点・「と」・「及び」）をまたいで、前の 1 人へ進む。
				rest := strings.TrimRight(norm[:ns], " ")
				switch {
				case strings.HasSuffix(rest, "、"):
					end = len(rest) - len("、")
				case strings.HasSuffix(rest, ","):
					end = len(rest) - 1
				case strings.HasSuffix(rest, "と"):
					end = len(rest) - len("と")
				default:
					end = -1
				}
				if end < 0 {
					break
				}
			}
		}
	}
	return out
}

func isKanjiRune(r rune) bool {
	return r >= 0x4E00 && r <= 0x9FFF || r == 0x3005 || r >= 0xF900 && r <= 0xFAFF || r >= 0x20000 && r <= 0x2FA1F
}

// deceasedProfileNames は、ファイルの中で亡くなった人と分かる氏名（空白を除いた値）の集合を返す。
//
//   - 氏名の直後に、よみの括弧と生没年の括弧が続く（rule.LifespanBracketAfter・rule.LifespanAfter。
//     「<姓> <名>（<よみ>）【<生年>（<和暦>）～<没年>（<和暦>）】」）
//   - 氏名の行の次の行（空行は飛ばす）が、生年月日と亡くなった日を並べた行（rule.BirthDeathLine。
//     「<年月日>生まれ、<年月日>逝去」）
//
// 2026-12-15 に市の「郷土の先人」の紹介ページと記念財団の「<氏名>のプロフィール」で実測した偽陽性: 生没年の行の
// 氏名だけでなく、同じページの題名・パンくずリストに繰り返される同じ氏名も person-name として報告していた。
// 亡くなった人の氏名は生存する個人に関する情報ではないので、同じファイルの同じ氏名をまとめて報告しない。
func (d *Detector) deceasedProfileNames(candidates []Finding, lines []string) map[string]bool {
	var names map[string]bool
	for _, f := range candidates {
		if !strings.HasPrefix(f.RuleID, "person-name") || f.Line < 1 || f.Line > len(lines) {
			continue
		}
		rs := []rune(normalize.Line(lines[f.Line-1]))
		if f.start < 0 || f.end > len(rs) || f.start > f.end {
			continue
		}
		ln, start, end := string(rs), len(string(rs[:f.start])), len(string(rs[:f.end]))
		deceased := rule.LifespanBracketAfter(ln, start, end) || rule.LifespanAfter(ln, start, end)
		if !deceased {
			if j := nextNonBlankIndex(lines, f.Line-1, maxAdjacentLineGap); j >= 0 && rule.BirthDeathLine(normalize.Line(lines[j])) {
				// 氏名の後ろが行末か、よみの括弧だけの行に限る（本文の中の氏名には広げない）。
				rest := strings.TrimSpace(string(rs[f.end:]))
				deceased = rest == "" || strings.HasPrefix(rest, "（") || strings.HasPrefix(rest, "(")
			}
		}
		if deceased {
			if names == nil {
				names = map[string]bool{}
			}
			names[nameKey(f.Match)] = true
		}
	}
	return names
}

// nameKey は氏名の値から空白（全角を含む）を除いたもの。同じ氏名の別の表記（「<姓> <名>」「<姓><名>」）を同じとみなす。
func nameKey(v string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '　' || r == '\t' {
			return -1
		}
		return r
	}, v)
}
