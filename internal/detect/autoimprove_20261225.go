package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

const (
	// nameListMinNames は区切りで並ぶ列を氏名の列とみなすのに要る、辞書に通る氏名の数。
	nameListMinNames = 3
	// nameListMaxLineBytes は scanDelimitedNameLists が見る行の長さの上限。
	nameListMaxLineBytes = 6000
)

// scanDelimitedNameLists は、ラベルの無い、区切り（読点・カンマ・中黒・斜線・セミコロン）で並ぶ氏名の列を拾う
// （既定モード。person-name）。
//
// 2026-12-25 に公開文書 9,611 件の人手確認で実測した見逃し: 論文の著者「<姓> <名>＊１・<姓> <名>＊２・…」、受賞者
// 「（受賞者：<氏名>・<氏名>・…）」、出演者「<姓> <名> / <姓> <名> / …」、会の役員「<氏名>（<所属>）、<氏名>（<所属>）、…」は、
// 読点で区切った 4 人以上の列（requireCommaNameRun）しか拾えず、大半が全モードで 0 件だった。著者・受賞者・
// 出演者の氏名は生存する個人を識別でき、個人情報に当たる。
//
// 列は、氏名の形の項目（rule.NameListItemRe）が切れ目なく並ぶ範囲。姓名辞書の完全分割に通る項目が 3 つ以上あり、
// それが列の 6 割以上のときだけ、通った項目を報告する。歴史の説明の行（rule.HistoricalNameLine）は対象にしない。
func (d *Detector) scanDelimitedNameLists(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var byLine map[int][]Finding
	var out []Finding
	for i, line := range lines {
		if len(line) > nameListMaxLineBytes || !hasNameListSeparators(line) {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		runs := nameListRuns(norm)
		if len(runs) == 0 || rule.HistoricalNameLine(norm) || d.lineIgnored(line) {
			continue
		}
		if byLine == nil {
			byLine = make(map[int][]Finding)
			for _, e := range existing {
				byLine[e.Line] = append(byLine[e.Line], e)
			}
		}
		for _, it := range runs {
			entity := norm[it[0]:it[1]]
			if d.allowlisted(entity) || rule.CharacterBeforeVoiceActor(norm[it[1]:]) {
				continue
			}
			rs := utf8.RuneCountInString(norm[:it[0]])
			re := rs + utf8.RuneCountInString(entity)
			overlap := false
			for _, e := range byLine[i+1] {
				if e.start < re && rs < e.end {
					overlap = true
					break
				}
			}
			if !overlap {
				out = append(out, d.sectionNameFinding(file, lines, i, rs, re))
			}
		}
	}
	return out
}

// hasNameListSeparators は行に区切りが 2 つ以上あるかを返す（正規化の前に落とす）。
func hasNameListSeparators(line string) bool {
	n := 0
	for _, r := range line {
		switch r {
		case '、', '，', ',', '・', '/', '／', ';', '；', '･':
			if n++; n >= nameListMinNames-1 {
				return true
			}
		}
	}
	return false
}

// nameListRuns は正規化済みの行から、氏名の列にある氏名のバイト範囲を返す。
func nameListRuns(norm string) [][2]int {
	var out, names [][2]int
	shaped := 0
	flush := func() {
		if len(names) >= nameListMinNames && len(names)*10 >= shaped*6 {
			out = append(out, names...)
		}
		names, shaped = nil, 0
	}
	item := func(a, b int) {
		text := norm[a:b]
		if len(text) > 160 {
			flush()
			return
		}
		m := rule.NameListItemRe.FindStringSubmatchIndex(text)
		if m == nil {
			flush()
			return
		}
		shaped++
		if rule.ValidNameListItem(text[m[2]:m[3]]) {
			names = append(names, [2]int{a + m[2], a + m[3]})
		}
	}
	// 列の外側の括弧（「（受賞者：…）」）・ラベルのコロン・句点・タブは列の境。項目の後ろの括弧書きの中では分けない。
	start := 0
	for i, r := range norm {
		if i < start {
			continue
		}
		switch r {
		case '、', ',', '・', '/', ';':
			item(start, i)
			start = i + utf8.RuneLen(r)
		case ':', '。', '\t', ')', '）', '「', '」', '|', '【', '】', '<', '>':
			item(start, i)
			flush()
			start = i + utf8.RuneLen(r)
		case '(':
			if end := itemParenEnd(norm[i:]); end > 0 && strings.TrimSpace(norm[start:i]) != "" {
				// 項目の括弧書き。閉じ括弧の次から項目の続きを読む。
				j := i + end
				k := strings.IndexAny(norm[j:], "、,・/;:。\t)|<「【")
				stop := len(norm)
				if k >= 0 {
					stop = j + k
				}
				item(start, stop)
				start = stop
				if k >= 0 {
					r2, w := utf8.DecodeRuneInString(norm[stop:])
					if !strings.ContainsRune("、,・/;", r2) {
						flush()
					}
					start = stop + w
				}
			} else {
				item(start, i)
				flush()
				start = i + 1
			}
		}
	}
	if start < len(norm) {
		item(start, len(norm))
	}
	flush()
	return out
}

// itemParenMaxBytes は項目の括弧書き（所属）の長さの上限。
const itemParenMaxBytes = 92

// itemParenEnd は、s の先頭の開き括弧から始まる括弧書きが項目の所属（「(<所属>)」「(架空(株))」）なら、閉じ括弧の直後の
// 位置を返す。括弧の中にコロンや 2 つ以上の区切りがあるときは、括弧の中が別の列（「(受賞者:…)」「(<氏名>・<氏名>・…)」）
// なので 0 を返す。
func itemParenEnd(s string) int {
	depth, seps := 0, 0
	for i, r := range s {
		if i > itemParenMaxBytes {
			return 0
		}
		switch r {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		case '、', ',', '・', '/', ';':
			if seps++; seps >= nameListMinNames-1 {
				return 0
			}
		case ':':
			return 0
		}
	}
	return 0
}
