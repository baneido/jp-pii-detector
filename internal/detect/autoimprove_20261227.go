package detect

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

const (
	// proseListMinNames は文の中の列を氏名の列とみなすのに要る、辞書に通る氏名の数。
	proseListMinNames = 3
	// proseListMaxLineBytes は scanProseNameLists が見る行の長さの上限。
	proseListMaxLineBytes = 20000
)

// scanProseNameLists は、文の中に読点で並ぶ氏名の列を拾う（既定モード。person-name）。
//
// 2026-12-27 の公開文書の人手確認で実測した見逃し: 「主演の<氏名>、<氏名>、<氏名>、<氏名>が来場」「<氏名>、<氏名>、<氏名>ら
// 個性派」のように、列の先頭が前の文に、末尾が助詞につながると、項目全体が氏名の形であることを求める
// scanDelimitedNameLists では両端が落ち、残りが 3 つに足りず 1 つも拾えなかった。出演者・登壇者の氏名は、報道で公表
// されていても生存する個人を識別でき、個人情報に当たる。
//
// 列は、氏名の形の項目が「、」「,」で続く範囲に、直前の区切りの末尾の漢字の並び（先頭の 1 人）と、直後の区切りの先頭の漢字の
// 並び（末尾の 1 人。後ろが助詞・敬称・記号のもの）を足したもの。姓名辞書の完全分割に通る項目が 3 つ以上あり、それが列の
// 6 割以上のときだけ、通った項目を報告する。歴史の説明の行（rule.HistoricalNameLine）は対象にしない。
func (d *Detector) scanProseNameLists(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found []nameSpan
	for i, line := range lines {
		if len(line) < 30 || len(line) > proseListMaxLineBytes || !strings.ContainsAny(line, "、，,・") {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		runs := proseNameRuns(norm)
		if len(runs) == 0 || rule.HistoricalNameLine(norm) {
			continue
		}
		for _, r := range runs {
			found = append(found, nameSpan{i, r[0], r[1]})
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

// proseNameRuns は正規化済みの行から、文の中の氏名の列にある氏名のバイト範囲を返す。
func proseNameRuns(norm string) [][2]int {
	var segs [][2]int
	start := 0
	for i, r := range norm {
		if r == '、' || r == ',' || r == '・' {
			segs = append(segs, [2]int{start, i})
			start = i + utf8.RuneLen(r)
		}
	}
	segs = append(segs, [2]int{start, len(norm)})
	if len(segs) < 2 {
		return nil
	}
	var out, names [][2]int
	shaped, long := 0, 0
	add := func(a, b int) {
		shaped++
		names = append(names, [2]int{a, b})
		if utf8.RuneCountInString(norm[a:b]) >= 4 {
			long++
		}
	}
	tail := false
	flush := func() {
		// 2 人だけの並びは、「<氏名>・<氏名>が」のように文につながり、どちらも厳しい条件に通るときだけ。
		pair := tail && len(names) == 2 && shaped == 2 && rule.ValidStrictName(norm[names[0][0]:names[0][1]]) &&
			rule.ValidStrictName(norm[names[1][0]:names[1][1]])
		// 3 人だけの並びは、全員が辞書に通り、文につながるなら 4 字以上が 1 人でもよい（2026-12-28 の実測）。
		trio := tail && len(names) == 3 && shaped == 3 && long >= 1
		if pair || trio || len(names) >= proseListMinNames && long >= 2 && len(names)*10 >= shaped*6 {
			out = append(out, names...)
		}
		names, shaped, long, tail = nil, 0, 0, false
	}
	// valid は値 1 が辞書に通る氏名の一致だけを返す。
	valid := func(re *regexp.Regexp, text string) []int {
		if m := re.FindStringSubmatchIndex(text); m != nil && rule.ValidProseListName(text[m[2]:m[3]]) {
			return m
		}
		return nil
	}
	for k, s := range segs {
		text := norm[s[0]:s[1]]
		short := len(text) <= 160
		if short {
			if m := valid(rule.NameListItemRe, text); m != nil {
				add(s[0]+m[2], s[0]+m[3])
				continue
			}
		}
		// 列の末尾。前の項目が列に入っているときだけ、先頭の漢字の並びを見る。
		if shaped > 0 {
			if m := valid(rule.ProseListTailRe, text); m != nil {
				add(s[0]+m[2], s[0]+m[3])
				tail = rule.ProseListVerbTailRe.MatchString(text[m[3]:])
				flush()
			}
		}
		// 次の列の先頭。
		if k+1 < len(segs) {
			if m := valid(rule.ProseListHeadRe, text); m != nil {
				flush()
				add(s[0]+m[2], s[0]+m[3])
				continue
			}
		}
		// 辞書に無い氏名・芸名の項目は、列をつなぐだけ。
		if short && shaped > 0 && rule.NameListItemRe.MatchString(text) {
			shaped++
			continue
		}
		flush()
	}
	flush()
	return out
}

// scanCounselContinuation は、判決書の「<…>代理人弁護士   <氏名>」の次に、字下げと氏名だけで続く行から、2 人目以降の代理人・
// 裁判官の氏名を拾う（既定モード。person-name）。
//
// 2026-12-27 に裁判例の PDF で実測した見逃し: 1 人目は資格のラベルで拾うが、続く行には手がかりが無く、全モードで 0 件だった。
// 代理人の氏名は公表されていても生存する個人を識別でき、個人情報に当たる。間に空行をはさんでよい。形に合わない行で終わる。
func (d *Detector) scanCounselContinuation(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var found []nameSpan
	active := false
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > affilRosterMaxLineBytes || !strings.Contains(line, " ") && !strings.Contains(line, "　") {
			active = false
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		if rule.CounselLine(norm) {
			active = true
			continue
		}
		if !active {
			continue
		}
		m := rule.CounselContinuationRe.FindStringSubmatchIndex(norm)
		if m == nil {
			active = false
			continue
		}
		if rule.ValidCounselName(norm[m[2]:m[3]]) {
			found = append(found, nameSpan{i, m[2], m[3]})
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

const (
	// castRowMinNames は空白で並ぶ列を氏名の列とみなすのに要る、氏名の数。
	castRowMinNames = 3
)

// scanSpacedNameRows は、1 行に空白だけで並ぶ「<氏名>　<氏名>（<グループ名>）　<氏名>」の出演者・メンバーの列を拾う
// （既定モード。person-name）。
//
// 2026-12-27 に公開文書の人手確認で実測した見逃し。空白で並ぶ列は「<姓> <名>」の区切りと見分けがつかないので、項目は空白の
// 無い 4 字以上の氏名（rule.ValidStrictName）だけを数え、それが 3 つ以上で行の項目の 6 割以上のときだけ報告する。
func (d *Detector) scanSpacedNameRows(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found []nameSpan
	for i, line := range lines {
		if len(line) < 38 || len(line) > nameListMaxLineBytes || !strings.ContainsAny(line, " \t　") {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		var names []nameSpan
		items, pos := 0, 0
		for pos < len(norm) {
			if norm[pos] == ' ' || norm[pos] == '\t' {
				pos++
				continue
			}
			end := len(norm)
			if j := strings.IndexAny(norm[pos:], " \t"); j >= 0 {
				end = pos + j
			}
			items++
			v := end
			if p := strings.IndexByte(norm[pos:end], '('); p > 0 {
				v = pos + p
			}
			if n := utf8.RuneCountInString(norm[pos:v]); n >= 4 && n <= 6 && rule.ValidStrictName(norm[pos:v]) {
				names = append(names, nameSpan{i, pos, v})
			}
			pos = end
		}
		if len(names) >= castRowMinNames && len(names)*10 >= items*6 && !rule.HistoricalNameLine(norm) {
			found = append(found, names...)
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}
