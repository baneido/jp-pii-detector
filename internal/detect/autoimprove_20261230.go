package detect

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// scanHonorificNames は、敬称・肩書きが続く氏名のうち、名が辞書に無いものと 3 字のものを拾う（既定モード。person-name）。歴史の話・作品の
// 筋の紹介のファイルでは、登場人物と区別できないので使わない。
func (d *Detector) scanHonorificNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found []nameSpan
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		for _, c := range rule.HonorificNames(norm) {
			found = append(found, nameSpan{i, c[0], c[1]})
		}
	}
	if len(found) == 0 || storyOrHistoryFile(lines) {
		return nil
	}
	return d.nameSpanFindings(file, lines, dedupSpans(found), existing)
}

// storyOrHistoryFile は、歴史の話か、作品の筋の紹介のファイルかを返す。
func storyOrHistoryFile(lines []string) bool {
	var topic rule.TopicCounter
	for _, line := range lines {
		if !isASCII(line) && topic.Add(normalize.Line(strings.TrimRight(line, "\r"))) {
			return true
		}
	}
	return false
}

// deathNoticeNames は、直後の文（「<氏名>さんのお別れの会」「<氏名>氏が死去」）から亡くなったと分かる氏名を集める。亡くなった人の情報は、
// 個人情報保護法の個人情報（生存する個人に関する情報）ではないので、同じ文書の同じ氏名を報告しない。
func deathNoticeNames(candidates []Finding, lines []string, dead map[string]bool) map[string]bool {
	for _, f := range candidates {
		if !strings.HasPrefix(f.RuleID, "person-name") || f.Line < 1 || f.Line > len(lines) {
			continue
		}
		rs := []rune(lines[f.Line-1])
		if f.end > len(rs) || !rule.DeathNoticeAfter(normalize.Line(string(rs[f.end:min(len(rs), f.end+40)]))) {
			continue
		}
		if dead == nil {
			dead = map[string]bool{}
		}
		dead[nameKey(f.Match)] = true
	}
	return dead
}

// readingColumnMinRows・speakerParenMinLines は、一覧・書き起こしとみなすのに要る行の数。
const (
	readingColumnMinRows = 2
	speakerParenMinLines = 2
)

// scanReadingColumns は、「<背番号> <位置> <姓> <名>    <セイ> <メイ>    <所属>」の行が続く一覧から氏名を拾う（既定モード。person-name）。
func (d *Detector) scanReadingColumns(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var found []nameSpan
	for i, line := range lines {
		if len(line) > 2*adjacentCueMaxLineBytes || isASCII(line) {
			continue
		}
		if s, e, ok := rule.ReadingColumnName(normalize.Line(strings.TrimRight(line, "\r"))); ok {
			found = append(found, nameSpan{i, s, e})
		}
	}
	if len(found) < readingColumnMinRows {
		return nil
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

// spacedNameLinesMin は、「<姓> <名>」だけの行の続きを名前の一覧とみなすのに要る、姓・名とも辞書にある行の数。
const spacedNameLinesMin = 5

// scanSpacedNameLines は、「<姓> <名>」だけの行が続く一覧（在校生・卒業生の声、出演者の一覧）から氏名を拾う（既定モード。person-name）。
// 続きの 7 割以上で姓・名とも辞書にあるときだけ採る。1 行だけの氏名は、これまでどおり報告しない。
func (d *Detector) scanSpacedNameLines(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found, run []nameSpan
	strict := 0
	flush := func() {
		if strict >= spacedNameLinesMin && strict*10 >= len(run)*7 {
			found = append(found, run...)
		}
		run, strict = nil, 0
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > 80 || isASCII(line) {
			flush()
			continue
		}
		s, e, st, ok := rule.SpacedNameLine(normalize.Line(strings.TrimRight(line, "\r")))
		if !ok {
			flush()
			continue
		}
		run = append(run, nameSpan{i, s, e})
		if st {
			strict++
		}
	}
	flush()
	return d.nameSpanFindings(file, lines, found, existing)
}

// scanSpeakerParens は、行頭の「(<氏名>)<発言>」が 2 行以上ある書き起こしから、話し手の氏名を拾う（既定モード。person-name）。
func (d *Detector) scanSpeakerParens(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var found []nameSpan
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		if s, e, ok := rule.SpeakerParenName(normalize.Line(strings.TrimRight(line, "\r"))); ok {
			found = append(found, nameSpan{i, s, e})
		}
	}
	if len(found) < speakerParenMinLines {
		return nil
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

// creditBlockMinLines・creditBlockMinStrict は、行の続きをスタッフ・配役の一覧とみなすのに要る、行の数と辞書で確かめられた氏名の数。
const (
	creditBlockMinLines  = 3
	creditBlockMinStrict = 3
	// parenLinesMinStrict は、続いていない「<氏名>(<所属>)」の行を名簿とみなすのに要る、辞書で確かめられた氏名の行の数。
	parenLinesMinStrict = 5
)

// scanCuedNames は、手がかりの強い位置の氏名（辞書に無い名も含む）と、「<役割>:<氏名>」「<氏名>(<役名>)」の行が続く
// スタッフ・配役の一覧の氏名を拾う（既定モード。person-name）。
func (d *Detector) scanCuedNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found, run []nameSpan
	var paren []nameSpan
	parenStrict := 0
	rows, items, strict := 0, 0, 0
	flush := func() {
		if rows >= creditBlockMinLines && strict >= creditBlockMinStrict && len(run)*2 >= items {
			found = append(found, run...)
		}
		run, rows, items, strict = nil, 0, 0, 0
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		if !isASCII(line) {
			if s, e, st, ok := rule.ParenNameLine(norm); ok {
				paren = append(paren, nameSpan{i, s, e})
				if st {
					parenStrict++
				}
			}
			for _, c := range rule.CuedNames(norm) {
				found = append(found, nameSpan{i, c[0], c[1]})
			}
		}
		if len(line) > 2*adjacentCueMaxLineBytes {
			flush()
			continue
		}
		names, n, st, ok := rule.CreditLineNames(norm)
		if !ok {
			flush()
			continue
		}
		rows++
		items += n
		strict += st
		for _, c := range names {
			run = append(run, nameSpan{i, c[0], c[1]})
		}
	}
	flush()
	if parenStrict >= parenLinesMinStrict {
		found = append(found, paren...)
	}
	return d.nameSpanFindings(file, lines, dedupSpans(found), existing)
}

func dedupSpans(spans []nameSpan) []nameSpan {
	seen := map[nameSpan]bool{}
	out := spans[:0]
	for _, s := range spans {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// repeatedNamesMax は、1 つの文書で繰り返しを探す氏名の数の上限（長い名簿で走査が遅くならないようにする）。
const repeatedNamesMax = 300

// scanRepeatedNames は、手がかりつきで拾えた氏名の、同じ文書のほかの出現を拾う（既定モード。person-name）。
// repeatedNameMentions は空白区切りの氏名をそのままの形でだけ探すので、空白の無い氏名と、空白の有無が違う出現を落としていた。
func (d *Detector) scanRepeatedNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	known := map[string]bool{}
	var forms []string
	add := func(v string) {
		if !known[v] {
			known[v] = true
			forms = append(forms, v)
		}
	}
	for _, f := range existing {
		if f.Confidence < rule.Medium || !strings.HasPrefix(f.RuleID, "person-name") || len(forms) >= repeatedNamesMax {
			continue
		}
		v := strings.Join(strings.Fields(normalize.Line(f.Match)), " ")
		if !rule.ValidRepeatableName(v) {
			continue
		}
		add(v)
		add(strings.ReplaceAll(v, " ", ""))
	}
	if len(forms) == 0 {
		return nil
	}
	sort.Slice(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	var found []nameSpan
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		var taken [][2]int
		for _, v := range forms {
			for off := 0; ; {
				k := strings.Index(norm[off:], v)
				if k < 0 {
					break
				}
				s := off + k
				e := s + len(v)
				off = e
				if !nameBoundary(norm, s, e) || !rule.RepeatContext(norm, s, e) || overlapsSpan(taken, s, e) {
					continue
				}
				taken = append(taken, [2]int{s, e})
				found = append(found, nameSpan{i, s, e})
			}
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

// nameBoundary は、値の前後が漢字でなく（別の語の一部でなく）、名がかなの値の前後がかなの語の途中でないことを確かめる。
func nameBoundary(norm string, s, e int) bool {
	before, _ := utf8.DecodeLastRuneInString(norm[:s])
	after, _ := utf8.DecodeRuneInString(norm[e:])
	if isKanjiRune(before) || isKanjiRune(after) {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(norm[:e])
	isKatakana := func(r rune) bool { return r >= 0x30a1 && r <= 0x30fc && r != '・' }
	return !isKatakana(last) || !isKatakana(after)
}

func overlapsSpan(spans [][2]int, s, e int) bool {
	for _, t := range spans {
		if s < t[1] && t[0] < e {
			return true
		}
	}
	return false
}
