package detect

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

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
