package detect

import (
	"strings"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// historyFileLines20270101・historyFileShare20270101 は、ファイルを歴史の話とみなす行の数と割合（1/20 以上）。
const (
	historyFileLines20270101 = 4
	historyFileShare20270101 = 20
)

// separatedNamesMaxLineBytes は scanSeparatedNames が列を見る行の長さの上限。タグの一覧は 1 行が長い。
const separatedNamesMaxLineBytes = 20000

// scanSeparatedNames は、記号・空白で区切って並ぶ氏名の列、表のセル、括弧・順位・人数・役名・ラベルの隣の氏名を拾う（既定モード。
// person-name）。歴史の話のファイルでは、歴史上の人物と区別できないので使わない。
func (d *Detector) scanSeparatedNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	norms := make([]string, len(lines))
	history, filled := 0, 0
	for i, line := range lines {
		if isASCII(line) {
			continue
		}
		norms[i] = normalize.Line(strings.TrimRight(line, "\r"))
		filled++
		if rule.HistoryLine(norms[i]) {
			history++
		}
	}
	// 「龍谷大平安」のような校名が何度か出るだけの長い記事は、歴史の話とみなさない。
	if historyFile20270101(history, filled) {
		return nil
	}
	var found []nameSpan
	for i, norm := range norms {
		if norm == "" || rule.HistoryOrStoryLine(norm) {
			continue
		}
		add := func(spans [][2]int) {
			for _, s := range spans {
				found = append(found, nameSpan{i, s[0], s[1]})
			}
		}
		if len(norm) <= separatedNamesMaxLineBytes {
			add(rule.SeparatedNames(norm))
			add(rule.TableCellNames(norm))
		}
		add(rule.CuedNames20270101(norm))
		add(rule.ProductionNames(norm))
		add(rule.TitledNames(norm))
	}
	return d.nameSpanFindings(file, lines, dedupSpans(found), existing)
}

// historyFile20270101 は、歴史の語のある行の数から、ファイルを歴史の話とみなすかを返す。
func historyFile20270101(history, filled int) bool {
	return history >= historyFileLines20270101 && history*historyFileShare20270101 >= filled
}

// nonLivingOrEligibility は、広く知られた故人・登場人物の氏名と、対象者の条件の日付（「生年月日:昭和31年3月2日以前」）かを返す。
func nonLivingOrEligibility(f Finding, lines []string) bool {
	if f.Line < 1 || f.Line > len(lines) {
		return false
	}
	isName := strings.HasPrefix(f.RuleID, "person-name")
	if !isName && f.RuleID != "jp-birthdate" {
		return false
	}
	norm := normalize.Line(lines[f.Line-1])
	rs := []rune(norm)
	if isName {
		return rule.KnownNonLiving(norm, f.Match) || f.end >= 0 && f.end <= len(rs) && rule.UniversityYear(f.Match, string(rs[f.end:]))
	}
	return f.end >= 0 && f.end <= len(rs) && rule.EligibilityDate(string(rs[f.end:]))
}
