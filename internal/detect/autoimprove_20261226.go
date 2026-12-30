package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

const (
	// affilRosterMinNames は「<氏名>　　<所属>」の行の並びを名簿とみなすのに要る、辞書に通る氏名の数。
	affilRosterMinNames = 3
	// affilRosterMaxLineBytes は名簿の 1 行の長さの上限。
	affilRosterMaxLineBytes = 600
	// labeledListMaxLineBytes は scanLabeledNameLists が見る行の長さの上限。
	labeledListMaxLineBytes = 6000
	// labeledListMinNames はラベルの後ろの列を氏名の列とみなすのに要る、辞書に通る氏名の数。
	labeledListMinNames = 2
)

// nameSpan は行の中の氏名のバイト範囲（正規化済みの行）。
type nameSpan struct{ line, start, end int }

// scanAffilRosterLines は、「<氏名>　　<所属・肩書き>」の行が続く名簿・発表者の表から氏名を拾う（既定モード。
// person-name）。
//
// 2026-12-26 に公開文書 5,121 件の人手確認で実測した見逃し: 団体の役員名簿「<氏名>　　　<社名>　代表取締役社長」と
// 学会の発表者の表「<姓> <名><タブ><病院名><タブ><演題>」は、見出しにラベルが無く、行にも氏名の手がかりが無いので
// 全モードで 0 件だった。団体の役員・発表者の氏名は生存する個人を識別でき、個人情報に当たる。
//
// 続きは、空行を除いて行の形（rule.NameAffilRosterLineRe）が切れ目なく並ぶ範囲。姓名辞書の完全分割に通る氏名が 3 つ以上
// あり、それが並びの 6 割以上のときだけ、通った氏名を報告する。残りの列が数字・生没年・別の氏名の行は形に含めない
// （統計の表・年表・氏名だけを 2 列に組んだ表を対象にしない）。CSV は見出しの列の経路に任せる。
func (d *Detector) scanAffilRosterLines(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil || sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var found, names []nameSpan
	shaped := 0
	flush := func() {
		if len(names) >= affilRosterMinNames && len(names)*10 >= shaped*6 {
			found = append(found, names...)
		}
		names, shaped = nil, 0
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > affilRosterMaxLineBytes || !hasWideGap(line) {
			flush()
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		m := rule.NameAffilRosterLineRe.FindStringSubmatchIndex(norm)
		if m == nil || !rule.ValidRosterRest(norm[m[4]:m[5]]) || rule.HistoricalNameLine(norm) {
			flush()
			continue
		}
		shaped++
		if rule.ValidRosterLineName(norm[m[2]:m[3]]) {
			names = append(names, nameSpan{i, m[2], m[3]})
		}
	}
	flush()
	return d.nameSpanFindings(file, lines, found, existing)
}

// hasWideGap は行にタブ・全角の空白・2 つ続く半角の空白があるかを返す（正規化の前に落とす）。
func hasWideGap(line string) bool {
	return strings.Contains(line, "\t") || strings.Contains(line, "　") || strings.Contains(line, "  ")
}

// scanLabeledNameLists は、「出演：<氏名>　<氏名>　<氏名>」「参加メンバー：<氏名>・<氏名>」のように、ラベルの後ろに
// 空白・中黒・読点・斜線で並ぶ氏名を拾う（既定モード。person-name）。
//
// 2026-12-26 に公開文書 5,121 件の人手確認で実測した見逃し: 行単位のパターンはラベルの直後の 1 人しか拾わず、
// 区切りの列（scanDelimitedNameLists）は空白で並ぶ列と 2 人だけの列を対象にしない。出演者・登壇者の氏名は、
// 芸名でも生存する個人を識別でき、個人情報に当たる。「監督」は、古い作品の一覧で亡くなった人が多いのでラベルに入れない。
//
// 列は、漢字・かなだけの項目が続く範囲。姓名辞書の完全分割に通る項目が 2 つ以上あるときだけ、通った項目を報告する。
func (d *Detector) scanLabeledNameLists(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var found []nameSpan
	for i, line := range lines {
		if len(line) < 12 || len(line) > labeledListMaxLineBytes || !strings.ContainsAny(line, ":：]］】〉") {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		labels := rule.NameLabelListRe.FindAllStringIndex(norm, -1)
		if len(labels) == 0 || rule.HistoricalNameLine(norm) {
			continue
		}
		done := 0
		for _, l := range labels {
			if l[0] < done {
				continue
			}
			pos := l[1]
			var names []nameSpan
			for pos < len(norm) {
				m := rule.NameLabelListItemRe.FindStringSubmatchIndex(norm[pos:])
				if m == nil {
					break
				}
				if v := norm[pos+m[2] : pos+m[3]]; rule.ValidNameListItem(v) {
					names = append(names, nameSpan{i, pos + m[2], pos + m[3]})
				}
				pos += m[1]
			}
			done = pos
			if len(names) >= labeledListMinNames {
				found = append(found, names...)
			}
		}
	}
	return d.nameSpanFindings(file, lines, found, existing)
}

// nameSpanFindings は範囲を検出に変える。ほかの経路がすでに拾った範囲、allowlist の値、ignore マーカーのある行は足さない。
func (d *Detector) nameSpanFindings(file string, lines []string, spans []nameSpan, existing []Finding) []Finding {
	if len(spans) == 0 {
		return nil
	}
	byLine := make(map[int][]Finding)
	for _, e := range existing {
		byLine[e.Line] = append(byLine[e.Line], e)
	}
	var out []Finding
	for _, s := range spans {
		norm := normalize.Line(strings.TrimRight(lines[s.line], "\r"))
		entity := norm[s.start:s.end]
		if d.allowlisted(entity) || rule.KnownDeceased(entity) || d.lineIgnored(lines[s.line]) || rule.CharacterBeforeVoiceActor(norm[s.end:]) {
			continue
		}
		rs := utf8.RuneCountInString(norm[:s.start])
		re := rs + utf8.RuneCountInString(entity)
		overlap := false
		for _, e := range byLine[s.line+1] {
			if e.start < re && rs < e.end {
				overlap = true
				break
			}
		}
		if !overlap {
			out = append(out, d.sectionNameFinding(file, lines, s.line, rs, re))
		}
	}
	return out
}
