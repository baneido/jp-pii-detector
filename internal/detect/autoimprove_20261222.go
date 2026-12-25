package detect

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// adjacentCueMaxLineBytes は scanAdjacentCueNames が見る行（氏名の行・手がかりの行）の長さの上限。
const adjacentCueMaxLineBytes = 120

// scanAdjacentCueNames は、行全体が空白区切りの氏名だけで、隣の行（空行は 2 行まで飛ばす）が手がかりだけの行で
// ある氏名を拾う（既定モード。person-name）。
//
// 2026-12-22 に公開文書 17,773 件の人手確認で実測した見逃し: Web ページの役員・教員・スタッフの一覧は、職名と
// 氏名が別の要素に入っていて、本文を取り出すと「教授」「<姓> <名>」のように別の行になる。氏名の行にはラベルも
// 職名も無いので、行単位のパターンでは拾えない（姓名辞書に通る「<姓> <名>」だけの行で氏名の検出が無いもののうち、
// 前の行が職名だけ 2,034 行・228 文書、隣がローマ字の氏名 963 行・98 文書、次の行が職名だけ 290 行・70 文書、
// 隣が読みがな 159 行・37 文書、前の行が「本名」「NAME」などのラベル 24 行・7 文書。全モードで 0 件）。
// 団体の役員・大学の教員・会社のスタッフの氏名は生存する個人を識別でき、個人情報に当たる。
//
// 手がかりの行は次の 4 つで、どれも行全体がその形のときだけ使う。
//   - 職名だけの行（rule.AdjacentTitleOnlyLineRe。前の行か次の行）
//   - 氏名のラベルだけの行（rule.AdjacentNameLabelLineRe。前の行）
//   - ローマ字の氏名 2 語だけの行（rule.AdjacentRomajiLineRe。前の行か次の行。どちらかの語がローマ字の姓名辞書にある）
//   - 読みがな 2 語だけの行（rule.AdjacentKanaLineRe。前の行か次の行）
//
// 2026-12-25 に、職業・立場・入社年・英語の肩書きの行（rule.AdjacentWideCueLineRe。前の行か次の行）、「この記事を書いた人」
// 「講師紹介」などの見出し（rule.AdjacentWideLabelLineRe。前の行）、所属だけの行（rule.AdjacentAffilLineRe。次の行）を足した。
//
// 氏名は姓・名とも姓名辞書にあるものだけを報告する（rule.ValidAdjacentCueName。姓・名とも 1 字の並びは採らない）。
// 氏名だけの行が続く名簿（手がかりの行が無い）は対象にしない（名簿の判定・モデル版の範囲）。ほかの経路がすでに
// 拾った範囲、ignore マーカーのある行、allowlist の値は足さない。
func (d *Detector) scanAdjacentCueNames(file string, lines []string, existing []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	var out []Finding
	for i, line := range lines {
		// 行末（空白を除く）が非 ASCII の文字でない行は、氏名だけの行ではない（正規表現に入る前に落とす）。
		trimmed := strings.TrimRight(line, " \t\r")
		if len(line) > adjacentCueMaxLineBytes || len(trimmed) < 5 || trimmed[len(trimmed)-1] < utf8.RuneSelf {
			continue
		}
		norm := normalize.Line(strings.TrimRight(line, "\r"))
		m := rule.AdjacentCueNameLineRe.FindStringSubmatchIndex(norm)
		if m == nil {
			continue
		}
		entity := norm[m[2]:m[3]]
		if !rule.ValidAdjacentCueName(entity) || d.allowlisted(entity) || d.lineIgnored(line) {
			continue
		}
		prev, next := adjacentCueLine(lines, i, -1), adjacentCueLine(lines, i, 1)
		if !(adjacentCueBefore(prev) || adjacentCueAfter(next)) {
			continue
		}
		rs := utf8.RuneCountInString(norm[:m[2]])
		re := rs + utf8.RuneCountInString(entity)
		if re > utf8.RuneCountInString(line) {
			continue
		}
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
	return out
}

// adjacentCueLine は i 行目の隣（step が -1 なら前、1 なら次）の空行でない行を、正規化して返す。空行は 2 行まで
// 飛ばす。無いとき・長すぎるときは空文字列。
func adjacentCueLine(lines []string, i, step int) string {
	for j, skipped := i+step, 0; j >= 0 && j < len(lines) && skipped <= 2; j, skipped = j+step, skipped+1 {
		if strings.TrimSpace(lines[j]) == "" {
			continue
		}
		if len(lines[j]) > adjacentCueMaxLineBytes {
			return ""
		}
		return normalize.Line(strings.TrimRight(lines[j], "\r"))
	}
	return ""
}

// adjacentCueBefore は前の行が手がかりの行（職名だけ・氏名のラベルだけ・ローマ字の氏名・読みがな）かを返す。
func adjacentCueBefore(prev string) bool {
	if prev == "" {
		return false
	}
	return rule.AdjacentTitleOnlyLineRe.MatchString(prev) || rule.AdjacentNameLabelLineRe.MatchString(prev) || adjacentReadingCue(prev) ||
		rule.AdjacentWideCueLineRe.MatchString(prev) || rule.AdjacentWideLabelLineRe.MatchString(prev)
}

// adjacentCueAfter は次の行が手がかりの行（職名だけ・ローマ字の氏名・読みがな）かを返す。
func adjacentCueAfter(next string) bool {
	if next == "" {
		return false
	}
	return rule.AdjacentTitleOnlyLineRe.MatchString(next) || adjacentReadingCue(next) ||
		rule.AdjacentWideCueLineRe.MatchString(next) || rule.AdjacentAffilLineRe.MatchString(next)
}

// adjacentReadingCue は行全体がローマ字の氏名 2 語か、読みがな 2 語かを返す。
func adjacentReadingCue(s string) bool {
	if m := rule.AdjacentRomajiLineRe.FindStringSubmatch(s); m != nil {
		return rule.ValidAdjacentRomajiCue(m[1], m[2])
	}
	return rule.AdjacentKanaLineRe.MatchString(s)
}
