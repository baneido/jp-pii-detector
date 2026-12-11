package detect

import (
	"strings"
	"unicode/utf8"
)

// scanTabSeparatedNames は、タブで区切った表の行「<職名>⇥<姓> <名>」「<所属> <職名>⇥⇥<氏名>」の氏名を拾う
// （既定モード。CSV/TSV 以外のファイル）。
//
// 2026-12-11 に公開文書 1,735 件の人手確認で実測した見逃し: Web ページの表をテキストにした行や、表計算ソフトから
// 貼り付けた行は、セルの間がタブになる。氏名のパターンは職名・ラベルと氏名の間に空白かコロンを要求するので、
// タブ区切りの「代表取締役⇥<姓> <名>」「教授⇥<姓> <名>」を全モードで見逃していた（522 文書で 32 人）。
// 役員・教員の氏名は生存する個人を識別でき、個人情報に当たる。
//
// タブを同じ幅（1 文字）の空白に置き換えた行をもう一度走査し、氏名のルールの検出のうち、元の行の検出と
// 重ならず、範囲がタブをまたがないものだけを足す（位置は 1:1 のまま。すでに出ている検出のルール ID や範囲は
// 変えない）。CSV/TSV は列の文脈の経路が別にあるので対象にしない。
func (d *Detector) scanTabSeparatedNames(file string, lines []string, lineContexts []lineContext, existing []Finding) []Finding {
	if sourceKindForPath(file) == sourceKindCSV {
		return nil
	}
	var byLine map[int][]Finding
	var out []Finding
	for i, line := range lines {
		if !strings.Contains(line, "\t") {
			continue
		}
		if byLine == nil {
			byLine = map[int][]Finding{}
			for _, f := range existing {
				byLine[f.Line] = append(byLine[f.Line], f)
			}
		}
		spaced := strings.ReplaceAll(line, "\t", " ")
		st := newLineScanState(spaced)
		for _, f := range d.scanLineWithContext(file, i+1, spaced, &st, lineContexts[i], nil) {
			if !strings.HasPrefix(f.RuleID, "person-name") {
				continue
			}
			start, end := f.Column, f.Column+utf8.RuneCountInString(f.Match)
			if runeSliceContainsTab(line, start-1, end-1) {
				continue
			}
			overlap := false
			for _, e := range byLine[i+1] {
				es, ee := e.Column, e.Column+utf8.RuneCountInString(e.Match)
				if start < ee && es < end {
					overlap = true
					break
				}
			}
			if !overlap {
				out = append(out, f)
			}
		}
	}
	return out
}

// runeSliceContainsTab は line のルーン位置 [from, to) にタブがあるかを返す。
func runeSliceContainsTab(line string, from, to int) bool {
	i := 0
	for _, r := range line {
		if i >= to {
			break
		}
		if i >= from && r == '\t' {
			return true
		}
		i++
	}
	return false
}
