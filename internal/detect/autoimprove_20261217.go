package detect

import (
	"strings"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// deathLabelWindow は生年月日の行から、亡くなった日の項目の行を探す範囲（後ろへの物理行数）。項目名と値が別の行に
// 分かれ、間に空行が入る形（「生年月日 / 空行 / <年月日> / 空行 / 没年月日」）まで届く長さ。
const deathLabelWindow = 4

// birthdateBesideDeathLabel は、jp-birthdate の検出 f のすぐ後ろ（deathLabelWindow 行以内）か同じ行に、亡くなった日の
// 項目（rule.DeathLabelLine。「没年月日」「死亡年月日」「命日」）があるかを返す。
//
// 2026-12-17 に公開文書 2,962 件の人手確認で実測した偽陽性: 団体の顕彰者の紹介ページは「生年月日 / <年月日> /
// 没年月日 / <年月日>」と項目を縦に並べていて、亡くなった人の生年月日を jp-birthdate として報告していた。
// 没年月日の項目がある人は亡くなっていて、その生年月日は個人情報保護法の個人情報（生存する個人に関する情報）ではない。
// 前の行は見ない（前の人の没年月日の後ろに、次の人の生年月日が続く一覧がある）。
func birthdateBesideDeathLabel(f Finding, lines []string) bool {
	if f.RuleID != "jp-birthdate" || f.Line < 1 || f.Line > len(lines) {
		return false
	}
	cur := normalize.Line(lines[f.Line-1])
	for _, w := range []string{"没年月日", "死亡年月日"} {
		if strings.Contains(cur, w) {
			return true
		}
	}
	for j := f.Line; j < len(lines) && j < f.Line+deathLabelWindow; j++ {
		ln := normalize.Line(lines[j])
		if rule.DeathLabelLine(ln) {
			return true
		}
		// 次の人の項目（別の生年月日・氏名のラベル）に入ったら止める。
		if strings.Contains(ln, "生年月日") || strings.Contains(ln, "氏名") {
			return false
		}
	}
	return false
}
