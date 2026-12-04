package detect

import (
	"strings"
	"testing"
)

// 2026-12-03 の公開文書 1,487 件の確認（人を指す語・連絡先の語のある無作為 300 行の人手の正解 193 個と、
// 検出の層別サンプル 121 件・高再現率だけの検出 40 件）で見つけた見逃しの「形」を、合成値だけで再現した
// ケース。氏名は架空の定番名（「重徳」「行貞」「武正」は姓の辞書に移した実在の姓に架空の名）、郵便番号は
// 東京都千代田区の番号、住所は実在の区に架空の町名を組み合わせたものだけを使い、収集した文書の内容は使わない。

// TestKunPetitionAndQuestionEnd は、国会の会議録の請願の一覧「…に関する請願（<氏名>君紹介）（第<n>号）」
// 「同（<氏名>君紹介）」と、委員会の「これにて<氏名>君の質疑は終了いたしました」を拾うことを確認する。
// 議員の氏名は生存する個人を識別でき個人情報に当たる。実測では会議録 10 件に前者 416 か所・後者 110 か所あり、
// 全モードが 0 件だった（左右の手がかりが「（」「これにて」で、既存の「君」のパターンの境界に無かった）。
func TestKunPetitionAndQuestionEnd(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"　架空の制度の拡充に関する請願（山田太郎君紹介）（第一〇一号）\n", "山田太郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　同（佐藤花子君紹介）（第一〇二号）\n", "佐藤花子"},              // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　同（鈴木みどり君紹介）（第一〇三号）\n", "鈴木みどり"},            // jp-pii-detector:ignore（合成ケース。<辞書の姓> + ひらがなの名）
		{"　同（重徳一郎君紹介）（第一〇四号）\n", "重徳一郎"},              // jp-pii-detector:ignore（合成ケース。姓の辞書に移した姓 + 架空の名）
		{"○委員長　これにて高橋健太君の質疑は終了いたしました。\n", "高橋健太"},     // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"○委員長　これにて田中さゆり君の質疑は終了いたしました。\n", "田中さゆり"},   // jp-pii-detector:ignore（合成ケース。<辞書の姓> + ひらがなの名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	// 姓だけ・一般語・「君」の付かない紹介は拾わない。
	for _, text := range []string{
		"○委員長　これにて山田君の質疑は終了いたしました。\n",
		"　同（紹介議員君紹介）（第一〇五号）\n",
		"　同（諸君紹介）（第一〇六号）\n",
		"　これにて質疑は終了いたしました。\n",
		"　架空の制度に関する請願（議員紹介）\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestOfficialGluedKun は、政府参考人の出席要求の「…大臣官房審議官<氏名>君、…局長<氏名>君外十名の出席を
// 求め」のように、官職名に氏名が地続きで続く形を拾うことを確認する（会議録で 158 か所、検出は 1 か所だった）。
// 「<氏名>君外<n>名提出」で名がひらがなの議員も拾う。官職の氏名は生存する個人を識別でき個人情報に当たる。
func TestOfficialGluedKun(t *testing.T) {
	d := newDetector(t, "")
	text := "　本日、政府参考人として架空省大臣官房審議官山田太郎君、架空局長佐藤花子君、架空庁次長鈴木一郎君外十名の出席を求め、説明を聴取いたしたいと存じます。\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"　内閣官房長官高橋健太君及び関係大臣の出席を求めます。\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"　架空制度法案（田中みどり君外二名提出、衆法第一号）\n" + // jp-pii-detector:ignore（合成ケース。<辞書の姓> + ひらがなの名）
		"　架空制度法案（武正一郎君外五名提出、衆法第二号）\n" // jp-pii-detector:ignore（合成ケース。姓の辞書に移した姓 + 架空の名）
	got := roleLabelMatches(d, text)
	want := []string{"山田太郎", "佐藤花子", "鈴木一郎", "高橋健太", "田中みどり", "武正一郎"} // jp-pii-detector:ignore（合成ケース）
	if strings.Join(got, "/") != strings.Join(want, "/") {
		t.Errorf("got %q, want %q", got, want)
	}
	// 官職名の後が氏名でない語（姓名辞書の完全分割を通らない）・姓だけは拾わない。
	for _, text := range []string{
		"　架空局長諸君、御苦労さまです。\n",
		"　架空局長山田君、どうぞ。\n",
		"　審議官会議君、\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestJudgeSignatureKanaGiven は、判決書の末尾の署名で名がひらがなの「裁判官   <姓>   <ひらがなの名>」
// 「裁判官   <姓の 1 字目>   <2 字目>   <名の 1 字目>   …」を拾うことを確認する（裁判例 125 件に 4 人、
// 無作為サンプルの正解では 2 人を全モードが落としていた）。行全体が署名でない形・辞書に無い姓は拾わない。
func TestJudgeSignatureKanaGiven(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"            裁判長裁判官    山   田   はなこ\n", "山   田   はなこ"},     // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"      裁判官     佐   藤   あ   ゆ   み\n", "佐   藤   あ   ゆ   み"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"   裁判官   鈴木   さくら\n", "鈴木   さくら"},                        // jp-pii-detector:ignore（合成ケース。架空の定番名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"  裁判官   これ   から\n",
		"  裁判官   あ   い   う   え   お\n",
		"  裁判官の   鈴木   さくら\n",
		"  裁判官   鈴木   さくら   の補足意見\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestLeadingNameAffiliationTitle は、大学の教員一覧の「<姓><名> <学院> <系> <職名>」の行を拾うことを確認する
// （大学のお知らせで 8 人を全モードが落としていた）。職名で終わらない行・氏名でない語は拾わない。
// 職場の行の 「行貞」 は姓の辞書に移した姓で、「部長 <姓><名>」の行が拾えることも見る。
func TestLeadingNameAffiliationTitle(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"山田太郎 理学院 物理学系 助教\n", "山田太郎"},               // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"佐藤花子 架空・社会理工学院 架空工学系 准教授\n", "佐藤花子"},       // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"鈴木一郎 架空創成研究院 架空材料研究所 准教授\n", "鈴木一郎"},       // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"            問合せ先     広報部長 行貞太郎\n", "行貞太郎"}, // jp-pii-detector:ignore（合成ケース。姓の辞書に移した姓 + 架空の名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"研究成果 理学院 物理学系 助教\n",
		"山田太郎 理学院 物理学系 助教の公募について\n", // jp-pii-detector:ignore（合成ケース。職名で終わらない）
		"教員紹介 工学院 機械系 教授\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestPostalSpacedHyphenAndSpacedBanchi は、「〒<3 桁> - <4 桁>」のようにハイフンの前後に空白のある郵便番号と、
// 「〒<郵便番号>　<都><区><町名> 117」「…<町名> 748 番地」のように町名と数字・数字と「番地」の間に空白が
// 1 つ入る所在地を拾うことを確認する（企業・大学・県の施設の所在地で実測した見逃し）。〒 の無い数式・範囲は
// 郵便番号にしない。
func TestPostalSpacedHyphenAndSpacedBanchi(t *testing.T) {
	d := newDetector(t, "")
	got := map[string]string{}
	for _, f := range d.ScanContent("f.txt",
		"〒100 - 0001\n"+ // jp-pii-detector:ignore（合成ケース。実在の郵便番号だが個人を指さない）
			"〒100-0001　東京都千代田区架空町 117\n"+ // jp-pii-detector:ignore（合成ケース。実在の区に架空の町名）
			"〒100-0001　東京都千代田区架空町 748 番地\n") { // jp-pii-detector:ignore（合成ケース。実在の区に架空の町名）
		got[f.Match] = f.RuleID
	}
	for v, rule := range map[string]string{
		"〒100 - 0001":       "jp-postal-code", // jp-pii-detector:ignore（合成ケース）
		"東京都千代田区架空町 117":    "jp-address",
		"東京都千代田区架空町 748 番地": "jp-address",
	} {
		if got[v] != rule {
			t.Errorf("%q: got rule %q, want %q (all: %v)", v, got[v], rule, got)
		}
	}
	for _, text := range []string{
		"範囲は 100 - 0001 まで\n",
		"東京都千代田区架空町 117 人が参加\n",
	} {
		for _, f := range d.ScanContent("f.txt", text) {
			if f.RuleID == "jp-postal-code" || f.RuleID == "jp-address" {
				t.Errorf("%q: got %s %q, want none", text, f.RuleID, f.Match)
			}
		}
	}
}
