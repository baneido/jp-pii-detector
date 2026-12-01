package detect

import (
	"testing"
)

// 2026-12-01 の公開文書 2,118 件の確認（人を指す語・連絡先の語のある無作為 320 行の人手の正解 155 個と、
// 検出の層別サンプル 133 件・高再現率だけの検出 40 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名（姓は辞書にある姓）、住所は実在の市町村に、ABR の町字に実在する
// 町名と架空の番地だけを組み合わせたもので、収集した文書の内容は使わない。

// TestMinutesInitialSpeaker は、衆議院の会議録の発言者ラベル「○<姓>（<名の頭の字>）委員　…」を拾うことを
// 確認する。同じ姓の委員が複数いる委員会での定型の書式で、括弧書きの字と合わせて特定の議員を指す
// （個人情報保護法の「特定の個人を識別できる」記述）。実測では会議録 130 件に 361 か所あり、全モードで
// 22 か所しか拾えていなかった。
func TestMinutesInitialSpeaker(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○山田（太）委員　ありがとうございます。\n", "山田（太）"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"○佐藤（花）委員　お尋ねいたします。\n", "佐藤（花）"},   // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　○鈴木（一郎）委員　終わります。\n", "鈴木（一郎）"},   // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"○三ッ矢（太）委員　質問を終わります。\n", "三ッ矢（太）"}, // jp-pii-detector:ignore（合成ケース。辞書の姓 + 架空の字）
		{"○田中（次）委員　お尋ねします。\n", "田中（次）"},     // jp-pii-detector:ignore（合成ケース。一般語の辞書にもある 1 字）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	// 姓でない語・職名・行頭の○が無い本文は拾わない。
	for _, text := range []string{
		"○委員長（山田）委員\n",
		"○架空（周）委員　ありがとうございます。\n",
		"○政府参考人（田中）　お答えします。\n",
		"○山田（続）委員　続けます。\n",
		"本日は山田（太）委員から質問がありました。\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKunRosterHiraganaKoAndSmallTsu は、会議録の出席者名簿・発言者ラベルの「<姓><ひらがな>子君」と、
// 姓の途中に小書きの「ッ」がある「三ッ林」「三ッ矢」（辞書は「三ツ林」「三ツ矢」）を拾うことを確認する。
// 実測では会議録 130 件に、前者が 48 か所（既定モードで 5 か所だけ検出）、後者が 26 か所（全モードで 0）あった。
func TestKunRosterHiraganaKoAndSmallTsu(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"　　　　　山田はな子君\n", "山田はな子"},      // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"○佐藤ゆり子君　お尋ねします。\n", "佐藤ゆり子"},  // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　　　理事　三ッ矢太郎君　理事　\n", "三ッ矢太郎"}, // jp-pii-detector:ignore（合成ケース。辞書の姓 + 定番の名）
		{"　　　　　三ッ林　花子君\n", "三ッ林　花子"},    // jp-pii-detector:ignore（合成ケース。辞書の姓 + 定番の名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	// ひらがなが 1 字だけの「<姓>ね子君」、姓でない語 + ひらがな + 子は拾わない。
	for _, text := range []string{
		"　　　　　山田ね子君\n",
		"　　　　　議会あの子君\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestAddressSpaceBeforeBanchi は、「<県><市><町名> <番地>」のように町名と番地の間に空白がある所在地を
// jp-address で拾うことを確認する。実測では役所・大学の所在地に 31 か所あり、全モードで見逃していた。
// 空白の前が実在の町字名でないとき（得点・架空の町名）は拾わない。
func TestAddressSpaceBeforeBanchi(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"東京都町田市森野 9-99\n", "東京都町田市森野 9-99"},            // jp-pii-detector:ignore（合成ケース。実在の町名に架空の番地）
		{"所在地　東京都千代田区麹町 9-98 架空ビル\n", "東京都千代田区麹町 9-98"}, // jp-pii-detector:ignore（合成ケース。実在の町名に架空の番地）
	}
	for _, tt := range tests {
		var got []string
		for _, f := range d.ScanContent("f.txt", tt.text) {
			if f.RuleID == "jp-address" {
				got = append(got, f.Match)
			}
		}
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"東京都千代田区大会 3-1 で勝利\n",
		"岡山県都窪郡早島町架空 360-1\n",
	} {
		for _, f := range d.ScanContent("f.txt", text) {
			if f.RuleID == "jp-address" {
				t.Errorf("%q: got %q, want none", text, f.Match)
			}
		}
	}
}

// TestSectionNameRejectsDeptTitle は、「研究者情報」の見出しの次の行の「<学部> <職名>」（「法学部 助教」）を
// 氏名として拾わないことを確認する（「助教」が名の辞書にあり、片側の辞書一致で通っていた偽陽性）。
func TestSectionNameRejectsDeptTitle(t *testing.T) {
	d := newDetector(t, "")
	text := "研究者情報\n\n                    法学部 助教\n"
	for _, f := range d.ScanContent("f.txt", text) {
		if f.Match == "法学部 助教" {
			t.Errorf("got %s %q, want none", f.RuleID, f.Match)
		}
	}
	// 同じ見出しの次の行の氏名は従来どおり拾う。
	if got := roleLabelMatches(d, "研究者情報\n\n山田 太郎\n"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の定番名）
		t.Errorf("section name: got %q, want 1", got)
	}
}
