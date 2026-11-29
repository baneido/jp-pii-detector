package detect

import (
	"strings"
	"testing"
)

// 2026-11-29 の公開文書 1,469 件の確認（人を指す語・連絡先の語のある無作為 320 行の人手の正解 183 個と、
// 検出の層別サンプル 125 件・高再現率だけの検出 40 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名、メールのドメインは登録できない home.arpa だけを使い、収集した文書の
// 内容は使わない。

// TestBracketAtEmail は、迷惑メール対策で「@」を括弧付きの at（[at]・［at］・(at)・（アットマーク））に
// 置き換えたアドレスを、置き換えの指示が無くても email-address で報告することを確認する。実測では大学・
// 官公庁の問い合わせ先に 10 文書あり、全モードで落としていた（行に「@」が無いので事前判定で飛ばしていた）。
func TestBracketAtEmail(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ line, want string }{
		{"Email：kakuu-lab［at］kakuu-u.home.arpa", "kakuu-lab［at］kakuu-u.home.arpa"},          // jp-pii-detector:ignore（合成ケース）
		{"MAIL：koho[at]kakuu.home.arpa", "koho[at]kakuu.home.arpa"},                         // jp-pii-detector:ignore（合成ケース）
		{"メール：soumu（アットマーク）kakuu.home.arpa", "soumu（アットマーク）kakuu.home.arpa"},                // jp-pii-detector:ignore（合成ケース）
		{"E-mail：info(at)ml.kakuu.home.arpa（atを@に置き換えてください）", "info(at)ml.kakuu.home.arpa"}, // jp-pii-detector:ignore（合成ケース）
		{"行政相談メールアドレス（soudan[at]kakuu.home.arpa）", "soudan[at]kakuu.home.arpa"},             // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		var got []string
		for _, f := range d.ScanLine("f.txt", 1, tt.line) {
			if f.RuleID == "email-address" {
				got = append(got, f.Match)
			}
		}
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.line, got, tt.want)
		}
	}
}

// TestSymbolObfuscatedEmail は、「@」を「●」「★」「◎」「☆」「※」に置き換え、置き換えの指示（「●を＠に」
// 「（★は半角＠）」「[★]を@に」「●の部分を@に」、逆向きの「「@」を「＊」に置換しています」）がある
// アドレスを報告することを確認する。逆向きの指示は次の行に書かれていた（隣の行との組で判定する）。
func TestSymbolObfuscatedEmail(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"電子メールアドレス: nyushi●staff.kakuu-u.home.arpa（●を＠に変換してください）\n", "nyushi●staff.kakuu-u.home.arpa"}, // jp-pii-detector:ignore（合成ケース）
		{"kakuu★kakuu.home.arpa （★は半角＠）\n", "kakuu★kakuu.home.arpa"},                                    // jp-pii-detector:ignore（合成ケース）
		{"press★kakuu.home.arpa（[★]を@に変更してください。）\n", "press★kakuu.home.arpa"},                           // jp-pii-detector:ignore（合成ケース）
		{"E-mail:info●kakuu.home.arpa　※●の部分を@に変えてお送りください。\n", "info●kakuu.home.arpa"},                   // jp-pii-detector:ignore（合成ケース）
		{"メールアドレス：yakuji☆kakuu.home.arpa（☆を半角＠にご変換ください）\n", "yakuji☆kakuu.home.arpa"},                   // jp-pii-detector:ignore（合成ケース）
		{"E-mail kenkyu2＊kakuu.home.arpa\n（注）メールアドレスは、「@」を「＊」に置換しています。\n", "kenkyu2＊kakuu.home.arpa"},   // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		var got []string
		for _, f := range d.ScanContent("f.txt", tt.text) {
			if f.RuleID == "email-address" {
				got = append(got, f.Match)
			}
		}
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestObfuscatedEmailNegatives は、指示の無い記号入りの並び・指示と違う記号・TLD が実在しない値・伏せ字・
// 括弧付きの at の英文を報告しないことを確認する。
func TestObfuscatedEmailNegatives(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"Mail：abc★kakuu.home.arpa\n",          // 置き換えの指示が無い（jp-pii-detector:ignore 合成ケース）
		"注※abc※def.home.arpa\n",               // 記号が 2 つ（jp-pii-detector:ignore 合成ケース）
		"abc●kakuu.home.arpa（★を＠に変換してください）\n", // 指示の記号と違う（jp-pii-detector:ignore 合成ケース）
		"sample[at]test.invalid\n",            // TLD が実在しない
		"xxxxx[at]yyyyy.jp\n",                 // 伏せ字
		"look [at] the results.\n",            // 英文
		"入力例：taro[at]kakuu.home.arpa\n",       // 記入例（jp-pii-detector:ignore 合成ケース）
		"※ 送信の際は、「[at]」を「@」に置き換えてください。\n",     // 指示だけ
	} {
		for _, f := range d.ScanContent("f.txt", text) {
			if strings.HasPrefix(f.RuleID, "email") {
				t.Errorf("%q: unexpected %s %q", text, f.RuleID, f.Match)
			}
		}
	}
}

// TestPageBreakLineStart は、PDF から取り出したテキストのページの先頭行が改ページ文字（U+000C）で始まって
// いても、行頭に固定した氏名のパターン（判決書の末尾の署名）で拾うことを確認する。実測では判決書の
// ページの先頭行の裁判官の署名を全モードで落としていた。
func TestPageBreakLineStart(t *testing.T) {
	d := newDetector(t, "")
	text := "\f裁判官        山   田   太   郎\n"
	var got []string
	for _, f := range d.ScanContent("f.txt", text) {
		if strings.HasPrefix(f.RuleID, "person-name") {
			got = append(got, f.Match)
		}
	}
	if len(got) != 1 || got[0] != "山   田   太   郎" {
		t.Errorf("got %q", got)
	}
}

// TestKunKanaGivenName は、会議録の発言者ラベル・名簿・登壇の注記で、名がカタカナ（＋「子」）の
// 「<姓><名>君」を person-name-role-label で拾うことを確認する。実測では昭和・平成初期の国会会議録の
// 124 か所（5 人）を全モードで落としていた。
func TestKunKanaGivenName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ line, want string }{
		{"○山田タケ子君　大臣、お尋ねします。", "山田タケ子"},       // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"○委員長（佐藤ギン子君）　御異議ないと認めます。", "佐藤ギン子"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　　　　　　　　架空省婦人局長　鈴木トミ子君", "鈴木トミ子"},   // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　　　　高橋　スミ君　　　　田中　美咲君", "高橋　スミ"},     // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"〔国務大臣伊藤ハル子君登壇〕", "伊藤ハル子"},           // jp-pii-detector:ignore（合成ケース。架空の定番名）
	}
	for _, tt := range tests {
		var got []string
		for _, f := range d.ScanLine("f.txt", 1, tt.line) {
			if f.RuleID == "person-name-role-label" {
				got = append(got, f.Match)
			}
		}
		found := false
		for _, g := range got {
			found = found || g == tt.want
		}
		if !found {
			t.Errorf("%q: got %q, want %q", tt.line, got, tt.want)
		}
	}
}

// TestKunKanaGivenNameNegatives は、姓の辞書に無い漢字 + カタカナ、カタカナだけの語、敬称の書き換え
// （サン・チャン）を報告しないことを確認する。
func TestKunKanaGivenNameNegatives(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"○山田サン君　はい",
		"　　　　　メリット君",
		"○架空カナ君　次に",
		"　　　　アイデア君　　　　",
		"○委員長（山田ー君）　",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if strings.HasPrefix(f.RuleID, "person-name") {
				t.Errorf("%q: unexpected %s %q", line, f.RuleID, f.Match)
			}
		}
	}
}

// TestLetterSpacedSentenceFragmentNotName は、字間を空けた PDF の本文の断片「行 った。」（姓の辞書に
// 「行」がある）と、高再現率モードの「車掌さん」（職名）を氏名として報告しないことを確認する。
func TestLetterSpacedSentenceFragmentNotName(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{"         行 った。\n", "調査審議を\n         行 った。\n", "         有 った。\n"} {
		for _, f := range d.ScanContent("f.txt", text) {
			if strings.HasPrefix(f.RuleID, "person-name") {
				t.Errorf("%q: unexpected %s %q", text, f.RuleID, f.Match)
			}
		}
	}
	hr := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, line := range []string{"三つの線区にまたがって乗る人、車掌さんですね、の場合", "運転士さんと駅員さんに聞いた"} {
		for _, f := range hr.ScanLine("f.txt", 1, line) {
			if strings.HasPrefix(f.RuleID, "person-name") {
				t.Errorf("%q: unexpected %s %q", line, f.RuleID, f.Match)
			}
		}
	}
}
