package detect

import (
	"reflect"
	"testing"
)

// 2026-12-12 の公開文書 1,812 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 140 個、検出の
// 層別サンプル 137 件ほか）で見つけた見逃し・誤検出・異常終了の「形」を、合成値だけで再現したケース。
// 氏名は架空の定番名の組み合わせ、法人名・電話番号は架空の値。収集した文書の内容は使わない。

// TestCrossLineNegativeContextInvalidUTF8 は、不正な UTF-8 のバイトを含む行（復号できなかった Shift_JIS の
// ファイルなど）に検出があっても、隣接行の負の文脈の判定で panic しないことを確認する。従来は、ルーン位置を
// バイト位置に直すときに不正な 1 バイトを置換文字（3 バイト）として数え、行の長さを超えた位置で切り出して
// 走査全体が異常終了していた（公開文書 1,812 件のうち 1 件で実測。pre-commit や CI では走査が丸ごと失敗する）。
func TestCrossLineNegativeContextInvalidUTF8(t *testing.T) {
	d := newDetector(t, "")
	// Shift_JIS の「架空協同組合,北<外字>地域振興局内,<架空のフリーダイヤルの番号>」のバイト列（UTF-8 として不正。値は架空）。
	content := "\x89\xcb\x8b\xf3\x8b\xa6\x93\xaf\x91\x67\x8d\x87\x2c\x96\x6b\xf1\x64\x92\x6e\x88\xe6\x90\x55\x8b\xbb\x8b\xc7\x93\xe0\x2c\x30\x31\x32\x30\x2d\x30\x30\x30\x2d\x30\x30\x30\n" // jp-pii-detector:ignore（合成ケース。架空の番号）
	for _, name := range []string{"meibo.csv", "meibo.txt"} {
		_ = d.ScanContent(name, content) // panic しないこと
	}
}

// TestTitleThenTextCoopHeadTenure は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 役員・教員・議員の氏名は生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestTitleThenTextCoopHeadTenure(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		// 「<職名> <氏名> <本文>」（お知らせの題名）
		{"特命教授　山田太郎　展示会のお知らせ（終了しました）\n", "山田太郎"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"館長 佐藤花子 講演会を開催します\n", "佐藤花子"},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 協同組合の代表者
		{"代表理事組合長　鈴木 一郎\n", "鈴木 一郎"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"組合長 高橋健太\n", "高橋健太"},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「代表 <姓> <名>（<よみ>）」
		{"・架空サロン 代表　田中 美咲（たなかみさき） 氏が開発。\n", "田中 美咲"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 行全体が氏名とローマ字表記（職員・研究者の一覧）
		{"山田 太郎YAMADA Taro\n", "山田 太郎"},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤　花子　Hanako Sato\n", "佐藤　花子"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 会議録の発言者ラベルの、姓の辞書に無い 1 字の姓 + かな入りの名
		{"○凪より子君　委員長、よろしいですか。\n", "凪より子"}, // jp-pii-detector:ignore（合成ケース。姓の辞書に無い 1 字 + 定番の名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	// 歴代の役員の一覧: 氏名の直後に在任期間の括弧が続く。
	tenure := "山田　　太郎（1987年5月28日〜1997年1月20日）佐藤　花子（1987年5月28日〜1990年4月26日）\n" // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "f.txt", tenure, "person-name"); !reflect.DeepEqual(got, []string{"山田　　太郎", "佐藤　花子"}) {
		t.Errorf("tenure: got %q", got)
	}
	for _, text := range []string{
		"教授　総務企画　について\n",                 // 氏名でない
		"組合長 挨拶\n",                       // 一般語
		"代表 電話 番号（だいひょうでんわ）\n",           // 姓でない
		"山口 支店 Yamaguchi Branch\n",       // 姓と同じ形の地名 + 一般語
		"東京 大阪 Tokyo Osaka\n",            // 地名
		"山田 太郎 YAMADA Taro の発表\n",        // 行全体でない
		"○諸君　静粛に\n",                      // 氏名でない
		"○議長より君　委員長。\n",                  // 職名
		"山口 支部（1987年5月28日〜1990年4月26日）\n", // 姓と同じ形の地名 + 一般語
		"東京 大阪（2020年1月1日〜2021年1月1日）\n",   // 地名
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestDeceasedPrefixedName は、「故 <氏名>様」のように直前に「故」が付く氏名を報告しないことを確認する。
// 亡くなった人の氏名は、個人情報保護法の個人情報（生存する個人に関する情報）ではない
// （病院のお知らせ「故 <姓> <名>様 ご略歴」で person-name-role-label の偽陽性として実測）。
func TestDeceasedPrefixedName(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{"故 山田 太郎様 ご略歴\n", "　故 山田 太郎 様\n"} { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 「事故」の「故」は対象外（従来どおり拾う）。
	if got := ruleMatches(d, "f.txt", "事故 山田 太郎様 ご連絡先\n", "person-name"); !reflect.DeepEqual(got, []string{"山田 太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("accident: got %q", got)
	}
}

// TestHonorificPronounNotName は、高再現率モードの敬称のルールが二人称の代名詞（貴女様・貴方様）を氏名として
// 報告しないことを確認する（個人サイトの「貴女様と触れ合って」で person-name-high-recall の偽陽性として実測。
// 代名詞は個人を識別する情報ではない）。
func TestHonorificPronounNotName(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{"　貴女様と触れ合って\n", "貴方様のご来店をお待ちしております\n", "貴殿様\n"} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}
