package detect

import (
	"testing"
)

// 2026-12-06 の公開文書 2,109 件の確認（人を指す語・連絡先の語のある無作為 300 行の人手の正解 220 個と、
// 検出の層別サンプル 134 件・高再現率だけの検出 40 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名、番号・アドレスは架空の値だけを使い、収集した文書の内容は使わない。

// TestMinutesInitialSpeakerOfficials は、衆議院の会議録の発言者ラベルのうち、政府側の
// 「○<姓>（<名の頭の字>）政府委員」「…説明員」「…小委員」「…議員」「…国務大臣」を拾うことを確認する
// （会議録で 556 行あり、全モードで 2 行しか拾えていなかった）。括弧の名の頭の字と合わせて特定の
// 政府委員・議員を指すので、個人情報に当たる。
func TestMinutesInitialSpeakerOfficials(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○山田（太）政府委員　御指摘の点についてお答えします。\n", "山田（太）"}, // jp-pii-detector:ignore（合成ケース。架空の定番の姓）
		{"○佐藤（花）説明員　現在の状況を申し上げます。\n", "佐藤（花）"},     // jp-pii-detector:ignore（合成ケース）
		{"○鈴木（一）小委員　この問題について伺います。\n", "鈴木（一）"},     // jp-pii-detector:ignore（合成ケース）
		{"○田中（次）議員　提案の理由を申し上げます。\n", "田中（次）"},      // jp-pii-detector:ignore（合成ケース）
		{"○高橋（正）国務大臣　報告をいたします。\n", "高橋（正）"},        // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	// 括弧の中が注記の字（代・続）・姓でない語・○の無い本文は拾わない。
	for _, text := range []string{
		"○山田（代）政府委員　お答えします。\n",
		"○委員（太）政府委員　お答えします。\n",
		"山田（太）政府委員の答弁のとおり\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKunSeatNotes は、会議録の議事の注記「〔委員長退席、理事<氏名>君着席〕」「〔理事<氏名>君退席、委員長着席〕」
// 「〔<委員会名>委員長<氏名>君委員長席に着く〕」の氏名を拾うことを確認する（会議録 28 件に 72 か所あり、
// 全モード 0 件だった）。姓だけの注記は拾わない。
func TestKunSeatNotes(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"　　　〔委員長退席、理事山田太郎君着席〕\n", "山田太郎"},   // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　　　〔理事佐藤花子君退席、委員長着席〕\n", "佐藤花子"},   // jp-pii-detector:ignore（合成ケース）
		{"　　　〔架空委員長鈴木一郎君委員長席に着く〕\n", "鈴木一郎"}, // jp-pii-detector:ignore（合成ケース）
		{"　　　〔田中次郎君委員長席に着く〕\n", "田中次郎"},      // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"　　　〔委員長退席、理事山田君着席〕\n",
		"　　　〔委員長退席、理事着席〕\n",
		"　　　〔諸君着席〕\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestHanjiList は、昭和の判決書の末尾の「（裁判長判事 <氏名> 判事 <氏名> 判事 <氏名>）」の 3 人を
// 拾うことを確認する（裁判例 5 件で 15 人、全モード 0 件だった）。裁判官の氏名も生存する個人を識別できる。
// 「裁判長判事」の無い行の「理事 <氏名> 判事」や、氏名でない語の並びは拾わない。
func TestHanjiList(t *testing.T) {
	d := newDetector(t, "")
	text := " （裁判長判事 山田太郎 判事 佐藤花子 判事 鈴木一郎）\n" // jp-pii-detector:ignore（合成ケース。架空の定番名）
	got := roleLabelMatches(d, text)
	want := []string{"山田太郎", "佐藤花子", "鈴木一郎"} // jp-pii-detector:ignore（合成ケース）
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	for _, text := range []string{
		"理事 山田太郎 判事の意見\n", // jp-pii-detector:ignore（合成ケース。「裁判長判事」の無い行）
		" （裁判長判事 全員一致 判事 意見なし）\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestEmailExampleAndKaigoOfficeTypo は誤検出の修正を確認する。
//   - 行頭に置いた書式の見本「例：abc@<ドメイン>」「例）abc@<ドメイン>」は特定の人・組織の連絡先ではない
//     （大学・団体の申込案内で 4 件）。「事例：<アドレス>」や本文の途中の「連絡先（例：<アドレス>）」は
//     従来どおり拾う（後者は TestGluedOrgLabelEmail）。
//   - 事業所の一覧の誤字「事業所番所<10 桁>」は介護保険の事業所の番号で、個人の被保険者番号ではない。
func TestEmailExampleAndKaigoOfficeTypo(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"例：abc@example.co.jp\n",
		"例）abc@example.co.jp\n",
		"（例）abc@example.co.jp\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "email-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 前の行と結合して走査する隣接行の経路でも、値の行の行頭の「例：」は見本とみなす。
	if got := ruleMatches(d, "f.txt", "メールアドレス\n例：abc@example.co.jp\n", "email-address"); len(got) != 0 {
		t.Errorf("隣接行: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "事例：info@kakuu-shoji.jp\n", "email-address"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空のドメイン）
		t.Errorf("事例: got %q, want 1", got)
	}
	if got := ruleMatches(d, "f.txt", "ホームヘルパー\n事業所番所1234567890\n(介護保険・　訪問介護）\n", "jp-kaigo-insurance"); len(got) != 0 {
		t.Errorf("事業所番所: got %q, want none", got)
	}
}

// TestCSVOperatorNameColumn は、食品営業許可などの一覧の「法人名」「営業者氏名」列に入った個人事業者の
// 氏名を既定モードで person-name として拾うことを確認する（県のオープンデータ CSV 18 件で 3,500 人分ほど
// あり、全モード 0 件だった）。法人名・姓名辞書で分割できない語・見出しの違う列・.csv でないファイルは拾わない。
func TestCSVOperatorNameColumn(t *testing.T) {
	d := newDetector(t, "")
	content := "NO,営業所名称,営業所所在地,法人名,許可番号\n" +
		"1,架空食堂,架空市架空町1-1,山田太郎,第0000000001号\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"2,架空菓子店,架空市架空町2-2,佐藤　花子,第0000000002号\n" + // jp-pii-detector:ignore（合成ケース）
		"3,架空食堂,架空市架空町3-3,株式会社架空フーズ,第0000000003号\n" +
		"4,架空食堂,架空市架空町4-4,架空農業協同組合,第0000000004号\n" +
		"5,架空食堂,架空市架空町5-5,同上,第0000000005号\n" +
		"6,架空食堂,架空市架空町6-6,鈴木　一郎君,第0000000006号\n" // jp-pii-detector:ignore（合成ケース。敬称付きは既定の「<氏名>君」の形に任せる）
	got := ruleMatches(d, "eigyo.csv", content, "person-name")
	want := []string{"山田太郎", "佐藤　花子", "鈴木　一郎"} // jp-pii-detector:ignore（合成ケース）
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("got %q, want %q", got, want)
	}
	// .csv でなければ列の見出しを使わない（敬称付きの行だけが既定の「<氏名>君」の形で残る）。
	if got := ruleMatches(d, "eigyo.txt", content, "person-name"); len(got) != 1 || got[0] != want[2] {
		t.Errorf(".txt: got %q, want only %q", got, want[2])
	}
	other := "NO,営業所名称,備考\n1,架空食堂,山田太郎\n" // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "eigyo.csv", other, "person-name"); len(got) != 0 {
		t.Errorf("備考: got %q, want none", got)
	}
}
