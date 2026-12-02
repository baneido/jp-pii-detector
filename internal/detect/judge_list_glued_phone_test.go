package detect

import (
	"strings"
	"testing"
)

// 2026-12-02 の公開文書 1,361 件の確認（人を指す語・連絡先の語のある無作為 320 行の人手の正解 163 個と、
// 検出の層別サンプル 113 件・高再現率だけの検出 40 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名（「島尻」「水波」は辞書に足した実在の姓に架空の名）、電話番号は 0 だけ、
// メールアドレスのドメインは架空のもので、収集した文書の内容は使わない。

// TestSupremeCourtJudgeList は、最高裁判所の判決書の末尾の裁判官の並び
// 「(裁判長裁判官 <氏名> 裁判官 <氏名> 裁判官 <氏名> 裁判官」と、次の行に折り返した「<姓> <名> 裁判官 <氏名>)」を
// 拾うことを確認する。裁判官の氏名は生存する個人を識別でき個人情報に当たる。実測では裁判例 120 件のうち 12 件に
// この形があり、無作為サンプルの正解 6 人を全モードが落としていた（値が次の「裁判官」まで続いて辞書の照合に落ちた）。
func TestSupremeCourtJudgeList(t *testing.T) {
	d := newDetector(t, "")
	text := "(裁 判 長 裁 判 官   山田太郎   裁判官    佐藤花子   裁判官   鈴木一郎   裁判官\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"\n" +
		"高橋    健太   裁判官   田中美咲)\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"（裁判長裁判官　伊藤直樹　裁判官　山田花子）\n" // jp-pii-detector:ignore（合成ケース。架空の定番名）
	got := roleLabelMatches(d, text)
	want := []string{"山田太郎", "佐藤花子", "鈴木一郎", "高橋    健太", "田中美咲", "伊藤直樹", "山田花子"} // jp-pii-detector:ignore（合成ケース）
	if strings.Join(got, "/") != strings.Join(want, "/") {
		t.Errorf("got %q, want %q", got, want)
	}
	// 裁判官のいない行の「長官 <氏名>」、氏名でない語、裁判官の語だけの行は拾わない。
	for _, text := range []string{
		"警察庁長官 山田太郎 裁定\n", // jp-pii-detector:ignore（合成ケース。裁判官の語が無い）
		"(裁 判 長 裁 判 官   判決主文   裁判官    全員一致   裁判官\n",
		"裁判官   裁判官   裁判官\n",
		"上告理由   裁判官   補足意見)\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestPartyPostTitleName は「自民党・<姓><名>政調会長に要望書を提出」のように、政党の役職名が氏名に直結する形を
// 拾うことを確認する（業界団体のニュースで実測した見逃し）。役職名だけ・組織名 + 役職名は拾わない。
func TestPartyPostTitleName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"架空党・山田太郎政調会長に要望書を提出\n", "山田太郎"},      // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"同行した党の佐藤花子幹事長は、次のように述べた。\n", "佐藤花子"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"架空党の鈴木一郎代表代行がたちあがった。\n", "鈴木一郎"},     // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"理事に島尻花子君、水波太郎君を指名いたします。\n", "島尻花子"},  // jp-pii-detector:ignore（合成ケース。辞書に足した姓 + 架空の名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"党の政調会長に要望書を提出\n",
		"自民党本部幹事長室に要望書を提出\n",
		"選挙対策本部の国対委員長が説明した。\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestGluedPhoneAndEmail は、問い合わせ先の「TEL：<番号>FAX：<番号><アドレス>」のように電話・FAX・メールアドレスが
// 区切りなしで続く行（市の問い合わせ先一覧で 1 文書に 38 行あった）で、電話番号を拾い、メールアドレスは電話番号を
// 含めずに報告することを確認する（従来は電話番号を落とし、メールの値に FAX の番号まで含めていた）。
func TestGluedPhoneAndEmail(t *testing.T) {
	d := newDetector(t, "")
	text := "TEL：096-000-0000FAX：096-000-0001kansa@city.kakuu.lg.jp\n" + // jp-pii-detector:ignore（合成ケース。0 だけの番号と架空のドメイン）
		"Tel：0774-00-0000Fax：0774-00-0001\n" // jp-pii-detector:ignore（合成ケース。0 だけの番号）
	var got []string
	for _, f := range d.ScanContent("f.txt", text) {
		got = append(got, f.RuleID+":"+f.Match)
	}
	want := []string{
		"jp-phone-number:096-000-0000", "jp-phone-number:096-000-0001", "email-address:kansa@city.kakuu.lg.jp", // jp-pii-detector:ignore（合成ケース）
		"jp-phone-number:0774-00-0000", "jp-phone-number:0774-00-0001", // jp-pii-detector:ignore（合成ケース）
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %q, want %q", got, want)
	}
	// 英数字のトークンの途中の番号の形（03-1234-5678abc）は電話として拾わず、電話番号の形の後ろが数字の
	// ローカル部（03-0000-00009@…）は従来どおりアドレス全体を報告する。
	for _, tt := range []struct{ text, want string }{
		{"ID 03-0000-0000abc を参照\n", ""},                                               // jp-pii-detector:ignore（合成ケース）
		{"03-0000-00009@kakuu-town.jp\n", "email-address:03-0000-00009@kakuu-town.jp"}, // jp-pii-detector:ignore（合成ケース）
	} {
		var got []string
		for _, f := range d.ScanContent("f.txt", tt.text) {
			got = append(got, f.RuleID+":"+f.Match)
		}
		if strings.Join(got, " ") != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}
