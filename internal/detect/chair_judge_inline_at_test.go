package detect

import (
	"strings"
	"testing"
)

// 2026-11-30 の公開文書 1,489 件の確認（人を指す語・連絡先の語のある無作為 320 行の人手の正解 174 個と、
// 検出の層別サンプル 119 件・高再現率だけの検出 40 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名、メールのドメインは登録できない home.arpa、住所は実在の市に架空の
// 町名を組み合わせたものだけを使い、収集した文書の内容は使わない。

func roleLabelMatches(d *Detector, text string) []string {
	var got []string
	for _, f := range d.ScanContent("f.txt", text) {
		if strings.HasPrefix(f.RuleID, "person-name") {
			got = append(got, f.Match)
		}
	}
	return got
}

// TestCommitteeChairSanName は、衆議院の会議録の「委員長の報告を求めます。<委員会名>委員長<姓><名>さん。」を
// person-name-role-label で拾うことを確認する。実測では会議録 120 件に 28 か所あり、既定モードでは全部
// 落としていた（職名に地続きのため、敬称のパターンは職名まで値に含めて棄却していた）。
func TestCommitteeChairSanName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"　委員長の報告を求めます。災害対策特別委員長山田太郎さん。\n", "山田太郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　委員長の報告を求めます。農林水産委員長佐藤花子さん。\n", "佐藤花子"},   // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　調査会長の報告を求めます。架空調査会長鈴木一郎君。\n", "鈴木一郎"},    // jp-pii-detector:ignore（合成ケース。架空の定番名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestJudgeUnableToSignName は、判決書の末尾の「裁判官<姓><名>は，転補のため署名押印することができない。」
// を拾うことを確認する。実測では判決書 130 件に 13 か所あり、全モードで落としていた。
func TestJudgeUnableToSignName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"裁判官山田太郎は，転補につき，署名押印することができない。\n", "山田太郎"},    // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"裁判長裁判官佐藤花子は，差支えのため署名押印することができない。\n", "佐藤花子"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"裁判官　鈴木　一郎は，研修のため，署名押印することができない。\n", "鈴木　一郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestKaitoName は、商工会議所の紹介の「（<県名>、<姓><名>会頭・<社名>）」を拾うことを確認する。
func TestKaitoName(t *testing.T) {
	d := newDetector(t, "")
	text := "架空商工会議所（架空県、高橋健太会頭・カクウ商事）は、セミナーの受講者を募集している。\n" // jp-pii-detector:ignore（合成ケース。架空の定番名）
	got := roleLabelMatches(d, text)
	if len(got) != 1 || got[0] != "高橋健太" {
		t.Errorf("got %q", got)
	}
}

// TestChairJudgeKaitoNegatives は、名の無い職名・会議体の名前・一般の文を報告しないことを確認する。
func TestChairJudgeKaitoNegatives(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"　委員長の報告を求めます。\n",
		"　予算委員長代理さん。\n",
		"裁判官は，転補のため署名押印することができない。\n",
		"裁判官全員は，署名押印する。\n",
		"本商工会議所会頭は、次のとおり述べた。\n",
		"副会頭・専務理事会議の開催\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: unexpected %q", text, got)
		}
	}
}

// TestInlineAtInstructionEmail は、「@」の位置に括弧書きの置き換えの指示を置いたアドレス
// （「<ローカル部>（ここに@を入れてください）<ドメイン>」「<ローカル部>★(@に変換)<ドメイン>」）を
// email-address で報告することを確認する。実測では大学の入試の問い合わせ先・市役所の連絡先に 53 か所あり、
// 全モードで落としていた。
func TestInlineAtInstructionEmail(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"E-mail: nyushi（ここに@を入れてください）kakuu-u.home.arpa\n", "nyushi（ここに@を入れてください）kakuu-u.home.arpa"}, // jp-pii-detector:ignore（合成ケース）
		{"メールアドレス：johoka★(@に変換)city.kakuu.home.arpa\n", "johoka★(@に変換)city.kakuu.home.arpa"},         // jp-pii-detector:ignore（合成ケース）
		{"mail: koho(ここに＠をいれてください）kakuu.home.arpa\n", "koho(ここに＠をいれてください）kakuu.home.arpa"},           // jp-pii-detector:ignore（合成ケース）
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
	for _, text := range []string{
		"送信の際は（ここに@を入れてください）と書いた部分を直してください。\n",
		"nyushi（ここに@を入れてください）kakuu-u.invalid\n", // TLD が実在しない
		"（@に変換）\n",
	} {
		for _, f := range d.ScanContent("f.txt", text) {
			if strings.HasPrefix(f.RuleID, "email") {
				t.Errorf("%q: unexpected %s %q", text, f.RuleID, f.Match)
			}
		}
	}
}

// TestAddressLabelBareNumberAndSpacedChome は、「住所：<県><市><町名><字名><数字>」（番地が数字だけで
// 郵便番号の無い形）と、町名と丁目の間に空白がある「<県><市><町名> 1丁目5-1」を jp-address で拾うことを
// 確認する。
func TestAddressLabelBareNumberAndSpacedChome(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{" 住所：高知県香美市架空町字見本1234\n", "高知県香美市架空町字見本1234"},     // jp-pii-detector:ignore（合成ケース。架空の町名）
		{"所在地：岡山県倉敷市架空新田640\n", "岡山県倉敷市架空新田640"},           // jp-pii-detector:ignore（合成ケース。架空の町名）
		{"〒000-0000 兵庫県明石市架空 1丁目5-1\n", "兵庫県明石市架空 1丁目5-1"}, // jp-pii-detector:ignore（合成ケース。架空の町名）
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
		"住所：架空市見本町1234\n",    // 実在しない市
		"住所：未記入の方は1\n",       // 市区町村が無い
		"兵庫県明石市の 1丁目のイベント\n", // 町名の後の空白ではなく助詞の後
	} {
		for _, f := range d.ScanContent("f.txt", text) {
			if f.RuleID == "jp-address" {
				t.Errorf("%q: unexpected %s %q", text, f.RuleID, f.Match)
			}
		}
	}
}

// TestDaiLineEndAndPublicHousingNegatives は、運転免許証の見本の「第 <12 桁>」で終わる行（「号」が次の行に
// 分かれた形）をマイナンバーとして、高再現率モードの「<地名>市営住宅<棟>-<号室>」を住所として報告しない
// ことを確認する。
func TestDaiLineEndAndPublicHousingNegatives(t *testing.T) {
	d := newDetector(t, "")
	for _, f := range d.ScanContent("f.txt", "大型\n\n第 １２３４５６７８９０１８\n\n号\n") { // jp-pii-detector:ignore（合成ケース。免許証の見本の形）
		if f.RuleID == "jp-my-number" {
			t.Errorf("unexpected %s %q", f.RuleID, f.Match)
		}
	}
	hr := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{"架空津市営住宅１２－３４５他空室改修工事\n", "架空町営住宅１－２３４号室の修繕\n"} {
		for _, f := range hr.ScanContent("f.txt", text) {
			if strings.HasPrefix(f.RuleID, "jp-address") {
				t.Errorf("%q: unexpected %s %q", text, f.RuleID, f.Match)
			}
		}
	}
}
