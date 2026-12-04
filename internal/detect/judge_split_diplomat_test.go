package detect

import (
	"strings"
	"testing"
)

// 2026-12-04 の公開文書 1,737 件の確認（人を指す語・連絡先の語のある無作為 300 行の人手の正解 179 個と、
// 検出の層別サンプル 124 件・高再現率だけの検出 40 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名、住所は実在の市区に架空の町名、郵便番号は東京都千代田区の番号だけを使い、
// 収集した文書の内容は使わない。

// TestJudgeListSplitName は、最高裁判所の判決書の末尾の裁判官の並びで、pdftotext が名の途中に空白を入れた
// 「(裁判長裁判 官   <姓><名の前半> <名の後半>   裁判官   …」を拾うことを確認する（裁判例 3 件で 9 人、
// 全モード 0 件だった。空白で 2 語に分けると姓が辞書に無いので落ちていた）。下級審の「裁判官・<氏名>」の
// 中黒の並びも拾う。裁判官の氏名は生存する個人を識別でき、個人情報に当たる。
func TestJudgeListSplitName(t *testing.T) {
	d := newDetector(t, "")
	text := "(裁判長裁判 官   山田太 郎   裁判官   佐藤花 子   裁判官   鈴木一 郎   裁判 官\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"（裁判長裁判官・高橋健太，裁判官・田中花子，裁判官・伊藤一郎）\n" // jp-pii-detector:ignore（合成ケース。架空の定番名）
	got := roleLabelMatches(d, text)
	want := []string{"山田太 郎", "佐藤花 子", "鈴木一 郎", "高橋健太", "田中花子", "伊藤一郎"} // jp-pii-detector:ignore（合成ケース）
	if strings.Join(got, "/") != strings.Join(want, "/") {
		t.Errorf("got %q, want %q", got, want)
	}
	// 空白を除いても姓名に分けられない語・職名は拾わない。
	for _, text := range []string{
		"(裁判長裁判 官   判決主 文   裁判官   全員一 致   裁判 官\n",
		"（裁判長裁判官・弁護士，裁判官・書記官）\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKunPartyTimeAndDiplomat は、議院運営委員会の質疑者の割当て「<氏名>君（<会派>）　10分以内　総理、…」
// （会議録 4 件で 6 か所、全モード 0 件）、外交官の官職名が直結する「大使館の<氏名>公使は」、学長の署名の後に
// 〒と所在地が続く「学長 <姓> <名>    〒…」を拾うことを確認する。議員・外交官・学長の氏名は生存する個人を
// 識別でき、個人情報に当たる。
func TestKunPartyTimeAndDiplomat(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"山田太郎君（自民）　10分以内　総理、文科\n", "山田太郎"},                // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"佐藤みどり君（無所属）　15分以内　厚労\n", "佐藤みどり"},                // jp-pii-detector:ignore（合成ケース。<辞書の姓> + ひらがなの名）
		{"在架空国日本国大使館の鈴木一郎公使は開会式で挨拶した。\n", "鈴木一郎"},          // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"式典には高橋健太総領事が出席した。\n", "高橋健太"},                    // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"学長 田中 花子    〒100-0001 東京都千代田区架空町1-1\n", "田中 花子"}, // jp-pii-detector:ignore（合成ケース。架空の定番名・架空の町名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	// 姓だけ・持ち時間の無い行・官職名だけ・〒の無い続きは拾わない。
	for _, text := range []string{
		"山田君（自民）　10分以内　総理\n",
		"諸君（自民）　10分以内\n",
		"在架空国日本国大使館の特命全権大使は挨拶した。\n",
		"日本国大使が出席した。\n",
		"学長 外来 担当    受付は二階\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestPostalHiraganaMunicipalityBareNumber は、「〒<郵便番号>　<県>さいたま市<区><町名><番地>」
// 「〒<郵便番号> <県><郡>東みよし町<町名><番地>」のように、市町村名にひらがなを含み番地が数字だけの所在地を
// 拾うことを確認する（6 文書 7 か所、全モード 0 件だった）。〒 もラベルも無い文は住所にしない。
func TestPostalHiraganaMunicipalityBareNumber(t *testing.T) {
	d := newDetector(t, "")
	got := map[string]string{}
	for _, f := range d.ScanContent("f.txt",
		"〒100-0001　埼玉県さいたま市架空区架空町123\n"+ // jp-pii-detector:ignore（合成ケース。実在の市に架空の区・町名）
			"〒100-0001 茨城県つくばみらい市架空新田45\n") { // jp-pii-detector:ignore（合成ケース。実在の市に架空の町名）
		got[f.Match] = f.RuleID
	}
	for _, v := range []string{"埼玉県さいたま市架空区架空町123", "茨城県つくばみらい市架空新田45"} {
		if got[v] != "jp-address" {
			t.Errorf("%q: got rule %q, want jp-address (all: %v)", v, got[v], got)
		}
	}
	for _, f := range d.ScanContent("f.txt", "さいたま市架空町で123人が参加した\n") {
		if f.RuleID == "jp-address" {
			t.Errorf("got jp-address %q, want none", f.Match)
		}
	}
}

// TestHighRecallNumberedFacilityNotAddress は、公園一覧の「<市>第<n>－<n>号公共緑地」のような、市区町村名の
// 直後に「第<n>-<n>号」が続く施設の番号を、高再現率モードの住所にしないことを確認する（オープンデータの
// 公園一覧 CSV で 60 か所の誤検出）。施設の番号は場所を特定する住所ではない。同じ行の本物の住所は拾う。
func TestHighRecallNumberedFacilityNotAddress(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	var addrs []string
	for _, f := range d.ScanContent("parks.csv",
		"番号,名称,種別,所在地\n"+
			"401-011,架空市第９９－０３号公共緑地,公共緑地,架空市中区架空町１－２\n"+
			"401-012,堺市第９９－０２号公共緑地,公共緑地,堺市中区架空町１２－３\n") { // jp-pii-detector:ignore（合成ケース。実在の市に架空の町名）
		if strings.HasPrefix(f.RuleID, "jp-address") {
			addrs = append(addrs, f.Match)
		}
	}
	for _, a := range addrs {
		if strings.Contains(a, "第") {
			t.Errorf("numbered facility reported as address: %q (all %q)", a, addrs)
		}
	}
	found := false
	for _, a := range addrs {
		if strings.HasPrefix(a, "堺市中区架空町") {
			found = true
		}
	}
	if !found {
		t.Errorf("real address not reported: %q", addrs)
	}
}
