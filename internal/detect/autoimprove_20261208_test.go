package detect

import (
	"reflect"
	"testing"
)

// 2026-12-08 の公開文書 4,676 件の確認（人・連絡先の手がかり語のある無作為 440 行の人手の正解 274 個と、
// 検出の層別サンプル）で見つけた住所の見逃しの「形」を、合成値だけで再現したケース。市区町村名・町名は
// 実在の地名（個人情報ではない）で、番地・施設名は架空の値。収集した文書の内容は使わない。

// TestAddressSpaceBeforeBanchiWithKanaTown は、町名の途中にひらがな・カタカナの 1 字（「が」「の」「ケ」）を含む
// 住所で、町名と番地の間に空白 1 つが入る形（PDF の所在地「〒… <都><区>霞が関 9-99-9 <ビル名>」）を拾うことを
// 確認する（団体の所在地は、このプロジェクトの住所の定義に当たる）。実在しない町名・得点の並びは拾わない。
func TestAddressSpaceBeforeBanchiWithKanaTown(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"〒000-0000 東京都千代田区霞が関 9-99-9 架空ビル 14F\n", "東京都千代田区霞が関 9-99-9"}, // jp-pii-detector:ignore（合成ケース。番地は架空）
		{"東京都千代田区丸の内 9-99-9\n", "東京都千代田区丸の内 9-99-9"},                    // jp-pii-detector:ignore（合成ケース。番地は架空）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-address"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"東京都千代田区架空が丘 9-99-9\n",  // 実在しない町名
		"東京都千代田区大会が終 3-1 で勝利\n", // 得点
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestCSVAddressColumnTownValue は、CSV の住所の列の値が町名から始まり、市区町村が同じ行の「市区町村名」
// 「地方公共団体名」の列にある形（自治体標準オープンデータセットの施設一覧）を jp-address として拾うことを
// 確認する。市区町村の列が無い・町名が実在しない・市区町村の列が都道府県だけの行は拾わない。
func TestCSVAddressColumnTownValue(t *testing.T) {
	d := newDetector(t, "")
	content := "都道府県名,市区町村名,名称,住所,電話番号\n" +
		"滋賀県,大津市,架空幼稚園,石山寺三丁目99-9,\n" + // jp-pii-detector:ignore（合成ケース。番地は架空）
		"滋賀県,大津市,架空保育園,架空町三丁目99-9,\n" +
		"滋賀県,滋賀県,架空こども園,石山寺三丁目99-9,\n"
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"石山寺三丁目99-9"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("town value: got %q", got)
	}
	content = "全国地方公共団体コード,ID,地方公共団体名,名称,所在地_連結表記,緯度\n" +
		"000000,1,静岡県静岡市,架空センター,駿河区小鹿二丁目99-99,0\n" // jp-pii-detector:ignore（合成ケース。番地は架空）
	if got := ruleMatches(d, "b.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"駿河区小鹿二丁目99-99"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("ward value: got %q", got)
	}
	// 市区町村の列が無ければ、町名から始まる値は拾わない。
	content = "名称,住所,電話番号\n架空幼稚園,石山寺三丁目99-9,\n" // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "c.csv", content, "jp-address"); len(got) != 0 {
		t.Errorf("no municipality column: got %q, want none", got)
	}
}

// TestCSVAddressColumnLateHeader は、1 行目が表題で、見出し行が 2 行目以降にあり結合セルの空のセルが混じる CSV
// （「名称,,,郵便番号,所在地,…」）でも、住所の列の値を拾うことを確認する。先頭 5 行に住所の見出しが無い
// ファイルは従来どおり拾わない。
func TestCSVAddressColumnLateHeader(t *testing.T) {
	d := newDetector(t, "")
	content := "9,　架空福祉施設,,⑧　架空館,,,,\n" +
		"名称,,,郵便番号,所在地,電話番号,FAX番号,設置主体\n" +
		"1,架空児童館,,000-0000,横浜市中区架空町99,,,架空市\n"
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"横浜市中区架空町99"}) {
		t.Errorf("late header: got %q", got)
	}
	content = "9,　架空福祉施設,,⑧　架空館,,,,\n" +
		"名称,,,郵便番号,備考,電話番号,FAX番号,設置主体\n" +
		"1,架空児童館,,000-0000,横浜市中区架空町99,,,架空市\n"
	if got := ruleMatches(d, "b.csv", content, "jp-address"); len(got) != 0 {
		t.Errorf("no address header: got %q, want none", got)
	}
	// 見出し行より前の行（表題）と、6 行目以降の見出しは使わない。
	content = "表題,,,\n,,,\n,,,\n,,,\n,,,\n名称,,所在地,電話番号\n架空児童館,,横浜市中区架空町99,\n"
	if got := ruleMatches(d, "c.csv", content, "jp-address"); len(got) != 0 {
		t.Errorf("header too late: got %q, want none", got)
	}
}

// TestCSVAddressColumnMultiLineRecord は、備考の列に改行のあるレコード（複数の物理行にまたがる）でも、最初の
// 物理行の、開いた引用符より前にある住所の列の値を拾うことを確認する。続きの物理行は見ない。
func TestCSVAddressColumnMultiLineRecord(t *testing.T) {
	d := newDetector(t, "")
	content := "名称,住所,備考\n" +
		"架空保育所,横浜市中区架空町99,\"土曜日は午前のみ\n" +
		"横浜市中区架空町88,日曜日は休み\"\n" +
		"架空こども園,横浜市中区架空町77,なし\n"
	want := []string{"横浜市中区架空町99", "横浜市中区架空町77"}
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestHighRecallChomePlaceName は、高再現率の住所が、番地の無い「<町名><n>丁目」で施設・区域・町丁の並び・
// 団地の棟を指す形を住所と読まないことを確認する（高再現率だけで出る住所の無作為 14 件のうち 4 件で実測した
// 偽陽性。町丁・施設の名前で、特定の人・施設の所在地ではない）。番地の無い丁目止まりの所在地は従来どおり拾う。
func TestHighRecallChomePlaceName(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{
		"架空株式会社　小川町二丁目児童館（児童館）\n",
		"南蔵王町五丁目外１４か町地内\n",
		"幸町;新通二丁目;新富町三丁目の一部;新富町四丁目;新富町五丁目;清閑町\n",
		"市営八千代町団地6号棟売却事業\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	for _, text := range []string{
		"福山市南蔵王町五丁目\n", // jp-pii-detector:ignore（合成ケース。丁目止まりの所在地）
		"渋谷区神南一丁目\n",   // jp-pii-detector:ignore（合成ケース）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 1 {
			t.Errorf("%q: got %q, want 1", text, got)
		}
	}
}
