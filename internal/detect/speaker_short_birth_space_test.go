package detect

import (
	"testing"
)

// 2026-12-05 の公開文書 1,446 件の確認（人を指す語・連絡先の語のある無作為 300 行の人手の正解 200 個と、
// 検出の層別サンプル 117 件・高再現率だけの検出 40 件）で見つけた見逃しの「形」を、合成値だけで再現した
// ケース。氏名は架空の定番名か架空の 2 字の名、住所は実在の郡・町に架空の町名、電話番号は架空の番号だけを
// 使い、収集した文書の内容は使わない。

func ruleMatches(d *Detector, name, text, rulePrefix string) []string {
	var got []string
	for _, f := range d.ScanContent(name, text) {
		if len(f.RuleID) >= len(rulePrefix) && f.RuleID[:len(rulePrefix)] == rulePrefix {
			got = append(got, f.Match)
		}
	}
	return got
}

// TestKunSpeakerContinuedAndTwoKanji は、参議院の会議録の発言者ラベルのうち、発言の再開を示す
// 「○<氏名>君（続）　…」（会議録 9 件で 21 か所）と、漢字 2 字の氏名の「○<2 字>君　…」「○議長（<2 字>君）」
// （2 人・242 か所）を拾うことを確認する（どちらも全モード 0 件だった）。国会議員の氏名は生存する個人を
// 識別でき、個人情報に当たる。
func TestKunSpeakerContinuedAndTwoKanji(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○山田太郎君（続）　以上で質問を終わります。\n", "山田太郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"○森健君　日本架空の会の森健でございます。\n", "森健"},    // jp-pii-detector:ignore（合成ケース。辞書の姓 1 字 + 名 1 字）
		{"○翠嶺君　総理に伺います。\n", "翠嶺"},            // jp-pii-detector:ignore（合成ケース。どちらの辞書にも無い架空の 2 字の名）
		{"○翠嶺君（続）　以上です。\n", "翠嶺"},            // jp-pii-detector:ignore（合成ケース）
		{"○議長（森健君）　これより会議を開きます。\n", "森健"},    // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
	// 姓だけ・名だけ・職名で終わる 2 字・○の無い本文は拾わない。
	for _, text := range []string{
		"○山本君　総理に伺います。\n",
		"○太郎君　総理に伺います。\n",
		"○委員君　総理に伺います。\n",
		"○議長（委員君）　これより\n",
		"翠嶺君（続）　以上です。\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKunNamesWithAddedSurnames は、姓の辞書に無かった実在の姓（可部・白須賀。どちらも町字名と同じ表記）の
// 政府参考人・理事の「（<官職>）　<姓>　<名>君」「理事　<姓><名>君」を拾うことを確認する。
func TestKunNamesWithAddedSurnames(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"（財務省架空局長）　　　　可部　太郎君\n", "可部　太郎"}, // jp-pii-detector:ignore（合成ケース。姓 + 架空の定番の名）
		{"理事　白須賀花子君　理事　佐藤　　一君\n", "白須賀花子"}, // jp-pii-detector:ignore（合成ケース。姓 + 架空の定番の名）
	}
	for _, tt := range tests {
		got := roleLabelMatches(d, tt.text)
		if len(got) == 0 || got[0] != tt.want {
			t.Errorf("%q: got %q, want first %q", tt.text, got, tt.want)
		}
	}
}

// TestBirthdateSpacedKanjiDate は、経歴書の表を PDF から取り出したときの「生年月日   <西暦> 年 <月> 月 <日> 日」
// （年・月・日の前後の空白）を拾うことを確認する（全モード 0 件だった）。生年月日は氏名と並ぶ個人の属性で、
// 個人情報に当たる。発生年月日・実在しない日付は拾わない。
func TestBirthdateSpacedKanjiDate(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, want string }{
		{"生年月日   1990 年 1 月 1 日\n", "1990 年 1 月 1 日"}, // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"生年月日：昭和50年 4 月 1 日\n", "昭和50年 4 月 1 日"},     // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"生年月日 2000年1月1 日\n", "2000年1月1 日"},           // jp-pii-detector:ignore（合成ケース。架空の日付）
	} {
		got := ruleMatches(d, "f.txt", tt.text, "jp-birthdate")
		if len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	// 空白の無い形は従来どおり 1 件だけ（二重に報告しない）。
	if got := ruleMatches(d, "f.txt", "生年月日 1990年1月1日\n", "jp-birthdate"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の日付）
		t.Errorf("unspaced: got %q, want one", got)
	}
	for _, text := range []string{
		"発生年月日   2024 年 1 月 1 日\n",
		"生年月日   1990 年 13 月 1 日\n",
		"作成日   1990 年 1 月 1 日\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestAddressGunSpaceAndParenHyphenPhone は、郡と町村の間に空白の入った所在地「<県><郡> <町><町名><番地>」と、
// 括弧の市外局番の直後にハイフンを置く電話番号「(<市外局番>)-<n>-<n>」を拾うことを確認する（役場の所在地 2 か所、
// オープンデータ CSV の電話番号の列 30 行、全モード 0 件だった）。役場・店舗の所在地や電話番号は個人情報ではないが、
// このプロジェクトの jp-address・jp-phone-number の定義（表記）に当たる。
func TestAddressGunSpaceAndParenHyphenPhone(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "〒100-0001 北海道石狩郡 当別町架空849番地20\n", "jp-address"); len(got) != 1 || got[0] != "北海道石狩郡 当別町架空849番地20" { // jp-pii-detector:ignore（合成ケース。実在の郡・町に架空の町名）
		t.Errorf("gun space: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "所在地：北海道石狩郡 当別町架空1-2-3\n", "jp-address"); len(got) != 1 || got[0] != "北海道石狩郡 当別町架空1-2-3" { // jp-pii-detector:ignore（合成ケース。実在の郡・町に架空の町名）
		t.Errorf("gun space dash: got %q", got)
	}
	for _, text := range []string{
		"北海道石狩郡 当別町で 123 人が参加した\n",
		"北海道架空郡 の 2024-01-01 の記録\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "shops.csv", "名称,住所,電話番号\n架空店,架空市架空町1-1,(03)-1234-5678\n", "jp-phone-number"); len(got) != 1 || got[0] != "(03)-1234-5678" { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("paren hyphen phone: got %q", got)
	}
	for _, text := range []string{
		"(03)-12-34\n",
		"func(03)-1234-56789\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-phone-number"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestHighRecallShrineHallGoHonden は、高再現率モードで神社の「御本殿」「紅梅殿」の「殿」を敬称と読んで
// 「御本」「紅梅」を氏名にしないことを確認する（神社のサイトで 5 か所の誤検出）。社殿の名前は人を指さない。
// 同じ行の「<氏名>殿」は従来どおり拾う。
func TestHighRecallShrineHallGoHonden(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{
		"国宝 御本殿・三光門\n",
		"受付場所：御本殿前受付\n",
		"架空天満宮 紅梅殿前 船出式\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := roleLabelMatches(d, "御本殿の修理について 山本太郎殿\n"); len(got) != 1 || got[0] != "山本太郎" { // jp-pii-detector:ignore（合成ケース。架空の定番名）
		t.Errorf("name with 殿: got %q", got)
	}
}
