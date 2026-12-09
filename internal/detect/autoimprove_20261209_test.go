package detect

import (
	"reflect"
	"strings"
	"testing"
)

// 2026-12-09 の公開文書 1,602 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 165 個、
// 氏名の手がかり語のある行のうち検出の無い 90 行、検出の層別サンプル）で見つけた見逃し・誤検出の「形」を、
// 合成値だけで再現したケース。氏名は架空の組み合わせ、市区町村名・町名は実在の地名（個人情報ではない）で、
// 番地・施設名・ビル名は架空の値。収集した文書の内容は使わない。

// TestKunSpeakerNotInDictionary は、国会の会議録の発言者ラベル「○<氏名>君　…」で、姓か名が姓名辞書に無い
// 氏名を拾うことを確認する（「君」は議員・政府委員を呼ぶ語で、発言者ラベルの「君」の前は必ず氏名。
// 生存する議員の氏名は個人情報に当たる）。職名・一般語・姓だけのラベルは拾わない。
func TestKunSpeakerNotInDictionary(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○続花子君　ただいま議題となりました法律案について伺います。\n", "続花子"}, // 姓が辞書に無い（1 字の姓）
		{"○田中昶君　ただいま議題となりました法律案について伺います。\n", "田中昶"}, // 名が辞書に無い（1 字の名）
		{"○委員以外の議員（山田次郎君）　お許しをいただきましたので\n", "山田次郎"}, // 「委員以外の議員」の括弧
		{"○委員以外の議員（続花子君）　お許しをいただきましたので\n", "続花子"},   // 同じ形で姓が辞書に無い
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name-role-label"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"○委員長君　ただいま\n",  // 職名
		"○全会一致君　ただいま\n", // 一般語 2 つ
		"○山田君　ただいま\n",   // 姓だけ（3 字未満）
		"○佐藤君の質問に\n",    // 「君」の後が空白でない
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKunInBodyTitlePrefix は、会議録の本文の「理事<氏名>君から、理事辞任の申し出があります」
// 「議員<氏名>君から辞表が提出されました」「小委員<氏名>君六月十八日委員辞任」「〔<氏名>君文書を提出〕」
// 「順次これを許します。<氏名>君。」の氏名を拾うことを確認する。姓・名の片側は辞書にあることを要求するので、
// 「理事会君から」「議長君から」のような語は拾わない。
func TestKunInBodyTitlePrefix(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"理事続花子君から、理事辞任の申し出があります。\n", "続花子"},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"去る十五日、議員田中昶君から辞表が提出されました。\n", "田中昶"},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"小委員鈴木一郎君六月十八日委員辞任につき、その補欠として\n", "鈴木一郎"},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"委員長田中美咲君から報告を聴取した。\n", "田中美咲"},             // 「委員」+「長田中美咲」と読まない。jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"〔高橋健太君文書を提出〕\n", "高橋健太"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"質疑の申し出がありますので、順次これを許します。伊藤直樹君。\n", "伊藤直樹"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name-role-label"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"理事会君から\n",
		"ただいまの議長君から\n",
		"理事全会一致君から\n",
		"〔委員長君文書を提出〕\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestLetterSpacedNameWideGap は、判決書の当事者欄で PDF の均等割付により字間が 9 個以上の空白に広がった
// 氏名（「同訴訟代理人弁護士      <1 字>      <1 字> …」「裁判官    <1 字>   <1 字>   <名 3 字>」）を拾う
// ことを確認する。辞書で分割できない字の並び・行末まで続かない行は拾わない。
func TestLetterSpacedNameWideGap(t *testing.T) {
	d := newDetector(t, "")
	spaced := func(s, gap string) string { return strings.Join(strings.Split(s, ""), gap) }
	tests := []struct{ text, want string }{
		{"同訴訟代理人弁護士             " + spaced("田中美咲", "           ") + "\n", spaced("田中美咲", "           ")},
		{"裁判官    田       中   真由子\n", "田       中   真由子"},
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name-role-label"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"同訴訟代理人弁護士             " + spaced("総務企画", "           ") + "\n",
		"裁判官             " + spaced("田中美咲", "           ") + "     ほか\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestCSVAddressColumnBuildingTail は、CSV の住所の列の値で番地の直後にビル名・階が地続きで続く形
// （施術所・美容所の一覧の「<市><区><町名><n>丁目<n>番<n>号1F」）を拾うことを確認する。範囲は建物名・階まで
// 含める（従来の行単位の住所パターンが「…<n>号<マンション名><n>号」まで拾っていたのと揃え、部屋番号を残さない）。
func TestCSVAddressColumnBuildingTail(t *testing.T) {
	d := newDetector(t, "")
	content := "施設名称,施設所在地,施設ビル名,開設者法人名,開設者法人住所\n" +
		"架空美容室,福岡市中央区天神一丁目99番99号１Ｆ,,株式会社架空,福岡市東区箱崎三丁目99番99号架空ビル５階\n" + // jp-pii-detector:ignore（合成ケース。番地・ビル名は架空）
		"架空美容室,福岡市中央区大名1-99-99架空ビル2階,,,\n" // jp-pii-detector:ignore（合成ケース）
	want := []string{"福岡市中央区天神一丁目99番99号１Ｆ", "福岡市東区箱崎三丁目99番99号架空ビル５階", "福岡市中央区大名1-99-99架空ビル2階"} // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, want) {
		t.Errorf("building tail: got %q, want %q", got, want)
	}
	// 実在しない市区町村は、ビル名が続いても拾わない。
	content = "施設名称,施設所在地\n架空美容室,架空市架空町99番99号１Ｆ\n"
	if got := ruleMatches(d, "b.csv", content, "jp-address"); len(got) != 0 {
		t.Errorf("unknown municipality: got %q, want none", got)
	}
}

// TestCSVAddressColumnMultilineHeaderAndSecchiBasho は、見出しのセルに改行がある CSV（「"燃料\n種類①"」）の
// 住所の列と、危険物施設の一覧の「設置場所-1」の列の住所を拾うことを確認する。
func TestCSVAddressColumnMultilineHeaderAndSecchiBasho(t *testing.T) {
	d := newDetector(t, "")
	content := "事業場名,所在地,\"燃料\n種類①\",規模\n" +
		"架空工場,静岡市葵区追手町99-9,A重油,1\n" // jp-pii-detector:ignore（合成ケース。番地は架空）
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"静岡市葵区追手町99-9"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("multiline header: got %q", got)
	}
	content = "施設区分(施設)名,設置施設名(施設),設置場所-1,休止中\n" +
		"給油取扱所,架空石油株式会社,牧之原市静波9999番地9,\n" // jp-pii-detector:ignore（合成ケース。番地は架空）
	if got := ruleMatches(d, "b.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"牧之原市静波9999番地9"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("secchi basho: got %q", got)
	}
	// 見出しが住所の列でなければ拾わない（列の文脈の無い都道府県なしの住所は既定モードの対象外）。
	content = "事業場名,備考,\"燃料\n種類①\",規模\n架空工場,静岡市葵区追手町99-9,A重油,1\n" // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "c.csv", content, "jp-address"); len(got) != 0 {
		t.Errorf("non-address column: got %q, want none", got)
	}
}

// TestHighRecallAddressReportTitle は、高再現率の住所が報告書・叢書の名前（「<市>文化財調査概要<年>－<n>」）を
// 住所と読まないことを確認する。実在の住所は引き続き拾う。
func TestHighRecallAddressReportTitle(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{
		"シリーズ名：高槻市文化財調査概要１９９９－１\n",
		"交野市埋蔵文化財調査報告１９９９－２\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address-high-recall"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "設置場所 牧之原市静波9999番地9\n", "jp-address-high-recall"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。番地は架空）
		t.Errorf("real address: got %q, want 1", got)
	}
}

// TestCSVAddressColumnBanchiNotCut は、番地の後ろを緩めたことで「<n>番<n>－<n>号」「<n>番地の<n>」の番地が
// 途中（「<n>」）で切れないことを確認する（2026-12-09 の修正の途中で、施術所の一覧の CSV で実測した範囲の切れ）。
func TestCSVAddressColumnBanchiNotCut(t *testing.T) {
	d := newDetector(t, "")
	content := "施設名称,施設所在地\n" +
		"架空院,福岡市博多区東月隈三丁目99番9－999号\n" + // jp-pii-detector:ignore（合成ケース。番地は架空）
		"架空院,福岡市博多区住吉二丁目9番9号999\n" + // jp-pii-detector:ignore（合成ケース）
		"架空院,静岡市葵区日出町9番地の9\n" // jp-pii-detector:ignore（合成ケース）
	want := []string{"福岡市博多区東月隈三丁目99番9－999号", "福岡市博多区住吉二丁目9番9号999", "静岡市葵区日出町9番地の9"} // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestCSVAddressColumnTailNotes は、CSV の住所の列の値で番地の後ろに付く注記（「ほか」「付近」「先」・地番の並び）を
// 範囲に含めないことを確認する。
func TestCSVAddressColumnTailNotes(t *testing.T) {
	d := newDetector(t, "")
	content := "名称,所在地\n" +
		"架空遺跡,宮崎県都城市梅北町9999-9ほか\n" + // jp-pii-detector:ignore（合成ケース。地番は架空）
		"架空地点,鹿児島県奄美市名瀬久里町99-99付近\n" + // jp-pii-detector:ignore（合成ケース）
		"架空遺跡,宮崎県宮崎市大字跡江9999-9/9999-8\n" // jp-pii-detector:ignore（合成ケース）
	want := []string{"宮崎県都城市梅北町9999-9", "鹿児島県奄美市名瀬久里町99-99", "宮崎県宮崎市大字跡江9999-9"} // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestKunInBodyChainedTitle は、役割の語が続く「委員議長<氏名>君。」「<法人>理事長<氏名>君、」で、役割の語の一部を
// 氏名に含めないことを確認する。
func TestKunInBodyChainedTitle(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"同日、裁判官訴追委員議長続花子君。\n", "続花子"},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空機構理事長田中昶君、日本架空協会会長\n", "田中昶"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name-role-label"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
}
