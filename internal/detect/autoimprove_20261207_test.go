package detect

import (
	"reflect"
	"testing"
)

// 2026-12-07 の公開文書 1,872 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 179 個と、
// 検出の層別サンプル）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。氏名は架空の
// 組み合わせ、住所の町名・番号は架空の値で、収集した文書の内容は使わない。

// TestTitledSpeakerParenLooseNames は、国会の会議録の職名つきの発言者ラベル「○国務大臣（<氏名>君）」で、
// 姓が一般語と同じ字（姓の辞書に無い）・名が 1 字で一般語と同じ字の氏名を拾うことを確認する
// （会議録の発言者は議員・国務大臣・説明員などの特定の個人で、個人情報に当たる）。
func TestTitledSpeakerParenLooseNames(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○国務大臣（石段誠君）　お答えします。\n", "石段誠"},    // jp-pii-detector:ignore（合成ケース。一般語の「石段」を姓にした架空の氏名）
		{"○説明員（山田能君）　申し上げます。\n", "山田能"},     // jp-pii-detector:ignore（合成ケース。名が 1 字の一般語）
		{"○議長（石段誠君）　これより会議を開きます。\n", "石段誠"}, // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		if got := roleLabelMatches(d, tt.text); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	// 組織名・一般語・職名で終わる語・職名の無いラベルの括弧は拾わない。
	for _, text := range []string{
		"○国務大臣（内閣府君）　お答えします。\n",
		"○議長（本日休会君）\n",
		"○委員長（事務局長君）\n",
		"○（石段誠君）\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestTitleGluedKunDeputyChair は、参議院の委員長報告の「提出者衆議院<委員会>委員長代理<氏名>君より」の
// 氏名を拾うことを確認する。姓だけは拾わない。
func TestTitleGluedKunDeputyChair(t *testing.T) {
	d := newDetector(t, "")
	text := "　委員会におきましては、提出者衆議院架空対策特別委員長代理山田太郎君より趣旨説明を聴取した後\n"                       // jp-pii-detector:ignore（合成ケース。架空の定番名）
	if got := roleLabelMatches(d, text); !reflect.DeepEqual(got, []string{"山田太郎"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("got %q", got)
	}
	if got := roleLabelMatches(d, "　提出者衆議院架空対策特別委員長代理山田君より趣旨説明を聴取\n"); len(got) != 0 {
		t.Errorf("surname only: got %q, want none", got)
	}
}

// TestCSVAddressColumn は、CSV の見出しが「実施施設住所」「所在地_連結表記」の列の、都道府県の無い住所と
// 番地が数字だけの住所を jp-address として拾うことを確認する（施設・事業所の所在地はこのプロジェクトの
// 住所の定義に当たる）。実在しない市区町村・見出しが住所でない列・住所の一部だけの列は拾わない。
func TestCSVAddressColumn(t *testing.T) {
	d := newDetector(t, "")
	content := "市区町村コード,教室名,実施施設名,実施施設住所,受講料\n" +
		"000000,架空教室,架空会館,横浜市中区架空町1-2-3 ※郵便不可,0\n" +
		"000000,架空教室,架空会館,架空市架空町1-2-3,0\n"
	if got := ruleMatches(d, "a.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"横浜市中区架空町1-2-3"}) {
		t.Errorf("label column: got %q", got)
	}
	content = "名称,所在地_連結表記,所在地_町字,備考\n" +
		"架空センター,京都府綾部市架空町9,架空町9,京都府綾部市架空町9\n"
	if got := ruleMatches(d, "b.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"京都府綾部市架空町9"}) {
		t.Errorf("bare number: got %q", got)
	}
	// 拡張子が .csv でなければ列の文脈は無い。
	if got := ruleMatches(d, "b.txt", content, "jp-address"); len(got) != 0 {
		t.Errorf("txt: got %q, want none", got)
	}
}

// TestCSVSerialNumberColumn は、見出しが「NO」の列（行の通し番号）の 10 桁の番号を、同じ行の別の列の
// 「介護保険」で介護保険の被保険者番号と読まないことを確認する（オープンデータのカタログ CSV で実測した
// 偽陽性。カタログの行番号は個人の番号ではない）。
func TestCSVSerialNumberColumn(t *testing.T) {
	d := newDetector(t, "")
	for _, head := range []string{"NO", "No.", "no"} {
		content := "団体コード," + head + ",都道府県名,データ名称\n" +
			"000000,1234567890,架空県,【架空県】介護保険指定事業所・施設一覧\n"
		if got := ruleMatches(d, "c.csv", content, "jp-kaigo-insurance"); len(got) != 0 {
			t.Errorf("%s: got %q, want none", head, got)
		}
	}
}

// TestKunInlineKara は、両院協議会の報告の「協議委員の<氏名>君、<氏名>君から、また、…」の「君から」の
// 氏名を拾うことを確認する。姓だけの「<姓>君から」は拾わない。
func TestKunInlineKara(t *testing.T) {
	d := newDetector(t, "")
	text := "　協議委員の山田太郎君、佐藤花子君から、また、衆議院側の鈴木一郎君から、それぞれ\n" // jp-pii-detector:ignore（合成ケース。架空の定番名）
	want := []string{"山田太郎", "佐藤花子", "鈴木一郎"}             // jp-pii-detector:ignore（合成ケース）
	if got := roleLabelMatches(d, text); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := roleLabelMatches(d, "　協議委員の山田君から、また、\n"); len(got) != 0 {
		t.Errorf("surname only: got %q, want none", got)
	}
}

// TestCreditListNames は、研究業績の一覧の「発表者：<氏名>、<氏名>、…」「著者名：<氏名>, <氏名>,」の
// 2 人目以降の共同発表者・共著者の氏名を拾うことを確認する（1 人目だけ拾えていた）。学会名・研究会名や、
// ラベルの無い行の読点の並びは拾わない。
func TestCreditListNames(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"発表者：山田太郎、佐藤花子、鈴木一郎、田中　美咲、\n", []string{"山田太郎", "佐藤花子", "鈴木一郎", "田中　美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"著者名：伊藤直樹, 山田花子,\n", []string{"伊藤直樹", "山田花子"}},                            // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		if got := roleLabelMatches(d, tt.text); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"発表者：日本架空学会、架空研究会、\n",
		"参加団体、山田太郎、佐藤花子、\n", // jp-pii-detector:ignore（合成ケース。ラベルの無い行）
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestHighRecallKanjiAddressParticle は、高再現率の漢数字番地の住所が、市区町村の直後の助詞「で」を挟んだ本文
// （「<市>で一番古い」「<村>でイギリス型の一号」）を住所と読まないことを確認する。漢数字の番地の住所は従来どおり拾う。
func TestHighRecallKanjiAddressParticle(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{
		"自然の山を利用した山城で、架空市で一番古い城跡の一つであり\n",
		"発電会社が架空村でイギリス型の一号炉を建設した\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "所在地：渋谷区架空一丁目十九番十一号\n", "jp-address"); len(got) != 1 {
		t.Errorf("kanji banchi: got %q, want 1", got)
	}
}

// TestCSVContactPersonColumn は、CSV の見出しが「連絡先担当者」「代表者」の列の個人の氏名を、「法人名」列と
// 同じ厳しい姓名辞書の検証で拾うことを確認する。団体名・「なし」は拾わない。
func TestCSVContactPersonColumn(t *testing.T) {
	d := newDetector(t, "")
	content := "教室名,連絡先担当者,連絡先電話番号\n" +
		"架空にほんごクラス,山田　太郎,なし\n" + // jp-pii-detector:ignore（合成ケース。架空の定番名）
		"架空日本語の会,架空国際交流協会,なし\n" +
		"架空クラス,なし,なし\n"
	if got := ruleMatches(d, "d.csv", content, "person-name"); !reflect.DeepEqual(got, []string{"山田　太郎"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("got %q", got)
	}
}
