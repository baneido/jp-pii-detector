package detect

import (
	"reflect"
	"testing"
)

// 2026-12-13 の公開文書 3,412 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 129 個、検出の
// 層別サンプル 166 件ほか）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。
// 氏名は架空の定番名の組み合わせ、法人名・番地・番号は架空の値。収集した文書の内容は使わない。

// TestMinisterCreditLabNames20261213 は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 大臣・団体の役員・著者・教員の氏名は生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestMinisterCreditLabNames20261213(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 「<氏名><省>大臣」
		{"要望書を山田太郎厚生労働大臣（代理）に手渡しました。\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 団体の職名 + 空白なしの氏名 + 括弧・句点
		{"架空連絡会代表幹事佐藤花子（ＮＰＯ架空協議会理事長）、架空クラブ役員鈴木一郎。\n", []string{"佐藤花子", "鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"事務局長高橋健太（架空法人）\n", []string{"高橋健太"}},                                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 宗教法人の代表者
		{"代表役員 山田太郎就任。架空寺貫主　佐藤花子により本堂を再建。\n", []string{"山田太郎", "佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 1〜2 字の役割のラベル
		{"著：山田　太郎\n", []string{"山田　太郎"}},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"文：佐藤花子\n", []string{"佐藤花子"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"写真／鈴木 一郎\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"著：凪原　美咲\n", []string{"凪原　美咲"}},  // jp-pii-detector:ignore（合成ケース。姓の辞書に無い 2 字 + 定番の名）
		// 氏名の後ろの「著」
		{"「架空の故郷を歩く｣ 山田太郎･著(架空書房)／｢架空ものがたり」\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤 花子(著)\n", []string{"佐藤 花子"}},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木一郎 著\n", []string{"鈴木一郎"}},                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 名がひらがなの氏名 + 所属 + 職名
		{"「架空の対策」高橋ゆかり・架空大学総合研究センター教授・プロジェクト代表\n", []string{"高橋ゆかり"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 研究室の名前
		{"【山田太郎 研究室】架空大学社会学部\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子研究室\n", []string{"佐藤花子"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 縦書き用のコロン（PDF から取り出したプレスリリース）
		{"株式会社架空（本社︓東京都千代田区、代表取締役社長︓山田太郎、以下架空）は、\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"本日は、山田厚生労働大臣に、所信についてお尋ねします。\n", // 「<姓>厚生」+「労働大臣」ではない
		"山田元総務大臣の地元\n",        // 「元」は名ではない
		"「長谷山厚生労働大臣と面会」を掲載\n", // 3 字の姓
		"山田外務大臣は会見で述べた。\n",    // 姓だけ
		"役員報酬等。\n",            // 一般語
		"事務局長会議（第 3 回）\n",     // 会議体
		"代表役員 就任\n",           // 氏名なし
		"注文：山田太郎\n",           // 「文：」ではない（注文）
		"構成：山田 事務所\n",         // 組織
		"写真：編集部 一同\n",         // 一般語
		"文：東京 支社\n",           // 地名 + 一般語
		"東京大学 著\n",            // 組織
		"私たち架空大学教授\n",         // 代名詞
		"物理化学研究室\n",           // 分野名
		"山田研究室\n",             // 姓だけ
		"応用 化学 研究室\n",         // 分野名
		"山田太郎さん\n",            // jp-pii-detector:ignore（合成ケース。架空の氏名。敬称だけの手がかりは高再現率モードだけ）
		"共著論文：架空の研究（第 2 報）\n", // 氏名なし
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestAddressLabelSpacesAndHonsha20261213 は、ラベルの後ろが空白 2 個以上（PDF の表）の所在地と、「本社：」の後ろの
// 所在地で、番地が数字だけ・町名との間に空白 1 つの形を拾うことを確認する（工業団地の所在地で実測した見逃し）。
// 事業所の所在地は、このプロジェクトの jp-address の定義（表記）に当たる。
func TestAddressLabelSpacesAndHonsha20261213(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"住所         岩手県盛岡市架空工業団地 100\n", "岩手県盛岡市架空工業団地 100"},         // jp-pii-detector:ignore（合成ケース。架空の番地）
		{"株式会社架空 （本社：岩手県盛岡市架空団地 10、代表取締役：山田太郎）は、\n", "岩手県盛岡市架空団地 10"}, // jp-pii-detector:ignore（合成ケース。架空の番地・氏名）
		// 数字と「番」「号」「丁目」の間に空白が入る PDF の所在地は、番地の終わりまでを範囲にする
		{" (2) 所在地            千代田区架空町四丁目 9 番 99 号\n", "千代田区架空町四丁目 9 番 99 号"},   // jp-pii-detector:ignore（合成ケース。架空の番地）
		{"  所在地         千代田区架空町 9 丁目 9－99\n", "千代田区架空町 9 丁目 9－99"},             // jp-pii-detector:ignore（合成ケース。架空の番地）
		{" 本   店    〒100－0001 千代田区架空町 9 丁目 9 番 ９ 号\n", "千代田区架空町 9 丁目 9 番 ９ 号"}, // jp-pii-detector:ignore（合成ケース。架空の番地）
		{"〒100-0001 東京都千代田区架空台 9 丁目 99 番地\n", "東京都千代田区架空台 9 丁目 99 番地"},         // jp-pii-detector:ignore（合成ケース。架空の番地）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-address"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"本社：岩手県盛岡市架空工業団地 100社が立地\n", // 数え方（番地でない）
		"住所 岩手県盛岡市の人口 100\n",        // ラベルの後ろの空白が 1 つ・町名でない
		"本社機能：東京都中央区 100\n",         // ラベルでない
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestCSVSplitAddressColumns20261213 は、住所が「所在地_市区町村」「所在地_町字」「所在地_番地以下」の列に分かれた
// CSV（自治体標準オープンデータセット）で、番地以下の列の値を jp-address として報告することを確認する。
// 市区町村 + 町字が実在しない行、番地の形でない値は報告しない。
func TestCSVSplitAddressColumns20261213(t *testing.T) {
	d := newDetector(t, "")
	content := "全国地方公共団体コード,ID,名称,所在地_都道府県,所在地_市区町村,所在地_町字,所在地_番地以下,緯度\n" +
		"131016,1,架空交番,東京都,千代田区,丸の内,999番地9,35.0\n" + // jp-pii-detector:ignore（合成ケース。架空の番地）
		"131016,2,架空公園,東京都,千代田区,霞が関,99-99-99,35.0\n" + // jp-pii-detector:ignore（合成ケース。架空の番地）
		"131016,3,架空広場,東京都,千代田区,架空町,5,35.0\n" + // 実在しない町字
		"131016,4,架空会館,東京都,千代田区,丸の内,未定,35.0\n" + // 番地でない
		"131016,5,架空倉庫,東京都,,丸の内,7,35.0\n" // 市区町村が空
	if got := ruleMatches(d, "shisetsu.csv", content, "jp-address"); !reflect.DeepEqual(got, []string{"999番地9", "99-99-99"}) {
		t.Errorf("split columns: got %q", got)
	}
	// 町字の列の直後が番地以下の列でない表・市区町村の列の無い表は対象外。
	other := "名称,町字,備考,番地以下\n架空交番,丸の内,なし,999番地9\n"
	if got := ruleMatches(d, "other.csv", other, "jp-address"); len(got) != 0 {
		t.Errorf("non-adjacent columns: got %q, want none", got)
	}
}

// TestBankAccountAlnumHyphenPrefix20261213 は、「口座番号：<英字で始まる接頭辞>-<7 桁>」のように英字で始まる接頭辞 + ハイフンが付く
// 番号を銀行口座番号として報告しないことを確認する（番組の企画の ID で jp-bank-account の偽陽性として実測。
// 銀行の口座番号ではなく、個人に結びつく番号でもない）。接頭辞の無い番号は従来どおり拾う。
func TestBankAccountAlnumHyphenPrefix20261213(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "口座番号：X12-1203456　架空の企画\n", "jp-bank-account"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("prefixed: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "口座番号：1203456\n", "jp-bank-account"); !reflect.DeepEqual(got, []string{"1203456"}) { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("plain: got %q", got)
	}
}

// TestMournedNameWithTitle20261213 は、「<氏名>先生の急逝は」「<氏名>名誉教授 ご逝去」のように、直後の文面から
// 亡くなった人と分かる氏名を報告しないことを確認する（大学のお知らせで person-name-role-label の偽陽性として実測。
// 亡くなった人の氏名は、個人情報保護法の個人情報（生存する個人に関する情報）ではない）。
func TestMournedNameWithTitle20261213(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"山田太郎先生の急逝に、深い悲しみを覚えます。\n",          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"本学元学部長 佐藤花子名誉教授 ご逝去のお知らせ\n",        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"先日亡くなった鈴木一郎環境大臣は、その理念で取り組まれました。\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 逝去の語が続かない「<氏名>先生」「<氏名>名誉教授」は従来どおり拾う。
	if got := ruleMatches(d, "f.txt", "山田太郎先生の講演は、来月開催します。\n", "person-name"); !reflect.DeepEqual(got, []string{"山田太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("lecture: got %q", got)
	}
}
