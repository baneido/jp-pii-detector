package detect

import (
	"reflect"
	"strings"
	"testing"
)

// 2026-12-27 の公開文書 3,853 件の確認（検出器と無関係に選んだ 620 か所の人手の正解、検出の層別サンプル、姓名辞書に割れるのに
// 検出の無い所の読み取り）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。氏名は架空の定番名の組み合わせ、番号・
// 団体名は架空の値。収集した文書の内容は使わない。

func nameMatches20261227(d *Detector, file, text string) []string {
	return ruleMatches(d, file, text, "person-name")
}

// TestWeakCueNames20261227 は、手がかりが弱い形でも、姓・名とも辞書にある 4 字以上の氏名を既定モードで拾うことを確認する。
// 出演者・著者・選手・教員の氏名は、公表されていても生存する個人を識別でき、個人情報に当たる。
func TestWeakCueNames20261227(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, want string }{
		{"架空楽団KAKUU佐藤花子さんが新大使に就任！", "佐藤花子"},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"劇団「架空組」鈴木一郎さん（99回生）が寄稿", "鈴木一郎"},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【高橋健太さん特別インタビュー】架空の手段", "高橋健太"},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の投票の1位は田中美咲、2位は未定", "田中美咲"},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"KAKUU1の伊藤直樹などが同じくらいの身長です。", "伊藤直樹"},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"娘役の田中美咲の現在の姿", "田中美咲"},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木一郎「架空の発言です」", "鈴木一郎"},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"副編集長 / 高橋 健太", "高橋 健太"},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空賞受賞、伊藤直樹×高橋健太『架空の門』の写真を公開", "伊藤直樹"},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空賞受賞、伊藤直樹×高橋健太『架空の門』の写真を公開", "高橋健太"},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"・架空の治療の衛生管理/鈴木一郎", "鈴木一郎"},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中 美咲\t准教授\t博士", "田中 美咲"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太 （たかはし けんた）", "高橋健太"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"投稿が拡散した理由を解説します。（鈴木一郎） 続きはこちら", "鈴木一郎"},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"伊藤直樹（野球）の談話", "伊藤直樹"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子（架空ボーカルスクール）をフォロー", "佐藤花子"},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"監督\t鈴木一郎", "鈴木一郎"},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"9/99-99 高橋健太 監督ワークショップ", "高橋健太"},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"新番組の主人公役は伊藤直樹", "伊藤直樹"},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"甲７   鈴木一郎「架空の報告書」", "鈴木一郎"},                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空市議会議員　高橋健太", "高橋健太"},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空役　田中美咲　Misaki TANAKA - Soprano", "田中美咲"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【著者プロフィール：伊藤直樹】", "伊藤直樹"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木一郎について", "鈴木一郎"},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲のジャーナルクラブ", "田中美咲"},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太が架空チームと契約｜取引一覧", "高橋健太"},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"途中出場のFW伊藤直樹が決めた", "伊藤直樹"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木一郎 ラグビー", "鈴木一郎"},                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋　健太 – 架空のサイト", "高橋　健太"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空公演 セッションピアニスト佐藤花子", "佐藤花子"},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		got := nameMatches20261227(d, "f.txt", tt.text+"\n")
		if !strings.Contains("|"+strings.Join(got, "|")+"|", "|"+tt.want+"|") {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"総務大臣の佐藤大臣×架空大臣で議論を続ける",        // jp-pii-detector:ignore（合成ケース。姓 + 職名）
		"入場自由「架空の催し」",                  // jp-pii-detector:ignore（合成ケース。辞書の姓・名に割れるが氏名ではない）
		"江戸時代のコレクション",                  // jp-pii-detector:ignore（合成ケース。時代の名前）
		"山田太郎×佐藤花子",                    // jp-pii-detector:ignore（合成ケース。2 人だけの行は既定では報告しない）
		"田中美咲さん",                       // jp-pii-detector:ignore（合成ケース。敬称だけの行は高再現率の範囲）
		"新番組の主人公・高橋健太が出演する回",           // jp-pii-detector:ignore（合成ケース。登場人物）
		"作家・鈴木一郎の足跡×架空の展示を見る",          // jp-pii-detector:ignore（合成ケース。亡くなった人の回顧）
		"1位は架空製品、2位は未定",                // jp-pii-detector:ignore（合成ケース。製品名）
		"架空の会合で高野連さんの資料を配る",            // 団体の略称
		"公式ホームページ\t古宇利島公式ホームページ",       // 島の名前
		`{"name":"岡山発","group":"岡山発"}`, // 出発地
		"架空花子（CV:架空声子さん）、佐藤花子（CV:架空声子さん）、鈴木一郎（CV:架空声太さん）、高橋健太（CV:未定）", // jp-pii-detector:ignore（合成ケース。登場人物）
		"高松中央のアクセス",          // jp-pii-detector:ignore（合成ケース。地名）
		"メンバーは佐藤さん(架空文理)、ほか", // jp-pii-detector:ignore（合成ケース。学校名）
	} {
		if got := nameMatches20261227(d, "f.txt", text+"\n"); len(got) != 0 {
			t.Errorf("%q: 氏名でない値か、対象にしない形を検出した: %q", text, got)
		}
	}
}

// TestNameRuns20261227 は、文の中に並ぶ氏名の列、空白だけで並ぶ出演者の列、判決書の 2 人目以降の代理人を拾うことを確認する。
func TestNameRuns20261227(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"上映会に主演の佐藤花子、鈴木一郎、田中美咲、高橋健太が来場", []string{"佐藤花子", "鈴木一郎", "田中美咲", "高橋健太"}},                                                                                                               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の会見では鈴木一郎、田中美咲、高橋健太らが質問した", []string{"鈴木一郎", "田中美咲", "高橋健太"}},                                                                                                                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木一郎・高橋健太が当時を振り返る", []string{"鈴木一郎", "高橋健太"}},                                                                                                                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空公園、中央広場、市民会館などを回る", nil},                                                                                                                                                              // jp-pii-detector:ignore（合成ケース。施設の列）
		{"鈴木一郎　田中美咲　高橋健太（架空組）　伊藤直樹", []string{"鈴木一郎", "田中美咲", "高橋健太", "伊藤直樹"}},                                                                                                                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高松中央　江戸時代　入場自由　架空広場", nil},                                                                                                                                                              // jp-pii-detector:ignore（合成ケース。氏名でない語の列）
		{"    同訴訟代理人弁護士      佐   藤   花   子\n\n                  鈴       木   一   郎\n                  高       橋   健   太\n以上", []string{"佐   藤   花   子", "鈴       木   一   郎", "高       橋   健   太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"    架空の見出し      あり\n                  鈴       木   一   郎\n", nil},                                                                                                                        // jp-pii-detector:ignore（合成ケース。資格の行が前に無い）
	} {
		if got := nameMatches20261227(d, "f.txt", tt.text+"\n"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestProductIDsNotCards20261227 は、ネットショップの商品 ID の並びをカード番号として報告しないことと、単独の番号・カンマ区切りの
// 表のカード番号はこれまでどおり拾うことを確認する。値は検査用数字だけを合わせた架空の番号。
func TestProductIDsNotCards20261227(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		`"variant_ids":[36990123456782,36990123489544,36990123522302]`, // jp-pii-detector:ignore（合成ケース。架空の商品 ID）
		`99,36990123456782,36990123489544,`,                            // jp-pii-detector:ignore（合成ケース。架空の商品 ID）
		`{"id":36990123456782,"title":"Default Title"}`,                // jp-pii-detector:ignore（合成ケース。架空の商品 ID）
	} {
		if got := ruleMatches(d, "f.txt", text+"\n", "credit-card"); len(got) != 0 {
			t.Errorf("%q: 商品 ID をカード番号として検出した: %q", text, got)
		}
	}
	for _, text := range []string{
		"カード番号 36990123456782",      // jp-pii-detector:ignore（合成ケース。架空のカード番号）
		"会員,36990123456782,2027/01", // jp-pii-detector:ignore（合成ケース。架空のカード番号）
	} {
		if got := ruleMatches(d, "f.txt", text+"\n", "credit-card"); len(got) != 1 {
			t.Errorf("%q: got %q, want 1 件", text, got)
		}
	}
}

// TestPostalBeforePrefecture20261227 は、〒もラベルも無いが、直後に都道府県と市区町村が続く郵便番号を拾うことを確認する。
func TestPostalBeforePrefecture20261227(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "所在地：100-0001　東京都千代田区架空町9-9\n", "jp-postal-code"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。公共施設の番号と架空の番地）
		t.Errorf("got %q, want 1 件", got)
	}
	for _, text := range []string{"型番 100-0001 東京都内で販売", "0120-100-0001 東京都千代田区"} { // jp-pii-detector:ignore（合成ケース。型番と電話番号の一部）
		if got := ruleMatches(d, "f.txt", text+"\n", "jp-postal-code"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}
