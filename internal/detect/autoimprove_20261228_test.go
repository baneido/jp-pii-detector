package detect

import (
	"reflect"
	"strings"
	"testing"
)

// 2026-12-28 の公開文書 2,998 件の確認（検出器と無関係に選んだ場所の人手の正解と、検出の無い氏名の形の読み取り）で見つけた
// 見逃し・誤検出の「形」を、合成値だけで再現したケース。氏名は架空の定番名の組み合わせ、番号・団体名は架空の値。

// TestWeakCueNames20261228 は、見出し・クレジット・配役・図書の一覧などの氏名を既定モードで拾うことを確認する。
// 著者・選手・出演者・議員の氏名は、公表されていても生存する個人を識別でき、個人情報に当たる。
func TestWeakCueNames20261228(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, want string }{
		{"架空の図鑑            佐藤 花子∥著           架空社", "佐藤 花子"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空大・鈴木一郎「架空の発言です」", "鈴木一郎"},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"KAKUU・田中 美咲、約2か月ぶりに架空の番組へ", "田中 美咲"},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太、架空の写真を大量公開した", "高橋健太"},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"伊藤直樹が架空の舞台を降板した", "伊藤直樹"},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲さん架空の治療を語る理由とは", "田中美咲"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の設計者・鈴木一郎に聞く、色の使い方", "鈴木一郎"},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の題名はどうなる。佐藤花子「架空の発言」", "佐藤花子"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"・伊藤直樹（2025）「架空の論文」", "伊藤直樹"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"撮影／架空堂　モデル／田中美咲　構成／架空堂", "田中美咲"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"EDITOR: 高橋健太", "高橋健太"},                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"Percussion [LPC] – 鈴木一郎 (曲: A2)", "鈴木一郎"},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲（以下、田中）：架空の話です", "田中美咲"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋　健太　架空市議会議員", "高橋　健太"},                          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"         班 長 高橋   健太", "高橋   健太"},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の守備を支えた伊藤直樹らが出場した", "伊藤直樹"},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の武将（演・鈴木一郎）の場面", "鈴木一郎"},                        // jp-pii-detector:ignore（合成ケース。俳優の架空の氏名）
		{"【架空】エース高橋健太が決勝の一球", "高橋健太"},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空高の伊藤直樹投手が救援に立った", "伊藤直樹"},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲の妻・佐藤花子、架空の装い", "佐藤花子"},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"— 鈴木一郎｜KAKUU代表 (@kakuu_dummy)", "鈴木一郎"},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"（田中美咲）", "田中美咲"},                                  // jp-pii-detector:ignore（合成ケース。架空の署名）
		{"架空役：高橋健太さん", "高橋健太"},                              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"俳優の伊藤直樹と架空の歌手", "伊藤直樹"},                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"KAKUU鈴木一郎、架空の試験の結果を発表", "鈴木一郎"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の会社で働く意義~佐藤花子~", "佐藤花子"},                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太（心理学博士）", "高橋健太"},                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲の架空改善教室", "田中美咲"},                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"優勝☆伊藤直樹（右）／高橋健太（架空クラブ）", "伊藤直樹"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"優勝☆伊藤直樹（右）／高橋健太（架空クラブ）", "高橋健太"},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"当　999　鈴木　一郎　65　無前", "鈴木　一郎"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"準決勝　高橋健太くん伊藤直樹くんペアに勝利", "高橋健太"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の罪に問われた鈴木一郎被告の公判", "鈴木一郎"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲オフィシャルサイト", "田中美咲"},                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"毛糸役を佐藤花子、御城役を架空堂が担当", "佐藤花子"},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"左から鈴木一郎さん、佐藤さくらさん、高橋健太さん", "佐藤さくら"},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		got := ruleMatches(d, "f.txt", tt.text+"\n", "person-name-role-label")
		found := strings.Contains("|"+strings.Join(got, "|")+"|", "|"+tt.want+"|")
		if !found {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"注文：山田太郎",            // jp-pii-detector:ignore（合成ケース。配役でない項目名は対象外）
		"service-name: 鈴木一郎", // jp-pii-detector:ignore（合成ケース。人物でないキー）
		"高橋健太さん",             // jp-pii-detector:ignore（合成ケース。敬称だけの行は高再現率の範囲）
		"名誉会長・鈴木一郎が、架空の地で永眠しました。",        // jp-pii-detector:ignore（合成ケース。亡くなった人）
		"俳優が演じる伊藤直樹は、架空の街で暮らす",           // jp-pii-detector:ignore（合成ケース。登場人物）
		"主人公・高橋健太が架空の街へ向かう",              // jp-pii-detector:ignore（合成ケース。登場人物）
		"幕末・榎本武揚が立て籠もった架空の城",             // 歴史上の人物
		"体験講座【真砂中央】の案内",                  // 地区の名前
		"架空の大会 芝 中距離",                    // 距離の区分
		"#東洋大",                           // 大学の略称
		"二十一世紀 架空の実践運動を続ける町です",           // 一般語
		"朝日に照らされる阿蘇五岳を見ようと集まる",           // 山の名前
		"桐生第一・架空の投手が入部",                  // 学校の名前
		"今回の商談では市場開拓も進めた。三条大路が見えた",       // 一般語・道路
		"株式会社架空・山形中央が初戦に臨む",              // 学校の名前
		"架空の展示は江戸時代からのもの、室町時代が中心",        // 時代の名前
		"架空の題名 高麗青磁 鎬の茶碗を紹介しています架空の説明です", // 焼き物の種類
	} {
		if got := ruleMatches(d, "f.txt", text+"\n", "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: 氏名でない値か、対象にしない形を検出した: %q", text, got)
		}
	}
}

// TestNumberedLineup20261228 は、「<背番号> <氏名>」の行が続く選手一覧から氏名を拾い、番号つきの地名・手順の一覧は拾わないことを
// 確認する。
func TestNumberedLineup20261228(t *testing.T) {
	d := newDetector(t, "")
	lineup := "GK\n1 鈴木一郎\nDF\n4 高橋健太\n7 マイケル・カクウ\n35 伊藤直樹\nMF\n6 田中美咲\n"                                                                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got, want := ruleMatches(d, "f.txt", lineup, "person-name"), []string{"鈴木一郎", "高橋健太", "伊藤直樹", "田中美咲"}; !reflect.DeepEqual(got, want) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("got %q, want %q", got, want)
	}
	for _, text := range []string{
		"1 新宿中央\n2 渋谷中央\n3 池袋駅前\n4 高松中央\n",         // 地名の順位表
		"1 材料準備\n2 下味調理\n3 加熱調理\n4 盛付完成\n",         // 手順
		"1 鈴木一郎\n2 架空広場\n3 市民会館\n4 中央図書\n5 架空公園\n", // jp-pii-detector:ignore（合成ケース。氏名が 1 つだけの一覧）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestSpacedPhoneAndSentenceAddress20261228 は、ラベルの後ろの空白だけで区切った電話番号と、文の中の「<都道府県><市><町><番地>です」を
// 拾うことを確認する。
func TestSpacedPhoneAndSentenceAddress20261228(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "電話: 03 0000 0000\n", "jp-phone-number"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("got %q, want 1 件", got)
	}
	if got := ruleMatches(d, "f.txt", "表の値 03 0000 0000\n", "jp-phone-number"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。ラベルの無い数字の並び）
		t.Errorf("got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "会場は東京都千代田区架空町999です。\n", "jp-address"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の番地）
		t.Errorf("got %q, want 1 件", got)
	}
	if got := ruleMatches(d, "f.txt", "東京都千代田区架空町の人口は999です。\n", "jp-address"); len(got) != 0 {
		t.Errorf("got %q, want none", got)
	}
}
