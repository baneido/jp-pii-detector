package detect

import (
	"reflect"
	"testing"
)

// 2026-12-26 の公開文書 5,121 件の確認（検出器と無関係に選んだ 580 行の人手の正解、検出の層別サンプル 223 件、
// 姓名辞書に通るのに氏名の検出が無い所の読み取り）で見つけた見逃し・誤検出の「形」を、合成値だけで再現した
// ケース。氏名は架空の定番名の組み合わせ、番号・番地・団体名は架空の値。収集した文書の内容は使わない。

// TestNameCues20261226 は、職業・役職・催し・配役・制作の表示・研究室が手がかりの氏名と、名がかなの氏名を
// 既定モードで拾うことを確認する。公表されている氏名でも、生存する個人を識別でき、個人情報に当たる。
func TestNameCues20261226(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text, want string
	}{
		{"『架空食堂』山田太郎シェフ", "山田太郎"},                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"第9999地区　佐藤次郎ガバナー", "佐藤次郎"},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"講師は中小企業診断士の鈴木一郎さんで、参加費は無料です。", "鈴木一郎"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空法律事務所の弁護士の田中美咲（たなかみさき）です。", "田中美咲"},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"新作が話題の小説家・高橋健太が語る", "高橋健太"},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空楽団の専務理事 伊藤直樹が出演", "伊藤直樹"},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"○佐藤花子君　架空改革連合の佐藤花子です。", "佐藤花子"},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"　立憲架空・無所属の田中さくらです。", "田中さくら"},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"俳優・鈴木エリカさんへのインタビュー", "鈴木エリカ"},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空市立大学　田中さくら先生より提供", "田中さくら"},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲演じる「架空花子」の娘役", "田中美咲"},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"新曲の映像を公開　監督は高橋健太、架空の町で撮影", "高橋健太"},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子（架空役・子ども時代）", "佐藤花子"},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空ツアー 2027｜伊藤直樹 公演", "伊藤直樹"},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲BD2026", "田中美咲"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"翻訳／鈴木一郎", "鈴木一郎"},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"credit　text：佐藤花子　photo：ただし", "佐藤花子"},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"次号に続きます。（事務局　高橋健太）", "高橋健太"},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空のページ – 山田太郎（架空学）研究室", "山田太郎"},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中 美咲副理事長の書籍の案内", "田中 美咲"},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		got := ruleMatches(d, "f.txt", tt.text+"\n", "person-name")
		found := false
		for _, g := range got {
			found = found || g == tt.want
		}
		if !found {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"【生中継】第99回架空マラソン大会",              // 辞書の姓・名に割れるが氏名ではない
		"営業時間 10:00–19:00\n駐車場 有\nデザイナー", // 設備の表の値
		"長谷山氏に話を聞いた。執行役員の長谷山氏に",          // 姓だけ
		"名古屋市 公演",           // 地名
		"漫画家・山田太郎の足跡をたどる",    // jp-pii-detector:ignore（合成ケース。回顧の文で、亡くなった人）
		"生誕100年 作家・山田太郎の世界", // jp-pii-detector:ignore（合成ケース。回顧の文）
		"中村まで先生がお越しになります",   // 姓 + 助詞
		"田中さんさんと呼ばれた",       // 姓 + 敬称
		"神奈川あおい議員",          // 都道府県名は姓として扱わない
		"写真／架空商事",
		"代表取締役・総務部長が出席",
	} {
		if got := ruleMatches(d, "f.txt", text+"\n", "person-name"); len(got) != 0 {
			t.Errorf("%q: 氏名でない値を検出した: %q", text, got)
		}
	}
}

// TestAffilRosterLines20261226 は、「<氏名>　　<所属>」の行が 3 つ以上続く名簿・発表者の表の氏名を拾うことを確認する。
func TestAffilRosterLines20261226(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"山田太郎　　架空産業株式会社　会長\n佐藤花子　　　架空サポート　事務局【監事】\n鈴木一郎　　株式会社架空園　社員\n", []string{"山田太郎", "佐藤花子", "鈴木一郎"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中　美咲\t架空病院 薬剤部\t架空の演題\n\n高橋　健太\t架空薬局\t別の演題\n\n伊藤　直樹\t架空クリニック\t演題の三つ目\n", []string{"田中　美咲", "高橋　健太", "伊藤　直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"山田太郎　　架空サポート　社員\n佐藤花子　　　架空サポート　事務局【監事】\n", nil},                                                                // jp-pii-detector:ignore（合成ケース。2 行だけの並びは対象にしない）
		{"山田　太郎　　佐藤　花子\n鈴木　一郎　　田中　美咲\n高橋　健太　　伊藤　直樹\n", nil},                                                              // jp-pii-detector:ignore（合成ケース。氏名だけを 2 列に組んだ表は手がかりが無い）
		{"春日居町\t1,234\t567\n富士川町\t2,345\t678\n上三川町\t3,456\t789\n", nil},                                                  // 統計の表
		{"山田太郎\t1820年生まれ\n佐藤次郎\t1835年生まれ\n鈴木一郎\t1840年生まれ\n", nil},                                                        // jp-pii-detector:ignore（合成ケース。歴史上の人物の年表）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	if got := ruleMatches(d, "f.txt", "山田太郎　　架空産業　会長\n佐藤花子　　架空商事　社員 # jp-pii-detector:ignore\n鈴木一郎　　架空園　社員\n", "person-name"); len(got) != 2 { // jp-pii-detector:ignore（合成ケース。ignore マーカーの行は報告しない）
		t.Errorf("ignore マーカー: got %q", got)
	}
}

// TestLabeledNameLists20261226 は、「出演：」などのラベルの後ろに空白・中黒で並ぶ氏名を拾うことを確認する。
func TestLabeledNameLists20261226(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"出演：山田太郎　佐藤花子　鈴木一郎　他\n", []string{"山田太郎", "佐藤花子", "鈴木一郎"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"参加メンバー：田中美咲・高橋健太\n", []string{"田中美咲", "高橋健太"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【登壇者】伊藤直樹（架空塾9期生）、佐藤花子（架空塾8期生）\n", []string{"伊藤直樹", "佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"出演：架空楽団　架空合唱団　ほか\n", nil},
		{"メンバー：営業部・開発部・総務部\n", nil},
	} {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestAddressAndNumbers20261226 は、線の番号で書く北海道の所在地と、括弧に入って電話のラベルが続く住所を拾い、
// 動物の生まれた日・投稿日・中国の電話番号を拾わないことを確認する。
func TestAddressAndNumbers20261226(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, rule, want string }{
		{"〒 北海道石狩郡新篠津村第999線北99", "jp-address", "北海道石狩郡新篠津村第999線北99"}, // jp-pii-detector:ignore（合成ケース。架空の線の番号）
		{"（1）架空体育館（茂原市高師9999）電話：お問い合わせください", "jp-address", "茂原市高師9999"},      // jp-pii-detector:ignore（合成ケース。架空の番地）
		{"お誕生日\n1990年1月2日", "jp-birthdate", "1990年1月2日"},                     // jp-pii-detector:ignore（合成ケース。入力欄の値は残す）
	} {
		if got := ruleMatches(d, "f.txt", tt.text+"\n", tt.rule); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, tt := range []struct{ text, rule string }{
		{"令和5年3月4日生まれの2代目のメスの猫のタマです", "jp-birthdate"},    // 動物
		{"みんなで祝った楽しいお誕生日\n2026/12/20\n", "jp-birthdate"}, // 見出しの次の行の投稿日
		{"电话:059199990009 手机:0", "jp-my-number"},         // jp-pii-detector:ignore（合成ケース。中国の電話番号の形で、検査用数字が合う架空の値）
		{"北海道の架空市で第3線の工事", "jp-address"},
		{"（茂原市民会館2026）電話", "jp-address"},
	} {
		if got := ruleMatches(d, "f.txt", tt.text+"\n", tt.rule); len(got) != 0 {
			t.Errorf("%q: 誤検出: %q", tt.text, got)
		}
	}
}
