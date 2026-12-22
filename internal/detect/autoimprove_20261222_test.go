package detect

import (
	"reflect"
	"testing"
)

// 2026-12-22 の公開文書 17,773 件の確認（人・連絡先の手がかり語のある無作為 220 行の人手の正解 105 個、検出の
// 層別サンプル 197 件、姓名辞書に通るのに氏名の検出が無い行の読み取り）で見つけた見逃しの「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名の組み合わせ、地名・通り名・法人名は架空の値。収集した文書の内容は使わない。

// TestAdjacentCueNames20261222 は、行全体が氏名だけで、隣の行が職名・氏名のラベル・ローマ字の氏名・読みがなだけの
// 行である氏名を、既定モードで拾うことを確認する。団体の役員・大学の教員・会社のスタッフの氏名は、生存する個人を
// 識別でき、個人情報に当たる（公表されていても変わらない）。
func TestAdjacentCueNames20261222(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 前の行が職名だけ（Web ページの教員・役員の一覧）
		{"教授\n山田　太郎\n定年退職\n", []string{"山田　太郎"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"代表取締役社長\n佐藤 花子\n設立\n", []string{"佐藤 花子"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空町長\n鈴木　一郎\n架空町の公式サイトです\n", []string{"鈴木　一郎"}},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"理事（総務委員長）\n田中　美咲\n架空工業（株）\n", []string{"田中　美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空協会 理事長\n高橋 健太\n", []string{"高橋 健太"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"●理事長　:\n伊藤　直樹\n●事務局長:\n", []string{"伊藤　直樹"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"[園長]\n山田　太郎\n", []string{"山田　太郎"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 職名の行との間に空行
		{"薬剤部長\n\n佐藤　花子\n", []string{"佐藤　花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 次の行が職名だけ
		{"架空研究所\n鈴木 一郎\n客員教授\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 前の行が氏名のラベルだけ
		{"■ 本名\n田中 美咲\n■ 出身地\n", []string{"田中 美咲"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"NAME\n高橋 健太\nKenta Takahashi\n", []string{"高橋 健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"代表者名\n伊藤 直樹\nメールアドレス\n", []string{"伊藤 直樹"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 隣の行がローマ字の氏名だけ
		{"2010 架空大へ\n山田 太郎\nYAMADA, Taro\n", []string{"山田 太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"SATO HANAKO\n佐藤　花子\n詳細ページへ\n", []string{"佐藤　花子"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"学部2年生\n鈴木　一郎\n(SUZUKI Ichiro)\n", []string{"鈴木　一郎"}},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 隣の行が読みがなだけ
		{"園芸家\n田中 美咲\nたなか　みさき\n", []string{"田中 美咲"}},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"タカハシ　ケンタ\n高橋　健太\n営業\n", []string{"高橋　健太"}},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"第5代\n伊藤 直樹\n（いとう なおき）\n", []string{"伊藤 直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestAdjacentCueNonNamesNotNames20261222 は、手がかりの無い氏名だけの行と、氏名でない値を拾わないことを確認する。
// 字間を空けた一般語・地名は個人を識別する氏名ではない。手がかりの無い氏名だけの行は、名簿の判定（opt-in）と
// モデル版の範囲で、既定モードでは報告しない。
func TestAdjacentCueNonNamesNotNames20261222(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"お知らせ\n山田 太郎\n新着情報\n",           // 手がかりの行が無い。jp-pii-detector:ignore（合成ケース。架空の氏名）
		"教授\n平 成\n",                     // 姓・名とも 1 字（字間を空けた一般語）
		"所長\n岡 山\n",                     // 姓・名とも 1 字（字間を空けた地名）
		"店長\n募集 要項\n",                   // 職名の行 + 一般語
		"教授\n東京 太郎\n",                   // 地名を姓にした記入例
		"VIEW MORE\n新着 情報\nRead More\n", // 英語の 2 語の行 + 一般語
		"教授の紹介は次のページをご覧ください\n高松 市内\n", // 職名だけの行でない + 地名
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestCreditCrossAndQualifiedTantouNames20261222 は、「音楽監督 <氏名>×<…>」「司会　<氏名>」（行末）、
// 「担当：<資格名>　<姓>　<名>」の氏名を拾うことを確認する。催しの出演者・司会、相談窓口の担当者の氏名は、
// 生存する個人を識別でき、個人情報に当たる。
func TestCreditCrossAndQualifiedTantouNames20261222(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"【第3回 特別講義】 音楽監督 山田太郎×架空楽団メンバーが高校で講義\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"司会　佐藤花子\n", []string{"佐藤花子"}},                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"作曲・編曲・指揮　鈴木一郎\n", []string{"鈴木一郎"}},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"舞台監督　田中 美咲\n", []string{"田中 美咲"}},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"担当：架空看護認定看護師　高橋　健太\n", []string{"高橋　健太"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"担当: 管理栄養士 伊藤 直樹（内線 100）\n", []string{"伊藤 直樹"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"司会　未定\n",                 // 役割の語 + 一般語
		"指揮　練習曲\n",                // 役割の語 + 一般語
		"司会　進行表×台本\n",             // 「×」の前が一般語
		"担当：看護師　募集 要項\n",          // 資格名 + 一般語
		"担当：管理栄養士　東京 太郎\n",        // 地名を姓にした記入例
		"故・山田太郎 追悼公演 司会　故・山田太郎\n", // 「故・」とある人（亡くなった人）。jp-pii-detector:ignore（合成ケース）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestReadingParenAndKyotoStreetAddress20261222 は、町名の読みがなの括弧をはさんだ住所と、京都市の通り名の住所を
// 拾うことを確認する。団体・施設の所在地は個人情報保護法の個人情報ではないが、このプロジェクトの区分（住所）の
// 検出対象で、個人の住所でも同じ書き方をする。
func TestReadingParenAndKyotoStreetAddress20261222(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"架空県架空市架空区架空木（かくうぎ）12-3\n", []string{"架空県架空市架空区架空木（かくうぎ）12-3"}},              // jp-pii-detector:ignore（合成ケース。架空の住所）
		{"所在地 架空県架空市大字架空野（かくうの）1234番地5\n", []string{"架空県架空市大字架空野（かくうの）1234番地5"}},      // jp-pii-detector:ignore（合成ケース。架空の住所）
		{"東京都架空区架空河岸（かくうがし）7-8 架空ビル\n", []string{"東京都架空区架空河岸（かくうがし）7-8"}},             // jp-pii-detector:ignore（合成ケース。架空の住所）
		{"京都市下京区架空通架空小路下る架空町123\n", []string{"京都市下京区架空通架空小路下る架空町123"}},                // jp-pii-detector:ignore（合成ケース。架空の住所）
		{"（京都市中京区架空通架空上ル架空屋町45架空ビル1階\n", []string{"京都市中京区架空通架空上ル架空屋町45"}},             // jp-pii-detector:ignore（合成ケース。架空の住所）
		{"京都府京都市下京区架空橋通架空西入架空町67番地の8 架空ビル\n", []string{"京都府京都市下京区架空橋通架空西入架空町67番地の8"}}, // jp-pii-detector:ignore（合成ケース。架空の住所）
		{"京都市上京区架空通架空東入架空町90\n", []string{"京都市上京区架空通架空東入架空町90"}},                      // jp-pii-detector:ignore（合成ケース。架空の住所）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-address"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"京都市下京区の架空通を西入した先の会場で100人が参加\n", // 文（通り名の後ろが助詞）
		"京都市中京区架空通の交通量は上る車が1200台\n",     // 文
		"架空県架空市の人口（じんこう）は12-3月に減った\n",   // 括弧の前が町名でない
		"架空県架空市架空町（かくうちょう）の話題\n",        // 番地が無い
		"京都市架空区架空通架空下る架空町123\n",         // 京都市に無い区
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}
