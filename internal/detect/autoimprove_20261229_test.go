package detect

import (
	"reflect"
	"strings"
	"testing"
)

// 2026-12-29 の公開文書の確認（検出器と無関係に選んだ場所の人手の正解と、検出の無い氏名の読み取り）で見つけた見逃しの「形」を、
// 合成値だけで再現したケース。氏名は架空の定番名の組み合わせ、作品名・団体名は架空の値。

// TestUncuedStrictNames20261229 は、手がかりの無い氏名を、姓・名とも辞書にあって一般語でないときに文の中から拾うことを確認する。
// 選手・演奏者・著者の氏名は、公表されていても生存する個人を識別でき、個人情報に当たる。
func TestUncuedStrictNames20261229(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, want string }{
		{"架空の舞台で研鑽を積んだ佐藤花子がたどる、伝統と革新の一日", "佐藤花子"},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"一気に三十曲を弾く！！鈴木一郎 架空のピアノ曲の演奏会のご案内です", "鈴木一郎"},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の試合は田中美咲の決勝弾により競り勝ち、次の回へ進んだ", "田中美咲"},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"KAKUU NO MATSURI 2026に高橋健太が出演決定", "高橋健太"},     // jp-pii-detector:ignore（合成ケース。英字まじりの短い見出し）
		{"●伊藤直樹代表取締役にインタビュー　架空の工事で社会に貢献する会社", "伊藤直樹"},   // jp-pii-detector:ignore（合成ケース。肩書きが続く氏名）
		{"架空の会は鈴木一郎総務課長（架空）らが対応したと説明している", "鈴木一郎"},      // jp-pii-detector:ignore（合成ケース。肩書きが続く氏名）
		{"架空の番組では「高橋さくら」が今週の架空の料理を紹介している", "高橋さくら"},     // jp-pii-detector:ignore（合成ケース。名がかなの氏名）
		{"架空の雑誌を読む会、田中さくらのプロフィールと主な出演作品の一覧です", "田中さくら"}, // jp-pii-detector:ignore（合成ケース。名がかなの氏名 + 助詞）
	} {
		if got := ruleMatches(d, "f.txt", tt.text+"\n", "person-name"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestUncuedNonNames20261229 は、手がかりの無い氏名として拾わない値を確認する。歴史上の人物・亡くなった人・作品の登場人物は、
// 生存する個人の情報ではない。氏名だけの行・敬称だけの行・表の行は、これまでどおり既定モードの対象にしない。
func TestUncuedNonNames20261229(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"江戸時代の架空の藩を治めた山田太郎は、架空の川の工事を進めたと伝わる\n",                    // 歴史の話の行。jp-pii-detector:ignore（合成ケース）
		"架空の展覧会「田中芳男と牧野富太郎」では、植物の標本を並べて紹介している\n",                  // 広く知られた故人
		"あらすじを紹介します\n主人公が旅に出る\n架空の学校で働く佐藤花子は、転校してきた少年と出会うことになる\n", // 作品の筋の紹介。jp-pii-detector:ignore（合成ケース。登場人物）
		"第2期架空の辺のまち長浜未来ビジョン（案）への意見を募集しますのでお寄せください\n",              // 計画の名前
		"架空選手権の本戦では、初戦で佐野日大（栃木）と対戦することになっている\n",                   // 学校の略称
		"架空町 船上町 別所町 本町 松江 松が丘 松が丘北町 松の内 岬町 の地図から探すことができます\n",     // 町名の並び
		"架空大学助手、一橋大学助教授、架空大学客員研究員を経て現職となり今に至る\n",                  // 大学名 + 職名
		"収納スペースが豊富なお部屋ですので、架空の街でゆったりとお過ごしいただけます\n",                // かなの語
		"記入例の説明です。申込書の氏名の欄には、山田太郎のように書いてください\n",                   // 記入例の定番の氏名。jp-pii-detector:ignore（合成ケース）
		"四文字の姓（勅使河原・小比類巻 等）は、架空の一覧に収録があるので注意すること\n",               // 姓だけの例示
		"同一の規則の架空のファイル内出現順から、安定した値を計算することにしている\n",                 // 「内 + 出現順」
		"翌日は、架空のポート会館の高松 大ホールにて、架空の会の総会を開くことになった\n",               // 地名 + ホール
		"本同意書は、架空の検査および治療の内容をご理解いただくためのものです\n",                    // 「本 + 書類の名前」
		"本契約は、雇用主である北都行政センターと従業員が結ぶ架空の契約です\n",                     // 施設名
		"佐藤花子\n", // 氏名だけの行。jp-pii-detector:ignore（合成ケース。架空の氏名）
		"お知らせ\n佐藤花子\n新着情報の一覧\n", // 氏名だけの行。jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestBylineAndCreditNames20261229 は、記事の署名（次の行が日付・編集部の行）と、スタッフ欄の氏名を拾うことを確認する。
func TestBylineAndCreditNames20261229(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, want string }{
		{"架空の記事の題名\n佐藤花子\n2026年12月29日 09:00\n", "佐藤花子"}, // jp-pii-detector:ignore（合成ケース。架空の署名）
		{"架空の記事の題名\n高橋 健太\n2026/12/29\n", "高橋 健太"},      // jp-pii-detector:ignore（合成ケース。架空の署名）
		{"架空の記事の題名\n田中美咲\nKAKUU編集部\n", "田中美咲"},          // jp-pii-detector:ignore（合成ケース。架空の署名）
		{"《佐藤 花子》\n", "佐藤 花子"},                          // jp-pii-detector:ignore（合成ケース。架空の署名）
		{"鈴木一郎\nIchiro SUZUKI\n", "鈴木一郎"},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【第１位】\n田中美咲\n", "田中美咲"},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の5位高橋永翔(タカハシ エイト)投手\n", "高橋永翔"},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"声：鈴木一郎\n", "鈴木一郎"},                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"編集部：伊藤直樹\n", "伊藤直樹"},                          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"文＝田中美咲　イラスト＝架空堂\n", "田中美咲"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"連載みんなの架空話by高橋健太\n", "高橋健太"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤 花子（架空誌副編集長）\n", "佐藤 花子"},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"《新着 情報》\n",                     // 一般語
		"【第１位】\n架空温泉\n",                 // 順位 + 地名
		"架空会館(カクウ カイカン)の案内\n",           // 施設名 + 読み
		"架空の記事の題名\n年末年始\n2026年12月29日\n", // 一般語 + 日付
		"声：募集要項\n",                      // ラベル + 一般語
		"文＝架空堂編集室\n",                    // ラベル + 団体名
		"Stand by高松市内\n",                // 英語の「by」+ 地名
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestNameTablesAndRows20261229 は、選手の一覧の表・氏名の列・所属つきの名簿・空白で並ぶ氏名の列を拾うことを確認する。
func TestNameTablesAndRows20261229(t *testing.T) {
	d := newDetector(t, "")
	spaced := []string{"佐藤 花子", "鈴木 一郎", "高橋 健太", "田中 美咲"}    // jp-pii-detector:ignore（合成ケース。架空の氏名）
	plain := []string{"佐藤花子", "鈴木一郎", "高橋健太", "田中美咲", "伊藤直樹"} // jp-pii-detector:ignore（合成ケース。架空の氏名）
	row := func(names []string, f string) string {
		var b strings.Builder
		for _, n := range names {
			b.WriteString(strings.ReplaceAll(f, "N", n) + "\n")
		}
		return b.String()
	}
	for _, tt := range []struct {
		name, text string
		want       []string
	}{
		{"選手の表", row(spaced, "9\tN\t高1\tMF\t170.0\t架空FC"), spaced},
		{"氏名の列", row(plain, "N\t架空学院\tC+\t架空自動車"), plain},
		{"所属つきの名簿", row(spaced, "　N(架空学園)"), spaced},
		{"1 行に数人の名簿", "　佐藤　花子(架空)　鈴木　一郎(架空ガス)\n　高橋　健太(架)　田中　美咲(架空西)\n", []string{"佐藤　花子", "鈴木　一郎", "高橋　健太", "田中　美咲"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"空白で並ぶ列", strings.Join(append(append([]string{}, plain...), "山田さくら"), " ") + "\n", append(append([]string{}, plain...), "山田さくら")}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	for name, text := range map[string]string{
		"地名の表":      "新宿 中央\t高1\tMF\n渋谷 中央\t高1\tMF\n池袋 駅前\t高1\tMF\n高松 市内\t高1\tMF\n",
		"用語の列":      "材料準備\t10分\tA\n下味調理\t5分\tA\n加熱調理\t9分\tB\n盛付完成\t3分\tB\n",
		"用語 + 括弧の行": "募集 要項(架空学園)\n開催 日程(架空会館)\n参加 費用(架空協会)\n",
		"社名の並ぶ列":    "架空製薬 架空自動車 架空銀行 架空不動産 架空食品 架空電機 架空建設\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%s: got %q, want none", name, got)
		}
	}
}
