package detect

import (
	"reflect"
	"testing"
)

// 2027-01-02 の公開文書の確認で見つけた見逃しと誤検出の「形」を、合成値だけで再現したケース。氏名は架空の定番名の組み合わせ。
// 会社・団体の役員、議員、選手、出演者、記事の書き手の氏名は、公表されていても生存する個人を識別でき、個人情報保護法の個人情報に当たる。
// 市区町村の名前・学校の略称・神や文化の名前・配信者の架空の人物・歴史上の人物は、特定の生存する個人の情報ではない。

func TestTitleAdjacentNames20270102(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"きょうは、高橋健太代表の談話を発表しました", []string{"高橋健太"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"師匠は高橋健太九段で、架空の教室を開いています", []string{"高橋健太"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の駅伝で、森健監督がレースを振り返りました", []string{"森健"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"同級生で架空市議会議員の、さとう健太さんと歩きました", []string{"さとう健太"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"これから見つける架空の目標（鈴木サリーさん／架空の会）", []string{"鈴木サリー"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空高校の佐藤蓮乃斗投手は、左腕で注目されています", []string{"佐藤蓮乃斗"}},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空議会では佐藤健太市議（架空の会）らが、問題をただしました", []string{"佐藤健太"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の番組に、鈴木ゆか出演のお知らせです", []string{"鈴木ゆか"}},                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空神社の鈴木健太宮司に聞く、ことしの行事", []string{"鈴木健太"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"撮影 鈴木健太 照明 佐藤一郎", []string{"鈴木健太", "佐藤一郎"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"文：鈴木サリー", []string{"鈴木サリー"}},                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"出演：高橋健太 鈴木あけみ 伊藤直樹", []string{"高橋健太", "鈴木あけみ", "伊藤直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"笛／高橋健太 小鼓／伊藤直樹", []string{"高橋健太", "伊藤直樹"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"衣装も手がけるデザイナー伊藤直樹独自の形で、一点ずつ作ります", []string{"伊藤直樹"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の楽団で、コントラバス奏者の高橋葵が退団しました", []string{"高橋葵"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"副会長 高橋 健太", []string{"高橋 健太"}},                          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"（2027.1.1 理事長 高橋健太）", []string{"高橋健太"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の会の会長あいさつを載せました 会長 森 洋", []string{"森 洋"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空自転車チーム GM\n高橋 健太\n", []string{"高橋 健太"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋 健太\n架空電話代表取締役社長 社長執行役員\n", []string{"高橋 健太"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空新聞北海道報道センター 高橋 健太", []string{"高橋 健太"}},                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太(回答者)", []string{"高橋健太"}},                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"さとう健太(けんた)さん 37歳", []string{"さとう健太"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"「架空の会」鈴木あけみ、ことしの抱負を語る", []string{"鈴木あけみ"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"赤城ゆみさんが、架空の車に試乗しました", []string{"赤城ゆみ"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空駅伝の結果－佐藤蓮乃斗（4年）－高橋健太（2年）", []string{"佐藤蓮乃斗", "高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【連載】鈴木あけみの『架空の日々』", []string{"鈴木あけみ"}},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := nameMatches20261231(d, tt.text); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

func TestTitleAdjacentNonNames20270102(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"参加したのは、架空の会と碧南市議です",             // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"きょうは西東京市長選挙の投票日です",              // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"視察には大西碧南市議も参加しました",              // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空駅伝の結果－筑波大（4年）－架空の会",           // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"きのうの会見で、高橋公明代表が話しました",           // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"長江の流れに栄えた「良渚文化」（りょうしょぶんか）のお話です", // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"暮らしを楽しむ人の日々をまとめた花人日和（かじんびより）",   // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"きのうの試合で、ヤクルト健太選手の応援歌が流れました",     // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"配信者の風真いろはさんのグッズが発売されます",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"教授\n研究 内容\n",              // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の会の社長 社長室のお知らせ",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空屋社長の日記をまとめた記事です",        // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"新しい外国人選手の特徴をまとめました",       // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"会議の後で宮崎教区長の退任を認めました",      // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"撮影 架空の会場 照明 無料配布",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の俳優・声優・歌手のオーディションのお知らせ", // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"教授\n平 成\n", // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の競技の2026年最優秀選手が発表されました", // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"大切なのは一人一人（ひとりひとり）の心がけです",  // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"伊勢志摩・鳥羽の旅をまとめた記事です",       // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"AGE架空の会 鈴木クリニック院長のお知らせです", // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"写真は三井ホームさんの架空の展示場です",      // jp-pii-detector:ignore（合成ケース。氏名でない語）
	} {
		if got := nameMatches20261231(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}
