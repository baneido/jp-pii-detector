package detect

import (
	"reflect"
	"testing"
)

// 2027-01-01 の公開文書の確認で見つけた見逃しと誤検出の「形」を、合成値だけで再現したケース。氏名は架空の定番名の組み合わせ。
// 会社の代表・出演者・選手・投稿者の氏名は、公表されていても生存する個人を識別でき、個人情報保護法の個人情報に当たる。
// 亡くなった人・登場人物・賞や地域の名前・「昭和○年○月○日以前」という対象者の条件は、特定の生存する個人の情報ではない。

func TestSeparatedAndTitledNames20270101(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"【出演】佐藤花子 高橋 健太 鈴木一郎 田中美咲", []string{"佐藤花子", "高橋 健太", "鈴木一郎", "田中美咲"}},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"好きな著者 ★佐藤花子 ★高橋健太 ★伊藤直樹 ★田中 美咲", []string{"佐藤花子", "高橋健太", "伊藤直樹", "田中 美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"#架空の番組#佐藤花子#高橋健太#伊藤直樹#田中美咲", []string{"佐藤花子", "高橋健太", "伊藤直樹", "田中美咲"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"2024\t高橋健太\t架空リーグ\t架空球団 育成1位", []string{"高橋健太"}},                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の節約のポイント\t佐藤 花子", []string{"佐藤 花子"}},                                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"2023\t3\t佐藤花子（架空球団1位）、高橋健太（架空球団3位）", []string{"佐藤花子", "高橋健太"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空対談 Vol.126（佐藤 花子）", []string{"佐藤 花子"}},                                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"▽佐藤 花子", []string{"佐藤 花子"}},                                                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空道会 高橋健太 (3)", []string{"高橋健太"}},                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤 花子  +フォロー", []string{"佐藤 花子"}},                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の新作ドラマに伊藤直樹ら7人が出演", []string{"伊藤直樹"}},                                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空マラソンの結果 優勝者は高橋健太、準優勝は伊藤直樹に", []string{"高橋健太", "伊藤直樹"}},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"司会は、れい役の佐藤花子。", []string{"佐藤花子"}},                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"主題歌：鈴木さくら「架空の歌」架空レコード", []string{"鈴木さくら"}},                                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"#鈴木ゆか", []string{"鈴木ゆか"}},                                                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空県教育委員会 高橋 健太 教育長", []string{"高橋 健太"}},                                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"『架空の書名』 佐藤 花子 訳", []string{"佐藤 花子"}},                                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋 健太 [架空学部２年次生 架空高校出身]", []string{"高橋 健太"}},                                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木ゆか（自動車ライター）", []string{"鈴木ゆか"}},                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋 健太【Kenta Takahashi】", []string{"高橋 健太"}},                                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"設計／架空建築事務所 佐藤花子", []string{"佐藤花子"}},                                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"ゲームの話\nアニメの話\n漫画の話\n原作の話\n小説の話\nゲームの記事\nアニメの記事\nコミックの記事\n日本語吹替版では高橋健太、佐藤花子らが声を担当しています。\n", []string{"高橋健太", "佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"株式会社架空（本社：架空市、代表取締役社長：高橋蓮乃斗、以下「当社」）", []string{"高橋蓮乃斗"}},                                                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空ホテル\n総支配人 高橋 蓮乃斗\n", []string{"高橋 蓮乃斗"}},                                                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"代表取締役 / Designer 佐藤 葵", []string{"佐藤 葵"}},                                                                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空ジム会長 鈴木ジョーが指導します。", []string{"鈴木ジョー"}},                                                                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"舞台挨拶に佐藤葵さん＆田中美咲さんが登壇", []string{"佐藤葵", "田中美咲"}},                                                                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空町議会議長・鈴木さゆりさんが話しました", []string{"鈴木さゆり"}},                                                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の舞台について高橋蓮乃斗監督作品を上映します", []string{"高橋蓮乃斗"}},                                                                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の観賞会のご案内 に 高橋健太 より", []string{"高橋健太"}},                                                                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := nameMatches20261231(d, tt.text); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

func TestSeparatedAndTitledNonNames20270101(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"架空の業績をたたえる朝日賞は、学術の分野の賞です",  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の版画展では川瀬巴水の作品を並べました",     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"相生町 朝霧町 旭町 多賀町 日野町 小川町",    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"千葉、山形、福島、宮崎、長野のお店",         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の沿線・八幡エリア、高松エリア、霧島エリア",   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の番組の高崎アナが話しました",          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の会場で、八王子芸妓さんの日本舞踊を見られます", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の試合に、川崎からはキャプテンも来場しました",  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の事務所の佐藤さんにコーチングをお願いしました", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"代表取締役 社長交代のお知らせ",           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空大学助手、一橋大学助教授を経て現職",       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"主人公の高橋健太は、架空の町のメンバーと出会う",   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の刑事・佐藤花子役の俳優が続投する映画",     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"佐藤花子",      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"佐藤花子さん",    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"佐藤花子・鈴木一郎", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"江戸時代の大名の佐藤花子、高橋健太、伊藤直樹の屋敷跡", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"青森県代表の高橋学園高は、架空の大会に出場する",    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の番組で宮本武蔵の役を務める俳優の話",       // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := nameMatches20261231(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestEligibilityBirthdate20270101 は、対象者の条件の日付を生年月日として報告しないこと、本人の生年月日は報告することを確かめる。
func TestEligibilityBirthdate20270101(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want int
	}{
		{"対象者は40歳以上（生年月日:昭和61年3月2日以前）の方", 0}, // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"70歳以上 生年月日:昭和31年3月2日以前", 0},        // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"生年月日:昭和61年3月2日", 1},                // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"生年月日:昭和61年3月2日 以上のとおり届け出ます", 1},    // jp-pii-detector:ignore（合成ケース。架空の日付）
	} {
		n := 0
		for _, f := range d.ScanContent("f.txt", tt.text) {
			if f.RuleID == "jp-birthdate" {
				n++
			}
		}
		if n != tt.want {
			t.Errorf("%q: got %d, want %d", tt.text, n, tt.want)
		}
	}
}
