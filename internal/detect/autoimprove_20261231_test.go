package detect

import (
	"reflect"
	"testing"
)

// 2026-12-31 の公開文書の確認（検出器と無関係に選んだ場所の人手の正解と、検出の無い氏名の読み取り）で見つけた見逃しと誤検出の「形」を、
// 合成値だけで再現したケース。氏名は架空の定番名の組み合わせか、姓に実在しにくい名をつないだもの。出演者・書き手・選手の氏名は、
// 公表されていても生存する個人を識別でき、個人情報保護法の個人情報に当たる。登場人物・故人・地名・学校の略称は当たらない。

func TestMarkedPositionNames20261231(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want []string
	}{
		// 題名の先頭・見出しの括弧・記号の間
		{"【連載】高橋健太の『架空の一筆』", []string{"高橋健太"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空サファイア、伊藤直樹とのエピソードも", []string{"伊藤直樹"}},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【佐藤葵】、架空の歌で一年を締めくくる", []string{"佐藤葵"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤葵が架空の町を巡るロケに挑戦", []string{"佐藤葵"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空日報・佐藤葵のオランダの話", []string{"佐藤葵"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤葵とは？銀行員からの転身", []string{"佐藤葵"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空協会ライター 佐藤葵の旅の記録です", []string{"佐藤葵"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の団体、高橋蓮乃斗を破り4度目の防衛に成功した", []string{"高橋蓮乃斗"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 配役の括弧
		{"架空の銀行員・木原（高橋健太）と離れてから、記者（佐藤葵）は葛藤する", []string{"高橋健太", "佐藤葵"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"記者・高橋蓮乃斗（佐藤花子）は葛藤する日々を送る", []string{"佐藤花子"}},                  // jp-pii-detector:ignore（合成ケース。架空の氏名。括弧の前は役名）
		// 「ゲーム」「アニメ」の語が多い記事の氏名
		{"ゲームの話\nアニメの話\n漫画の話\n原作の話\n小説の話\nゲームの記事\nアニメの記事\nコミックの記事\nゲームに革命をもたらした高橋健太の功績\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// ローマ字が隣にある氏名
		{"PHOTO高橋 健太Kenta Takahashi", []string{"高橋 健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋 蓮乃斗（Renoto Takahashi）", []string{"高橋 蓮乃斗"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"Hanako Sato / 佐藤花子", []string{"佐藤花子"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 出演の知らせ
		{"鈴木 ひなの 出演情報", []string{"鈴木 ひなの"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋蓮乃斗　出演情報", []string{"高橋蓮乃斗"}},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤 花子,鈴木さくら,田中美咲,伊藤直樹出演リーディング劇", []string{"佐藤 花子", "鈴木さくら", "田中美咲", "伊藤直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【特番情報】鈴木ゆかが、架空ラジオに出演します！", []string{"鈴木ゆか"}},                                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【特番情報】鈴木ゆかと佐藤葵が、架空ラジオに出演します！", []string{"鈴木ゆか", "佐藤葵"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 氏名だけの行。隣の行が書き手の見出し・肩書きのときだけ
		{"注目ライター\n佐藤花子\n架空市生まれ。\n", []string{"佐藤花子"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"この記事を書いた記者\n高橋蓮乃斗\n架空の番組の紹介を担当\n", []string{"高橋蓮乃斗"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の日記\n佐藤花子\n架空社 代表\n", []string{"佐藤花子"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子\nプロフィールを見る\n", []string{"佐藤花子"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := nameMatches20261231(d, tt.text); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

func nameMatches20261231(d *Detector, text string) []string {
	var out []string
	for _, f := range d.ScanContent("f.txt", text) {
		if f.RuleID == "person-name" || f.RuleID == "person-name-role-label" {
			out = append(out, f.Match)
		}
	}
	return out
}

// TestMarkedPositionNonNames20261231 は、学校の略称・地名・施設・登場人物・故人・役職と、氏名だけの行（名簿の判定は --name-roster の範囲）を
// 報告しないことを確認する。
func TestMarkedPositionNonNames20261231(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"【桐生工】（群馬）4度の甲子園の出場がある古豪",       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の町にある神田明神のお祭りのお知らせ",          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"神戸須磨シーワールドのチケットのお知らせです",        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"千葉 静岡 奈良 兵庫 岡山のお店をまとめました",      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"人気キャラの「工藤新一」と「五条悟」のグッズです",      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"総務省の佐藤大臣が架空の会議で話しました",          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"東京大が架空の大会で優勝しました",              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"日本でいちばん早く咲く土肥桜の見ごろのお知らせ",       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"全国放送番組出演のお知らせです",               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空の番組 地方公演出演",                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"佐藤花子",                          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"・佐藤花子",                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"佐藤花子・鈴木一郎",                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空大学　佐藤花子",                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"佐藤花子クリニックのお知らせをまとめました",         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"人気の投稿では、西洋人の動画ばかりがあがる",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"人気の店、前大将の帰郷で存続が難しくなった",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の地酒の館、南信州の観光案内のお知らせ",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の歌手は、中国・山西省の出身とされている",        // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の会場で、朝日等が日々の話を報じている",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"それは佐藤政治から始まったといわれています",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"事件の後、佐藤一家は架空の町を離れました",          // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"ご指導は、佐藤委員長にお願いすることになりました",      // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"目黒新富士についてまとめた架空の番組です",          // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の町で、渋谷年越しイベントのお知らせ",          // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空の遺伝子、新世界のランドマークの話です",         // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"伝統の江戸小紋の染職人のお話です",              // jp-pii-detector:ignore（合成ケース。氏名でない語）
		"架空教区　" + "高橋健太　名誉司教　帰天のお知らせです", // jp-pii-detector:ignore（合成ケース。架空の氏名。亡くなった人）
	} {
		if got := nameMatches20261231(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestBirthdateAndEmail20261231 は「<年月日>生。」「<年月日>生身長…」と、記号で伏せたアドレスを確認する。
func TestBirthdateAndEmail20261231(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ rule, text, want string }{
		{"jp-birthdate", "2001年2月3日生。架空県出身。", "2001年2月3日"},                                       // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"jp-birthdate", "2001年2月3日生身長177㎝", "2001年2月3日"},                                        // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"jp-birthdate", "2027年1月2日生産分の価格を見直します", ""},                                            // jp-pii-detector:ignore（合成ケース）
		{"email-address", "お仕事相談は kakuutaro☆kakuu-office.com ☆→＠", "kakuutaro☆kakuu-office.com"}, // jp-pii-detector:ignore（合成ケース。架空のアドレス）
		{"email-address", "連絡先：kakuu-max【at】kakuu-biz.com", "kakuu-max【at】kakuu-biz.com"},        // jp-pii-detector:ignore（合成ケース。架空のアドレス）
		{"email-address", "評価 kakuu★kakuu-office.com の星の数", ""},
	} {
		var got string
		for _, f := range d.ScanContent("f.txt", tt.text) {
			if f.RuleID == tt.rule {
				got = f.Match
			}
		}
		if got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}
