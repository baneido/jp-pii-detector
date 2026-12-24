package detect

import (
	"reflect"
	"testing"
)

// 2026-12-24 の公開文書 10,744 件の確認（検出器と無関係に選んだ無作為 440 行の人手の正解、検出の層別サンプル
// 202 件、姓名辞書に通るのに氏名の検出が無い所の読み取り）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名の組み合わせ、番号・ドメイン・団体名は架空の値。収集した文書の内容は使わない。

// TestNameCues20261224 は、担当の楽器・所属・職業の括弧、配役・制作スタッフのラベル、会派の名乗り、自己紹介、
// 投稿のタグ・見出し、表の役職の欄などの氏名を既定モードで拾うことを確認する。出演者・議員・研究者・スタッフの
// 氏名は生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestNameCues20261224(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 氏名の直後の括弧
		{"佐藤花子（Pf）、鈴木一郎（Ts, Ss）\n", []string{"佐藤花子", "鈴木一郎"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木 一郎 (クラリネット奏者)\n", []string{"鈴木 一郎"}},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"第3回\t高橋 健太（架空大）\t田中 美咲（架空大学大学院）\n", []string{"高橋 健太", "田中 美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"伊藤直樹（映画監督）、架空作品の上映\n", []string{"伊藤直樹"}},                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 配役・制作スタッフ・報告者
		{"架空の役（CV:山田太郎）\n", []string{"山田太郎"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"音楽プロデューサー：佐藤 花子｜照明：鈴木 一郎\n", []string{"佐藤 花子", "鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"人形美術 ：田中美咲 振付 ：高橋健太\n", []string{"田中美咲", "高橋健太"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"報告 : 伊藤 直樹\n", []string{"伊藤 直樹"}},                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"CGディレクター　山田太郎\n", []string{"山田太郎"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 会派の名乗り
		{"○佐藤花子君　架空民主・社民の佐藤花子です。\n", []string{"佐藤花子", "佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空維新の会、鈴木一郎です。\n", []string{"鈴木一郎"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 催しの見出し
		{"田中美咲プロデュース 新公演\n", []string{"田中美咲"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"※3月に高橋健太による新作発表会が\n", []string{"高橋健太"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"特別対談　伊藤直樹×山田太郎\n", []string{"山田太郎"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子 Official Website\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 自己紹介
		{"理学療法士の鈴木一郎です。\n", []string{"鈴木一郎"}},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"インストラクターの田中美咲さんです。\n", []string{"田中美咲"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"働かせていただいています高橋健太と申します。\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 投稿のタグ・見出し
		{"配信中 #伊藤直樹 #架空の番組\n", []string{"伊藤直樹"}},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【山田太郎】【佐藤 花子】\n", []string{"山田太郎", "佐藤 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 既存のパターンが、事前判定の語に「主宰」が無くて動いていなかった形
		{"架空の劇団主宰 佐藤花子よりご挨拶 - NEWS\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 一覧・表・問い合わせ先
		{"架空学科 教授 鈴木 一郎 13:40 ～ 14:40\n", []string{"鈴木 一郎"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の症例の検討\t呼吸器内科\t田中 美咲\n", []string{"田中 美咲"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"「架空の研究」代表高橋健太 office@kakuu-office.co.jp\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名・アドレス）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestNameCuesNotNames20261224 は、同じ手がかりの前後の地名・一般語・大学の略称と、亡くなった人の氏名を
// 拾わないことを確認する。
func TestNameCuesNotNames20261224(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"【塩尻峠】の入口。\n",
		"#富士山 #架空の旅\n",
		"公演 春はあけぼの×高隈山\n",
		"【入場順】A→B\n",
		"架空大、八幡大（現架空国際大）、\n",
		"音楽：全面改訂\n",
		"この大岡山です。\n",
		"架空の会、本日休業です。\n",
		"医療法人による新規事業\n",
		"会場：架空文化ホール\n",
		"デザイナー 佐藤花子氏 お別れの会のご案内\n", // jp-pii-detector:ignore（合成ケース。架空の氏名。亡くなった人は生存する個人でない）
		"故・鈴木一郎（映画監督）\n",          // jp-pii-detector:ignore（合成ケース。架空の氏名。亡くなった人は生存する個人でない）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: 氏名でない値を検出した: %q", text, got)
		}
	}
}

// TestPostalAddressMail20261224 は、実在一覧に無い大口事業所の郵便番号（〒 と実在の地名にはさまれた形）、〒 の
// 後ろのひらがなで始まる町名・建物名が直結する番地、「(a)」で「@」を置き換えたアドレスを拾うことを確認する。
// 団体の所在地・連絡先も、このプロジェクトの検出対象である。
func TestPostalAddressMail20261224(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text, rule string
		want       []string
	}{
		{"〒420-9999 静岡県静岡市葵区の架空事業所\n", "jp-postal-code", []string{"〒420-9999"}},                             // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"〒420-9999 住所をご記入ください\n", "jp-postal-code", nil},                                                   // 後ろが地名でない
		{"〒123-4567 東京都千代田区\n", "jp-postal-code", nil},                                                      // 書式の見本
		{"〒520-0801 大津市におの浜9-9-99\n", "jp-address", []string{"大津市におの浜9-9-99"}},                              // jp-pii-detector:ignore（合成ケース。架空の番地）
		{"〒650-0033神戸市中央区江戸町999架空ビル8階\n", "jp-address", nil},                                                // jp-pii-detector:ignore（合成ケース。番地の後ろが漢字）
		{"〒650-0033神戸市中央区江戸町999カクウビル8階\n", "jp-address", []string{"神戸市中央区江戸町999"}},                          // jp-pii-detector:ignore（合成ケース。架空の番地）
		{"office(a)kakuu-office.co.jp ※(a)は@に\n", "email-address", []string{"office(a)kakuu-office.co.jp"}}, // jp-pii-detector:ignore（合成ケース。架空のアドレス）
		{"y = max(a)obj.name\n", "email-address", nil},                                                      // プログラムの式
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, tt.rule); len(got) != len(tt.want) || (len(got) > 0 && !reflect.DeepEqual(got, tt.want)) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestNotIdentifiers20261224 は、市外局番を省いた電話番号 2 つの並びをカード番号として、県名の前後に大きな空白が
// 入った介護保険の事業所番号を被保険者番号として、繁殖牝馬の生年月日を人の生年月日として拾わないことを確認する。
func TestNotIdentifiers20261224(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ text, rule string }{
		{"架空ビル20Ｆ           5200-0000 5200-0004\n", "credit-card"}, // jp-pii-detector:ignore（合成ケース。検査用数字だけ合う架空の番号）
		{"介護保険事業所番号           架空県 1390600002  号\n", "jp-kaigo-insurance"},
		{"繁殖牝馬\n\n2014年3月31日生まれ\n\n牝\n", "jp-birthdate"}, // jp-pii-detector:ignore（合成ケース。馬の生年月日）
	} {
		if got := ruleMatches(d, "f.txt", tt.text, tt.rule); len(got) != 0 {
			t.Errorf("%q: %s を検出した: %q", tt.text, tt.rule, got)
		}
	}
}
