package detect

import (
	"reflect"
	"testing"
)

// 2026-12-23 の公開文書 7,528 件の確認（人・連絡先の手がかり語のある無作為 240 行の人手の正解、検出の層別サンプル
// 192 件、姓名辞書に通るのに氏名の検出が無い所の読み取り）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名の組み合わせ、番号・ドメイン・団体名は架空の値。収集した文書の内容は使わない。

// TestNameCues20261223 は、会派の名乗り・権利表記・署名・制作スタッフの一覧などの氏名を既定モードで拾うことを
// 確認する。議員・著者・出演者・スタッフの氏名は生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestNameCues20261223(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 会議録の本文の名乗り
		{"○佐藤委員 架空党の佐藤花子です。\n", []string{"佐藤花子"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空党・新架空の会の鈴木一郎でございます。\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"無所属の田中 美咲と申します。\n", []string{"田中 美咲"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 権利表記
		{"©高橋健太・架空社／架空製作委員会\n", []string{"高橋健太"}},                            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"Copyright © 2024 伊藤 直樹 All Rights Reserved.\n", []string{"伊藤 直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 署名
		{"Photos by 山田太郎\n", []string{"山田太郎"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"Text by 佐藤 花子(Hanako Sato)\n", []string{"佐藤 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// かぎ括弧 + 敬称
		{"司会は女優の「鈴木一郎」さんです。\n", []string{"鈴木一郎"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"原作の「田中 美咲」先生を迎える講座\n", []string{"田中 美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 制作スタッフ
		{"ヘアメイク：高橋健太\n", []string{"高橋健太"}},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"スタイリスト：伊藤直樹 ヘアメイク：山田太郎\n", []string{"伊藤直樹", "山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"ブックデザイン：佐藤花子\n", []string{"佐藤花子"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"表紙イラスト: 鈴木 一郎\n", []string{"鈴木 一郎"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 公式サイトの題名
		{"田中美咲 オフィシャルサイト\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太公式ブログ\n", []string{"高橋健太"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 職業 + の
		{"主演は架空賞の俳優の佐藤花子(22)、\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"監修は、映画監督の鈴木一郎。\n", []string{"鈴木一郎"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"落語家の田中美咲さん取材\n", []string{"田中美咲"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// PDF の、姓だけ字間の空いた氏名
		{"架空大学・教授                高 橋      健太\n", []string{"高 橋      健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestNameCuesNotNames20261223 は、同じ手がかりの後ろの一般語・地名・団体名と、「<地名>教区長」の「<地名>教」を
// 氏名として拾わないことを確認する。どれも特定の個人を指さない。
func TestNameCuesNotNames20261223(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"架空党の基本政策です。\n",
		"本会の活動方針です。\n",
		"© 架空大学 All Rights Reserved.\n",
		"©東京都\n",
		"by 編集部\n",
		"「架空大学」さんとの共同研究\n",
		"デザイン：全面改訂\n",
		"イラスト：無料素材\n",
		"架空市役所 公式サイト\n",
		"三木町公式ホームページ\n", // 姓 + 名に分割できる町の名前
		"患者さん\n",
		"皆さん（保護者を含む）\n",
		"医師の判断。\n",
		"作家の作品展。\n",
		"会議の後で宮崎教区長の退任を認めた\n",
		"教授     募 集      要項\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestPhoneMailBirth20261223 は、区切りに空白・中黒の入った電話番号、4-4-2 区切りのフリーダイヤル、「（アット）」で
// 「@」を置き換えたアドレス、「<日付>生/」「<日付>、<地名>生まれ」の生年月日を拾うことを確認する。
func TestPhoneMailBirth20261223(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		rule, text string
		want       []string
	}{
		{"jp-phone-number", "TEL:045- 000- 1234 / FAX:045- 000- 1235\n", []string{"045- 000- 1234", "045- 000- 1235"}}, // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "TEL 070 - 0000 - 1234\n", []string{"070 - 0000 - 1234"}},                                  // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "Fax：(03)0000 - 1234\n", []string{"(03)0000 - 1234"}},                                      // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "TEL 011・000・1234\n", []string{"011・000・1234"}},                                            // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "TEL042 (000)1234\n", []string{"042 (000)1234"}},                                           // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "お問合せ：0120-0000-12\n", []string{"0120-0000-12"}},                                           // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "03 04 05 06 07 08\n", nil},
		{"jp-phone-number", "会期 10:00・011・000・1234\n", nil},                                             // ラベルが無い中黒の並び。jp-pii-detector:ignore（合成ケース。架空の番号）
		{"jp-phone-number", "品番 0120-0000-123\n", nil},                                                  // 4-4-2 でない。jp-pii-detector:ignore（合成ケース。架空の番号）
		{"email-address", "office（アット）kakuu-office.co.jp\n", []string{"office（アット）kakuu-office.co.jp"}}, // jp-pii-detector:ignore（合成ケース。架空のアドレス）
		{"jp-birthdate", "1982年1月2日生/架空県出身/B型\n", []string{"1982年1月2日"}},                                // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"jp-birthdate", "1995年1月2日、東京都生まれ。\n", []string{"1995年1月2日"}},                                  // jp-pii-detector:ignore（合成ケース。架空の日付）
		{"jp-birthdate", "2025年1月2日以降生まれの方\n", nil},
		{"jp-birthdate", "1995年1月2日、東京で生まれ変わった店舗\n", nil},
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, tt.rule); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s %q: got %q, want %q", tt.rule, tt.text, got, tt.want)
		}
	}
}

// TestIdentifierNotCardOrPension20261223 は、書誌 URL の中の 14 桁をカード番号として、発信元の説明がついた 10 桁の
// 電話番号を基礎年金番号として拾わないことを確認する。どちらもその種類の番号ではない。
func TestIdentifierNotCardOrPension20261223(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "p.170. https://hdl.example/2027/kakuu.30000000000004(accessed 02-12)\n", "credit-card"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。Luhn だけ合う架空の値）
		t.Errorf("credit-card: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "0800000000は年金の電話？確認先\n0300001234は架空カードの支払い窓口｜SMSの確認\n", "jp-pension-number"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("jp-pension-number: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "基礎年金番号 0300-001234\n", "jp-pension-number"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("jp-pension-number: got %q, want 1", got)
	}
}
