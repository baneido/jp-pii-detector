package detect

import (
	"reflect"
	"testing"
)

// 2026-12-25 の公開文書 9,611 件の確認（検出器と無関係に選んだ無作為 800 行の人手の正解、検出の層別サンプル、
// 姓名辞書に通るのに氏名の検出が無い所の読み取り）で見つけた見逃し・誤検出の「形」を、合成値だけで再現した
// ケース。氏名は架空の定番名の組み合わせ、番号・番地・団体名は架空の値。収集した文書の内容は使わない。

// TestDelimitedNameLists20261225 は、ラベルの無い、区切りで並ぶ氏名の列（論文の著者・受賞者・出演者・会の役員）を
// 既定モードで拾うことを確認する。生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestDelimitedNameLists20261225(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"山田 太郎＊１・佐藤 花子＊２・鈴木 一郎＊３\n", []string{"山田 太郎", "佐藤 花子", "鈴木 一郎"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の賞（田中美咲・高橋健太・伊藤直樹）\n", []string{"田中美咲", "高橋健太", "伊藤直樹"}},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"山田 太郎 / Kakuu Lab / 佐藤 花子 / 鈴木 一郎 / 田中 美咲\n", []string{"佐藤 花子", "鈴木 一郎", "田中 美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名。英字の項目で列が切れる）
		{"高橋健太（架空商事）、伊藤直樹（架空(株)）、山田太郎（架空大）\n", []string{"高橋健太", "伊藤直樹", "山田太郎"}},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子; 鈴木一郎; 田中美咲\n", []string{"佐藤花子", "鈴木一郎", "田中美咲"}},                             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の研究\t高橋健太、伊藤直樹、山田 太郎／佐藤花子\t架空学会\n", []string{"高橋健太", "伊藤直樹", "山田 太郎", "佐藤花子"}},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木 一郎・田中 みさき・高橋 健太・伊藤 直樹（五十音順）\n", []string{"鈴木 一郎", "高橋 健太", "伊藤 直樹"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名。辞書に無い名の項目は列をつなぐだけ）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"渋谷、新宿、池袋、上野\n",
		"会計・庶務・渉外・企画\n",
		"千代田区・中央区・新宿区・文京区\n",
		"織田信長、豊臣秀吉、徳川家康が登場する映画\n",  // 歴史上の人物（生存する個人でない）
		"江戸時代の絵師 山田太郎、佐藤次郎、鈴木一郎\n", // jp-pii-detector:ignore（合成ケース。歴史の説明の行）
		"●登場人物：山田太郎・佐藤花子・鈴木一郎\n",   // jp-pii-detector:ignore（合成ケース。作品の登場人物は実在の個人でない）
		"田中・高橋・伊藤\n",               // 姓だけの並び
		"山田太郎・佐藤花子\n",              // jp-pii-detector:ignore（合成ケース。手がかりの無い 2 人だけの並びは対象にしない）
		"総務部、山田太郎、経理部、企画部、広報部、佐藤花子、営業部、開発部、鈴木一郎\n", // jp-pii-detector:ignore（合成ケース。大半が氏名でない列）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: 氏名の列でない行を検出した: %q", text, got)
		}
	}
}

// TestAdjacentWideCues20261225 は、行全体が氏名だけで、隣の行が職業・立場・入社年・英語の肩書き・所属・紹介の見出しで
// ある氏名を拾うことを確認する。手がかりの無い氏名だけの行は、これまでどおり既定モードでは報告しない。
func TestAdjacentWideCues20261225(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"サウンドデザイナー\n山田 太郎\n作品一覧\n", []string{"山田 太郎"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"外科医師（非常勤）\n佐藤 花子\n架空学会 専門医\n", []string{"佐藤 花子"}},           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空大学大学院架空科学研究科長い名前の講座 教授\n鈴木 一郎\n10回\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"仕事の紹介\n田中 美咲\n2020年入社\n", []string{"田中 美咲"}},                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"Writer\n高橋 健太\n記事の一覧\n", []string{"高橋 健太"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"この記事を書いた人\n伊藤 直樹\n趣味は登山\n", []string{"伊藤 直樹"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の仕組みの解明\n山田 太郎\n架空大学\n", []string{"山田 太郎"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"運営責任者名\n佐藤 花子\n所在地\n", []string{"佐藤 花子"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"新着情報\n山田 太郎\nもっと見る\n",            // jp-pii-detector:ignore（合成ケース。手がかりの行が無い）
		"デザイナーを募集しています。\n山田 太郎\n応募はこちら\n", // jp-pii-detector:ignore（合成ケース。手がかりだけの行でない）
		"コーチ\n募集 要項\n",
		"卒業生\n進路 情報\n架空大学\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestInlineCues20261225 は、氏名の直後の括弧（年齢・学年・卒業回・会社・資格）、斜線の役割、大会の結果、
// 大学名の後ろ、歴代の一覧、読みがな・ローマ字が続く氏名を拾うことを確認する。
func TestInlineCues20261225(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"山田　太郎（男　47歳）\n", []string{"山田　太郎"}},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子（学部3年）\n", []string{"佐藤花子"}},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"「鈴木一郎(2年)が走高跳で優勝\n", []string{"鈴木一郎"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中　美咲（高99回）　教育功労\n", []string{"田中　美咲"}},                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋健太 (株式会社架空製作所)\n", []string{"高橋健太"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"○伊藤 直樹（架空市消防局）\n", []string{"伊藤 直樹"}},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"✕山田 太郎（架空ジム）\n", []string{"山田 太郎"}},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"・『架空の作品』（監督/佐藤花子）主演\n", []string{"佐藤花子"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"舞台美術/鈴木一郎\n", []string{"鈴木一郎"}},                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"責任著者：田中美咲\n", []string{"田中美咲"}},                        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"高橋 健太 弁護士\n", []string{"高橋 健太"}},                       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空大学　伊藤　直樹\n", []string{"伊藤　直樹"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"　　９代　　山田　太郎　　　　平成２５年１０月１日～令和　２年\n", []string{"山田　太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤　花子 （ さとう　はなこ ）\n", []string{"佐藤　花子"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木　一郎すずき　いちろう\n", []string{"鈴木　一郎"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"田中美咲　Misaki Tanaka\n", []string{"田中美咲"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"\t富士通(株)\n",            // 社名 + (株)
		"○東京 都内（会場）\n",          // 地名
		"演出/全面改訂\n",             // 一般語
		"架空大学　募集　要項\n",          // 一般語
		"新着情報　Read More\n",      // 英語の 2 語は氏名のローマ字でない
		"　３代　　山田　太郎　　　　明治３１年\n", // jp-pii-detector:ignore（合成ケース。亡くなっている時代の歴代の人）
		"故・山田 太郎（男 47歳）\n",      // jp-pii-detector:ignore（合成ケース。亡くなった人は生存する個人でない）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: 氏名でない値を検出した: %q", text, got)
		}
	}
}

// TestBareCityAddressWithPhone20261225 は、都道府県もラベルも無い住所を、直後に電話番号が続くときだけ拾うことを
// 確認する。団体の所在地も、このプロジェクトの検出対象である。
func TestBareCityAddressWithPhone20261225(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"架空商店\t静岡市葵区追手町99-9\t054-000-0000\t可\n", []string{"静岡市葵区追手町99-9"}}, // jp-pii-detector:ignore（合成ケース。架空の番地・番号）
		{"架空射撃場　　静岡市葵区追手町9999　電話（054）000-0000\n", []string{"静岡市葵区追手町9999"}}, // jp-pii-detector:ignore（合成ケース。架空の番地・番号）
		{"静岡市葵区追手町99-9\n", nil},             // 電話番号が続かない住所は高再現率モードの範囲
		{"静岡市葵区大会 3-1　電話で問い合わせ\n", nil},     // 得点
		{"静岡市長の会見 2026-12-25 電話で受付\n", nil}, // 日付
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-address"); len(got) != len(tt.want) || (len(got) > 0 && !reflect.DeepEqual(got, tt.want)) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestNotBirthdates20261225 は、亡くなった人・お知らせの日付・入園や入学の対象の範囲を生年月日として拾わないこと、
// 似た形の生存する人の生年月日は拾うことを確認する。
func TestNotBirthdates20261225(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"亡Ｄ（昭和３３年５月６日生，死亡時５８歳）は，\n",           // jp-pii-detector:ignore（合成ケース。亡くなった人）
		"【5月誕生日】\n2023.5.9　ブログ更新しました\n",       // jp-pii-detector:ignore（合成ケース。お知らせの日付）
		"現1年生 (2005年4月2日- 2006年4月1日生まれ)：募集\n", // jp-pii-detector:ignore（合成ケース。対象の範囲）
		"　令和2年4月2日生　～\n",                      // jp-pii-detector:ignore（合成ケース。対象の範囲）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 0 {
			t.Errorf("%q: 生年月日でない日付を検出した: %q", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "被告人Ｄ（昭和６１年２月３日生）は，\n", "jp-birthdate"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の生年月日）
		t.Errorf("生存する人の生年月日: got %q", got)
	}
}
