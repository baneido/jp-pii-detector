package detect

import (
	"reflect"
	"testing"
)

// 2026-12-20 の公開文書 9,608 件の確認（人・連絡先の手がかり語のある無作為 280 行の人手の正解 164 個、検出の
// 層別サンプル 164 件、手がかり語があるのに氏名の検出が無い行の読み取り）で見つけた見逃し・誤検出の「形」を、
// 合成値だけで再現したケース。氏名は架空の定番名の組み合わせ、法人名・書名は架空の値。収集した文書の内容は使わない。

// TestGluedTitleCreditPerformerAuthorNames20261220 は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 大学の教員・会社の社長・医師・記者・競技の選手・公演の出演者とスタッフ・本の著者・団体の役員の氏名は、
// 生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestGluedTitleCreditPerformerAuthorNames20261220(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 見出しの「<氏名>教授【プレスリリース】」（職名の後ろが記号）
		{"山田太郎教授【プレスリリース】架空の研究成果を発表\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 一覧の「工学部・<氏名>教授<日付>」（職名の後ろが数字）
		{"架空デザイン賞受賞、工学部・佐藤花子教授2026-01-02\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 記事の「（<所在地>、<氏名>社長）は」
		{"架空コーポレーション（東京・渋谷区、鈴木一郎社長）は福岡市で事業を始めた。\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>院長のもと」
		{"田中美咲院長のもと、様々な年代の女性に寄り添う医療を行っています。\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>記者の予想会」
		{"専門紙「架空ニュース」の高橋健太記者の予想会を開催しました\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>プロが 2 位」
		{"また、同様に弊社クラブ使用の佐藤花子プロが2位となりました！\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「委員長の<氏名>先生より」
		{"委員会委員長の伊藤直樹先生より講演がありました。\n", []string{"伊藤直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名> 選手」だけの行
		{"山田太郎 選手\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// クレジットの「出演：<氏名>」
		{"出演：佐藤花子　KAKUU BAND\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「演出：<氏名>＠<劇場>」
		{"演出：鈴木一郎＠架空劇場　他\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「（原作：<氏名>、制作：…）」
		{"（原作：高橋健太、制作：架空動画）\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「監修：<氏名>（<所属>）」
		{"フラダンス監修：田中美咲（架空スタジオ）\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「MC：<氏名> 氏」（氏名と敬称の間に空白）
		{"MC：伊藤直樹 氏\n", []string{"伊藤直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 奥付の「著者　<氏名>」
		{"著者　山田太郎\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「写真　<氏名>」
		{"写真　佐藤花子\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「訳 <氏名>」
		{"訳 田中美咲　跋\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 掲示の「動物取扱責任者 <氏名>」
		{"動物取扱責任者 鈴木一郎\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「（研究代表者<氏名>）」（区切りなし）
		{"（研究代表者高橋健太）\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「研究代表者  <姓> <名>」
		{"研究課題  研究代表者  伊藤 直樹\n", []string{"伊藤 直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「コーディネーター<姓>　<名> 氏」
		{"コーディネーター山田　太郎 氏\n", []string{"山田　太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 沿革の「初代会長　<氏名>（会員 228 名）」
		{"\t\t初代会長　佐藤花子（会員150名）\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<医院名>院長　<氏名>（<資格>）」
		{"文責　架空クリニック院長　鈴木一郎（架空学会専門医）\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 演奏会の「<氏名>（フルート）<氏名>（クラリネット）<氏名>（ピアノ）」
		{"（日）夜の部 田中美咲（フルート）高橋健太（クラリネット）伊藤直樹（ピアノ）\n", []string{"田中美咲", "高橋健太", "伊藤直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>(テノール)」
		{"山田太郎(テノール)　\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>（ボーカル・ピアノ）」
		{"佐藤花子（ボーカル・ピアノ）\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<姓>　<名>（准教授）が担当」（括弧に役職だけ）
		{"本学の作業療法士 鈴木　一郎（准教授）が担当しました。\n", []string{"鈴木　一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>（代表幹事）より」
		{"主催者を代表し、田中美咲（代表幹事）より贈賞させていただきました。\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 題名の「<氏名> プロフィール」
		{"高橋健太 プロフィール\n", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「【<氏名>　プロフィール】」
		{"【伊藤直樹　プロフィール】ピアニスト\n", []string{"伊藤直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 図書の一覧の「<氏名>著（<出版社>）」
		{"『架空とは何か』山田太郎著（架空社）2025年\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<番号> <姓> <名>著      <書名>」
		{"11 佐藤 花子著                  架空の書名    架空書房\n", []string{"佐藤 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 引用の「発行の<氏名>著「…」」
		{"1990年1月2日発行の鈴木一郎著「架空工学」\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 催しの「<氏名>さんお話会」
		{"イベント：5月10日（日）田中美咲さんお話会\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestTitleFragmentsOrgsDeceasedNotNames20261220 は、個人の氏名でない値・亡くなった人の氏名を氏名として拾わない
// ことを確認する。「<姓>准教授」の「<姓>准」、「<姓>大蔵大臣」の「<姓>大蔵」は氏名の切り出し誤り、市の名前・大学の
// 略称は組織の名前、演じた役の名前は架空の人物で、どれも個人の氏名ではない。「追悼・」とある人は亡くなっていて、
// 個人情報保護法の個人情報（生存する個人に関する情報）に当たらない。
func TestTitleFragmentsOrgsDeceasedNotNames20261220(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"山田准教授、佐藤教授が受賞しました。\n",            // 姓 + 准教授（「<姓>准」を氏名にしない）
		"模擬講義は鈴木准教授による「架空の量子力学」です。\n",     // 姓 + 准教授
		"架空リーグ高橋元監督の天然芝球場\n",              // 姓 + 元監督
		"次に田中大蔵大臣にお尋ねを申し上げます。\n",          // 姓 + 大蔵大臣
		"伊藤厚生大臣は一体何をするのか\n",               // 姓 + 厚生大臣
		"大船渡市長の挨拶\n",                      // 市の名前 + 市長
		"筑波大学長\n",                         // 大学の略称 + 学長
		"東北大教授らの研究グループ\n",                 // 大学の略称 + 教授ら
		"追悼・山田太郎先生「架空の題名」\n",              // 追悼（亡くなった人）。jp-pii-detector:ignore（合成ケース。架空の氏名）
		"（架空劇場 / 演出：架空イサム） – 主演：山田太郎 役\n", // 演じた役の名前。jp-pii-detector:ignore（合成ケース。架空の氏名）
		"出演：未定\n",        // ラベル + 一般語
		"著者　紹介\n",        // ラベル + 一般語
		"写真　提供\n",        // ラベル + 一般語
		"担当 窓口（総務課）\n",   // ラベル + 一般語
		"演出：調整中＠架空劇場\n",  // ラベル + 一般語
		"日本代表監督が会見した。\n", // 一般語 + 職名
		"新人選手の紹介\n",      // 一般語 + 職名
		"外国人選手（3名）\n",    // 一般語 + 職名
		"顧問弁護士の紹介\n",     // 一般語 + 職名
		"総合診療医師の募集\n",    // 一般語 + 職名
		"高度情報教授法の研究\n",   // 一般語
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 社名 + 社長の後ろの氏名は拾い、社名は拾わない。
	text := "山田館社長 佐藤花子が日々感じたことを綴る日記です。\n" // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "f.txt", text, "person-name"); !reflect.DeepEqual(got, []string{"佐藤花子"}) {
		t.Errorf("%q: got %q, want [佐藤花子]", text, got)
	}
}

// TestDeceasedBirthdateNotReported20261220 は、亡くなった人の生年月日だと文面から分かる形を jp-birthdate で
// 報告しないことを確認する（個人情報保護法の個人情報は生存する個人に関する情報）。存命の人と区別できない形は
// 従来どおり報告する。
func TestDeceasedBirthdateNotReported20261220(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"ア    亡Ｄは，昭和５年１月２日生まれの女性であり，平成２０年に死亡した。\n", // 裁判例の「亡<記号>は」
		"佐藤　花子　（さとう・はなこ） 生年月日　　1950年1月2日 没...\n",   // 日付の直後の「没」。jp-pii-detector:ignore（合成ケース。架空の値）
		"生年月日：1950年1月2日～2015年3月4日\n",               // 没年月日へ続く範囲。jp-pii-detector:ignore（合成ケース。架空の値）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	for text, want := range map[string]string{
		"生年月日　1950年1月2日　出身地 架空県\n": "1950年1月2日", // jp-pii-detector:ignore（合成ケース。架空の値）
		"原告は，昭和５年１月２日生まれの女性であり，\n": "昭和５年１月２日",  // jp-pii-detector:ignore（合成ケース。架空の値）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}
