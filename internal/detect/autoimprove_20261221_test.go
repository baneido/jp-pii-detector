package detect

import (
	"reflect"
	"testing"
)

// 2026-12-21 の公開文書 16,969 件の確認（人・連絡先の手がかり語のある無作為 240 行の人手の正解 174 個、検出の
// 層別サンプル 186 件、姓名辞書に通るのに氏名の検出が無い行の読み取り）で見つけた見逃し・誤検出の「形」を、
// 合成値だけで再現したケース。氏名は架空の定番名の組み合わせ、法人名・番号は架空の値。収集した文書の内容は使わない。

// TestColonLabelParenAffilListNames20261221 は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 団体の役員・委員長、会社の管理者・アドバイザー、学校の校長、催しの講師・登壇者・出演者、文芸賞の選考委員の氏名は、
// 生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestColonLabelParenAffilListNames20261221(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 「準備委員長：<姓>　<名>」（「委員長」のコロンのラベル）
		{"準備委員長：山田　太郎\n", []string{"山田　太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「（<所在地>、委員長：<姓> <名>、事務局：…）」
		{"架空まつり実行委員会(架空県架空市、委員長：佐藤 花子、事務局：架空協会)\n", []string{"佐藤 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「旅行業務取扱管理者：<氏名>」
		{"旅行業務取扱管理者：鈴木　一郎\n", []string{"鈴木　一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「個人情報保護管理者：<氏名>」
		{"担当者\t個人情報保護管理者：田中 美咲\n", []string{"田中 美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「○ 代表者略歴 ： <氏名>」（コロンの前後がタブ）
		{"○\t代表者略歴\t：\t高橋　健太\n", []string{"高橋　健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「会長：  <姓> <名> TEL」（コロンの後ろに空白 2 個）
		{"      会長：  伊藤 直樹 TEL: 03-0000-0000\n", []string{"伊藤 直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名・番号）
		// 「（代表：<氏名> <所在地>）」
		{"架空牧場（代表：山田太郎 北海道架空町）から申請がありました。\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「監査役（非常勤）　<姓>　<名>」（職名の後ろに勤務形態の括弧）
		{"監査役（非常勤）　 佐藤　花子\n", []string{"佐藤　花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「取締役 監査等委員（社外）<タブ><姓> <名>」
		{"取締役 監査等委員（社外）\t鈴木 一郎\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「チーフアドバイザー　<姓>　<名>」（カタカナの役割の語）
		{"チーフアドバイザー　田中　美咲\n", []string{"田中　美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「グループリーダー　<姓> <名>」
		{"架空化学グループ　グループリーダー　高橋 健太\n", []string{"高橋 健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「スタッフ <姓> <名> です。」
		{"架空監査法人 入社3年目 スタッフ 伊藤 直樹 です。\n", []string{"伊藤 直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// PDF の「校 長    <姓>   <名>」（職名の字間と、姓と名の間が空く）
		{"                     校 長    山田   太郎\n", []string{"山田   太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「講   師   <姓>          <名>（<所属>）」
		{"講   師   佐藤          花子（架空市教育委員会生涯学習課）\n", []string{"佐藤          花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「創設者 & 代表理事 – <姓> <名>」（職名と氏名の間がダッシュ）
		{"創設者 & 代表理事 – 鈴木 一郎\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<姓> <名>（<省庁名>　<局名><課名>）」（括弧が課で終わる）
		{"田中 美咲（架空庁　架空局企画課）\n", []string{"田中 美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<姓> <名> （科学ジャーナリスト）」
		{"高橋 健太 （科学ジャーナリスト）\n", []string{"高橋 健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<姓>　<名>　（<地名>支部）」
		{"伊藤　直樹　（架空支部）\n", []string{"伊藤　直樹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<姓> <名>、<姓> <名>（<事務所名>）」の、括弧の直前の 1 人
		{"架空 一、山田 太郎（架空建築設計事務所）\n", []string{"山田 太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「選考委員：<氏名>・<氏名>・<氏名>」（ラベルの後ろに中黒で並ぶ）
		{"短歌の部、選考委員：山田太郎・佐藤花子・鈴木一郎\n", []string{"山田太郎", "佐藤花子", "鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「（ゲスト：<芸名>、<氏名>、<芸名>）」（辞書に通らない項目は飛ばして続ける）
		{"発売記念ライブ（ゲスト：KAKUU、田中美咲、Kuu）\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「朗読 <団体名>：<姓> <名>、<姓> <名>、<姓> <名>」（ラベルとコロンの間に団体名）
		{"朗読 架空朗読の会：高橋 健太、伊藤 直樹、山田 太郎\n", []string{"高橋 健太", "伊藤 直樹", "山田 太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「講師：<氏名>，<氏名>（<説明>）」
		{"　　講師：佐藤花子，鈴木一郎（出品作家）\n", []string{"佐藤花子", "鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「登壇者：<大学名>・<氏名>、<社名>・<氏名>」
		{"登壇者：架空大学・田中美咲、架空設計事務所・高橋健太\n", []string{"田中美咲", "高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestLabelListNonNamesNotNames20261221 は、同じ形の行でも個人の氏名でない値を氏名として拾わないことを確認する。
// 一般語・地名・施設名・団体名・職名は個人を識別する氏名ではない。1 字ずつ字間を空けた氏名の先頭 2 字は、
// 氏名の切り出しの誤り。
func TestLabelListNonNamesNotNames20261221(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"代表：未定\n",             // ラベル + 一般語
		"委員長：調整中\n",           // ラベル + 一般語
		"個人情報保護管理者：総務部長\n",    // ラベル + 職名
		"監査役（非常勤）　 2名\n",      // 括弧つきの職名 + 人数
		"チーフアドバイザー　募集 要項\n",   // カタカナの役割の語 + 一般語
		"スタッフ 募集 中です\n",       // カタカナの役割の語 + 一般語
		"校 長    挨拶   文\n",     // 字間を空けた職名 + 一般語
		"代表 - 03-0000-0000\n", // ダッシュの後ろが番号。jp-pii-detector:ignore（合成ケース。架空の番号）
		"東京 太郎（総務課）\n",        // 地名を姓にした記入例
		"高松 市内（観光センター）\n",     // 地名 + 一般語
		"講師：高松市民・松山城\n",       // 列の項目が一般語・施設名
		"会場：山田会館、佐藤公民館\n",     // 人の役割でないラベル + 施設名
		"委員：総務部長、市民課長、教育長\n",  // 列の項目が職名
		"出演：劇団架空、架空座\n",       // 列の項目が団体名
		"講 師   関 実 太 郎\n",     // 1 字ずつ字間を空けた氏名（先頭 2 字を氏名にしない）。jp-pii-detector:ignore（合成ケース）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestGluedRepeatedPhone20261221 は、同じ番号が区切りなしで 2 回続く固定電話の番号を、2 つとも拾うことを確認する。
// Web ページの本文を取り出すと、表示用の番号と発信リンク用の番号がつながる。施設・団体の電話番号は個人情報保護法の
// 個人情報ではないが、このプロジェクトの区分の検出対象。
func TestGluedRepeatedPhone20261221(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"電話：048-000-1234048-000-1234（代表）\n", []string{"048-000-1234", "048-000-1234"}},                                         // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"架空市架空1番地 電話：052-000-5678052-000-5678 ファックス：052-000-5679\n", []string{"052-000-5678", "052-000-5678", "052-000-5679"}}, // jp-pii-detector:ignore（合成ケース。架空の番号）
		{"TEL075-000-4321075-000-4321\n", []string{"075-000-4321", "075-000-4321"}},                                             // jp-pii-detector:ignore（合成ケース。架空の番号）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-phone-number"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	// 2 つが違う番号のとき・英数字のトークンの途中は、これまでどおり拾わない。
	for _, text := range []string{
		"電話：048-000-1234048-000-1235（代表）\n", // jp-pii-detector:ignore（合成ケース。架空の番号）
		"ID 048-000-1234048-000-1234abc\n",  // jp-pii-detector:ignore（合成ケース。架空の番号）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-phone-number"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestTimestampAndSerialListNotMyNumber20261221 は、検査用数字が偶然合う 12 桁のうち、年月日時分として読める版番号と、
// 先頭が同じ許可番号の一覧を、マイナンバーとして拾わないことを確認する。どちらもページの版・事業者の許可の番号で、
// 個人番号ではない。「個人番号」の語があるときと、先頭が同じ 12 桁が少ないときは、これまでどおり拾う。
func TestTimestampAndSerialListNotMyNumber20261221(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"Copyright (c) KAKUU\n\nVer. 203001020909\n", // jp-pii-detector:ignore（合成ケース。年月日時分の版番号）
		"build 203001020917 released\n",              // jp-pii-detector:ignore（合成ケース。年月日時分の版番号）
		// 古物商の一覧（1 行に 1 つの 12 桁の許可番号。先頭 2 桁は架空の公安委員会コード 99）
		"古物商の一覧\n1\n990100000008\n架空商会\n2\n990100000016\n（株）架空販売\n3\n990100000024\n架空堂\n4\n990100000032\n架空モータース\n" +
			"5\n990100000040\n架空商店\n6\n990100000059\n架空リサイクル\n7\n990100000001\n架空古書店\n", // jp-pii-detector:ignore（合成ケース。架空の許可番号）
		"990100000008\t架空商会\thttp://kakuu.example/\n990100000016\t架空販売\n990100000024\t架空堂\n990100000032\t架空モータース\n" +
			"990100000040\t架空商店\n990100000059\t架空リサイクル\n", // jp-pii-detector:ignore（合成ケース。架空の許可番号）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-my-number"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	tests := []struct {
		text string
		want []string
	}{
		{"個人番号 203001020909\n", []string{"203001020909"}},                                   // jp-pii-detector:ignore（合成ケース。検査用数字が合う架空の値）
		{"以下の 2 件\n990100000008\n990100000016\n", []string{"990100000008", "990100000016"}}, // jp-pii-detector:ignore（合成ケース。先頭が同じ 12 桁が 2 個だけ）
		{"個人番号の一覧\n990100000008\n990100000016\n990100000024\n990100000032\n990100000040\n990100000059\n",
			[]string{"990100000008", "990100000016", "990100000024", "990100000032", "990100000040", "990100000059"}}, // jp-pii-detector:ignore（合成ケース。「個人番号」の語がある）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-my-number"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}
