package detect

import (
	"reflect"
	"testing"
)

// 2026-12-18 の公開文書 5,316 件の確認（人・連絡先の手がかり語のある無作為 320 行の人手の正解 145 個、検出の
// 層別サンプル 139 件）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。氏名は架空の定番名の
// 組み合わせ、法人名・番号は架空の値（町名は実在、番地は架空）。収集した文書の内容は使わない。

// TestRoleKanaTaidanTitleZaijuParenNames20261218 は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 対談の出演者・大学の教員・公募の入選者・学長・講演者の氏名は生存する個人を識別でき、個人情報に当たる
// （公表されていても変わらない）。
func TestRoleKanaTaidanTitleZaijuParenNames20261218(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 対談の題名の「代表・<漢字の姓><かなの名>さん×<英字の団体名><氏名>さん」
		{"架空の会の代表・山田ゆりえさん×KKU佐藤一郎さん\n", []string{"山田ゆりえ", "佐藤一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"会長・鈴木さくらさんに聞く\n", []string{"鈴木さくら"}},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 紹介ページの「<役職>のご紹介 <姓> <名> 教授 略歴」
		{"センター長のご紹介 田中 太郎 教授 略歴・研究業績の詳細はこちら\n", []string{"田中 太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"登壇者 佐藤 花子 准教授\n", []string{"佐藤 花子"}},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 公募の結果の「<都道府県>在住の<氏名>氏の作品」（名が辞書に無い氏名も、姓が辞書にあれば拾う）
		{"応募のあった209点の中から架空県在住の山田太郎氏の作品が選ばれました。\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空県在住の鈴木空海斗さんが最優秀賞に選ばれました。\n", []string{"鈴木空海斗"}},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 人事のお知らせの「<職名>（<大学名>学長）<氏名> の任期満了」
		{"現 大学総括理事（架空工業大学長）鈴木一郎 の任期満了に伴い\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"実行委員長（架空商工会会長）田中 美咲、副委員長\n", []string{"田中 美咲"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 講演の一覧表の「<題名>⇥<氏名>（<団体名>会長）⇥<題名>」
		{"最近の動向\t佐藤太郎（架空協会会長）\t経営のための基盤整備\n", []string{"佐藤太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// PDF から取り出した表の、書字方向の制御文字で包まれたセル
		{"   \u202d佐藤 花子\u202c         \u202d 架空税理士法人 理事長\u202c\n", []string{"佐藤 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	if got := ruleMatches(d, "f.txt", "令和3年に山田太郎教諭が着任した。\n", "person-name"); !reflect.DeepEqual(got, []string{"山田太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("<氏名>教諭: got %q", got)
	}
	for _, text := range []string{
		"代表・みなさん\n",                     // 一般語
		"代表・山田さん\n",                     // jp-pii-detector:ignore（合成ケース。姓だけ）
		"山田さん×KKU事務局さん\n",               // jp-pii-detector:ignore（合成ケース。姓だけ・組織）
		"学部のご紹介 経済 学部 教授 一覧\n",          // 組織の語の並び
		"募集 若干 名 教授\n",                  // 募集の行
		"架空県在住の外国人さんへ\n",                // 一般語
		"架空県在住の日本人氏は\n",                 // 一般語
		"架空県在住の方\n",                     // 氏名なし
		"（架空商工会会長）挨拶 の後\n",              // 一般語
		"（架空大学長）未定 の予定\n",               // 氏名なし
		"最近の動向\t事務局（架空協会会長）\t経営\n",      // 組織
		"最近の動向\t架空商事（架空協会代表）\t経営\n",     // 組織
		"昭和51年徳山教諭が顧問の時、全国大会に進出している。\n", // 「<数字>年<姓>教諭」の「年<姓>」（年 + 地名と同形の姓。氏名ではない）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestSpacedComponentAddress20261218 は、都道府県・市区町村・町名の間を空白 1 つで区切った住所を拾うことを確認する。
// 施設の所在地は個人情報保護法の個人情報ではないが、このプロジェクトの区分（jp-address）の検出対象。
func TestSpacedComponentAddress20261218(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "〒100-0001東京都 千代田区 千代田9-98\n", "jp-address"); !reflect.DeepEqual(got, []string{"東京都 千代田区 千代田9-98"}) { // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
		t.Errorf("空白区切りの住所: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "滋賀県 大津市 日吉台一丁目99番98号\n", "jp-address"); !reflect.DeepEqual(got, []string{"滋賀県 大津市 日吉台一丁目99番98号"}) { // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
		t.Errorf("空白区切りの住所（丁目）: got %q", got)
	}
	for _, text := range []string{
		"東京都 千代田区 未定9-98\n",     // 町名が実在しない
		"東京都 架空市 千代田9-98\n",     // 市区町村が実在しない
		"東京都 千代田区 2024-01-05\n", // 日付
		"東京都 千代田区 大会 3-1\n",     // 得点
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestNonPersonalNumberCodes20261218 は、個人の番号でない値を番号のルールが拾わないことを確認する。統計表の ID・
// カレンダーの日付の並び・文書の分類コードは、特定の個人を識別する番号ではない。
func TestNonPersonalNumberCodes20261218(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		// URL のクエリ・HTML の data 属性の、0000 で始まる 12 桁（検査用数字は偶然通る値）
		"<a href=\"/files?page=1&amp;toukei=00300100&amp;tclass1=000001234560&amp;layout=datalist\">\n", // jp-pii-detector:ignore（合成ケース。架空の ID）
		"data-value1=\"000012345674\"\n", // jp-pii-detector:ignore（合成ケース。架空の ID）
		// カレンダーの日付の数字が区切りなしで並んだ行（1 ずつ増える 2 桁の数 6 個）
		"252627282930\n",
		"121314151617\n",
	} {
		if got := ruleMatches(d, "f.html", text, "jp-my-number"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// URL・属性の外の同じ値、先頭が 0000 でない値、連番でない値は従来どおり拾う。
	for text, want := range map[string]string{
		"個人番号: 000001234560\n":                  "000001234560", // jp-pii-detector:ignore（合成ケース。架空の番号）
		"/api/user?mynumber=123456789018&x=1\n": "123456789018", // jp-pii-detector:ignore（合成ケース。架空の番号）
		"マイナンバー 987654321093\n":                 "987654321093", // jp-pii-detector:ignore（合成ケース。架空の番号）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-my-number"); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	// 文書の分類コード「<2 桁><英字><11 桁>」。同じ行に「雇用保険」「住民票」の語がある。
	csv := "番号,部局,分類コード,所属,年度,文書の内容,文書名\n" +
		"1401,知事部局,02B01230000000,架空課,2016,雇用保険に関する事項,収入調定書\n" + // jp-pii-detector:ignore（合成ケース。架空のコード）
		"1402,知事部局,02C04560000000,架空課,2016,住民票コードの管理に関する事項,台帳\n" // jp-pii-detector:ignore（合成ケース。架空のコード）
	for _, rule := range []string{"jp-employment-insurance", "jp-juminhyo-code"} {
		if got := ruleMatches(d, "bunsho.csv", csv, rule); len(got) != 0 {
			t.Errorf("%s: got %q, want none", rule, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "住民票コード 12345678902\n", "jp-juminhyo-code"); !reflect.DeepEqual(got, []string{"12345678902"}) { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("住民票コード: got %q", got)
	}
}
