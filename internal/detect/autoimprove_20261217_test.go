package detect

import (
	"reflect"
	"testing"
)

// 2026-12-17 の公開文書 2,962 件の確認（人・連絡先の手がかり語のある無作為 350 行の人手の正解 266 個、検出の
// 層別サンプル 121 件、会議録以外の氏名の検出 45 件）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名の組み合わせ、法人名・アドレス・番号・日付は架空の値。収集した文書の内容は使わない。

// TestBracketSlashBoardNames20261217 は、既定モードで見逃していた氏名の形を拾うことを確認する。記事に登場する医師・
// 連載の執筆者・研究会の役員・法人の理事の氏名は生存する個人を識別でき、個人情報に当たる（公表されていても変わらない）。
func TestBracketSlashBoardNames20261217(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 見出しの「【<医院名>・<氏名>先生】」「「<氏名>先生」」
		{"歯医者へ通う頻度の正解は？【架空歯科医院・山田太郎先生】\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"特集「佐藤花子先生」\n", []string{"佐藤花子"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 連載の題名の「<大学名>名誉教授／<姓> <名>」
		{"[連載]架空を知っているか⑦架空大学名誉教授／鈴木 一郎\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空大学准教授／田中美咲\n", []string{"田中美咲"}},                  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 名簿の「<姓>　<名>（<大学名>教授・<役職>、<学歴>）」
		{"山田　太郎（架空大学院大学教授・総合政策コースディレクター、架空大・法・平5）\n", []string{"山田　太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// PDF の役員名簿の「理事       <姓> <名>     <法人名> <職名>」
		{"協議しました。                                理事       佐藤 花子     架空開発株式会社 代表取締役社長\n", []string{"佐藤 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"                                       監事       鈴木 一郎\n", []string{"鈴木 一郎"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"【担任の先生】\n",               // 一般語
		"【山田先生】\n",                // jp-pii-detector:ignore（合成ケース。姓だけ）
		"「架空商事先生」\n",              // 組織
		"講師／助教 若干名\n",             // 募集の職名の並び
		"教授／准教授 公募\n",             // 募集の職名の並び
		"事務 局（架空大学教授・事務局長、担当）\n",  // 字間を空けた見出し語
		"理事       会計 監査     あり\n", // 表の項目名
		"委員    未定    未定\n",        // 氏名なし
		"会長   架空 商事   代表\n",       // 組織
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestGluedLabelEmailAndOfficeAddress20261217 は、次の項目のラベルが区切りなしで続くメールアドレスと、拠点のラベルの
// 後ろの都道府県を省いた所在地を拾うことを確認する。問い合わせ先のアドレス・拠点の所在地は、このプロジェクトの
// 区分（email-address・jp-address）に当たる。
func TestGluedLabelEmailAndOfficeAddress20261217(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "Mail：info@kakuu-kyokai.or.jpTEL：03-0000-0000\n", "email-address"); !reflect.DeepEqual(got, []string{"info@kakuu-kyokai.or.jp"}) { // jp-pii-detector:ignore（合成ケース。架空のアドレス・番号）
		t.Errorf("ラベルが続くアドレス: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "メール：soumu@kakuu-shoji.comFAX：03-0000-0001\n", "email-address"); !reflect.DeepEqual(got, []string{"soumu@kakuu-shoji.com"}) { // jp-pii-detector:ignore（合成ケース。架空のアドレス・番号）
		t.Errorf("ラベルが続くアドレス（com）: got %q", got)
	}
	// 最上位ドメインの後ろが小文字で続くもの（実在しない最上位ドメイン）は従来どおり報告しない。
	if got := ruleMatches(d, "f.txt", "info@kakuu-kyokai.or.jptel\n", "email-address"); len(got) != 0 {
		t.Errorf("小文字で続くアドレス: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "東京事務所：港区台場9-98-97架空ビル4F\n", "jp-address"); !reflect.DeepEqual(got, []string{"港区台場9-98-97"}) { // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
		t.Errorf("拠点のラベルの所在地: got %q", got)
	}
	for _, text := range []string{
		"事務所：未定\n",
		"支店：2024-01-05\n",
		"本社の移転について\n",
		"営業所：年中無休 9-17時\n",
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestCSVTwoAddressColumns20261217 は、住所が 2 つの列に分かれた CSV（1 つ目が「<県><市>」、2 つ目が町名と番地）と、
// 「地番又は番地」の列の町名と番地を拾うことを確認する。施設の所在地は、このプロジェクトの区分（jp-address）に当たる。
func TestCSVTwoAddressColumns20261217(t *testing.T) {
	d := newDetector(t, "")
	csv := "\"NO\",\"避難所名\",\"所在地1\",\"所在地2\",\"備考\"\n" +
		"\"1\",\"架空小学校体育館\",\"滋賀県大津市\",\"日吉台一丁目99-98\",\"\"\n" + // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
		"\"2\",\"架空公民館\",\"滋賀県大津市\",\"未定\",\"\"\n" +
		"\"3\",\"架空会館\",\"滋賀県\",\"日吉台一丁目99-97\",\"\"\n" // 1 つ目の列が県だけの行は拾わない
	if got := ruleMatches(d, "shelters.csv", csv, "jp-address"); !reflect.DeepEqual(got, []string{"日吉台一丁目99-98"}) {
		t.Errorf("所在地1・所在地2: got %q", got)
	}
	csv = "市町村コード,都道府県名,市町村名,整理番号,設置場所,地番又は番地,設置方法\n" +
		"122271,千葉県,浦安市,107,架空第四街区公園,東野9-98,フェンス\n" + // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
		"122271,千葉県,浦安市,108,架空公園,123-4,フェンス\n" // 町名の無い地番だけの値は拾わない
	if got := ruleMatches(d, "boards.csv", csv, "jp-address"); !reflect.DeepEqual(got, []string{"東野9-98"}) {
		t.Errorf("地番又は番地: got %q", got)
	}
}

// TestCeremonyAndDeceased20261217 は、人の氏名でないもの（建物名 + 式典の名前）と、亡くなった人の氏名・生年月日を
// 報告しないことを確認する。個人情報保護法の個人情報は生存する個人に関する情報で、「が亡くなる」と書かれた人の氏名、
// 「没年月日」の項目がある人の生年月日は当たらない。建物・式典の名前は個人の情報ではない。
func TestCeremonyAndDeceased20261217(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"昭和15年10月19日\n\n架空殿　立柱式。\n\n昭和15年11月\n", // 沿革の「<建物名>　立柱式。」
		"架空殿　上棟式。\n",
		"架空堂　地鎮祭。\n",
		"設計は架空建築事務所で、工事途中の59年11月に山田太郎氏が亡くなるという不幸にも遭遇した。\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"創業者の佐藤花子氏の没後、事業は長男に引き継がれた。\n",                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 高再現率モードでも、「<建物名>殿　立柱式。」の「<建物名>」を敬称「殿」つきの氏名として拾わない。
	hr := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, text := range []string{"佐藤殿　立柱式。\n", "山田殿　上棟式。\n"} { // jp-pii-detector:ignore（合成ケース。建物の名前）
		if got := ruleMatches(hr, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("high-recall %q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(hr, "f.txt", "山田太郎殿　ご案内\n", "person-name"); !reflect.DeepEqual(got, []string{"山田太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("high-recall 敬称つきの氏名: got %q", got)
	}
	// 「<姓> <名>。」だけの行は従来どおり拾う（回帰の確認）。
	if got := ruleMatches(d, "f.txt", "山田　太郎。\n", "person-name"); !reflect.DeepEqual(got, []string{"山田　太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("署名行: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "講師の鈴木一郎氏が登壇します。\n", "person-name"); !reflect.DeepEqual(got, []string{"鈴木一郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("敬称つきの氏名: got %q", got)
	}
	// 「没年月日」の項目が続く生年月日は報告しない。続かない生年月日は従来どおり報告する。
	for _, text := range []string{
		"1978年／特別\n\n生年月日\n1919年1月2日\n\n没年月日\n1999年3月4日\n", // jp-pii-detector:ignore（合成ケース。架空の日付）
		"生年月日：1919年1月2日\n没年月日：1999年3月4日\n",                 // jp-pii-detector:ignore（合成ケース。架空の日付）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "生年月日\n1973年5月18日\n\nデビュー\n1995年4月\n", "jp-birthdate"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の日付）
		t.Errorf("没年月日の無い生年月日: got %q, want 1 件", got)
	}
	// 前の人の没年月日の後ろに続く、次の人の生年月日は報告する。
	if got := ruleMatches(d, "f.txt", "没年月日\n1999年3月4日\n\n氏名\n山田 太郎\n生年月日\n1973年5月18日\n出身地\n架空県\n", "jp-birthdate"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の氏名・日付）
		t.Errorf("次の人の生年月日: got %q, want 1 件", got)
	}
}

// TestCSVHeaderTrailingBlankCells20261217 は、見出しの行末に空のセルが続く CSV（表計算ソフトの書き出し）でも、
// 「郵便番号」の列の文脈が働くことを確認する。施設の郵便番号は、このプロジェクトの区分（jp-postal-code）に当たる。
func TestCSVHeaderTrailingBlankCells20261217(t *testing.T) {
	d := newDetector(t, "")
	csv := "指定番号,医療機関コード,医療機関名,郵便番号,住所,電話番号,開設者名,指定年月日,,,,,,,,,,,,,,,,,,,,,,\n" +
		",6400001,架空薬局,100-0001,架空県架空市架空町,,,平成21年 1月 1日,,,,,,,,,,,,,,,,,,,,,,\n" // jp-pii-detector:ignore（合成ケース。郵便番号は実在、施設は架空）
	if got := ruleMatches(d, "clinics.csv", csv, "jp-postal-code"); !reflect.DeepEqual(got, []string{"100-0001"}) { // jp-pii-detector:ignore（合成ケース）
		t.Errorf("行末に空のセルが続く見出し: got %q", got)
	}
	// 1 行目がデータ行（数字のセルがある）の CSV は、従来どおり列の文脈を使わない。
	csv = "1,6400001,架空薬局,100-0001,,,,,,,,,,,,\n2,6400002,架空薬局二号,100-0002,,,,,,,,,,,,\n" // jp-pii-detector:ignore（合成ケース）
	if got := ruleMatches(d, "clinics2.csv", csv, "jp-postal-code"); len(got) != 0 {
		t.Errorf("見出しの無い CSV: got %q, want none", got)
	}
}
