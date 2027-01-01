package detect

import (
	"reflect"
	"testing"
)

// 2026-12-10 の公開文書 2,804 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 126 個、
// 職名の後ろに氏名の形があるのに検出の無い 150 行、検出の層別サンプル 137 件）で見つけた見逃し・誤検出の
// 「形」を、合成値だけで再現したケース。氏名は架空の組み合わせ、郵便番号・市区町村名は実在の公共の値
// （個人情報ではない）で、番地・施設名・法人名は架空の値。収集した文書の内容は使わない。

// csvMultilineHeader は、最後の 2 列の見出しにだけ改行がある CSV の見出し（指定医療機関の一覧の形）。
const csvMultilineHeader = "指定番号,医療機関名,郵便番号,電話番号,開設者名,\"指定年月日\n（開始）\",\"指定有効期間\n（終了）\"\n"

// TestCSVMultilineHeaderColumnContext は、見出しのセルに改行があり 1 行目の引用符が閉じない CSV でも、
// 引用符が閉じる物理行までを 1 つの見出しとして読み、列の文脈（「郵便番号」の列の郵便番号）と
// 事業者名の列（「開設者名」の列の個人の氏名）が働くことを確認する。従来は見出しが読めず、ファイル全体で
// 郵便番号 1,100 件余りと開設者の氏名を全モードで見逃していた。個人の開設者の氏名は生存する個人を識別でき、
// 個人情報に当たる。郵便番号はこのプロジェクトの定義で検出の対象。
func TestCSVMultilineHeaderColumnContext(t *testing.T) {
	d := newDetector(t, "")
	content := csvMultilineHeader +
		"架001,架空薬局,100-0001,,有限会社架空調剤,H30.7.1,R6.6.30\n" +
		"架002,架空内科医院,100-0001,,佐藤花子,H30.11.2,R6.11.1\n" +
		"架003,架空胃腸科,100-0001,,医療法人架空会　理事長　鈴木一郎,H19.2.1,\n" // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "shitei.csv", content, "jp-postal-code"); !reflect.DeepEqual(got, []string{"100-0001", "100-0001", "100-0001"}) {
		t.Errorf("postal: got %q", got)
	}
	if got := ruleMatches(d, "shitei.csv", content, "person-name"); !reflect.DeepEqual(got, []string{"佐藤花子", "鈴木一郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("name: got %q", got)
	}
	// 見出しに「郵便番号」の列が無ければ、同じ形の値は文脈なしで報告しない（改行入りの見出しでも列を取り違えない）。
	neg := "指定番号,医療機関名,管理番号,\"指定年月日\n（開始）\"\n架001,架空薬局,100-0001,H30.7.1\n"
	if got := ruleMatches(d, "shitei.csv", neg, "jp-postal-code"); len(got) != 0 {
		t.Errorf("no postal column: got %q, want none", got)
	}
	// 引用符が 5 行以内に閉じない 1 行目は見出しとして読まない（従来どおり列の文脈なし）。
	broken := "指定番号,医療機関名,郵便番号,\"備考\n1\n2\n3\n4\n5\n6\"\n架001,架空薬局,100-0001,\n"
	if got := ruleMatches(d, "shitei.csv", broken, "jp-postal-code"); len(got) != 0 {
		t.Errorf("long header record: got %q, want none", got)
	}
}

// TestCSVTitledRepresentativeColumn は、法人の代表者の列（「開設者法人代表者名及び役職」「代表者職氏名」）の
// 値「<役職>　<姓>　<名>」から氏名の部分を拾うことを確認する。名が辞書に無い氏名（「穣昶」）や、行単位の
// パターンの語彙に無い役職（「中央執行委員長」）を全モードで見逃していた。法人の代表者の氏名は生存する個人を
// 識別でき、個人情報に当たる。役職の後ろが一般語・部署名の値は拾わない。
func TestCSVTitledRepresentativeColumn(t *testing.T) {
	d := newDetector(t, "")
	header := "施設名称,開設者法人名（開設者氏名）,開設者法人代表者名及び役職,確認日\n"
	tests := []struct{ row, want string }{
		{"架空園,社会福祉法人　架空会,理事長　高橋　穣昶,H21.07.30\n", "高橋　穣昶"},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空会館,架空市役所労働組合,中央執行委員長　鈴木　稔,S57.11.25\n", "鈴木　稔"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空店,株式会社架空,代表取締役　高橋　健太,S57.11.25\n", "高橋　健太"},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "eisei.csv", header+tt.row, "person-name"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.row, got, tt.want)
		}
	}
	for _, row := range []string{
		"架空園,社会福祉法人　架空会,理事長　総務　企画,H21.07.30\n", // 一般語 2 つ
		"架空園,社会福祉法人　架空会,理事長　未定,H21.07.30\n",    // 氏名の形でない
		"架空園,社会福祉法人　架空会,事務局　総務　担当,H21.07.30\n", // 役職で始まらない
	} {
		if got := ruleMatches(d, "eisei.csv", header+row, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", row, got)
		}
	}
	// 見出しの語の間に下線の入った「代表者_氏名」「申請者_氏名」の列も同じに扱う。
	under := "業態,施設_名称,申請者_氏名,代表者_氏名,確認日\n興行場,架空会館,架空市役所労働組合,中央執行委員長　鈴木　稔,S57.11.25\n理容所,架空理容,田中美咲,,S57.11.25\n"     // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "eisei.csv", under, "person-name"); !reflect.DeepEqual(got, []string{"鈴木　稔", "田中美咲"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("underscore header: got %q", got)
	}
	// 代表者の列でない列（「備考」）の同じ形の値は、この経路では拾わない。
	other := "施設名称,開設者法人名,備考,確認日\n架空園,社会福祉法人　架空会,旧称　架空　穣昶,H21.07.30\n"
	if got := ruleMatches(d, "eisei.csv", other, "person-name"); len(got) != 0 {
		t.Errorf("other column: got %q, want none", got)
	}
}

// TestKunOccupationPrefix は、国会の会議録の参考人の紹介「<大学><学部>教授<氏名>君、<大学>名誉教授<氏名>君及び
// …に御出席をいただき」で、職業の語に地続きの氏名を拾うことを確認する（「君」は会議録で議員・参考人を呼ぶ語。
// 参考人の氏名は生存する個人を識別でき、個人情報に当たる）。姓・名の片側は辞書にあることを要求する。
func TestKunOccupationPrefix(t *testing.T) {
	d := newDetector(t, "")
	text := "お手元に配付の参考人名簿のとおり、架空大学文学部教授山田太郎君、架空大学商学部教授田中美咲君及び架空大学名誉教授続花子君に御出席をいただきます。\n" // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); !reflect.DeepEqual(got, []string{"山田太郎", "田中美咲", "続花子"}) {
		t.Errorf("got %q", got)
	}
	for _, text := range []string{
		"名誉教授諸君に申し上げます。\n",   // 2 字（氏名の長さでない）
		"教授全会一致君、\n",         // 一般語 2 つ
		"所長会議室長君から報告があった。\n", // 職名で終わる
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestTempleHeadColonName は、寺社の概要の「住職：<氏名>」「宮司：<姓> <名>」を拾うことを確認する
// （住職・宮司は 1 つの寺社に 1 人の代表者で、氏名は生存する個人を識別でき、個人情報に当たる）。
// 僧名は名の辞書に無いことが多いので、姓が辞書にあれば名が辞書に無くても拾う。
func TestTempleHeadColonName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"住職：山田太郎\n", "山田太郎"},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"住職：山田昶善\n", "山田昶善"},    // 名が辞書に無い。jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"宮司：鈴木 一郎\n", "鈴木 一郎"},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"（副住職：高橋健太）\n", "高橋健太"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name-role-label"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"住職：不在\n",       // 氏名でない
		"宮司：総務企画\n",     // 一般語 2 つ
		"住職：本堂左手の寺務所\n", // 場所の説明
		"前住職：山田\n",      // 姓だけ
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKaigoInsuranceNotDocumentNumber は、「第<10 桁>号」の形の文書番号・入札の案件番号を、同じ行の課の名前
// 「介護保険課」を文脈に介護保険被保険者番号として報告しないことを確認する（案件番号は個人の番号ではない）。
// 「第…号」の形でない被保険者番号は従来どおり報告する。
func TestKaigoInsuranceNotDocumentNumber(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "・介護保険課 第2099000123号 Wi-Fi型タブレット端末\n", "jp-kaigo-insurance"); len(got) != 0 {
		t.Errorf("document number: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "介護保険被保険者番号：0000123456\n", "jp-kaigo-insurance"); !reflect.DeepEqual(got, []string{"0000123456"}) { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("insured number: got %q", got)
	}
}
