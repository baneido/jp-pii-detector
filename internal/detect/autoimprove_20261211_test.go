package detect

import (
	"reflect"
	"testing"
)

// 2026-12-11 の公開文書 1,735 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 180 個、検出の
// 層別サンプル 145 件）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。氏名は架空の組み合わせ、
// 郵便番号・市区町村名は実在の公共の値（個人情報ではない）で、番地・施設名・法人名・番号は架空の値。
// 収集した文書の内容は使わない。

// TestTabSeparatedTitleName は、タブで区切った表の行「<職名>⇥<姓> <名>」の氏名を拾うことを確認する。
// Web ページの表をテキストにした行や表計算ソフトから貼り付けた行はセルの間がタブになり、職名と氏名の間に
// 空白かコロンを要求する氏名のパターンが全モードで見逃していた。役員・教員の氏名は生存する個人を識別でき、
// 個人情報に当たる。
func TestTabSeparatedTitleName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"代表取締役社長\t山田 太郎\n", "山田 太郎"},             // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空大学 商学部 教授\t佐藤 花子\n", "佐藤 花子"},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"特定非営利活動法人架空センター事務局長\t\t鈴木一郎\n", "鈴木一郎"}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"理事長\t高橋 健太\n", "高橋 健太"},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"代表取締役社長\t就任のお知らせ\n", // 氏名でない
		"教授\t総務 企画\n",        // 一般語 2 つ
		"所在地\t架空ビル\n",        // 職名でない
		"山田\t太郎\n",           // 範囲がタブをまたぐ値は足さない（職名も無い）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 空白区切りですでに拾えている行は、タブがあっても二重に報告しない（範囲もルール ID も変えない）。
	both := "代表取締役 山田 太郎\t架空会\n" // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "f.txt", both, "person-name"); !reflect.DeepEqual(got, []string{"山田 太郎"}) {
		t.Errorf("no duplicate: got %q", got)
	}
}

// TestCSVHeaderWithBlankCells は、見出しに空のセルが 1〜2 個ある CSV（「指定番号,,介護事業所コード,…」）でも
// 列の文脈が働くことを確認する。従来は空のセルが 1 つでもあると見出し行をデータ行とみなし、ファイル全体で
// 「郵便番号」の列の郵便番号を全モードで見逃していた（指定事業所の一覧 1 ファイルで 4,300 行）。
// 郵便番号はこのプロジェクトの定義で検出の対象。
func TestCSVHeaderWithBlankCells(t *testing.T) {
	d := newDetector(t, "")
	header := "指定番号,,事業所連番,指定介護事業所コード,介護機関名,法人名,指定年月日,郵便番号,管理番号,廃止\n"
	content := header +
		",,2064,4599000017,架空訪問看護ステーション,,平成12年 4月 1日,100-0001,100-0001,\n" +
		",,2283,4599000025,架空介護保険事務所,,平成16年 3月 1日,100-0001,100-0001,\n"
	// 「郵便番号」の列だけを拾い、同じ形の「管理番号」の列は拾わない。
	if got := ruleMatches(d, "shitei.csv", content, "jp-postal-code"); !reflect.DeepEqual(got, []string{"100-0001", "100-0001"}) {
		t.Errorf("postal: got %q", got)
	}
	// 「指定介護事業所コード」の列の 10 桁は事業所の番号で、同じ行の事業所の名前「…介護保険事務所」を
	// 文脈に介護保険被保険者番号として報告しない。
	if got := ruleMatches(d, "shitei.csv", content, "jp-kaigo-insurance"); len(got) != 0 {
		t.Errorf("provider code: got %q, want none", got)
	}
	// 空でないセルが 4 個未満、または空のセルが多い 1 行目は見出しとして読まない（従来どおり列の文脈なし。
	// 見出しのすぐ下の 1 行だけは、隣の行の文脈で従来どおり拾う。2 行目以降は拾わない）。
	for _, neg := range []string{
		"名称,,郵便番号\n架空薬局,,100-0001\n架空医院,,100-0001\n架空歯科,,100-0001\n",
		"名称,,,,,郵便番号,区分,備考\n架空薬局,,,,,100-0001,甲,なし\n架空医院,,,,,100-0001,甲,なし\n架空歯科,,,,,100-0001,甲,なし\n",
	} {
		if got := ruleMatches(d, "shitei.csv", neg, "jp-postal-code"); len(got) > 1 {
			t.Errorf("%q: got %q, want at most the row under the header", neg, got)
		}
	}
	// 被保険者番号の列は、次の列が「介護保険」を含む事業所の名前でも従来どおり報告する。
	insured := "介護保険被保険者番号,事業所名\n0000123456,架空介護保険事務所\n" // jp-pii-detector:ignore（合成ケース。架空の番号）
	if got := ruleMatches(d, "riyosha.csv", insured, "jp-kaigo-insurance"); !reflect.DeepEqual(got, []string{"0000123456"}) {
		t.Errorf("insured number: got %q", got)
	}
}

// TestCSVAuthorColumn は、図書の一覧の CSV の「著者･編者」列の著者の氏名を拾うことを確認する（全モードで
// 見逃していた）。著者の氏名は公表されていても個人を識別でき、個人情報に当たる。出版社・団体の値は拾わない。
func TestCSVAuthorColumn(t *testing.T) {
	d := newDetector(t, "")
	content := "区分,整理番号,図書名,著者･編者,出版社\n" +
		"法律契約,07T92,架空の契約入門,山田太郎,架空出版\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"法律契約,07T93,架空の法律,架空出版編集部,架空出版\n" +
		"法律契約,07T94,架空の手引,架空県消費生活センター,架空出版\n"
	if got := ruleMatches(d, "tosho.csv", content, "person-name"); !reflect.DeepEqual(got, []string{"山田太郎"}) {
		t.Errorf("author: got %q", got)
	}
}

// TestKanaSurnameKunAndLegislatorKanaGiven は、姓をひらがなで書く議員の「○<かなの姓><漢字の名>君」
// 「<かなの姓><漢字の名>君の動議」と、名をひらがなで書く議員の「衆議院議員 <漢字の姓><かなの名>」を拾うことを
// 確認する（どちらも全モードで見逃していた）。議員の氏名は生存する個人を識別でき、個人情報に当たる。
// かなの部分は姓・名の読みとして辞書にあることを要求する。
func TestKanaSurnameKunAndLegislatorKanaGiven(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○やまだ太郎君　質問いたします。\n", "やまだ太郎"},       // jp-pii-detector:ignore（合成ケース。架空の値）
		{"　さとう花子君の動議に御異議はありませんか。\n", "さとう花子"}, // jp-pii-detector:ignore（合成ケース。架空の値）
		{"駅頭日程 – 衆議院議員 山田たろう～架空党\n", "山田たろう"}, // jp-pii-detector:ignore（合成ケース。架空の値）
		{"参議院議員 佐藤はなこ\n", "佐藤はなこ"},            // jp-pii-detector:ignore（合成ケース。架空の値）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name-role-label"); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"。でも正君は来なかった。\n",    // 「でも」は姓の読みでない
		"　みなさん諸君に申し上げます。\n", // 「諸」は名でない
		"衆議院議員 山田です。\n",     // 「です」は名の読みでない
		"衆議院議員 山田として活動\n",   // 「として」は名の読みでない
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestSenseiInterview は「<氏名>先生インタビュー」の氏名を拾うことを確認する（大学の特設ページの題名で
// 全モードの見逃しを実測）。値は姓 + 名の辞書の分割を要求し、姓だけ・一般語は拾わない。
func TestSenseiInterview(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "山田太郎先生インタビュー特設ページ\n", "person-name-role-label"); !reflect.DeepEqual(got, []string{"山田太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("got %q", got)
	}
	for _, text := range []string{"担任先生インタビュー\n", "卒業生先生からのメッセージ\n"} {
		if got := ruleMatches(d, "f.txt", text, "person-name-role-label"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestBudgetItemCodesNotInsuranceOrAccount は、予算書の CSV の科目コードを、科目名の「被保険者」「口座」を
// 文脈に健康保険の番号・口座番号として報告しないことを確認する（町の予算書のオープンデータ CSV で
// jp-health-insurance 43 件・jp-bank-account 2 件の偽陽性を実測。科目コードは個人の番号ではない）。
// 番号のラベルがある行は従来どおり報告する。
func TestBudgetItemCodesNotInsuranceOrAccount(t *testing.T) {
	d := newDetector(t, "")
	content := "会計,款,項,目,事業,状態,名称,区分,科目コード,科目名\n" +
		"国保,保険給付費,療養諸費,21,一般被保険者療養費,使用可能,一般被保険者療養費,経常,11999900,その他\n" +
		"国保,諸支出金,償還金,51,退職被保険者等保険税還付金,使用可能,退職被保険者等保険税還付金,経常,31999900,その他\n" +
		"国保,保険給付費,移送費,21,一般被保険者移送費,使用可能,一般被保険者移送費,経常,11999900,その他\n" +
		"1：普通会計,総務費,徴税費,44,口座照会手数料,使用可能,口座照会手数料,経常,2020000,徴税費\n"
	if got := ruleMatches(d, "yosan.csv", content, "jp-health-insurance"); len(got) != 0 {
		t.Errorf("health: got %q, want none", got)
	}
	if got := ruleMatches(d, "yosan.csv", content, "jp-bank-account"); len(got) != 0 {
		t.Errorf("bank: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "被保険者証 記号 12 番号 31999900 療養費の支給申請\n", "jp-health-insurance"); len(got) == 0 {
		t.Errorf("labelled insured number: got none")
	}
	if got := ruleMatches(d, "f.txt", "口座振替手数料の返金先 口座番号 2020000\n", "jp-bank-account"); !reflect.DeepEqual(got, []string{"2020000"}) {
		t.Errorf("labelled account: got %q", got)
	}
}

// TestHorseBirthdateAndMeasureHeader は、競走馬の「生年月日」と、決算の表の見出し「増減額 増減率」を
// 個人情報として報告しないことを確認する（どちらも公開文書で実測した偽陽性。馬の生年月日・表の見出しは
// 個人情報ではない）。人の生年月日・見出しの後の氏名は従来どおり報告する。
func TestHorseBirthdateAndMeasureHeader(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "募集馬名 カクウノウマの24\t生年月日 2024年03月20日\n", "jp-birthdate"); len(got) != 0 {
		t.Errorf("horse: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "生年月日 1990年03月20日\n", "jp-birthdate"); !reflect.DeepEqual(got, []string{"1990年03月20日"}) { // jp-pii-detector:ignore（合成ケース。架空の日付）
		t.Errorf("person: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "（単位：百万円、％）\n増減額 増減率\n", "person-name"); len(got) != 0 {
		t.Errorf("measure header: got %q, want none", got)
	}
}
