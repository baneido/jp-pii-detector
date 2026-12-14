package detect

import (
	"reflect"
	"testing"
)

// 2026-12-14 の公開文書 2,092 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 118 個、検出の
// 層別サンプル 201 件ほか）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。
// 氏名は架空の定番名の組み合わせ、法人名・町名・番地・番号は架空の値。収集した文書の内容は使わない。

// TestRosterEventAppointNames20261214 は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 団体の委員・催しの実行委員長・企業の代表者・学生・対談の出席者の氏名は生存する個人を識別でき、個人情報に当たる
// （公表されていても変わらない）。
func TestRosterEventAppointNames20261214(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 委員名簿の行「委員  <姓> <名>（<所属の略称>）」
		{"委員　　山田　太郎（架空大）\n", []string{"山田　太郎"}},   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"委員長　佐藤　　花子（架空市）\n", []string{"佐藤　　花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"委員　　凪原　太郎（架空大）\n", []string{"凪原　太郎"}},   // jp-pii-detector:ignore（合成ケース。姓の辞書に無い 2 字 + 定番の名）
		// PDF の表「<回>   <大学名>   実行委員長   <氏名>   <年月>」
		{"第 12 回   架空大学     実行委員長   山田太郎   2008 年 6 月\n", []string{"山田太郎"}},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"第2回      架空大学     代表世話人   佐藤花子   1998 年 11 月\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"会長   鈴木一郎\n", []string{"鈴木一郎"}},                                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 沿革の「<氏名>、<職名>に就任」
		{"●山田　太郎、代表取締役社長に就任。\n", []string{"山田　太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子、理事長に就任\n", []string{"佐藤花子"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木 一郎が代表取締役に就任\n", []string{"鈴木 一郎"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<学部>3年 <漢字の姓><かなの名>さん」
		{"・2022年4月1日～　架空大学国際教養学部3年　鈴木はるかさん、\n", []string{"鈴木はるか"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 出席者の行「<氏名>（<機関名>局長）」（行頭はタブ・空白）
		{"\t 　山田富太郎（架空国税局長）\n", []string{"山田富太郎"}},              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"\t 　佐藤　 花子（架空全国会会長・公認会計士・税理士）\n", []string{"佐藤　 花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// CJK 互換漢字（「塚」U+FA10）を含む氏名。互換漢字は統合漢字に正規化して辞書を引く
		{"\t 　飯塚　健太（架空全国会会長・税理士）\n", []string{"飯塚　健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"氏名：大塚 健太\n", []string{"大塚 健太"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"委員　　総務　企画（架空市）\n",           // 一般語の並び
		"委員　　東京　支部（架空会）\n",           // 地名 + 組織の語尾
		"委員　　山田　太郎\n",                // jp-pii-detector:ignore（合成ケース。括弧の無い行はこの形の対象外。高再現率の範囲）
		"実行委員長   挨拶   2008 年 6 月\n",  // 氏名なし
		"会長   山口大学   平成 20 年\n",      // 組織
		"実行委員長   山田   2008 年\n",      // 姓だけ
		"●新工場、社長に就任した年に竣工。\n",        // 氏名なし
		"東京支店、支店長に就任\n",              // 組織
		"東京 支店が支店長に就任\n",             // 地名 + 一般語
		"架空大学国際教養学部3年　みなさん、\n",       // 氏名なし
		"架空大学国際教養学部3年　鈴木さん、\n",       // 姓だけ
		"\t 　架空商事（代表取締役）\n",          // 組織
		"\t 　山田富太郎（架空国税局）\n",         // jp-pii-detector:ignore（合成ケース。括弧が職名で終わらない行はこの形の対象外）
		"東京本社（架空ビル管理部長）に提出してください。\n", // 行が括弧で終わらない・組織
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestTabRowTitledNames20261214 は、タブ区切りの表の行で、職名だけのセルと同じ行にある「<姓> <名>」のセルを拾うことを
// 確認する（団体の委員長の名簿「<委員会名>⇥<姓> <名>⇥<会社名>⇥代表取締役」で実測した見逃し）。
func TestTabRowTitledNames20261214(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"総務委員会\t山田　太郎\t架空コムテック(株)\t代表取締役\n", []string{"山田　太郎"}},      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"交流推進委員会\t佐藤　花子\t(株)架空フロンテクス\t代表取締役社長\n", []string{"佐藤　花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空部会\t鈴木 一郎\t架空工業(株)\t取締役 工場長\n", []string{"鈴木 一郎"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"総務委員会\t山口　支店\t架空(株)\t支店長\n",                              // 地名 + 一般語
		"総務委員会\t山田　太郎\t架空(株)\t東京都\n",                              // jp-pii-detector:ignore（合成ケース。職名のセルが無い行は対象外）
		"委員会名\t委員長名\t会社名\t役職名\n",                                  // 見出し
		"総務委員会\t総務　企画\t架空(株)\t代表取締役\n",                            // 一般語の並び
		"総務委員会\t山田　太郎\t架空(株)\t代表取締役\t// jp-pii-detector:ignore\n", // 無視マーカー
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestCSVNameMajorityColumn20261214 は、見出しが氏名のラベルでない CSV の列（「備考」の列・見出しの無い列）の値の
// 大半が「<姓> <名>」のとき、その氏名を拾うことを確認する（食品営業許可の一覧のオープンデータ CSV の「備考」の列で
// 実測した見逃し。個人の営業者の氏名は生存する個人を識別でき、個人情報に当たる）。
func TestCSVNameMajorityColumn20261214(t *testing.T) {
	d := newDetector(t, "")
	want := []string{"山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 健太", "田中 美咲"} // jp-pii-detector:ignore（合成ケース。架空の氏名）
	rows := func(sep string) string {
		return "架空食堂,飲食店営業,令和5年11月15日" + sep + "山田 太郎\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
			"架空亭,飲食店営業,令和5年11月15日" + sep + "佐藤 花子\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
			"架空屋,飲食店営業,令和5年11月15日" + sep + "鈴木 一郎\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
			"架空庵,飲食店営業,令和5年11月15日" + sep + "高橋 健太\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
			"架空軒,飲食店営業,令和5年11月15日" + sep + "田中 美咲\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
			"架空店,飲食店営業,令和5年11月15日" + sep + "\n" +
			"架空館,飲食店営業,令和5年11月15日" + sep + "架空 商事\n"
	}
	// 「備考」の列
	if got := ruleMatches(d, "kyoka.csv", "名称,区分,許可年月日,備考\n"+rows(","), "person-name"); !reflect.DeepEqual(got, want) {
		t.Errorf("remarks column: got %q, want %q", got, want)
	}
	// 見出しの行より右にはみ出した、見出しの無い列
	if got := ruleMatches(d, "kyoka2.csv", "名称,区分,許可年月日,備考\n"+rows(",,"), "person-name"); !reflect.DeepEqual(got, want) {
		t.Errorf("headerless column: got %q, want %q", got, want)
	}
	head := "名称,区分,許可年月日,備考\n"
	// 氏名の形の値が 6 割に届かない列（地区名・区分などが並ぶ列）は対象外。
	mixed := head +
		"架空食堂,飲食店営業,令和5年11月15日,山田 太郎\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空亭,飲食店営業,令和5年11月15日,佐藤 花子\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空屋,飲食店営業,令和5年11月15日,東部 地区\n" +
		"架空庵,飲食店営業,令和5年11月15日,西部 地区\n" +
		"架空軒,飲食店営業,令和5年11月15日,南部 地区\n" +
		"架空店,飲食店営業,令和5年11月15日,北部 地区\n"
	if got := ruleMatches(d, "mixed.csv", mixed, "person-name"); len(got) != 0 {
		t.Errorf("mixed column: got %q, want none", got)
	}
	// 氏名の形の値が 5 個に満たない列は対象外。
	few := head +
		"架空食堂,飲食店営業,令和5年11月15日,山田 太郎\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空亭,飲食店営業,令和5年11月15日,佐藤 花子\n" // jp-pii-detector:ignore（合成ケース。架空の氏名）
	if got := ruleMatches(d, "few.csv", few, "person-name"); len(got) != 0 {
		t.Errorf("few cells: got %q, want none", got)
	}
}

// TestBirthdateBracketLabel20261214 は、括弧で閉じたラベル「【生年月日】<日付>」の生年月日を拾うことを確認する
// （選手のプロフィールで実測した見逃し。氏名と並ぶ生年月日は個人情報に当たる）。
func TestBirthdateBracketLabel20261214(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"【生年月日】1997年11月20日\n", // jp-pii-detector:ignore（合成ケース。架空の日付）
		"[生年月日] 1997/11/20\n", // jp-pii-detector:ignore（合成ケース。架空の日付）
		"＜誕生日＞1997年11月20日\n",  // jp-pii-detector:ignore（合成ケース。架空の日付）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 1 {
			t.Errorf("%q: got %q, want 1 finding", text, got)
		}
	}
	for _, text := range []string{
		"【生年月日】を西暦で記入してください。\n", // 日付なし
		"【開催日】1997年11月20日\n",    // 生年月日のラベルでない
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestHealthInsuranceInsuredCategory20261214 は、事業概要の「第１号被保険者」（介護保険の区分の語）だけを手がかりに、
// 同じ行の 8 桁の事業コードを健康保険の番号として報告しないことを確認する（市の事業の一覧のオープンデータ CSV で
// jp-health-insurance の偽陽性として実測。事業コードは個人に結びつく番号ではない）。番号のラベルがある行は従来どおり拾う。
func TestHealthInsuranceInsuredCategory20261214(t *testing.T) {
	d := newDetector(t, "")
	row := "部局コード,部局名,室課コード,室課名,事業コード,事業名,事業概要\n" +
		"25000,福祉部,11272,架空課,\"20151826\",\"低所得者保険料軽減負担金\",\"所得の少ない第１号被保険者の介護保険料について負担を軽減する\"\n" // jp-pii-detector:ignore（合成ケース。架空のコード）
	if got := ruleMatches(d, "jigyo.csv", row, "jp-health-insurance"); len(got) != 0 {
		t.Errorf("category only: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "第1号被保険者の被保険者番号：20151826\n", "jp-health-insurance"); !reflect.DeepEqual(got, []string{"20151826"}) { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("labelled: got %q", got)
	}
}

// TestLifespanAfterName20261214 は、「<氏名>氏（<生年>～<没年>）」のように直後の括弧に没年がある氏名を報告しない
// ことを確認する（校歌の紹介で person-name-role-label の偽陽性として実測。亡くなった人の氏名は、個人情報保護法の
// 個人情報（生存する個人に関する情報）ではない）。生年だけの括弧は存命の人なので従来どおり拾う。
func TestLifespanAfterName20261214(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"また山田太郎氏（1901～1994）は文部省の委員を務めた。\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"作詞は佐藤花子氏(1903年-1988年)です。\n",       // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "また山田太郎氏（1950～）は委員を務めた。\n", "person-name"); !reflect.DeepEqual(got, []string{"山田太郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("living: got %q", got)
	}
}
