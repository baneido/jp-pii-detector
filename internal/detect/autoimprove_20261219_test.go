package detect

import (
	"reflect"
	"strings"
	"testing"
)

// 2026-12-19 の公開文書 5,457 件の確認（人・連絡先の手がかり語のある無作為 300 行の人手の正解 137 個、検出の
// 層別サンプル 164 件、手がかり語があるのに氏名の検出が無い 130 行）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名の組み合わせ、法人名・番号・アドレスは架空の値（町名は実在、番地は架空）。
// 収集した文書の内容は使わない。

// TestTitleReadingFacultySenshuCommaNames20261219 は、既定モードで見逃していた氏名の形を拾うことを確認する。
// 校長・大学の教員・競技の選手・作家・催しの出演者・会社の役員・公演のスタッフの氏名は生存する個人を識別でき、
// 個人情報に当たる（公表されていても変わらない）。
func TestTitleReadingFacultySenshuCommaNames20261219(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// あいさつ文の「校長   <氏名>（<読みがな>）です」（名が辞書に無い氏名も、姓が辞書にあれば拾う）
		{" 校長   山田嗣朋（やまだつぐとも）です。どうぞよろしくお願いいたします。\n", []string{"山田嗣朋"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 教員の一覧の行頭の「<姓> <名>（<学部名>准教授）」（姓も名も辞書に無い氏名）
		{"湊崎 嗣朋（社会学部准教授）専門分野:情報社会学\n", []string{"湊崎 嗣朋"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 競技団体のページの題名「<氏名> 選手プロフィール」
		{"山田太郎 選手プロフィール｜架空リーグ公式サイト\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 展覧会の案内の「作家、<氏名>。」
		{"旺盛な活躍をみせている作家、山田花子。本展では新作を展示します。\n", []string{"山田花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>などが所属していた<団体名>」
		{"架空同盟と、佐藤一郎などが所属していた架空同好会の学生たち\n", []string{"佐藤一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 催しの案内の「トークゲスト：<氏名>（監督）、<氏名>」の 2 人目
		{"トークゲスト：山田由朋（監督）、佐藤一郎\n", []string{"佐藤一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「卒業生の<氏名> さんを紹介しています」（氏名と「さん」の間に空白）
		{"広報誌の「活躍する卒業生」で卒業生の山田太郎 さんを紹介しています。\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「新任代表取締役の<氏名>氏は」（姓が辞書に無い氏名、名が一般語と同形の氏名）
		{"新任代表取締役の湊崎太郎氏は、研究者として実績を残す一方、\n", []string{"湊崎太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"式に出席した架空大学学長の山田正義氏からは、\n", []string{"山田正義"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// PDF の表の「<課名>課長      <氏名>」「<学部名>部長      <姓> <名>      <就任日>」
		{"教育開発課長      山田保嗣\n", []string{"山田保嗣"}},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"応用生物科学部長         山田 徹       令4.4.1～\n", []string{"山田 徹"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 公演のスタッフ欄の「舞台監督：<姓>　<名>」
		{"舞台監督：山田　毅\n", []string{"山田　毅"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"作詞：山田太郎 / 作曲：佐藤一郎\n", []string{"山田太郎", "佐藤一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 本文の途中の、読点で区切った氏名の列（4 人以上）
		{"出席の選考委員、山田信子、佐藤賢治、鈴木昌宏、高橋和哉の各氏\n", []string{"山田信子", "佐藤賢治", "鈴木昌宏", "高橋和哉"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// PDF の教員の表の「<番号>      <姓>    <名> 准教授」（姓と名の間が広く空く）
		{"   ２８６０７２             山田    進 准教授\n", []string{"山田    進"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	// 職名の後ろの氏名に敬称が付く形は、敬称まで氏名に含めた値を出さない（敬称の手前までを拾う既存のパターンに任せる）。
	for _, text := range []string{
		"　　　　　　　局長　　　　　　　山田太郎君\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"理事長  山田 太郎氏  当所議員\n",     // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		for _, got := range ruleMatches(d, "f.txt", text, "person-name") {
			if strings.HasSuffix(got, "君") || strings.HasSuffix(got, "氏") {
				t.Errorf("%q: 敬称を含む値 %q", text, got)
			}
		}
	}
	for _, text := range []string{
		"校長   挨拶文（あいさつぶん）です。\n",                      // 一般語
		"経済 学部（経済学部教授）一覧\n",                          // 語の並び
		"募集 要項（工学研究科助教）について\n",                       // 語の並び
		"代表 選手プロフィール\n",                              // 氏名なし
		"活躍をみせている作家、日本画家。本展では\n",                     // 一般語
		"多くの団体などが所属していた連盟\n",                         // 氏名なし
		"トークゲスト：未定（監督）、調整中\n",                        // 氏名なし
		"卒業生の皆様 さんを\n",                               // 一般語
		"代表取締役の後任氏は\n",                               // 一般語
		"教育開発課長      事務取扱\n",                         // 一般語
		"前架空村長                    山田野関係\n",           // 姓と同形の語で始まる地区名 + 「関係」
		"歴代副町長          代 位    氏    名 就任年月日 退任年月日\n", // 表の見出し
		"舞台監督：未定\n",                                  // 氏名なし
		"対象の地区、東京都、大阪府、北海道、神奈川県の各会場\n",               // 地名の列
		"協賛、架空重工、架空化学、架空物産、架空商事の各社\n",                // 社名の列
		"   ２８６０７２             会計    監査 准教授\n",       // 語の並び
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestRoleTitleTownDeceasedNotNames20261219 は、個人の氏名でない値・亡くなった人の氏名を氏名として拾わないことを
// 確認する。職名の読みがな、自治体・町会の名前は個人の氏名ではない。括弧書きから亡くなったと分かる人の氏名は、
// 個人情報保護法の個人情報（生存する個人に関する情報）に当たらない。
func TestRoleTitleTownDeceasedNotNames20261219(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"山田組組長（やまだぐみ・くみちょう）【7-7】\n", // 職名とその読みがな
		"山田町会長（やまだちょうかいちょう）→町会長\n",  // 町会長
		"・山田町教育長（3期）\n",             // 自治体名 + 教育長
		"当時、架空研究センターに所属する山田太郎教授（1995年当時架空大学教授、2010年に逝去）が購入した。\n", // jp-pii-detector:ignore（合成ケース。架空の氏名。亡くなった人）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 氏名の読みがな、存命の人の括弧書き、「<氏名>教育長」は従来どおり拾う。
	for text, want := range map[string]string{
		"山田太郎（やまだ・たろう）【7-7】\n":                       "山田太郎", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"架空研究センターに所属する山田太郎教授（1995年当時架空大学教授）が購入した。\n": "山田太郎", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"・山田太郎教育長（3期）\n":                             "山田太郎", // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}

// TestPostalBareAddressBeforePhoneLabel20261219 は、番地の数字の直後に「代表電話」「TEL」などが区切りなしで続く
// 所在地を拾うことを確認する。施設の所在地は個人情報保護法の個人情報ではないが、このプロジェクトの区分
// （jp-address）の検出対象。
func TestPostalBareAddressBeforePhoneLabel20261219(t *testing.T) {
	d := newDetector(t, "")
	for text, want := range map[string]string{
		"架空村役場〒100-0001東京都千代田区千代田100代表電話：03-0000-0000\n": "東京都千代田区千代田100",  // jp-pii-detector:ignore（合成ケース。町名は実在、番地・番号は架空）
		"〒100-0001東京都千代田区千代田2829TEL : 03-0000-0000\n":    "東京都千代田区千代田2829", // jp-pii-detector:ignore（合成ケース。町名は実在、番地・番号は架空）
		"所在地：〒100-0001 東京都千代田区千代田888電話番号：03-0000-0000\n": "東京都千代田区千代田888",  // jp-pii-detector:ignore（合成ケース。町名は実在、番地・番号は架空）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	if got := ruleMatches(d, "f.txt", "〒100-0001東京都千代田区千代田100年の歴史\n", "jp-address"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。住所ではない）
		t.Errorf("年数: got %q, want none", got)
	}
}

// TestUnderscoreAtEmail20261219 は、「@」を「_AT_」に置き換え、同じ行に置き換えの指示があるアドレスを拾うことを
// 確認する。研究者の連絡先のアドレスは個人を識別でき、個人情報に当たる。
func TestUnderscoreAtEmail20261219(t *testing.T) {
	d := newDetector(t, "")
	for text, want := range map[string]string{
		"yamada_AT_astr.kakuu-u.ac.jp（_AT_→@）\n":            "yamada_AT_astr.kakuu-u.ac.jp", // jp-pii-detector:ignore（合成ケース。架空のアドレス）
		"t.yamada_at_kakuu-u.ac.jp （_at_ を @ に置き換えてください）\n": "t.yamada_at_kakuu-u.ac.jp",    // jp-pii-detector:ignore（合成ケース。架空のアドレス）
	} {
		if got := ruleMatches(d, "f.txt", text, "email-address"); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	for _, text := range []string{
		"yamada_AT_astr.kakuu-u.ac.jp\n",                                  // jp-pii-detector:ignore（合成ケース。置き換えの指示が無い）
		"created_at_index.rs updated_at_time.md（_AT_ の説明）\n",              // 識別子
		"（_at_ を @ に置き換えてください）\ncreated_at_index.rs updated_at_time.md\n", // jp-pii-detector:ignore（合成ケース。指示が隣の行にあるだけの識別子）
	} {
		if got := ruleMatches(d, "f.txt", text, "email-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestPermitAndRegistrationNumbers20261219 は、事業者の許可番号・商標の登録番号を個人の番号として拾わないことを
// 確認する。古物商などの許可番号、商標登録番号は事業者・商標の番号で、個人の運転免許証番号・口座番号ではない。
func TestPermitAndRegistrationNumbers20261219(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "特定労働者派遣免許 特13-000000\n\n架空県公安委員会許可307156490078号\n", "jp-drivers-license"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("公安委員会許可: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "運転免許証の番号 307156490078\n", "jp-drivers-license"); !reflect.DeepEqual(got, []string{"307156490078"}) { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("運転免許証の番号: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "取引銀行\t架空銀行　架空信用金庫\n\n商標登録番号\t・架空局　登録第2020000号\n", "jp-bank-account"); len(got) != 0 { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("登録第…号: got %q, want none", got)
	}
	if got := ruleMatches(d, "f.txt", "口座振替手数料の返金先 口座番号 2020000\n", "jp-bank-account"); !reflect.DeepEqual(got, []string{"2020000"}) { // jp-pii-detector:ignore（合成ケース。架空の番号）
		t.Errorf("口座番号: got %q", got)
	}
}
