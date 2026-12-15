package detect

import (
	"reflect"
	"testing"
)

// 2026-12-15 の公開文書 2,046 件の確認（人・連絡先の手がかり語のある無作為 241 行の人手の正解 130 個、検出の
// 層別サンプル 241 件ほか）で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。
// 氏名は架空の定番名の組み合わせ、法人名・町名・番地・番号・日付は架空の値。収集した文書の内容は使わない。

// TestSentenceShapedNames20261215 は、既定モードで見逃していた、文の形を手がかりにする氏名を拾うことを確認する。
// 研究者・講師・団体の役員・国会議員・謝辞に挙がる協力者・作詞や作曲をした人の氏名は生存する個人を識別でき、
// 個人情報に当たる（公表されていても変わらない）。
func TestSentenceShapedNames20261215(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 「<大学名>　<氏名>博士」
		{"架空大学　山田太郎博士\n", []string{"山田太郎"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空総合研究所 佐藤花子博士\n", []string{"佐藤花子"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>先生をお迎えして」
		{"トップサイエンティストに認定された鈴木一郎先生をお迎えして、セミナーを開催しました。\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"講師に高橋健一先生をお招きしました。\n", []string{"高橋健一"}},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<氏名>・元<職>」
		{"初代会長は、田中美咲・元参議院議員（架空会事務局長）。\n", []string{"田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"講演は伊藤健太・前架空市長が行った。\n", []string{"伊藤健太"}},          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 会議録の「我が党の<氏名>議員会長は」
		{"また、我が党の山田太郎議員会長は、次のように述べられたのであります。\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"これは佐藤花子書記局長が記者会見で述べたとおりです。\n", []string{"佐藤花子"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 謝辞の「助手<氏名>と」「協力者<氏名>、」
		{"初期の助手鈴木一郎とweb管理の協力者高橋健一、そして2003年以降の助手田中美咲に支えられました。\n", []string{"鈴木一郎", "高橋健一", "田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「作曲は<氏名>氏」
		{"校歌の作曲は伊藤健太氏です。\n", []string{"伊藤健太"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"題字は、山田 太郎先生にお願いしました。\n", []string{"山田 太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 行全体が「園長 <姓><辞書に無い名>」
		{"　　　　園長　鈴木凪彦\n", []string{"鈴木凪彦"}}, // jp-pii-detector:ignore（合成ケース。定番の姓 + 名の辞書に無い名）
		{"館長 山田太郎\n", []string{"山田太郎"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"架空大学　工学博士\n",              // 学位の名前
		"架空大学　山田博士\n",              // jp-pii-detector:ignore（合成ケース。姓だけ）
		"担任の先生をお迎えして、懇談会を開きました。\n", // 氏名なし
		"外部講師の先生をお招きしました。\n",       // 氏名なし
		"東京支部・元支部長が挨拶した。\n",        // 組織
		"我が党の議員会長は、次のように述べました。\n",  // 氏名なし
		"自由民主党幹事長は記者会見で述べました。\n",   // 政党名
		"研究協力者各位に配布しました。\n",        // 氏名なし
		"助手席側とは反対のドアから降ります。\n",     // 一般語
		"作曲は初めてでしたが、楽しく取り組みました。\n", // 氏名なし
		"設計は架空建設さんにお願いしました。\n",     // 組織
		"校長　小林挨拶\n",                // 姓と同じ形の語 + 一般語
		"所長　山田支所\n",                // 組織
		"院長　外来担当\n",                // 一般語の並び
		"所長　森林管理\n",                // 一般語の並び
		"園長　鈴木凪彦より\n",              // jp-pii-detector:ignore（合成ケース。行が氏名で終わらない形はこの形の対象外）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestThanksListNames20261215 は、謝辞の結び「<氏名>、<氏名>、<氏名>に、心から感謝いたします」の直前に読点で並ぶ氏名を
// 拾うことを確認する（大学のアーカイブの謝辞で実測した見逃し。ラベルも敬称も無く、全モードで 0 件だった）。
func TestThanksListNames20261215(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"新デザインを担当した学生、山田太郎、佐藤花子、鈴木一郎に、心から感謝いたします。\n", []string{"山田太郎", "佐藤花子", "鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"資料の整理に当たった高橋健一と田中美咲に深く感謝します。\n", []string{"高橋健一", "田中美咲"}},                     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"最後に、校正を手伝ってくれた卒業生、伊藤健太に御礼申し上げます。\n", []string{"伊藤健太"}},                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"関係者の皆様に、心から感謝いたします。\n",       // 氏名なし
		"ご協力いただいた学生、教職員、卒業生に感謝します。\n", // 一般語の並び
		"架空市、架空商工会議所に御礼申し上げます。\n",     // 組織
		"山田、佐藤に感謝します。\n",              // jp-pii-detector:ignore（合成ケース。姓だけ）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestPostalLedAddressHiraganaTown20261215 は、「〒<郵便番号>　<県><市><漢字>の<漢字><数字>」のように、町名の途中に
// ひらがなの「の」「が」がある、番地が数字だけの所在地を拾うことを確認する（研究機関のページのフッターで実測した見逃し）。
func TestPostalLedAddressHiraganaTown20261215(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"〒000-0000　茨城県つくば市架空の里1 法人番号 0000000000000\n", []string{"茨城県つくば市架空の里1"}}, // jp-pii-detector:ignore（合成ケース。架空の郵便番号・番地）
		{"〒000-0000 京都府福知山市架空が丘389\n", []string{"京都府福知山市架空が丘389"}},                // jp-pii-detector:ignore（合成ケース。架空の郵便番号・番地）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "jp-address"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"茨城県つくば市架空の里は研究機関の多い地区で、2024年に再整備されました。\n", // 郵便番号・番地なし
		"つくば市の人口の5割が研究学園地区に住んでいます。\n",              // 住所でない
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestDeceasedProfileNames20261215 は、生没年・逝去の行から亡くなった人と分かる氏名と生年月日を報告しないことを確認する
// （市の「郷土の先人」の紹介ページと、記念財団のプロフィールで person-name・jp-birthdate の偽陽性として実測。
// 亡くなった人の氏名・生年月日は、個人情報保護法の個人情報（生存する個人に関する情報）ではない）。同じページの題名・
// パンくずリストに繰り返される同じ氏名もまとめて報告しない。存命の人の同じ形は従来どおり拾う。
func TestDeceasedProfileNames20261215(t *testing.T) {
	d := newDetector(t, "")
	senjin := "架空市公式ホームページ／山田 太郎\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"トップ > 観光情報 > 架空の先人たち > 山田 太郎\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"山田 太郎（やまだ たろう）【1892（明治25）～1951（昭和26）】\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"◆思想家\n"
	if got := ruleMatches(d, "senjin.txt", senjin, "person-name"); len(got) != 0 {
		t.Errorf("lifespan bracket: got %q, want none", got)
	}
	profile := "佐藤花子のプロフィール\n" +
		"佐藤 花子（さとう・はなこ）\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"1913年1月27日生まれ、1997年2月25日逝去\n" + // jp-pii-detector:ignore（合成ケース。架空の日付）
		"架空大学 名誉教授\n"
	if got := ruleMatches(d, "profile.txt", profile, "person-name"); len(got) != 0 {
		t.Errorf("birth-death line (name): got %q, want none", got)
	}
	if got := ruleMatches(d, "profile.txt", profile, "jp-birthdate"); len(got) != 0 {
		t.Errorf("birth-death line (birthdate): got %q, want none", got)
	}
	living := "鈴木 一郎（すずき・いちろう）\n" + // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"1963年1月27日生まれ、架空県出身\n" + // jp-pii-detector:ignore（合成ケース。架空の日付）
		"架空大学 教授\n"
	if got := ruleMatches(d, "living.txt", living, "person-name"); !reflect.DeepEqual(got, []string{"鈴木 一郎"}) { // jp-pii-detector:ignore（合成ケース。架空の氏名）
		t.Errorf("living (name): got %q", got)
	}
	if got := ruleMatches(d, "living.txt", living, "jp-birthdate"); len(got) != 1 {
		t.Errorf("living (birthdate): got %q, want 1 finding", got)
	}
}

// TestHorseProfileBirthdate20261215 は、引退馬の紹介「プロフィール／生年月日／<日付>／性別／セン馬／毛色」の生年月日を
// 報告しないことを確認する（引退馬の支援団体のページで jp-birthdate の偽陽性として実測。馬の生年月日は個人情報では
// ない）。人のプロフィールの同じ形は従来どおり拾う。
func TestHorseProfileBirthdate20261215(t *testing.T) {
	d := newDetector(t, "")
	horse := "プロフィール\n生年月日\n2007/03/27\n性別\nセン馬\n毛色\n鹿毛\n生産地\n架空町\n" // jp-pii-detector:ignore（合成ケース。架空の日付）
	if got := ruleMatches(d, "horse.txt", horse, "jp-birthdate"); len(got) != 0 {
		t.Errorf("horse: got %q, want none", got)
	}
	horse2 := "プロフィール\n生年月日\n1990/03/03\n永眠\n2018/06/21\n性別\n牝馬\n毛色\n黒鹿毛\n" // jp-pii-detector:ignore（合成ケース。架空の日付）
	if got := ruleMatches(d, "horse2.txt", horse2, "jp-birthdate"); len(got) != 0 {
		t.Errorf("horse2: got %q, want none", got)
	}
	person := "プロフィール\n生年月日\n1990/03/03\n性別\n女性\n出身地\n架空県\n" // jp-pii-detector:ignore（合成ケース。架空の日付）
	if got := ruleMatches(d, "person.txt", person, "jp-birthdate"); len(got) != 1 {
		t.Errorf("person: got %q, want 1 finding", got)
	}
}

// TestModelOnlyShapes20261215 は、モデル同梱版だけが拾っていた形（会議録の「以上で<氏名>君の質疑」「引き続き<氏名>君の
// 質疑」・委員の異動「<氏名>君辞任、<氏名>君補欠」、役員一覧の行「執行役員 <姓> <名>」、「広報窓口:<姓> <名>（」、
// 「E-Mail...<アドレス>」）を、ルールだけの既定モードでも拾うことを確認する。国会議員・企業の役員・広報の担当者の氏名は
// 生存する個人を識別でき、個人情報に当たる。問い合わせ先のメールアドレスは、このプロジェクトの検出対象に当たる。
func TestModelOnlyShapes20261215(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		{"　予算三案を議題とし、午前に引き続き山田太郎君の質疑を行います。\n", []string{"山田太郎"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"以上で佐藤花子君の質疑は終了いたしました。（拍手）\n", []string{"佐藤花子"}},                   // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"、鈴木一郎君補欠、高橋健一君辞任、田中美咲君補欠、…月\n", []string{"鈴木一郎", "高橋健一", "田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"執行役員　伊藤　健太\n", []string{"伊藤　健太"}},                                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"常務執行役員 山田 太郎\n", []string{"山田 太郎"}},                               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"広報窓口:佐藤 花子（広報部長）\n", []string{"佐藤 花子"}},                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"以上で本日の質疑は終了いたしました。\n",     // 氏名なし
		"午前に引き続き質疑を行います。\n",        // 氏名なし
		"委員長君辞任、補欠選任の件\n",          // 職名
		"執行役員　経営　企画\n",             // 一般語の並び
		"執行役員　山田\n",                // jp-pii-detector:ignore（合成ケース。姓だけ）
		"相談窓口：東京 支店（平日のみ）\n",       // 地名 + 組織の語尾
		"広報窓口:広報 部（平日 9 時〜17 時）\n", // 部署
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "E-Mail...soumu1@town.kakuu-machi.lg.jp\n", "email-address"); !reflect.DeepEqual(got, []string{"soumu1@town.kakuu-machi.lg.jp"}) { // jp-pii-detector:ignore（合成ケース。架空のアドレス）
		t.Errorf("dot leader: got %q", got)
	}
	for _, text := range []string{
		"詳しくは...@マークの後ろを確認してください。\n", // アドレスなし
		"E-Mail...（準備中）\n",           // アドレスなし
	} {
		if got := ruleMatches(d, "f.txt", text, "email-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}
