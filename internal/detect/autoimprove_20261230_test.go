package detect

import (
	"reflect"
	"strings"
	"testing"
)

// 2026-12-30 の公開文書の確認（検出器と無関係に選んだ場所の人手の正解と、検出の無い氏名の読み取り）で見つけた見逃しの「形」を、
// 合成値だけで再現したケース。氏名は架空の定番名の組み合わせか、姓に実在しにくい名をつないだもの。作品名・団体名・住所は架空の値。
// 選手・出演者・スタッフ・講師の氏名は、公表されていても生存する個人を識別でき、個人情報保護法の個人情報に当たる。

// TestCuedNames20261230 は、1 行の手がかりで決まる氏名を確認する。
func TestCuedNames20261230(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		text string
		want []string
	}{
		// 題名の区切り「|」のある行
		{"全国架空選手権2027｜架空大の高橋健太が決めた勝ち越しの得点を追う", []string{"高橋健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"[第1話]架空の銀行 - 佐藤花子 | 架空コミック", []string{"佐藤花子"}},         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// ラベル・表・行の形
		{"名前\t田中美咲", []string{"田中美咲"}},                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"施工：架空建設　担当／鈴木一郎", []string{"鈴木一郎"}},                                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"ＭＶＰ ：高橋 健太（架空ユース）", []string{"高橋 健太"}},                                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"4番・サード 鈴木 一郎", []string{"鈴木 一郎"}},                                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"主将には伊藤 直樹（架空学園）が就任した", []string{"伊藤 直樹"}},                              // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"・佐藤花子（狂言）", []string{"佐藤花子"}},                                          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空育英の高橋健太", []string{"高橋健太"}},                                          // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"■2026.12.25 田中美咲 架空ホール(石川) 情報更新", []string{"田中美咲"}},                    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"【書評】伊藤直樹『架空の歴史の物差し』", []string{"伊藤直樹"}},                                // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"02代 2002年－2004年 鈴木一郎", []string{"鈴木一郎"}},                               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"司会：高橋健太 奏楽：佐藤花子 受付：田中美咲", []string{"高橋健太", "佐藤花子", "田中美咲"}},            // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空の会（高橋健太 代表）では、独楽の会を開いた", []string{"高橋健太"}},                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"架空神社（町東山、鈴木一郎宮司）の境内に恒例の場所ができた", []string{"鈴木一郎"}},                      // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"女将をはじめ、佐藤花子、鈴木一郎、田中美咲ら、実力派の俳優陣が演じる", []string{"佐藤花子", "鈴木一郎", "田中美咲"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"最高賞を受賞した、架空高校３年の高橋蓮乃斗さん考案の菓子", []string{"高橋蓮乃斗"}},                      // jp-pii-detector:ignore（合成ケース。辞書に無い名）
		// 敬称・肩書きが続く、名が辞書に無い氏名と 3 字の氏名
		{"会の代表を務める高橋蓮乃斗氏が12月に話した", []string{"高橋蓮乃斗"}},           // jp-pii-detector:ignore（合成ケース。辞書に無い名）
		{"架空の先輩である佐藤葵さんがボーカルを務める", []string{"佐藤葵"}},             // jp-pii-detector:ignore（合成ケース。3 字の氏名）
		{"②佐藤葵アナ", []string{"佐藤葵"}},                             // jp-pii-detector:ignore（合成ケース。3 字の氏名）
		{"高橋蓮乃斗選手退団のお知らせ", []string{"高橋蓮乃斗"}},                   // jp-pii-detector:ignore（合成ケース。辞書に無い名）
		{"架空新聞によると、高橋蓮乃斗経済産業相は会見で説明した", []string{"高橋蓮乃斗"}},      // jp-pii-detector:ignore（合成ケース。辞書に無い名）
		{"元架空団の佐藤まりあさんと話した", []string{"佐藤まりあ"}},                 // jp-pii-detector:ignore（合成ケース。名がかなの氏名）
		{"この度、【佐藤 さくら】 選手が新しく加入することになりました", []string{"佐藤 さくら"}}, // jp-pii-detector:ignore（合成ケース。名がかなの氏名）
		// 記号の手がかり
		{"高橋健太@架空のバイク！ @ kakuubike", []string{"高橋健太"}},        // jp-pii-detector:ignore（合成ケース。転載記事の署名）
		{"高橋蓮乃斗主演『架空の休日』それぞれの旅", []string{"高橋蓮乃斗"}},           // jp-pii-detector:ignore（合成ケース。辞書に無い名）
		{"動き出す可能性はありそうです。（佐藤葵）", []string{"佐藤葵"}},             // jp-pii-detector:ignore（合成ケース。記事の末尾の署名）
		{"《佐藤葵のＫａｋｕｕ　Ｅｙｅ》獲得の可能性がある", []string{"佐藤葵"}},         // jp-pii-detector:ignore（合成ケース。連載の題名）
		{"展覧会の音声ガイドに佐藤葵が就任！", []string{"佐藤葵"}},                // jp-pii-detector:ignore（合成ケース。3 字の氏名）
		{"鈴木一郎建築設計事務所による、架空の市の住宅", []string{"鈴木一郎"}},          // jp-pii-detector:ignore（合成ケース。個人名の事務所）
		{"吹替は佐藤花子＆鈴木一郎が務める", []string{"佐藤花子", "鈴木一郎"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤さくら、2027年の架空の暦の自己採点は満点だった", []string{"佐藤さくら"}},    // jp-pii-detector:ignore（合成ケース。名がかなの氏名）
		{"出演は鈴木 一郎プロ(架空卓球団)と司会", []string{"鈴木 一郎"}},           // jp-pii-detector:ignore（合成ケース。空白区切り + プロ）
		{"里山の祭りを、一皿に。佐藤葵がアジア地区決勝を制した", []string{"佐藤葵"}},       // jp-pii-detector:ignore（合成ケース。3 字の氏名が主語）
		{"1人目のメンバーは高橋蓮(たかはし れん)です", []string{"高橋蓮"}},          // jp-pii-detector:ignore（合成ケース。ひらがなの読み）
		{"実弟の話や、高橋蓮乃斗前検事総長の件も取り上げた", []string{"高橋蓮乃斗"}},       // jp-pii-detector:ignore（合成ケース。前の役職）
		{"Vol.2 佐藤エリカ（作家）と話す", []string{"佐藤エリカ"}},             // jp-pii-detector:ignore（合成ケース。名がかなの氏名）
		{"12月25日公開『架空の扉』主演 高橋蓮乃斗単独インタビュー", []string{"高橋蓮乃斗"}}, // jp-pii-detector:ignore（合成ケース。辞書に無い名）
	} {
		if got := ruleMatches(d, "f.txt", tt.text+"\n", "person-name"); !sameSet20261230(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

func sameSet20261230(got, want []string) bool {
	count := map[string]int{}
	for _, g := range got {
		count[g]++
	}
	exp := map[string]int{}
	for _, w := range want {
		exp[w]++
	}
	return reflect.DeepEqual(count, exp)
}

// TestCuedNonNames20261230 は、同じ手がかりが付いていても氏名でない値を確認する。
func TestCuedNonNames20261230(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"施工業者さんと設計した人が集まる",                 // 一般語 + さん
		"架空の和菓子屋さんの濃厚な菓子を紹介する",             // 店の呼び名
		"市民のみなさんと観光を考える会を開く",               // かなの語
		"新外国人選手の特徴と活躍の予想をまとめた",             // 一般語 + 選手
		"管理栄養士さんの学びを支える会を開く",               // 職業 + さん
		"会見に臨んだ架空の会の星野副理事長（左）が話した",         // 姓 + 副 + 職名。jp-pii-detector:ignore（合成ケース。姓だけ）
		"京都の架空の寺を足利尊氏が建立した理由を調べる",          // 歴史上の人物の名の一部 + 氏
		"東大阪市長選挙の投票のお知らせを掲載しました",           // 市の名前 + 職名
		"故・佐藤葵さんのお名刺が最初の作品です",              // 亡くなった人。jp-pii-detector:ignore（合成ケース。故人）
		"佐藤葵さんのお別れの会を開きます。佐藤葵さんは昨年亡くなりました", // 亡くなった人。jp-pii-detector:ignore（合成ケース。故人）
		"中学サッカー部主将の経験がある人を探しています",          // 団体 + 主将
		"大沢松本建築設計事務所の架空の住宅の見学会",            // 姓 + 姓の事務所名
		"担当／設計部門、施工部門の架空の一覧",               // ラベル + 部門
		"4番・サード 未定",                  // 打順 + 未定
		"名前\t未登録",                    // 表 + 未登録
		"「日本の画家」山下清が桜島を描いた",          // 広く知られた故人
		"来年は、『好奇心』好奇心が新しい知識を呼ぶ",      // 一般語が主語
		"◆架空の名所・見どころ (9)",            // 見出し
		"春の部 開催期間：四月 受付期間：三月 会場：架空館", // ラベルの並び
	} {
		if got := ruleMatches(d, "f.txt", text+"\n", "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestNameBlocks20261230 は、複数の行の並びで決まる氏名（読みがなの列・話し手の括弧・スタッフと配役の一覧・離れた行の名簿・
// 同じ文書の 2 回目以降の出現）を確認する。
func TestNameBlocks20261230(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct {
		name, text string
		want       []string
	}{
		{"読みがなの列",
			"  1   10    FW    高橋 蓮乃斗    タカハシ レノト    架空ユース\n  2    9    MF    佐藤 葵    サトウ アオイ    架空SC\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
			[]string{"高橋 蓮乃斗", "佐藤 葵"}}, // jp-pii-detector:ignore（合成ケース）
		{"話し手の括弧",
			"（佐藤葵）今日もよろしくお願いします。\n（高橋健太）はい、お願いします。\n（佐藤葵）では始めます。\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
			[]string{"佐藤葵", "高橋健太", "佐藤葵"}}, // jp-pii-detector:ignore（合成ケース）
		{"スタッフの一覧",
			"■色彩設計：佐藤花子\n■美術設定：高橋蓮乃斗\n■撮影監督：鈴木一郎\n■音楽：伊藤直樹、佐藤さくら\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
			[]string{"佐藤花子", "高橋蓮乃斗", "鈴木一郎", "伊藤直樹", "佐藤さくら"}},     // jp-pii-detector:ignore（合成ケース）
		{"離れた行の名簿",
			"△佐藤 花子（架空製鉄：3年目）\n右投左打の架空の選手の記録\n△鈴木 一郎（架空自動車：4年目）\n左投左打\n△高橋 健太（架空製鉄）\n右投右打\n△田中 美咲（架空ガス）\n右投右打\n△伊藤 直樹（架空製作所）\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
			[]string{"佐藤 花子", "鈴木 一郎", "高橋 健太", "田中 美咲", "伊藤 直樹"}}, // jp-pii-detector:ignore（合成ケース）
		{"氏名だけの行の続き",
			"在校生の声\n佐藤 花子\n鈴木 一郎\n高橋 健太\n田中 美咲\n伊藤 直樹\n山田 さくらさん\n入試の案内\n",    // jp-pii-detector:ignore（合成ケース。架空の氏名）
			[]string{"佐藤 花子", "鈴木 一郎", "高橋 健太", "田中 美咲", "伊藤 直樹", "山田 さくら"}}, // jp-pii-detector:ignore（合成ケース）
		{"2 回目以降の出現",
			"架空の会の佐藤葵さんは、来年も続けると話した。\n会の後は\n佐藤葵「また来年」\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
			[]string{"佐藤葵", "佐藤葵"}}, // jp-pii-detector:ignore（合成ケース）
	} {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !sameSet20261230(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	for name, text := range map[string]string{
		"設定の一覧":       "■開催期間：架空の春\n■受付時間：午前九時\n■会場案内：架空会館\n■参加費用：無料配布\n",
		"登場人物の一覧":     "主人公：架空太\n幼なじみ：佐藤葵\nヒロイン：高橋健太\n", // 登場人物。jp-pii-detector:ignore（合成ケース）
		"語が 2 つの行の続き": "募集 要項\n開催 日程\n参加 費用\n会場 案内\n交通 手段\n当日 受付\n",
		"目次の件数":       "架空の日記 (12)\n旅の記録 (3)\n富士山麓 (7)\n季節の花 (8)\n",
		"地名の読みの列":     "  1   架空 会館    カクウ カイカン    東京\n  2   中央 公園    チュウオウ コウエン    大阪\n",
		"括弧の説明の行":     "（注意）開場は午前九時です。\n（補足）雨のときは中止します。\n",
		"引用の歴史の人物":    "江戸時代の架空の話\n幕府の架空の記録\n家臣の架空の日記\n大名の架空の系図\n絵師の高橋蓮乃斗氏が描いた\n", // 歴史の話のファイル。jp-pii-detector:ignore（合成ケース）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%s: got %q, want none", name, got)
		}
	}
}

// TestSpacedAddressAndBirthSlash20261230 は、空白で区切った住所と、「生年月日／<日付>」を確認する。
func TestSpacedAddressAndBirthSlash20261230(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "東京都 千代田区 外神田 1-99-99 架空ビル4F\n", "jp-address"); !reflect.DeepEqual(got, []string{"東京都 千代田区 外神田 1-99-99"}) { // jp-pii-detector:ignore（合成ケース。存在しない番地）
		t.Errorf("空白で区切った住所: got %q", got)
	}
	if got := ruleMatches(d, "f.txt", "■生年月日／2003年1月1日\n", "jp-birthdate"); !reflect.DeepEqual(got, []string{"2003年1月1日"}) { // jp-pii-detector:ignore（合成ケース。架空の日付）
		t.Errorf("生年月日／: got %q", got)
	}
	for _, text := range []string{"東京都 千代田区 大会 3-1-2\n", "大阪府 予選 決勝 2-1\n"} {
		if got := ruleMatches(d, "f.txt", text, "jp-address"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", strings.TrimSpace(text), got)
		}
	}
}

// TestFediverseHandle20261230 は、「@<アカウント名>@<サーバー名>」をメールアドレスとして拾わず、前に「@」の無いアドレスは拾うことを確認する。
func TestFediverseHandle20261230(t *testing.T) {
	d := newDetector(t, "")
	if got := ruleMatches(d, "f.txt", "架空の投稿 @kakuu_bot@social.kakuu-server.jp より\n", "email-address"); len(got) != 0 {
		t.Errorf("アカウント名: got %q, want none", got)
	}
	addr := "kakuu.taro" + "@" + "kakuu-office.co.jp"
	if got := ruleMatches(d, "f.txt", "連絡先 "+addr+" まで\n", "email-address"); !reflect.DeepEqual(got, []string{addr}) {
		t.Errorf("アドレス: got %q, want %q", got, addr)
	}
}
