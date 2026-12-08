package detect

import (
	"reflect"
	"testing"
)

// 2026-12-08 の公開文書 4,676 件の人手確認で見つけた見逃し・誤検出の「形」を、合成値だけで再現したケース。
// 氏名は架空の定番名の組み合わせ、団体名・番号は架空の値で、収集した文書の内容は使わない。

// TestOrgHeadColonDotAffiliation は、団体の報道発表の「<団体名>（会長：<姓> <名>・<会社名> <支店>長）は、」の
// 氏名を拾うことを確認する（団体の長として名前を出している特定の個人で、個人情報に当たる）。
// 姓だけの並び・辞書に無い語・職名は拾わない。
func TestOrgHeadColonDotAffiliation(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"架空協会奈良支部（会長：山田 太郎・架空株式会社 奈良支店長）は、\n", "山田 太郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"架空協会奈良支部（会長：佐藤 薫・架空株式会社 奈良支店長）は、\n", "佐藤 薫"},   // jp-pii-detector:ignore（合成ケース。名が 1 字）
		{"架空協会（会長：山田太郎・架空株式会社 奈良支店長）は、\n", "山田太郎"},       // jp-pii-detector:ignore（合成ケース。空白の無い氏名）
	}
	for _, tt := range tests {
		if got := roleLabelMatches(d, tt.text); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"架空協会（会長：山田・佐藤）は、\n",
		"架空協会奈良支部（会長：架空 太郎・架空株式会社 奈良支店長）は、\n",
		"架空協会（会長：総務部長・架空株式会社 奈良支店長）は、\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestKunTadaima は、国会の会議録の「ただいま<氏名>君より提案の、」「只今<氏名>君から」の氏名を拾うことを
// 確認する（会議録の議員の氏名は特定の個人を指す）。職名・姓だけの「君」は拾わない。
func TestKunTadaima(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"○架空委員長　お諮りいたします。ただいま山田太郎君より提案の、両党共同にかかる\n", "山田太郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"　只今佐藤花子君から発言を求められております\n", "佐藤花子"},                  // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		if got := roleLabelMatches(d, tt.text); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"ただいま議長君より\n",
		"ただいま委員長君より提案の\n",
		"ただいま山田君より提案の\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestRosterRoleTitleRow は、PDF から抽出した委員会の名簿の行「委員      <姓>   <名>   <部署名>課長」の氏名を、
// 空白を含んだ元の表記のまま拾うことを確認する（名簿の委員は特定の個人）。一般語の並び・姓だけの行は拾わない。
func TestRosterRoleTitleRow(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"委員      山田   太郎   入試広報就職課長\n", "山田   太郎"}, // jp-pii-detector:ignore（合成ケース。架空の定番名）
		{"委員長    山田   太郎   副学長\n", "山田   太郎"},       // jp-pii-detector:ignore（合成ケース）
		{"オブザーバー  鈴木  一郎   架空センター長\n", "鈴木  一郎"},    // jp-pii-detector:ignore（合成ケース）
		{"事務局    佐藤   花子   総務課長補佐\n", "佐藤   花子"},    // jp-pii-detector:ignore（合成ケース）
	}
	for _, tt := range tests {
		if got := roleLabelMatches(d, tt.text); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"委員      総務   企画   入試広報就職課長\n",
		"委員      山田   入試広報就職課長\n",
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestExecTitleShortGivenName は、株主総会の質疑の要旨の「（回答者：代表取締役社長 <姓><1 字の名>）」で、
// 名が 1 字で名の辞書に無い氏名を拾うことを確認する（代表取締役は登記事項でもある特定の個人）。
// 「<姓>氏」・職名・部署名・3 字の姓だけ・後ろに文が続く形は拾わない。
func TestExecTitleShortGivenName(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ text, want string }{
		{"【質疑内容】（回答者：代表取締役社長 山田貢）\n", "山田貢"},   // jp-pii-detector:ignore（合成ケース。名が辞書に無い 1 字）
		{"【質疑内容】（回答者：代表取締役社長 山田太郎）\n", "山田太郎"}, // jp-pii-detector:ignore（合成ケース。従来から拾える形）
	}
	for _, tt := range tests {
		if got := roleLabelMatches(d, tt.text); !reflect.DeepEqual(got, []string{tt.want}) {
			t.Errorf("%q: got %q, want [%q]", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"（回答者：代表取締役社長 山田氏）\n",
		"（回答者：代表取締役社長 本部長）\n",
		"（回答者：代表取締役 社長室）\n",
		"（回答者：代表取締役 小田切）\n",
		"代表取締役社長 山田貢と面談\n", // jp-pii-detector:ignore（合成ケース。閉じ括弧・「氏」・行末が続かない形は対象外）
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestShiListConjunction は、有価証券報告書の注記の「<氏名>氏、<氏名>氏及び<氏名>氏は社外取締役であります。」の
// 2 人目（「氏」の後に「及び」が続く）を拾うことを確認する。実測した行は、役職名と氏名の間に PDF 由来の
// 制御文字（U+0008）が入って「取締役 <氏名>氏、…」の並びのパターンが効かず、敬称の後に漢字が続く形の棄却
// （「氏名」「氏族」などの別の語を止めるためのもの）で 2 人目だけ落ちていた。
func TestShiListConjunction(t *testing.T) {
	d := newDetector(t, "")
	want := []string{"山田修", "佐藤秀明", "鈴木百合子"} // jp-pii-detector:ignore（合成ケース。架空の組み合わせ）
	for _, text := range []string{
		"     （注）\b１．\b取締役\b  山田修氏、佐藤秀明氏及び鈴木百合子氏は社外取締役であります。また、当社は、三氏を架空証券取引所に独立役員として届\n", // jp-pii-detector:ignore（合成ケース）
		"（注）１．山田修氏、佐藤秀明氏並びに鈴木百合子氏は社外取締役であります。\n",                                          // jp-pii-detector:ignore（合成ケース）
	} {
		if got := roleLabelMatches(d, text); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	// 敬称ではない「氏」（「氏名」「氏族」）と、姓だけの「<姓>氏及び」は従来どおり拾わない。
	for _, text := range []string{
		"・実在氏及び架空の話\n",
		"・山田氏及び佐藤氏は\n",
		"・山田太郎氏名義の口座\n", // jp-pii-detector:ignore（合成ケース。「氏」の後に別の語の漢字が続く形）
	} {
		if got := roleLabelMatches(d, text); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestMyNumberTimetableRow は、鉄道の時刻表の列車番号の行に並んだ 4 桁の番号 3 つを、マイナンバーと読まない
// ことを確認する（検査用数字に偶然一致した列車番号で、個人の番号ではない）。値は検査用数字の合う定番の
// ダミー値。「マイナンバー」「個人番号」の語がある行と、番号の並びでない行は従来どおり拾う。
func TestMyNumberTimetableRow(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		"列 車 番 号 ※6903       7003   7001   ※7503    5203           列 車 番 号 ※1234 5678 9018            ※7804\n", // jp-pii-detector:ignore（合成ケース。ダミー値）
		"時 刻 ※1234 5678 9018   ※7804\n", // jp-pii-detector:ignore（合成ケース。後ろに記号つきの番号が並ぶ）
		"時 刻 6903 ※1234 5678 9018\n",    // jp-pii-detector:ignore（合成ケース。前に番号が並ぶ）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-my-number"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	for _, text := range []string{
		"マイナンバー: 1234 5678 9018\n",      // jp-pii-detector:ignore（合成ケース。ダミー値）
		"個人番号 1234 5678 9018   ※7804\n", // jp-pii-detector:ignore（合成ケース）
		"番号 1234 5678 9018\n",           // jp-pii-detector:ignore（合成ケース）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-my-number"); !reflect.DeepEqual(got, []string{"1234 5678 9018"}) { // jp-pii-detector:ignore（合成ケース）
			t.Errorf("%q: got %q, want the number", text, got)
		}
	}
}
