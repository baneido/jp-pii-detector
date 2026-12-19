package detect

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/config"
	"github.com/baneido/jp-pii-detector/internal/external"
	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
	"github.com/baneido/jp-pii-detector/internal/testfixtures"
)

func newDetector(t *testing.T, toml string) *Detector {
	t.Helper()
	cfg, err := config.Parse(toml)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func ruleIDs(fs []Finding) []string {
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.RuleID
	}
	return ids
}

func assertRules(t *testing.T, fs []Finding, want ...string) {
	t.Helper()
	got := map[string]bool{}
	for _, f := range fs {
		got[f.RuleID] = true
	}
	if len(fs) != len(want) {
		t.Fatalf("findings = %v, want rules %v", ruleIDs(fs), want)
	}
	for _, w := range want {
		if !got[w] {
			t.Fatalf("findings = %v, want rules %v", ruleIDs(fs), want)
		}
	}
}

// detect.mynumber_valid はテスト用に検査用数字を計算したダミーのマイナンバー。
func TestMyNumberRule(t *testing.T) {
	d := newDetector(t, "")
	mynum := testfixtures.MustGet(t, "detect.mynumber_valid")
	mynumSep := testfixtures.MustGet(t, "detect.mynumber_valid_sep")
	mynumWide := testfixtures.MustGet(t, "detect.mynumber_valid_fullwidth")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"コンテキストあり区切りあり", "マイナンバー: " + mynumSep, []string{"jp-my-number"}, rule.High},
		{"コンテキストなし", "value = " + mynum, []string{"jp-my-number"}, rule.Medium},
		{"全角数字", "個人番号：" + mynumWide, []string{"jp-my-number"}, rule.High},
		{"日付風prefixの検査用数字一致値", "個人番号: 199001230000", []string{"jp-my-number"}, rule.High},
		{"検査用数字不一致", "value = 123456789012", nil, 0},
		{"より長い数字列の一部は対象外", "id = 9" + mynum, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestMyNumberSeparatorVariants は issue #46 で追加した空白区切り（4-4-4 /
// 6-6）のマイナンバー表記をカバーする。検査用数字は checksum_test.go の
// genMyNumber("12345678901") と同じ既知値（123456789018）を使う。
func TestMyNumberSeparatorVariants(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"空白区切り4-4-4 コンテキストあり", "マイナンバー: 1234 5678 9018", []string{"jp-my-number"}, rule.High},
		{"空白区切り4-4-4 コンテキストなし", "value = 1234 5678 9018", []string{"jp-my-number"}, rule.Medium},
		{"空白区切り6-6 コンテキストあり", "個人番号: 123456 789018", []string{"jp-my-number"}, rule.High},
		{"空白区切り4-4-4 検査用数字不一致", "value = 1234 5678 9012", nil, 0},
		{"空白区切り4-4-4 の末尾に数字が続く場合は対象外", "マイナンバー: 1234 5678 90189", nil, 0},
		{"4-4-4 でない空白区切りは対象外（5-3-4）", "マイナンバー: 12345 678 9018", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestMyNumberDotSlashParenVariants はドット・スラッシュ・括弧区切りの 6-6
// マイナンバー表記をカバーする（#46 と同型の作業）。小数リテラル・URL・関数
// 呼び出し風の表記と衝突しないよう、3 形とも RequireContext を必須にしている。
func TestMyNumberDotSlashParenVariants(t *testing.T) {
	d := newDetector(t, "")
	mynum := testfixtures.MustGet(t, "detect.mynumber_valid")
	sep := func(c string) string { return mynum[:6] + c + mynum[6:] }
	paren := "(" + mynum[:6] + ")" + mynum[6:]
	tests := []struct {
		name, line string
		want       []string
	}{
		{"ドット区切り コンテキストあり", "個人番号：" + sep("."), []string{"jp-my-number"}},
		{"スラッシュ区切り コンテキストあり", "my_number: " + sep("/"), []string{"jp-my-number"}},
		{"括弧区切り コンテキストあり", "mynumber: " + paren, []string{"jp-my-number"}},
		{"ドット区切り コンテキストなしは対象外（小数リテラルと区別できない）", "値 = " + sep("."), nil},
		{"スラッシュ区切り コンテキストなしは対象外", sep("/"), nil},
		{"括弧区切り コンテキストなしは対象外", paren, nil},
		{"文脈ありでも金額サフィックス（負文脈）があれば抑制", "個人番号" + sep(".") + "円", nil},
		// 数式・関数呼び出し風は境界ガードで自然に非対象になる。
		{"関数呼び出し風（開き括弧の直前が英字）は対象外", "mynumber: func" + paren, nil},
		{"数式風（閉じ括弧の直後に空白と演算子）は対象外", "mynumber: (" + mynum[:6] + ") + " + mynum[6:], nil},
		// 部分一致防止（隣接する同幅グループがあれば全体を棄却）。
		{"ドット区切りの直後にさらに同幅のドット区切り数字が続く場合は対象外", "個人番号：" + sep(".") + "." + mynum[6:], nil},
		{"スラッシュ区切りの直前にさらに同幅のスラッシュ区切り数字がある場合は対象外", "個人番号：" + mynum[6:] + "/" + sep("/"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestNumericSeparatorVariantsRejectLongTokenPrefixes(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"空白区切りマイナンバーの直後にさらに空白数字が続く", "マイナンバー: 1234 5678 9018 0000"},
		{"空白区切り基礎年金番号の直後にさらに空白数字が続く", "基礎年金番号: 1234 567890 1"},
		{"空白区切りパスポート番号の直後にさらに空白数字が続く", "パスポート番号: AB 1234567 8"},
		{"ドット区切り電話番号の直後にさらにドット数字が続く", "電話番号: 090.1234.5678.9"},
		{"空白区切りマイナンバーの直前にさらに空白数字がある", "マイナンバー: 0000 1234 5678 9018"},
		{"空白区切り基礎年金番号の直前にさらに空白数字がある", "基礎年金番号: 1 1234 567890"},
		{"空白区切りパスポート番号の直前にさらに空白数字がある", "パスポート番号: 8 AB 1234567"},
		{"ドット区切り電話番号の直前にさらにドット数字がある", "電話番号: 1.090.1234.5678"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestNumericBoundariesAllowAdjacentIndependentValues は、区切り文字 1 個の外側に
// 別の数字があるだけで既存の数値ルールを棄却しないことを確認する。長い同一
// トークンの部分一致は上のテストで個別に防ぎつつ、ログ・CSV・フォームで普通に
// 現れる複数値の隣接を許容する。
func TestNumericBoundariesAllowAdjacentIndependentValues(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"電話番号の後ろに年", "TEL: 03-1234-5678 2024年度", []string{"jp-phone-number"}},
		{"年の後ろに電話番号", "更新日2024 03-1234-5678", []string{"jp-phone-number"}},
		{"電話番号2件", "TEL:03-1234-5678 03-1234-5679", []string{"jp-phone-number", "jp-phone-number"}},
		{"郵便番号と電話番号", "郵便番号: 100-0001 090-1234-5678", []string{"jp-postal-code", "jp-phone-number"}},
		{"口座番号と別数字", "口座番号: 1234567 8888", []string{"jp-bank-account"}},
		{"保険者番号と別数字", "保険者番号: 12345678 9999", []string{"jp-health-insurance"}},
		{"運転免許証番号と別数字", "免許証番号: 305012345678 8888", []string{"jp-drivers-license"}},
		{"基礎年金番号（ハイフン）と別数字", "基礎年金番号: 1234-567890 8888", []string{"jp-pension-number"}},
		{"基礎年金番号（連続）と別数字", "基礎年金番号: 1234567890 8888", []string{"jp-pension-number"}},
		{"パスポート番号と別数字", "パスポート番号: AB1234567 8888", []string{"jp-passport"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestSpaceSeparatedPhoneAllowsSingleDigitPrefix は、空白区切り電話番号の直前に
// 1 桁の数字（箇条書き番号・表のセル番号）があるだけでは棄却しないことを確認する。
//
// 空白・ドット区切りの電話パターンは幅 1 の隣接数字グループを棄却するが、その
// 区切り集合からは半角スペースを外してある。ガードが本来狙うのは
// "1.090.1234.5678" のようなバージョン文字列風のドット連結
// （TestNumericSeparatorVariantsRejectLongTokenPrefixes が固定）であり、
// 1-3-4-4 という数字グルーピングは現実の番号体系に存在しないため、スペース区切りで
// 幅 1 の数字が隣接しても長いトークンの部分一致とはみなさない。
func TestSpaceSeparatedPhoneAllowsSingleDigitPrefix(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"箇条書き番号の直後の空白区切り携帯", "電話 1 090 1234 5678", []string{"jp-phone-number"}},
		{"空白区切り携帯の直後に単独の数字", "携帯 090 1234 5678 9", []string{"jp-phone-number"}},
		{"箇条書き番号の直後の空白区切りIP電話", "連絡先 3 050 1234 5678", []string{"jp-phone-number"}},
		// ドット連結（バージョン文字列風）は従来どおり棄却する。
		{"ドット連結の直前に1桁", "電話番号: 1.090.1234.5678", nil},
		{"ドット連結の直後に1桁", "電話番号: 090.1234.5678.9", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestNumericEntitiesInsideASCIIIdentifiersExcluded(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"hex ハッシュ内のマイナンバー候補", "AssetHash: 100d177e8a8a510247564347f3827927"},
		{"ASCII トークン内の有効な電話番号", "id: tokenA09012345678Z"},
		{"ASCII トークン内の有効なクレジットカード番号", "id: tokenA4111111111111111Z"},
		{"UUID 内の数字混在 hex", "id: 510919b2-bbfe-4452-826e-a3d8d0674f59"},
		{"UUID 内の固定電話風部分", "id: 01adf5d1-0a06-4946-9681-49f35f03cf58"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

func TestUUIDv4FragmentsWithPIIContextExcluded(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"電話番号文脈", "電話番号: 01adf5d1-0a06-4946-9681-49f35f03cf58"},
		{"郵便番号文脈", "郵便番号: aaaaa100-0001-4abc-8def-123456789abc"},
		{"口座番号文脈", "口座番号: a1234567-bbbb-4abc-8def-123456789abc"},
		{"保険者番号文脈", "保険者番号: 12345678-bbbb-4abc-8def-123456789abc"},
		{"免許番号文脈", "免許番号: aaaaaaaa-bbbb-4abc-8def-123456789012"},
		{"年金番号文脈", "年金番号: aaaaaaaa-bbbb-4abc-8def-1234567890ab"},
		{"在留カード文脈", "在留カード番号: aaaaaaaa-bbbb-4abc-8def-AB12345678CD"},
		{"コンパクト UUID の口座番号文脈", "口座番号: a1234567bbbb4abc8def123456789abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

func TestPhoneNumberAdjacentToASCIILeftLabelIsDetected(t *testing.T) {
	d := newDetector(t, "")
	phone := "090" + "1234" + "5678"

	assertRules(t, d.ScanLine("f.txt", 1, "smartphone"+phone), "jp-phone-number")
	assertRules(t, d.ScanLine("f.txt", 1, "id: tokenA"+phone+"Z"))
}

func TestPhoneRule(t *testing.T) {
	d := newDetector(t, "")
	fixedNoSep := strings.ReplaceAll(testfixtures.MustGet(t, "detect.phone_fixed_tokyo"), "-", "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"携帯区切りあり", "TEL: " + testfixtures.MustGet(t, "detect.phone_mobile_sep"), []string{"jp-phone-number"}},
		{"携帯区切りなしコンテキストあり", "携帯 " + testfixtures.MustGet(t, "detect.phone_mobile_nosep"), []string{"jp-phone-number"}},
		{"固定電話区切りあり", "本社: " + testfixtures.MustGet(t, "detect.phone_fixed_tokyo"), []string{"jp-phone-number"}},
		{"固定電話区切りあり seed 辞書未収録", "電話: 04992-2-1234", []string{"jp-phone-number"}},
		// P10（#56）: 固定電話・区切りなし 10 桁。市外局番辞書（dict.ValidAreaCode）による
		// validPhone 拡張と新パターンで新たに検出可能になった。RequireContext のため
		// コンテキストキーワードが必須。
		{"固定電話区切りなしコンテキストあり", "電話番号：" + fixedNoSep, []string{"jp-phone-number"}},
		{"国際表記", testfixtures.MustGet(t, "detect.phone_intl_mobile"), []string{"jp-phone-number"}},
		{"IP電話", testfixtures.MustGet(t, "detect.phone_ip"), []string{"jp-phone-number"}},
		{"全角と長音記号", "電話番号：" + testfixtures.MustGet(t, "detect.phone_mobile_fullwidth_longvowel"), []string{"jp-phone-number"}},
		{"桁数不正", "0123-456-78", nil},
		{"第2桁が0", "00-1234-5678", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestPhoneNoSepWithoutContextIsMedium(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.phone_mobile_nosep"))
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Confidence != rule.Medium {
		t.Errorf("confidence = %v, want medium", fs[0].Confidence)
	}
}

// P10（#56）: 固定電話・区切りなし 10 桁パターンは RequireContext のため、
// コンテキストキーワードがなければ市外局番として実在するプレフィックスでも
// 検出しない。新規 fixture キーは作らず、既存の区切りあり固定電話から同じ番号の
// 区切りなし表記を組み立てる。
func TestPhoneLandlineNoSepRequiresContext(t *testing.T) {
	d := newDetector(t, "")
	fixedNoSep := strings.ReplaceAll(testfixtures.MustGet(t, "detect.phone_fixed_tokyo"), "-", "")
	assertRules(t, d.ScanLine("f.txt", 1, fixedNoSep))
	assertRules(t, d.ScanLine("f.txt", 1, "電話番号："+fixedNoSep), "jp-phone-number")
}

// P10（#56）: 新規の区切りなし固定電話だけに負文脈を適用し、既存の電話番号
// パターンは近傍に伝票番号等があっても従来どおり検出する。
func TestPhoneNegativeContextOnlyAppliesToLandlineNoSep(t *testing.T) {
	d := newDetector(t, "")
	fixedSep := testfixtures.MustGet(t, "detect.phone_fixed_tokyo")
	fixedNoSep := strings.ReplaceAll(fixedSep, "-", "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"区切りあり携帯", "伝票番号:0001 " + testfixtures.MustGet(t, "detect.phone_mobile_sep"), []string{"jp-phone-number"}},
		{"区切りなし携帯", "伝票番号:0001 " + testfixtures.MustGet(t, "detect.phone_mobile_nosep"), []string{"jp-phone-number"}},
		{"区切りあり固定電話", "伝票番号:0001 " + fixedSep, []string{"jp-phone-number"}},
		{"IP 電話", "伝票番号:0001 " + testfixtures.MustGet(t, "detect.phone_ip"), []string{"jp-phone-number"}},
		{"国際表記", "伝票番号:0001 " + testfixtures.MustGet(t, "detect.phone_intl_mobile"), []string{"jp-phone-number"}},
		{"区切りなし固定電話", "電話番号: " + fixedNoSep + " 伝票番号", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// ScanContent の隣接行負文脈フィルタでも、既存パターンの除外指定が維持される。
func TestPhoneExistingPatternIgnoresAdjacentLineNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	content := testfixtures.MustGet(t, "detect.phone_mobile_sep") + "\n伝票番号"
	assertRules(t, d.ScanContent("f.txt", content), "jp-phone-number")
}

// P10（#56）: 区切りあり固定電話は area_codes.txt の seed 辞書が未完成でも
// 取りこぼさない。
func TestPhoneSepAllowsAreaCodeMissingFromSeedDictionary(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanLine("f.txt", 1, "電話番号：04992-2-1234"), "jp-phone-number")
}

// TestPhoneAdjacentLabelOnlySuppressesExplicitNumberingLabels は、区切りあり
// 携帯・区切りなし携帯・区切りあり固定電話（旧 IgnoreNegativeContext: true、現
// NegativeContextAdjacentLabelOnly）が、採番ラベル接頭クラスの明示語彙
// （sku・version・型番・シリアル番号等）に値が直接隣接する場合は抑制する
// ことを確認する。既知FP: 「電話機SKU: 090-...」「電話API version: 03-...」
// （internal/corpusv2/corpusv2.go の hard-negative "phone-like"）。
func TestPhoneAdjacentLabelOnlySuppressesExplicitNumberingLabels(t *testing.T) {
	d := newDetector(t, "")
	mobileSep := testfixtures.MustGet(t, "detect.phone_mobile_sep")
	mobileNoSep := testfixtures.MustGet(t, "detect.phone_mobile_nosep")
	fixedSep := testfixtures.MustGet(t, "detect.phone_fixed_tokyo")
	tests := []struct{ name, line string }{
		{"SKU（区切りあり携帯、コロン+空白のグルー）", "電話機SKU: " + mobileSep + " (test model)"},
		{"version（区切りあり固定電話、コロン+空白のグルー）", "電話API version: " + fixedSep + " (alpha)"},
		{"型番（区切りあり携帯、コロン+空白のグルー）", "型番: " + mobileSep},
		{"シリアル番号（区切りなし携帯、空白のみ）", "シリアル番号 " + mobileNoSep},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestPhoneAdjacentLabelOnlyPreservesNonExplicitLabels は
// NegativeContextAdjacentLabelOnly が採番ラベル接尾辞ヒューリスティック
// （hasNumberingSuffixBefore）を呼ばないことを確認する最重要ガード。
// 「お客様番号」は「番号」で終わるが numberingLabelPrefixes の明示語彙
// （伝票番号・受付番号 等）のどれとも完全一致しないため、接尾辞の形状だけで
// 判定する接尾辞ヒューリスティックが働くと実電話番号を誤って棄却（FN 化）
// してしまう。明示語彙への直接隣接に限定した AdjacentLabelOnly では、この
// ような正当な電話ラベルを誤って抑制しないことを確認する。
func TestPhoneAdjacentLabelOnlyPreservesNonExplicitLabels(t *testing.T) {
	d := newDetector(t, "")
	mobileSep := testfixtures.MustGet(t, "detect.phone_mobile_sep")
	fixedSep := testfixtures.MustGet(t, "detect.phone_fixed_tokyo")
	intl := testfixtures.MustGet(t, "detect.phone_intl_mobile")
	tests := []struct{ name, line string }{
		{"お客様番号（最重要ガード: 番号で終わるが明示語彙に非一致）", "お客様番号 " + mobileSep},
		{"連絡先（ラベルは正文脈語で負文脈語ではない）", "連絡先 " + mobileSep},
		{"TEL", "TEL: " + fixedSep},
		{"+81 国際表記（負文脈語なし）", intl},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), "jp-phone-number")
		})
	}
}

// TestPhoneAdjacentLabelOnlyCrossLineBehavior は、ラベルだけの行「SKU:」と
// 電話番号だけの次行という論理隣接ペアに対する hasCrossLineNegativeContext の
// 実挙動を固定する。cross-line 経路は前後の論理隣接行を結合してから同じ
// hasNegativeContextNear（AdjacentLabelOnly）を評価するため、単一行の
// 「SKU: 090-...」と同様に抑制される（cross-line 経路にも AdjacentLabelOnly
// の制限をそのまま適用しただけで、抑制させるための追加改修はしていない）。
func TestPhoneAdjacentLabelOnlyCrossLineBehavior(t *testing.T) {
	d := newDetector(t, "")
	mobileSep := testfixtures.MustGet(t, "detect.phone_mobile_sep")
	assertRules(t, d.ScanContent("f.txt", "SKU:\n"+mobileSep))
}

// TestPhoneAdjacentLabelOnlyBypassesSourceContextNegativeTokens は統合前検証で
// 実測された回帰の再発防止テスト。モードの契約: NegativeContextAdjacentLabelOnly
// で抑制に使えるのは採番ラベル明示語彙（numberingLabelPrefixes）の隣接一致
// **だけ**で、それ以外の抑制経路は旧 IgnoreNegativeContext: true と同一（＝無効）。
// 構造化 source context の NegativeText（キー名 phone_id / phoneID をトークン化
// した id 等）は明示語彙の隣接判定ではないため、このモードではバイパスされ、
// .yaml のキーや .go の変数代入にある正当な電話番号は旧挙動どおり Base の High
// のまま検出される（一時 hasSourceNegativeForFinding と hasNegativeNear の
// st.NegativeText 判定を AdjacentLabelOnly にも適用したことで、キー名の id が
// 負文脈として効いてこの 2 ケースが抑制される回帰が起きた）。
func TestPhoneAdjacentLabelOnlyBypassesSourceContextNegativeTokens(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, file, content string
	}{
		{"yaml キー phone_id（id が source negative トークン）", "a.yaml", `phone_id: "090-2345-6789"`},
		{"go 変数 phoneID（id が source negative トークン）", "b.go", `phoneID := "090-2345-6789"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanContent(tt.file, tt.content)
			assertRules(t, fs, "jp-phone-number")
			if fs[0].Confidence != rule.High {
				t.Errorf("confidence = %v, want high", fs[0].Confidence)
			}
		})
	}
}

// TestPhoneNumberSeparatorVariants は issue #46 で追加した区切り表記ゆれ
// （区切りなし固定電話・空白/ドット区切り携帯・括弧市外局番・フリーダイヤル）を
// カバーする。既存 4 パターン（区切りあり携帯・区切りなし携帯・区切りあり固定・
// +81 国際表記）が壊れていないことも回帰として明記する。
func TestPhoneNumberSeparatorVariants(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		// ---- 既存パターンの回帰（挙動が変わらないことの確認）----
		{"回帰: 区切りあり携帯", "TEL: 090-1234-5678", []string{"jp-phone-number"}, rule.High},
		{"回帰: 区切りなし携帯コンテキストなし", "09012345678", []string{"jp-phone-number"}, rule.Medium},
		{"回帰: 区切りあり固定電話（末尾4桁）", "TEL: 03-1234-5678", []string{"jp-phone-number"}, rule.High},
		{"回帰: 国際表記 +81", "+81-90-1234-5678", []string{"jp-phone-number"}, rule.High},
		// ---- 新規: 区切りなし固定電話（RequireContext 必須）----
		{"区切りなし固定電話 コンテキストあり", "電話番号: 0312345678", []string{"jp-phone-number"}, rule.Medium},
		{"区切りなし固定電話 コンテキストなし", "id: 0312345678", nil, 0},
		{"区切りなし固定電話 直後に数字が続く場合は対象外（11桁の先頭10桁部分ではない）", "電話番号: 03123456789", nil, 0},
		{"区切りなし固定電話 直前に数字が続く場合は対象外（11桁の末尾10桁部分ではない）", "電話番号: 10312345678", nil, 0},
		// ---- 新規: 空白・ドット区切り携帯 ----
		{"空白区切り携帯 コンテキストあり", "携帯 090 1234 5678", []string{"jp-phone-number"}, rule.High},
		{"ドット区切り携帯 コンテキストなし", "090.1234.5678", []string{"jp-phone-number"}, rule.Medium},
		{"携帯プレフィックスでない空白区切りは対象外", "030 1234 5678", nil, 0},
		// ---- 新規: 括弧市外局番 ----
		{"括弧書き市内局番", "電話: 03(1234)5678", []string{"jp-phone-number"}, rule.High},
		{"括弧書き市外局番全体", "電話: (03) 1234-5678", []string{"jp-phone-number"}, rule.High},
		// ---- 新規: フリーダイヤル等の末尾3桁 ----
		{"フリーダイヤル（末尾3桁）", "TEL: 0120-234-567", []string{"jp-phone-number"}, rule.High},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestPhoneLandlineDotSeparated は、実測 FN「電話: 03.1234.5678」を受けて追加した
// ドット区切り固定電話パターンを検証する。既存の空白・ドット区切り携帯パターンに
// 倣った形式で、validPhone がハイフン・空白を含まない 10 桁を区切りなし固定電話と
// 同じ市外局番辞書（dict.ValidAreaCode）照合へ落とすため、実在しない市外局番は
// 自動的に棄却される。
func TestPhoneLandlineDotSeparated(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"コンテキストで High に昇格", "電話: 03.1234.5678", []string{"jp-phone-number"}, rule.High},
		{"コンテキストなしは Medium", "06.6345.1234", []string{"jp-phone-number"}, rule.Medium},
		{"先頭グループが2桁未満（0のみ）は対象外", "バージョン 0.1234.5678", nil, 0},
		// "07"/"071" は area_codes.txt のシード辞書に実在しない市外局番のため、
		// 市外局番辞書照合で棄却される（実測 FN 元の「0999.123.4567」は合計 11 桁に
		// なり別の理由（携帯・IP 以外の 11 桁は不成立）で棄却されるため、桁数構造を
		// 10 桁に保ったまま同種の市外局番不在を再現できるこの値を使う）。
		{"実在しない市外局番は文脈ありでも棄却", "電話: 07.1234.5678", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestPhoneSlashSeparatedMobile はスラッシュ区切り携帯番号（例:「連絡先
// 090/1234/5678」）をカバーする。スラッシュは URL パス区切りとしても一般的で
// 桁形状だけでは判別できないため、他の区切りあり携帯パターンと異なり
// RequireContext を必須にして URL パス風の表記を構造的に避ける。
func TestPhoneSlashSeparatedMobile(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"コンテキストあり", "連絡先 090/1234/5678", []string{"jp-phone-number"}},
		{"コンテキストなしは対象外", "090/1234/5678", nil},
		{"携帯プレフィックスでないスラッシュ区切りは対象外", "連絡先 030/1234/5678", nil},
		{"URLパス風は対象外（コンテキストなし）", "https://example.com/090/1234/5678", nil},
		{"URLパス風は対象外（APIパス）", "api/v2/090/1234/5678", nil},
		{"日付風は対象外（桁形状不一致）", "更新日: 2024/04/01", nil},
		{"直後にさらにスラッシュ数字が続く場合は対象外", "連絡先 090/1234/5678/9", nil},
		{"直前にさらにスラッシュ数字がある場合は対象外", "連絡先 9/090/1234/5678", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPhoneMixedSeparatorLandline は混在区切り固定電話（ドット+ハイフン、
// ハイフン+ドット）をカバーする。既存のドット単独区切りパターンに倣い
// RequireContext なし・Base Medium とする。
func TestPhoneMixedSeparatorLandline(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"ドット+ハイフン", "本社: 03.1234-5678", []string{"jp-phone-number"}, rule.Medium},
		{"ハイフン+ドット", "本社: 03-1234.5678", []string{"jp-phone-number"}, rule.Medium},
		{"コンテキストなしでも検出（Base Medium のまま）", "03.1234-5678", []string{"jp-phone-number"}, rule.Medium},
		{"バージョン風（先頭グループが数字を持たない）は対象外", "バージョン 0.1234-5678", nil, 0},
		{"直後にさらにドット数字が続く場合は対象外", "本社: 03.1234-5678.9", nil, 0},
		{"直前にさらにハイフン数字がある場合は対象外", "本社: 9-03.1234-5678", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestPhoneKindDefaultReportsBothWithReasonKind は、docs/detection-methods.md の
// 対象外表とルール実装の不整合（フリーダイヤル等のサービス番号も実際には
// jp-phone-number として検出される）を踏まえて追加した下位種別分類（Rule.Kind /
// PhoneKind）の既定挙動を確認する。exclude_kinds 未設定の既定では、サービス番号・
// 携帯番号のどちらも従来どおり検出され、Reason.Kind にそれぞれ判定結果が記録される。
func TestPhoneKindDefaultReportsBothWithReasonKind(t *testing.T) {
	d := newDetector(t, "")

	fs := d.ScanLine("f.txt", 1, "0120-333-906")
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Reason.Kind != "service" {
		t.Errorf("Reason.Kind = %q, want %q", fs[0].Reason.Kind, "service")
	}

	fs = d.ScanLine("f.txt", 1, "090-1234-5678")
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Reason.Kind != "mobile" {
		t.Errorf("Reason.Kind = %q, want %q", fs[0].Reason.Kind, "mobile")
	}
}

// TestPhoneKindExcludeKinds は [rules] exclude_kinds = ["service"] を設定すると
// フリーダイヤル等のサービス番号（Reason.Kind="service"）だけが検出結果から除かれ、
// 携帯番号（Reason.Kind="mobile"）は従来どおり検出されることを確認する。
func TestPhoneKindExcludeKinds(t *testing.T) {
	d := newDetector(t, `
[rules]
exclude_kinds = ["service"]
`)

	fs := d.ScanLine("f.txt", 1, "0120-333-906")
	assertRules(t, fs) // service は除外され検出なし

	fs = d.ScanLine("f.txt", 1, "090-1234-5678")
	assertRules(t, fs, "jp-phone-number") // mobile は既定どおり検出
}

func TestPostalAndAddress(t *testing.T) {
	d := newDetector(t, "")
	postalOsaka := testfixtures.MustGet(t, "detect.postal_osaka")
	postalShibuya := testfixtures.MustGet(t, "detect.postal_shibuya")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"郵便マークと住所", "〒" + postalOsaka + " " + testfixtures.MustGet(t, "detect.address_umeda"), []string{"jp-postal-code", "jp-address"}},
		{"コンテキスト付き郵便番号", "郵便番号: " + postalShibuya, []string{"jp-postal-code"}},
		{"実在しない地域コードの郵便番号", "郵便番号: 000-0000", nil},
		{"コンテキストなし NNN-NNNN は対象外", "version " + postalShibuya, nil},
		{"番地つき住所", testfixtures.MustGet(t, "detect.address_shibuya"), []string{"jp-address"}},
		{"番地なしの地名のみは対象外", "東京都渋谷区では雨が降った", nil},
		{"号まで", "住所: " + testfixtures.MustGet(t, "detect.address_umeda_full"), []string{"jp-address"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPostalCodeBareSevenDigit は、ラベル付きコンテキスト下でのハイフンなし裸
// 7 桁郵便番号パターンを検証する（実測 FN「郵便番号 1000001」の解消。回帰テストは
// internal/detect/probe_regression_test.go 側）。既存の \d{3}-\d{4} パターンと
// 同様、Validate（dict.ValidPostalCode）が 7 桁完全一致で実在性を検証するため、
// 上位 3 桁のみ実在する未割当番号は文脈があっても棄却する。
func TestPostalCodeBareSevenDigit(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"ラベル付きで検出", "郵便番号: 1500002", []string{"jp-postal-code"}, rule.Medium},
		{"コンテキストなしは対象外", "1500002", nil, 0},
		{"未割当7桁は文脈ありでも棄却（上位3桁150は実在するが7桁完全一致は未割当）", "郵便番号: 1509999", nil, 0},
		{"ハイフンあり表記の同じ未割当番号も棄却（既存パターンの回帰）", "郵便番号: 150-9999", nil, 0},
		{"カウンタ負文脈（件）で抑制される", "テスト件数: 1500002件", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

func TestEmailRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"通常", "contact: " + testfixtures.MustGet(t, "detect.email_gmail"), []string{"email-address"}},
		{"全角アット", testfixtures.MustGet(t, "detect.email_gmail_fullwidth_at"), []string{"email-address"}},
		{"ドットとプラスとサブドメイン", "contact: " + testfixtures.MustGet(t, "detect.email_subdomain"), []string{"email-address"}},
		{"予約ドメイン example は除外", "user@example.com / user@sub.example.co.jp", nil},
		{"予約 TLD test は除外", "user@foo.test", nil},
		{"実在しない TLD は除外", "user@service.notatld", nil},
		{"IANA 登録済み TLD は検出", "contact: " + testfixtures.MustGet(t, "detect.email_dev"), []string{"email-address"}},
		{"Ruby インスタンス変数チェーンは除外", "@dates_by_month ||= (@participant.starts_on..@participant.finishes_on_by_status).group_by(&:beginning_of_month)", nil},
		{"Ruby unary minus receiver is not an email", "number_to_currency(-@bill.withholding_tax(worked_on))", nil},
		{"ローカル部の連続ドットは除外", "contact: taro..yamada@mail.home.arpa", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestApplicantHiraganaName20261101(t *testing.T) {
	d := newDetector(t, "min_confidence = \"low\"\n")
	for _, line := range []string{"申請者 やまだ たろう", "届出人：すずき はなこ 様"} { // jp-pii-detector:ignore
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name")
	}
	for _, line := range []string{"申請者 による もの", "申請者 または だいりにん"} {
		assertRules(t, d.ScanLine("f.txt", 1, line))
	}
	// 既定（medium）では報告しない。
	assertRules(t, newDetector(t, "").ScanLine("f.txt", 1, "申請者 やまだ たろう")) // jp-pii-detector:ignore
}

func TestInternationalEmailHighRecall(t *testing.T) {
	enabled := newDetector(t, highRecallTOML)
	disabled := newDetector(t, "")

	tests := []struct {
		name, line, ruleID string
		// wantDefault は高再現率オフ（既定）で期待するルール。国際化メール自体は
		// 既定では検出しないが、行に含まれる他の PII が既定ルールに拾われる
		// ケースはここに明記する。
		wantDefault []string
	}{
		// ローカル部が漢字氏名の場合、既定では EAI として検出しない一方で、
		// 直前の「連絡先:」ラベルにより person-name-role-label（既定ルール）が
		// 氏名として拾う。high_recall 有効時は、より長いスパンを持つ
		// email-address-eai が resolveOverlaps で優先される。
		{"日本語ローカル部", "連絡先: 山田太郎@home.arpa", "email-address-eai", []string{"person-name-role-label"}},
		{"日本語ドメインと全角記号", "連絡先：ｕｓｅｒ＠例え．ｊｐ", "email-address-eai", nil},
		{"Unicode TLD", "連絡先: 担当@例え.みんな", "email-address-eai", nil},
		{"CSV 第2列", "管理番号,山田@例え.jp", "email-address-eai", nil},
		{"ローカル部のキリル confusable", "連絡先: usеr@home.arpa", "email-address-confusable", nil},
		{"TLD のギリシャ confusable", "連絡先: user@home.αrpa", "email-address-confusable", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, disabled.ScanLine("f.txt", 1, tt.line), tt.wantDefault...)
			fs := enabled.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.ruleID)
			if fs[0].Match == "" {
				t.Fatal("match must preserve the original value")
			}
		})
	}
}

func TestInternationalEmailBoundariesAndPositions(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	tests := []struct {
		name, line string
		want       []string
		column     int
		match      string
	}{
		{"EAI 位置保存", "前置😀: 山田@例え.jp", []string{"email-address-eai"}, 6, "山田@例え.jp"},
		{"全角位置保存", "前置：ｕｓｅｒ＠例え．ｊｐ", []string{"email-address-eai"}, 4, "ｕｓｅｒ＠例え．ｊｐ"},
		{"confusable 原文保存", "連絡先: usеr@home.arpa", []string{"email-address-confusable"}, 6, "usеr@home.arpa"},
		{"日本語本文への吸着を防止", "連絡先山田@例え.jp", nil, 0, ""},
		{"右側の識別子連結を防止", "山田@例え.jp追記", nil, 0, ""},
		{"confusable 三文字超は抑制", "連絡先: раураl@home.arpa", nil, 0, ""},
		{"通常のキリル EAI は対象外", "連絡先: почта@пример.com", nil, 0, ""},
		{"未登録 Unicode TLD", "連絡先: 山田@例え.未登録", nil, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && (fs[0].Column != tt.column || fs[0].Match != tt.match) {
				t.Errorf("location/match = %d/%q, want %d/%q", fs[0].Column, fs[0].Match, tt.column, tt.match)
			}
		})
	}
}

func TestInternationalEmailContentAndDiff(t *testing.T) {
	d := newDetector(t, highRecallTOML)

	content := "メールアドレス:\n\n山田@例え.jp"
	fs := d.ScanContent("f.txt", content)
	assertRules(t, fs, "email-address-eai")
	if fs[0].Line != 3 || fs[0].Column != 1 {
		t.Fatalf("content location = %d:%d, want 3:1", fs[0].Line, fs[0].Column)
	}
	withOffsets := ComputeOffsets(content, fs)
	if !withOffsets[0].HasOffset || withOffsets[0].Offset != 10 ||
		withOffsets[0].EndOffset-withOffsets[0].Offset != utf8.RuneCountInString(fs[0].Match) {
		t.Fatalf("offsets = %+v, want rune-accurate EAI span", withOffsets[0])
	}

	fs = d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "連絡先:", Added: false},
		{Text: "usеr@home.arpa", Added: true},
	})
	assertRules(t, fs, "email-address-confusable")
	if fs[0].Line != 2 || fs[0].Column != 1 || fs[0].Match != "usеr@home.arpa" {
		t.Fatalf("diff finding = %+v, want added line 2 original match", fs[0])
	}

	fs = d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "山田@例え.jp", Added: false},
		{Text: "変更なし", Added: true},
	})
	assertRules(t, fs)
}

func TestCreditCardRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"Visa 区切りあり", "card: 4000-0012-3456-7899", []string{"credit-card"}},
		{"JCB 区切りなし", "3528000000000007", []string{"credit-card"}},
		{"slash-prefixed separated card is still detected", "/4000-0012-3456-7899", []string{"credit-card"}},
		// 区切りなしカードがスラッシュ直後にある場合は、URL の記事 ID と
		// 区別できないため意図的に検出しない（割り切り）。同じ桁は
		// 区切りありなら上で検出される Luhn 妥当な Visa 番号。
		{"slash-prefixed contiguous card is intentionally not detected", "/4000001234567899", nil},
		{"Luhn 不正", "4000-0012-3456-7898", nil},
		{"URL article ID is not a card", "https://support.otetsutabi.com/hc/ja/articles/46129829524505", nil},
		{"URL article ID with shorter Luhn-passing number is not a card", "https://support.otetsutabi.com/hc/ja/articles/4608392522393", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestContextRequiredRules(t *testing.T) {
	d := newDetector(t, "")
	license := testfixtures.MustGet(t, "detect.drivers_license")
	passport := testfixtures.MustGet(t, "detect.passport")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"運転免許", "免許証番号: " + license, []string{"jp-drivers-license"}},
		{"運転免許コンテキストなし", "id: " + license, nil},
		{"パスポート", "パスポート番号: " + passport, []string{"jp-passport"}},
		{"パスポートコンテキストなし", passport, nil},
		{"基礎年金番号", "基礎年金番号: " + testfixtures.MustGet(t, "detect.pension_number_sep"), []string{"jp-pension-number"}},
		{"在留カード", "在留カード番号 " + testfixtures.MustGet(t, "detect.residence_card"), []string{"jp-residence-card"}},
		{"銀行口座", "口座番号: " + testfixtures.MustGet(t, "detect.bank_account"), []string{"jp-bank-account"}},
		{"保険者番号", "保険者番号: " + testfixtures.MustGet(t, "detect.health_insurance"), []string{"jp-health-insurance"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestDriversLicenseHyphenVariant は issue #46 で追加したハイフン区切り
// （4-4-4）の運転免許証番号をカバーする。プレースホルダ（全桁同一・先頭0）が
// 新パターンでも棄却されること、ハイフン区切りトークンの内部を切り出さない
// ことを回帰として明記する。
func TestDriversLicenseHyphenVariant(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"ハイフン区切り コンテキストあり", "免許証番号: 3050-1234-5678", []string{"jp-drivers-license"}, rule.High},
		{"ハイフン区切り コンテキストなし", "id: 3050-1234-5678", nil, 0},
		{"回帰: 連続12桁は変わらない", "免許証番号: 305012345678", []string{"jp-drivers-license"}, rule.High},
		{"プレースホルダ（全桁同一）はハイフン区切りでも棄却", "免許証番号: 0000-0000-0000", nil, 0},
		{"プレースホルダ（全桁同一・非ゼロ）はハイフン区切りでも棄却", "免許証番号: 1111-1111-1111", nil, 0},
		{"先頭が0の場合はハイフン区切りでも棄却", "免許証番号: 0501-2345-6789", nil, 0},
		{"ハイフン区切りトークンの内部は対象外", "免許証番号: token-3050-1234-5678-suffix", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestDriversLicenseDotSeparated はドット区切り（4-4-4）の運転免許証番号
// 表記をカバーする。このルールは Base High だが、新表記ゆれ形は High帯
// キャリブレーション（validate だけで精度が出る場合に限り High とする方針）を
// 守るため Base Medium に据え置く。
func TestDriversLicenseDotSeparated(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"ドット区切り コンテキストあり", "免許 1234.5678.9012", []string{"jp-drivers-license"}, rule.Medium},
		{"ドット区切り コンテキストなし", "1234.5678.9012", nil, 0},
		{"プレースホルダ（全桁同一）はドット区切りでも棄却", "免許 0000.0000.0000", nil, 0},
		{"プレースホルダ（全桁同一・非ゼロ）はドット区切りでも棄却", "免許 1111.1111.1111", nil, 0},
		{"先頭が0の場合はドット区切りでも棄却", "免許 0501.2345.6789", nil, 0},
		{"直後にさらに同幅のドット区切り数字が続く場合は対象外", "免許 1234.5678.9012.3456", nil, 0},
		{"直前にさらに同幅のドット区切り数字がある場合は対象外", "免許 3456.1234.5678.9012", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// TestPassportSpaceVariant は issue #46 で追加した英字・数字間の半角スペース
// 任意表記（AB 1234567）をカバーする。
func TestPassportSpaceVariant(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"空白区切り コンテキストあり", "パスポート番号: AB 1234567", []string{"jp-passport"}},
		{"回帰: 区切りなしは変わらない", "パスポート番号: AB1234567", []string{"jp-passport"}},
		{"空白区切り コンテキストなし", "AB 1234567", nil},
		{"英字トークンの内部は対象外", "パスポート番号: XAB 1234567", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPensionNumberSpaceVariant は issue #46 で追加した半角スペース区切り
// （4-6）の基礎年金番号をカバーする。ハイフン区切り・区切りなしの既存挙動が
// 変わらないことも回帰として明記する。
func TestPensionNumberSpaceVariant(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"空白区切り", "基礎年金番号: 1234 567890", []string{"jp-pension-number"}},
		{"回帰: ハイフン区切りは変わらない", "基礎年金番号: 1234-567890", []string{"jp-pension-number"}},
		{"回帰: 区切りなしは変わらない", "基礎年金番号: 1234567890", []string{"jp-pension-number"}},
		{"コンテキストなし", "1234 567890", nil},
		{"より長い数字列の一部は対象外", "基礎年金番号: 12345678901", nil},
		// 全桁同一のダミー値は Validate（validPensionNumber）で棄却される。
		{"全桁同一（空白区切り）は棄却", "基礎年金番号: 0000 000000", nil},
		{"全桁同一（ハイフン区切り）は棄却", "基礎年金番号: 0000-000000", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPensionNumberDotSeparated はドット区切り（4-6）の基礎年金番号表記を
// カバーする。既存のハイフン・空白区切りは書式自体の情報量が高く Base High
// だが、ドット区切りは小数点のようにも見えるため新表記ゆれとして Base Medium
// に据え置く。
func TestPensionNumberDotSeparated(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"ドット区切り", "年金 1234.567890", []string{"jp-pension-number"}, rule.Medium},
		{"コンテキストなし", "1234.567890", nil, 0},
		{"より長い数字列の一部は対象外", "年金 1234.5678901", nil, 0},
		{"全桁同一のダミー値は棄却", "年金 0000.000000", nil, 0},
		{"直後にさらにドット数字が続く場合は対象外", "年金 1234.567890.1", nil, 0},
		{"直前にさらにドット数字がある場合は対象外", "年金 1.1234.567890", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

func TestASCIIContextRequiresWordBoundary(t *testing.T) {
	d := newDetector(t, "")
	license := testfixtures.MustGet(t, "detect.drivers_license")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"tel は hotel の一部では成立しない", "hotel " + testfixtures.MustGet(t, "detect.phone_fixed_tokyo"), []string{"jp-phone-number"}, rule.Medium},
		{"license no は sublicense no の一部では成立しない", "sublicense no " + license, nil, 0},
		{"ASCII 語が独立していれば成立する", "license no " + license, []string{"jp-drivers-license"}, rule.High},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

func TestIdentifierTokenContext(t *testing.T) {
	d := newDetector(t, "")
	license := testfixtures.MustGet(t, "detect.drivers_license")
	bankAccount := testfixtures.MustGet(t, "detect.bank_account")
	tests := []struct {
		name, line string
		want       []string
	}{
		// camelCase / snake_case / kebab-case のラベルでも、構成語に分割して
		// コンテキストを満たせば RequireContext ルールが成立する。
		{"camelCase 口座番号", "bankAccountNo: " + bankAccount, []string{"jp-bank-account"}},
		{"camelCase 免許番号", "driverLicenseNumber: " + license, []string{"jp-drivers-license"}},
		{"camelCase 旅券番号", "passportNumber: " + testfixtures.MustGet(t, "detect.passport"), []string{"jp-passport"}},
		{"camelCase 在留カード", "residenceCardNumber: " + testfixtures.MustGet(t, "detect.residence_card"), []string{"jp-residence-card"}},
		{"snake_case 年金番号", "pension_number: " + testfixtures.MustGet(t, "detect.pension_number"), []string{"jp-pension-number"}},
		// 識別子の途中に語が埋もれている場合は成立しない（FP 抑制を維持）。
		{"smartphone は phone の語ではない", "smartphone" + testfixtures.MustGet(t, "detect.phone_mobile_nosep"), []string{"jp-phone-number"}},
		{"sublicense は license の語ではない", "sublicenseNumber: " + license, nil},
		{"無関係な camelCase ラベル", "userId: " + bankAccount, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestTokenizeIdentifiers(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"bankAccountNo", []string{"bank", "account", "no"}},
		{"driver_license_no", []string{"driver", "license", "no"}},
		{"birth-date", []string{"birth", "date"}},
		{"residenceCardNumber", []string{"residence", "card", "number"}},
		{"phoneNumber: 00000000000", []string{"phone", "number", "00000000000"}},
		{"userID", []string{"user", "id"}},
		{"APIKey", []string{"api", "key"}},
		{"HTTPServer", []string{"http", "server"}},
		{"smartphone", []string{"smartphone"}},
		// 連続大文字（頭字語）: 末尾の大文字を語頭として扱う。
		{"userID", []string{"user", "id"}},
		{"APIKey", []string{"api", "key"}},
		{"HTTPServer", []string{"http", "server"}},
		{"ID", []string{"id"}},
		{"", nil},
	}
	for _, tt := range tests {
		got := tokenizeIdentifiers(tt.in)
		if len(got) != len(tt.want) {
			t.Errorf("tokenizeIdentifiers(%q) = %v, want %v", tt.in, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("tokenizeIdentifiers(%q) = %v, want %v", tt.in, got, tt.want)
				break
			}
		}
	}
}

func TestDigitRulesRejectNearbyNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"口座文脈下の金額", "口座開設は1234567円から可能"},
		{"免許文脈下の手数料", "免許の更新手数料 123456789012 円"},
		{"年金文脈下の受給額", "年金の受給額 1234567890 円"},
		{"保険文脈下の人数", "被保険者数は12345678人"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

func TestDigitRulesAllowIdentityWordsContainingNegativeCharacters(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"口座番号と名義", "口座番号: " + testfixtures.MustGet(t, "detect.bank_account") + " 名義: " + testfixtures.MustGet(t, "detect.name_full"), []string{"jp-bank-account"}},
		{"保険者番号と本人確認", "保険者番号: " + testfixtures.MustGet(t, "detect.health_insurance") + " 本人確認済み", []string{"jp-health-insurance"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestDigitRulesRequireNearbyPositiveContext(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := testfixtures.MustGet(t, "detect.bank_account")
	assertRules(t, d.ScanLine("f.txt", 1, "口座番号: "+bankAccount), "jp-bank-account")

	line := "口座番号は別紙に記載しています。" + strings.Repeat("あ", 40) + bankAccount
	assertRules(t, d.ScanLine("f.txt", 1, line))
}

func TestDigitRulesIgnoreDistantNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	line := "口座番号: " + testfixtures.MustGet(t, "detect.bank_account") + strings.Repeat("あ", 25) + "円"
	assertRules(t, d.ScanLine("f.txt", 1, line), "jp-bank-account")
}

// mynumValid / mynumValid2 は検査用数字の合致するダミーのマイナンバー
// （testfixtures 無しでも実行できるよう、チェックディジットを手計算した値）。
// visaCard はdenylist外でLuhnを満たす計算合成Visa番号。
// shibuyaPostal は実在する郵便番号（渋谷区道玄坂、internal/dict のテストと同じ値）。
const (
	mynumValid    = "123456789018"
	mynumValid2   = "100000000013"
	visaCard      = "4000001234567899"
	visaSepCard   = "4000-0012-3456-7899"
	shibuyaPostal = "150-0043"
)

// P05: jp-my-number / credit-card / jp-postal-code / jp-passport /
// jp-residence-card は、これまで NegativeContext が未設定で、値に隣接する
// 通貨・カウンタ単位（「売上は 4242... 円」等）でも抑制されなかった
// （issue #53 (a)）。単位隣接専用の語彙を適用し、値に直接隣接する場合のみ
// 抑制することを確認する。
func TestUnitAdjacentNegativeContextSuppressesFiveRules(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"マイナンバーに直後の円", "マイナンバー: " + mynumValid + "円"},
		{"売上表記のカード番号（issue 実測例）", "売上は " + visaCard + " 円"},
		{"郵便番号に直後のカウンタ", "〒" + shibuyaPostal + "件"},
		{"パスポート番号に直後のカウンタ", "パスポート番号: TZ1234567件"},
		{"在留カード番号に直後のカウンタ", "在留カード番号: AB12345678CD件"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// 単位隣接専用の語彙は、既存 4 ルールの汎用窓語（注文・伝票・管理番号 等）を
// 含まない。値と関係のない離れた位置に汎用語があるだけでは抑制せず、
// 「カード番号 … で注文」「マイナンバー … を伝票に転記」のような正当な
// 検出を取りこぼさないことを確認する（issue #53 (1) の FN 回避）。
func TestUnitAdjacentNegativeContextIgnoresDistantGenericWords(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"マイナンバーを伝票に転記", "マイナンバー: " + mynumValid + " を伝票に転記", []string{"jp-my-number"}},
		{"カード番号で注文", "カード番号: " + visaSepCard + " で注文", []string{"credit-card"}},
		{"郵便番号を伝票に転記", "郵便番号: " + shibuyaPostal + " を伝票に転記", []string{"jp-postal-code"}},
		{"パスポート番号を伝票に転記", "パスポート番号: TZ1234567 を伝票に転記", []string{"jp-passport"}},
		{"在留カード番号を伝票に転記", "在留カード番号: AB12345678CD を伝票に転記", []string{"jp-residence-card"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// 採番ラベル接頭クラス（伝票番号・受付番号・予約番号 等）は、値に直接
// 隣接する場合のみ抑制する（issue #53 (4)）。
func TestNumberingLabelPrefixSuppressesAdjacentValue(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"伝票番号（issue 実測例）", "伝票番号 " + mynumValid2},
		{"受付番号直後のカード番号", "受付番号 " + visaSepCard},
		{"予約番号直後の郵便番号（肯定文脈も同一行に存在）", "郵便番号: 予約番号" + shibuyaPostal},
		{"シリアル番号直後の在留カード番号（肯定文脈も同一行に存在）", "在留カード番号: シリアル番号AB12345678CD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// 採番ラベルが値から離れている場合は抑制しない（正ラベル + 離れた採番語）。
// hasUnitBefore は空白・タブ以外を挟むと不成立になるため、「伝票番号」の
// 語自体が行内にあっても値の直前でなければ通常どおり検出する。
func TestNumberingLabelPrefixIgnoresDistantLabel(t *testing.T) {
	d := newDetector(t, "")
	line := "マイナンバー: " + mynumValid + " を伝票番号に転記"
	assertRules(t, d.ScanLine("f.txt", 1, line), "jp-my-number")
}

// TestNumberingLabelPrefixToleratesGlue は hasLabelBefore（negative_context.go）
// のグルー許容を確認する。旧来の hasUnitBefore は値の直前で半角スペース・
// タブしか読み飛ばさないため、助詞（は/が/を/も）やコロン・イコールで
// ラベルと値が途切れると抑制できなかった（既知FP: 「受付番号は…です」
// 「型番: …」等）。hasLabelBefore はこれらを最大 2 個までグルーとして
// 読み飛ばしてから採番ラベルと比較する。値は checksum が成立する
// mynumValid2（100000000013）を使う。
func TestNumberingLabelPrefixToleratesGlue(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"助詞「は」", "伝票番号は" + mynumValid2 + "です"},
		{"助詞「が」", "伝票番号が" + mynumValid2 + "と判明"},
		{"助詞「を」", "伝票番号を" + mynumValid2 + "に更新"},
		{"助詞「も」", "伝票番号も" + mynumValid2 + "です"},
		{"コロン+空白", "型番: " + mynumValid2},
		{"イコール", "型番=" + mynumValid2},
		{"新語彙 トランザクション（空白区切り）", "トランザクション " + mynumValid2},
		{"新語彙 sku（大文字・コロン+空白）", "SKU: " + mynumValid2},
		{"新語彙 version（コロン+空白）", "version: " + mynumValid2},
		{"新語彙 ver（コロン+空白）", "ver: " + mynumValid2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestNumberingSuffixHeuristicSuppressesUnknownLabels は採番ラベル接尾辞
// ヒューリスティック（hasNumberingSuffixBefore、negative_context.go）を
// 確認する。numberingLabelPrefixes の明示語彙に完全一致しない未知のラベル
// （ASCII 語や省略形が挟まって直接一致に届かないもの）でも、「番号/コード/
// キー/id/code/key/sku/no」で終わる形状だけで抑制することを確認する。
// 値は checksum が成立する mynumValid2（100000000013）/mynumValid
// （123456789018）を使う。
func TestNumberingSuffixHeuristicSuppressesUnknownLabels(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		// ASCII 語「ID」＋助詞・区切りで明示語彙「伝票番号」等に一致しない
		// ラベルだが、"...ID" の接尾辞形状で拾う。
		{"受注ID+空白", "受注ID " + mynumValid2 + " を処理"},
		{"受注ID+助詞「は」", "受注ID は" + mynumValid + "です"},
		{"受注ID+助詞「が」", "受注ID が" + mynumValid + "と判明"},
		{"受注ID+コロン(区切りなし)", "受注ID:" + mynumValid2},
		{"受注ID+イコール(区切りなし)", "受注ID=" + mynumValid2},
		// アンダースコア境界（camelCase 境界規則: 直前が `_` なら成立）。
		{"snake_case の shipment_id+イコール", "shipment_id= " + mynumValid2},
		{"snake_case の shipment_id+コロン+空白", "shipment_id: " + mynumValid},
		// 日本語接尾辞「キー」「コード」。
		{"管理キー+空白", "管理キー " + mynumValid2},
		{"発注コード+コロン+空白", "発注コード: " + mynumValid2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestNumberingSuffixHeuristicASCIIBoundaryRule は asciiSuffixBoundaryOK
// （negative_context.go）の camelCase 境界規則を確認する。ASCII 接尾辞
// （id/no 等）の直前が ASCII 小文字の場合、接尾辞自体が大文字始まりの
// camelCase 境界でない限り不成立とし、"casino"/"userid" のような偶然の
// 語尾一致を採番ラベルと誤認しない。直前が `_`・非 ASCII・トークン先頭の
// 場合や、接尾辞が大文字始まり（camelCase）の場合は成立する。
func TestNumberingSuffixHeuristicASCIIBoundaryRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		wantRule   string
	}{
		// 直前が ASCII 小文字＋接尾辞も小文字 → 不成立（検出は維持される）。
		{"casino の \"no\" は境界不成立", "casino: " + mynumValid2, "jp-my-number"},
		{"userid の \"id\" は境界不成立", "userid: " + mynumValid, "jp-my-number"},
		// camelCase 境界（接尾辞が大文字始まり）→ 成立（抑制される）。
		{"orderNo は camelCase 境界で成立", "orderNo: " + mynumValid2, ""},
		{"orderId は camelCase 境界で成立", "orderId: " + mynumValid, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantRule == "" {
				assertRules(t, d.ScanLine("f.txt", 1, tt.line))
			} else {
				assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.wantRule)
			}
		})
	}
}

// TestNumberingSuffixHeuristicProtectsLegitimateLabels は接尾辞
// ヒューリスティックの保護規則（hasNumberingSuffixBefore が d.containsAnyContext
// で posCtx = Rule.Context を判定する）を確認する。ラベル自体がそのルール
// 本来の正しい肯定文脈語を含む場合（免許証番号・基礎年金番号・在留カード
// 番号・パスポート番号・郵便番号）は、「番号」で終わる形状だけで誤って
// 抑制しないことを確認する。
func TestNumberingSuffixHeuristicProtectsLegitimateLabels(t *testing.T) {
	d := newDetector(t, "")
	license := testfixtures.MustGet(t, "detect.drivers_license")
	tests := []struct {
		name, line string
		wantRule   string
		wantConf   rule.Confidence
	}{
		{"運転免許証番号（免許を含む）", "運転免許証番号: " + license, "jp-drivers-license", rule.High},
		{"基礎年金番号（年金を含む）", "基礎年金番号: 1234-567890", "jp-pension-number", rule.High},
		{"在留カード番号（在留を含む）", "在留カード番号: AB12345678CD", "jp-residence-card", rule.High},
		{"パスポート番号（パスポートを含む）", "パスポート番号: AB1234567", "jp-passport", rule.High},
		{"郵便番号（郵便を含む・実在コード）", "郵便番号: " + shibuyaPostal, "jp-postal-code", rule.Medium},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.wantRule)
			if fs[0].Confidence != tt.wantConf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.wantConf)
			}
		})
	}
}

// TestNumberingSuffixHeuristicProtectionReachesDistantOwnLabel は保護規則の
// 走査幅バグの回帰テスト。jp-kaigo-insurance は Context に「介護保険」
// 「要介護」「被保険者証」を持つが「被保険者番号」自体は含まないため、
// 値の直前ラベルが（他の保険系ルールと同様に）単に「被保険者番号」である
// 場合、保護規則はラベル自身の文字列だけでは成立せず、地の文を挟んでやや
// 手前にある正文脈語（「介護保険」「要介護」）まで遡って初めて成立する。
// 保護規則の走査幅がラベル抽出用の numberingSuffixMaxTokenRunes（12 ルーン）
// に固定されていたときは、この距離のラベルで保護が届かず、接尾辞
// ヒューリスティック（このタスクで新規追加）が本来 RequireContext を満たす
// 正当な検出まで誤って抑制する回帰があった（走査幅を radius まで広げて
// 修正）。読点等の区切りを挟まない自然な文でも回帰したため、契約に
// 記載の「要介護認定 被保険者番号」（12 ルーン以内で収まる）だけでは
// この回帰を検知できない。
func TestNumberingSuffixHeuristicProtectionReachesDistantOwnLabel(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ name, line string }{
		{"介護保険が地の文を挟んで手前にある", "介護保険の被保険者証に記載された被保険者番号は1234567890です"},
		{"要介護認定を受けた、から始まる自然文", "要介護認定を受けた方の被保険者番号は1234567890です"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), "jp-kaigo-insurance")
		})
	}
}

// hasUnitAfter の requireBoundary（issue #53 (2)）: 修正前は単位直後が
// ひらがな（助詞）でも「日本語文字」とみなして境界不成立にしていたため、
// 「1234567件に到達した」のような助詞続きでカウンタ抑制が効かなかった
// （「1234567件。」は句点なので元々抑制されており非一貫性だった）。
// 直後が漢字（件名・名義等の複合語）の場合のみ境界不成立として抑制しない。
func TestHasUnitAfterKanjiBoundary(t *testing.T) {
	unit := []rune("件")
	tests := []struct {
		name string
		line string
		want bool
	}{
		{"助詞（ひらがな）続きは境界成立で抑制する", "1234567件に到達した", true},
		{"漢字複合語（件名）は境界不成立で抑制しない", "1234567件名は空欄", false},
		{"句点続きは境界成立で抑制する", "1234567件。", true},
		{"行末は境界成立で抑制する", "1234567件", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := []rune(tt.line)
			if got := hasUnitAfter(rs, 7, negativeContextWindowRunes, unit, true); got != tt.want {
				t.Errorf("hasUnitAfter(%q, ...) = %v, want %v", tt.line, got, tt.want)
			}
		})
	}
}

// hasUnitAfter の境界修正を実際の検出パイプラインで確認する
// （直接の関数テストに加え、rule.Rule.NegativeContext 経由の統合確認）。
func TestCounterSuffixBoundaryFixIntegration(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"助詞続きのカウンタは抑制する（境界バグ修正）", "口座番号: 1234567件に到達した", nil},
		{"漢字複合語（件名）は引き続き抑制しない", "口座番号: 1234567件名は空欄", []string{"jp-bank-account"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// ScanDiffHunk はこれまで cross-line 負コンテキストを一切適用しておらず、
// 追加行同士（両方 Added）でも抑制されなかった。フルスキャン（ScanContent）
// では同じ内容が抑制されるため、pre-commit --staged とフルスキャンで結果が
// 非対称になっていた（issue #53 (5)）。追加行同士は抑制し、文脈行
// （未変更行）由来の抑制は引き続き適用しないことを確認する。
func TestScanDiffHunkNegativeContextBetweenAddedLines(t *testing.T) {
	d := newDetector(t, "")

	// 追加行同士が隣接する場合は、フルスキャンと同じく負コンテキストで抑制する。
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "口座番号: 1234567", Added: true},
		{Text: "円", Added: true},
	})
	assertRules(t, fs)

	// 負コンテキストが文脈行（未変更行）にある場合は抑制しない
	// （追加した値の隣の既存行に「円」があっても、新規 PII を取りこぼさない設計）。
	fs = d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "口座番号: 1234567", Added: true},
		{Text: "円", Added: false},
	})
	assertRules(t, fs, "jp-bank-account")
}

func TestLabeledRules(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"氏名", "氏名: " + testfixtures.MustGet(t, "detect.name_full_spaced"), []string{"person-name"}},
		{"フリガナ", "フリガナ＝" + testfixtures.MustGet(t, "detect.name_kana_full_wide"), []string{"person-name"}},
		{"生年月日 西暦", "生年月日: " + testfixtures.MustGet(t, "detect.birthdate_seireki"), []string{"jp-birthdate"}},
		{"生年月日 和暦", "生年月日：" + testfixtures.MustGet(t, "detect.birthdate_wareki"), []string{"jp-birthdate"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameDefaultVisibility は既定 min_confidence=medium での可視化を
// 検証する（issue #44）。姓名辞書に一致する値はラベルだけで Medium に昇格し
// 既定で報告されるが、辞書に一致しない値（辞書外の実在人名・非人名の値・
// 単独姓のみの曖昧フィールド一致）は引き続き Low のまま既定では報告されない。
func TestPersonNameDefaultVisibility(t *testing.T) {
	d := newDetector(t, "") // 既定 min_confidence = medium
	tests := []struct {
		name, line string
		want       []string
	}{
		{"辞書一致の氏名は既定で可視化", "氏名: 山田太郎", []string{"person-name"}},
		{"辞書一致の氏名（name + 姓+名分割）", "name: 田中太郎", []string{"person-name"}},
		{"辞書外の実在人名は既定では非表示", "氏名: " + testfixtures.MustGet(t, "detect.name_dict_external_full"), nil},
		{"非人名の値は既定では非表示", "氏名: 株式会社", nil},
		{"単独姓のみの曖昧 name ラベルは既定では非表示", "name: 大和", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameConfidencePromotion は辞書検証済みマッチが Medium に、
// 辞書に一致しないマッチが Low に留まることを信頼度レベルで検証する
// （issue #44: person-name Medium twin）。
func TestPersonNameConfidencePromotion(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		conf       rule.Confidence
	}{
		// 強いラベル + 姓名辞書に分割できる値 → Medium。
		{"氏名 + 辞書一致（分割可）", "氏名: 山田太郎", rule.Medium},
		// 強いラベル + 辞書外の実在人名 → 収録外なので Low のまま。
		{"氏名 + 辞書外の実在人名", "氏名: " + testfixtures.MustGet(t, "detect.name_dict_external_full"), rule.Low},
		// 強いラベル + 辞書に無い非人名の値 → Low のまま（組織名は rejectOrgValueTail で報告しない）。
		{"氏名 + 非人名の値", "氏名: 東京駅", rule.Low},
		// 曖昧な name ラベル + 単独姓のみ（分割不可）→ Low のまま
		// （地名・一般名詞と同形の単独姓による FP を Medium に上げない）。
		{"name + 単独姓のみ", "name: 大和", rule.Low},
		// 曖昧な name ラベル + 姓+名に分割できる値 → Medium。
		{"name + 姓+名に分割できる値", "name: 田中太郎", rule.Medium},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "person-name")
			if fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

func TestHighRecallRulesDisabledByDefault(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanLine("f.txt", 1, "勤務地: "+testfixtures.MustGet(t, "detect.address_shibuya_ward")))
	// 敬称アンカー（person-name-high-recall）は既定では無効のまま。
	assertRules(t, d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.name_full")+"様"))
}

// TestRoleLabelRuleEnabledByDefault は、担当・宛名・連絡先ラベルの氏名検出
// （person-name-role-label）が高再現率オプトイン無しで有効なことを確認する。
// 分割前は person-name-high-recall に同居していたため --high-recall が必須で、
// 日本語の業務文書で頻出する「担当:」形を既定で取りこぼしていた。
func TestRoleLabelRuleEnabledByDefault(t *testing.T) {
	d := newDetector(t, "")
	name := testfixtures.MustGet(t, "detect.name_full")
	for _, label := range []string{"担当", "担当者", "宛名", "連絡先"} {
		t.Run(label, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, label+": "+name), "person-name-role-label")
		})
	}
}

// TestRoleLabelRuleNegatives は、既定で有効になった担当ラベルが組織名・部署名・
// プレースホルダを拾わないことを確認する。姓名辞書ゲート（FullNameSplit）が
// 唯一の抑制手段のため、既定化にあたって実測した負例をそのまま固定する。
func TestRoleLabelRuleNegatives(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"担当: 営業部",
		"担当: システム管理者",
		"担当者: 未定",
		"担当: 開発チーム",
		"担当: 経理課",
		"連絡先: 総務部",
		"宛名: 株式会社サンプル",
	} {
		t.Run(line, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

func TestHighRecallRulesOptIn(t *testing.T) {
	d := newDetector(t, `
[rules]
high_recall = true
`)
	assertRules(t, d.ScanLine("f.txt", 1, "勤務地: "+testfixtures.MustGet(t, "detect.address_shibuya_ward")), "jp-address-high-recall")
	assertRules(t, d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.name_full")+"様"), "person-name-high-recall")
}

func TestPersonNameLabeledExpansion(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	satoHanako := testfixtures.MustGet(t, "detect.name_sato_hanako")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"お名前 全角コロン", "お名前：" + testfixtures.MustGet(t, "detect.name_suzuki_hanako"), []string{"person-name"}},
		{"患者名", "患者名: " + testfixtures.MustGet(t, "detect.name_sato_ichiro_spaced"), []string{"person-name"}},
		{"顧客名", "顧客名: " + testfixtures.MustGet(t, "detect.name_tanaka_hanako"), []string{"person-name"}},
		{"担当者名", "担当者名: " + testfixtures.MustGet(t, "detect.name_ito_misaki_spaced"), []string{"person-name"}},
		{"氏名カナ サフィックス", "氏名カナ: " + testfixtures.MustGet(t, "detect.name_kana_full"), []string{"person-name"}},
		{"ASCII customer_name", "customer_name: " + satoHanako, []string{"person-name"}},
		{"ASCII full_name 日本語値", "full_name: " + testfixtures.MustGet(t, "detect.name_full"), []string{"person-name"}},
		{"JSON 風キー引用符", `{"customer_name": "` + satoHanako + `"}`, []string{"person-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestPersonNameWeakFieldsDictGated(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	sei := testfixtures.MustGet(t, "detect.name_sei") // 姓名辞書に載る姓
	mei := testfixtures.MustGet(t, "detect.name_mei") // 姓名辞書に載る名
	tests := []struct {
		name, line string
		want       []string
	}{
		// 姓名辞書に載る値は検出する。
		{"姓", "姓: " + sei, []string{"person-name"}},
		{"名", "名: " + mei, []string{"person-name"}},
		{"last_name", "last_name: " + sei, []string{"person-name"}},
		{"first_name", "first_name: " + mei, []string{"person-name"}},
		// 辞書に載らない一般名詞は弱いラベルでは棄却する。
		{"名 + 一般名詞", "名: 一覧", nil},
		{"last_name + 一般名詞", "last_name: 合計", nil},
		// ラベル種別を意識した検証: 名フィールドに姓だけが入る値は棄却する。
		{"名 + 姓のみ", "名: 田中", nil},
		{"first_name + 姓のみ", "first_name: 山田", nil},
		// 1 文字の単独要素（日常語と衝突しやすい）は棄却する。
		{"名 + 1文字", "名: 学", nil},
		{"first_name + 1文字", "first_name: 実", nil},
		// 「姓 + 名」に分割できる完全氏名はラベル種別を問わず許可する。
		{"名フィールドに姓名", "名: " + testfixtures.MustGet(t, "detect.name_full"), []string{"person-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestPersonNameExpandedDictionaryWeakFields(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
	}{
		{"追加姓", "姓: 一ノ瀬"},
		{"追加名", "名: 凪沙"},
		{"曖昧 name キーの姓名", "name: 一ノ瀬 伊織"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), "person-name")
		})
	}
}

// TestPersonNameAmbiguousASCIIKeysDictGated は user_name/account_name/contact_name/
// 裸 name（ハンドル名・キーになりうる）を辞書照合で絞ることを確認する（レビュー #1）。
func TestPersonNameAmbiguousASCIIKeysDictGated(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		// 人名らしくない値は棄却。
		{"user_name + 管理者", "user_name: 管理者", nil},
		{"account_name + システム名", "account_name: 共有アカウント", nil},
		{"contact_name + 窓口", "contact_name: 問い合わせ窓口", nil},
		{"name + 会社名", "name: 株式会社", nil},
		// 人名らしい値は検出。
		{"user_name + 姓名", "user_name: " + testfixtures.MustGet(t, "detect.name_full"), []string{"person-name"}},
		{"name + 姓名", "name: " + testfixtures.MustGet(t, "detect.name_tanaka_taro"), []string{"person-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameJPLabelBoundaryBlocksCompound は強い日本語ラベルが複合名詞の
// 一部（登録名前・変数名前 等）では発火しないことを確認する（レビュー #1）。
func TestPersonNameJPLabelBoundaryBlocksCompound(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	for _, line := range []string{
		"登録名前: 初期値",
		"変数名前: x値",
		"項目名前: テスト",
	} {
		t.Run(line, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

// TestPersonNamePlaceholderSuffix は接尾辞付きプレースホルダ（未定です 等）も
// 棄却することを確認する（レビュー #2）。
func TestPersonNamePlaceholderSuffix(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	for _, line := range []string{
		"氏名: 未定です",
		"お名前: 非公開です",
		"氏名: 該当なしでした",
	} {
		t.Run(line, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

func TestPersonNamePlaceholderRejected(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	for _, line := range []string{
		"氏名: 未定",
		"氏名: 該当なし",
		"お名前: 非公開",
		"担当者名: テストユーザー",
		"customer_name: サンプル太郎",
	} {
		t.Run(line, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

func TestPersonNameNonPersonKeysExcluded(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	nameFull := testfixtures.MustGet(t, "detect.name_full")
	tanakaHanako := testfixtures.MustGet(t, "detect.name_tanaka_hanako")
	// 末尾が name の非人物 ASCII キーは前方境界で除外する。snake_case だけでなく
	// kebab-case（project-name）・dotted key（project.name）も裸の name ラベルの
	// 前方境界で除外する。会社名・品名・件名は日本語の非人物キーで、単一ラベル 名
	// の前方境界で除外する。
	for _, line := range []string{
		"project_name: " + nameFull,
		"company_name: " + tanakaHanako,
		"service_name: 鈴木システム",
		"package_name: 佐藤モジュール",
		"project-name: " + nameFull,
		"company-name: " + tanakaHanako,
		"service-name: " + testfixtures.MustGet(t, "detect.name_suzuki_ichiro"),
		"project.name: " + testfixtures.MustGet(t, "detect.name_sato_hanako"),
		"app.name: " + testfixtures.MustGet(t, "detect.name_takahashi_kenta"),
		"会社名: 山田商事株式会社",
		"品名: りんご",
		"件名: 重要なお知らせ",
	} {
		t.Run(line, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

func TestPersonNameBareNameLabelDetected(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	// 裸の name ラベルは行頭・引用符・区切り直後など、識別子の一部でない
	// 位置でのみ人名として検出する（kebab/dotted の除外と両立させる回帰ガード）。
	tests := []struct {
		name, line string
		want       []string
	}{
		{"行頭 name", "name: " + testfixtures.MustGet(t, "detect.name_tanaka_taro"), []string{"person-name"}},
		{"JSON 風 name キー", `{"name": "` + testfixtures.MustGet(t, "detect.name_sato_hanako") + `"}`, []string{"person-name"}},
		{"カンマ直後 name", "id,name: " + testfixtures.MustGet(t, "detect.name_suzuki_ichiro"), []string{"person-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestPersonNameHighRecallDictGated(t *testing.T) {
	d := newDetector(t, `
[rules]
high_recall = true
`)
	tests := []struct {
		name, line string
		want       []string
	}{
		// 姓名辞書に載る人名は敬称・担当ラベルで検出する。
		{"敬称 + 姓", testfixtures.MustGet(t, "detect.name_sei") + "様より連絡あり", []string{"person-name-high-recall"}},
		// 担当ラベルは既定ルール person-name-role-label へ分離済み。high_recall を
		// 有効にしたこの検出器でも、帰属するルール ID は分離後のものになる。
		{"担当 + 姓名", "担当: " + testfixtures.MustGet(t, "detect.name_full"), []string{"person-name-role-label"}},
		// 敬称は人物を強く示すため、辞書未収録の実在人名も取りこぼさない（レビュー #5）。
		{"敬称 + 辞書外の姓", testfixtures.MustGet(t, "detect.name_dict_external_full") + "様より連絡", []string{"person-name-high-recall"}},
		{"敬称 + 1文字名", testfixtures.MustGet(t, "detect.name_sei_plus_one_mei") + "様", []string{"person-name-high-recall"}},
		// 組織名 + 敬称は組織語尾で棄却する。
		{"組織 + 敬称", "田中商事様より連絡あり", nil},
		{"株式会社 + 敬称", "山田工業株式会社様", nil},
		// 担当ラベル（敬称なし）は姓名辞書で組織・部署を棄却する。
		{"部署 + 担当", "担当: 営業部", nil},
		// 単漢字語尾の姓は辞書一致（dict.IsPersonName）を先に評価するため、
		// 職業・役割・部署 denylist（notRoleWord）の巻き添えにならない。
		// 値はいずれも実在頻出姓（辞書収録済み）で、単独では特定個人を
		// 識別しないためリテラルで安全（田中/山田 と同様の扱い）。
		{"衝突姓（屋）+ さん", "土屋さんから電話がありました", []string{"person-name-high-recall"}},
		{"衝突姓（部）+ 様", "阿部様がいらっしゃいました", []string{"person-name-high-recall"}},
		{"衝突姓（部）+ さん", "服部さんに確認する", []string{"person-name-high-recall"}},
		// 職業語尾（者/員/手/屋/師/士/長/生/部/課/係/室/先/中）は辞書非一致の場合に
		// 棄却する。実測 FP をリテラルで安全に再現する。
		{"職業（屋）+ さん", "近所の本屋さんに行った", nil},
		{"職業（手）+ さん", "バスの運転手さんに聞いた", nil},
		{"役割語（先）+ 様", "取引先様各位にご連絡します", nil},
		{"役割語（者）+ 様", "関係者様各位へ通知する", nil},
		{"役割語（者）+ 様（保護者）", "保護者様へお知らせします", nil},
		{"御中 + 様（中）", "株式会社サンプル御中様", nil},
		{"部署（部）+ 殿", "経理部殿までご提出ください", nil},
		{"部署（課）+ 殿", "総務課殿へ提出", nil},
		// かな氏名は辞書一致必須の allowlist 方式（dict.IsPersonName）で検証する。
		// さくら は辞書収録済みのひらがな名として検出され、たくさん・みなさん は
		// 「たく」「みな」が辞書に無いため棄却される。
		{"かな氏名 + さん", "さくらさんと話した", []string{"person-name-high-recall"}},
		{"かな日常語（たくさん）", "在庫がたくさんある", nil},
		{"かな日常語（みなさん）", "みなさんこんにちは", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameWeakFieldTrailingParticleFallback は issue #59 段階0: 弱いラベル
// （姓・名・name 系）の値の直後に助詞・敬称が続き、通常の personNameValueShort が
// 貪欲に取り込んで辞書照合に失敗する見逃し（FN）を、末尾の助詞・敬称を 1 回だけ
// 剥がすフォールバックで拾うことを確認する。検出スパンは切り詰めた先頭セグメント。
// 値は埋め込み姓名辞書のリテラルを使い、外部フィクスチャ不要（オフライン実行可能）。
func TestPersonNameWeakFieldTrailingParticleFallback(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line, wantMatch string
	}{
		{"姓 + 助詞混入の地続き文", "姓: 山田さんへ連絡", "山田"},
		{"名 + です", "名: 花子です", "花子"},
		{"last_name + 敬称", "last_name: 山田様がいらっしゃいました", "山田"},
		{"user_name + 助詞", "user_name: 山田さんへ連絡", "山田"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "person-name")
			if fs[0].Match != tt.wantMatch {
				t.Errorf("match = %q, want %q", fs[0].Match, tt.wantMatch)
			}
		})
	}
}

// TestPersonNameWeakFieldTrailingParticleFallbackUnaffected は上記フォールバックが
// 通常の完全一致（値の直後に助詞が続かない）を壊さないこと、および辞書に
// 一致しない一般名詞では引き続き検出しないことを確認する。
func TestPersonNameWeakFieldTrailingParticleFallbackUnaffected(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		// 助詞が続かない通常の完全一致は、切り詰めずフルの値のまま検出する。
		{"姓 + 名（地続き文なし）", "姓: 山田太郎", []string{"person-name"}},
		// 1 文字の単独要素は助詞混入時でも棄却する（validGivenField の長さ制約）。
		{"first_name + 1文字 + 助詞", "first_name: 実さんへ連絡", nil},
		// 辞書に一致しない一般名詞は、助詞が続いても検出しない。
		{"名 + 一般名詞 + 助詞", "名: 一覧です", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameChargeLabelConfidenceSplit は issue #59 段階1: 担当ラベル
// （person-name-role-label。分割前は person-name-high-recall に同居）が
// 判定根拠（dict.MatchPersonName）に応じて
// 信頼度を作り分けることを確認する。姓+名の分割（FullNameSplit）は Medium の
// まま、単独の姓一致（SurnameOnly、渋谷・大和・本田のような地名・企業名と
// 同形の姓を含む）は Low に降格し、Medium への一律昇格を避ける。
func TestPersonNameChargeLabelConfidenceSplit(t *testing.T) {
	d := newDetector(t, `
min_confidence = "low"
[rules]
high_recall = true
`)
	tests := []struct {
		name, line     string
		wantConfidence rule.Confidence
	}{
		{"担当 + 姓名分割", "担当: 山田太郎", rule.Medium},
		{"担当 + 地名同形の単独姓（渋谷）", "担当: 渋谷", rule.Low},
		{"担当 + 地名同形の単独姓（大和）", "担当: 大和", rule.Low},
		{"担当 + 企業名同形の単独姓（本田）", "担当: 本田", rule.Low},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "person-name-role-label")
			if fs[0].Confidence != tt.wantConfidence {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.wantConfidence)
			}
		})
	}
}

// TestPersonNameChargeLabelRejectsCompoundHomographs は issue #59 段階1: 関心
// （関+心）・東大（東+大）・山田錦（山田+錦、denylist）のような、姓名分割は
// 辞書上成立してしまうが実際には人名ではない一般名詞・固有名詞を、担当ラベルが
// 検出しないことを確認する。
func TestPersonNameChargeLabelRejectsCompoundHomographs(t *testing.T) {
	d := newDetector(t, `
min_confidence = "low"
[rules]
high_recall = true
`)
	for _, line := range []string{
		"担当: 関心",
		"担当: 東大",
		"担当: 山田錦",
	} {
		t.Run(line, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

// TestPersonNameASCIILabelCaseInsensitive は person-name のすべての ASCII ラベルが
// 大文字・キャメルケース表記でも検出されることを確認する。normalize は ASCII の
// 大小文字を変換しないため、ラベルの `(?i:...)` 化と PrefilterLiterals 側の
// 大小文字無視比較の両方が必要になる。
//
// #48 では強ラベル（full_name 等）と裸の name だけを `(?i:...)` 化し、弱いラベル
// （last_name/first_name）・姓名不定キー（user_name 等）・助詞剥がしのフォールバック
// 版はスコープ外として据え置いていた。その結果 `FULL_NAME:` は拾えるのに
// `USER_NAME:` は拾えない、`Name: 山田太郎` は拾えるのに `Name: 山田さんに連絡`
// （フォールバック経路）は拾えない、という同一ルール内の不整合が残っていたため、
// ASCII ラベル全体へ統一した。値側は従来どおり姓名辞書で検証されるため
// （validSurnameField 等）、ラベルの大小文字を問わなくしても FP リスクは増えない。
func TestPersonNameASCIILabelCaseInsensitive(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"大文字 FULL_NAME", "FULL_NAME: 田中太郎", []string{"person-name"}},
		{"混在 Customer_Name", "Customer_Name: 山田花子", []string{"person-name"}},
		{"大文字 PATIENT_NAME", "PATIENT_NAME: 田中太郎", []string{"person-name"}},
		{"キャメルケース customerName", "customerName: 山田花子", []string{"person-name"}},
		{"大文字 裸 NAME", "NAME: 田中太郎", []string{"person-name"}},
		{"混在 裸 Name", "Name: 山田花子", []string{"person-name"}},
		{"JSON 風大文字キー", `{"FULL_NAME": "田中太郎"}`, []string{"person-name"}},
		// 弱いラベル（last_name/first_name）・姓名不定キー（user_name 系）も
		// 大文字表記で検出する。
		{"弱いラベル大文字 LAST_NAME", "LAST_NAME: 田中", []string{"person-name"}},
		{"弱いラベル大文字 FIRST_NAME", "FIRST_NAME: 太郎", []string{"person-name"}},
		{"姓名不定キー大文字 USER_NAME", "USER_NAME: 田中太郎", []string{"person-name"}},
		{"姓名不定キー混在 AccountName", "AccountName: 田中太郎", []string{"person-name"}},
		// フォールバック経路（値の直後に助詞・敬称が続く形）も plain 版と同じく
		// 大文字表記に対応する。
		{"裸 Name フォールバック", "Name: 田中さんに連絡", []string{"person-name"}},
		{"大文字 USER_NAME フォールバック", "USER_NAME: 田中太郎さんへ", []string{"person-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameKatakanaMiddleDotValue はカタカナ中黒区切りの氏名
// （「ジョン・スミス」等）が強いラベルで全体（中黒を含む）を捕捉することを
// 確認する（#48）。personNameValue のみを拡張し、弱いラベル用の
// personNameValueShort は対象外のため、その境界も確認する。
func TestPersonNameKatakanaMiddleDotValue(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	t.Run("full_name 中黒区切り", func(t *testing.T) {
		fs := d.ScanLine("f.txt", 1, "full_name: ジョン・スミス")
		assertRules(t, fs, "person-name")
		if fs[0].Match != "ジョン・スミス" {
			t.Fatalf("match = %q, want %q", fs[0].Match, "ジョン・スミス")
		}
	})
	t.Run("氏名 中黒区切り", func(t *testing.T) {
		fs := d.ScanLine("f.txt", 1, "氏名：メアリー・ジョーンズ")
		assertRules(t, fs, "person-name")
		if fs[0].Match != "メアリー・ジョーンズ" {
			t.Fatalf("match = %q, want %q", fs[0].Match, "メアリー・ジョーンズ")
		}
	})
	// スコープ外: 弱いラベル（姓）は personNameValueShort を使うため中黒を
	// またいで値を捕捉せず、辞書照合にも通らないため検出しない。
	t.Run("姓ラベルは対象外", func(t *testing.T) {
		assertRules(t, d.ScanLine("f.txt", 1, "姓: ジョン・スミス"))
	})
}

// TestPersonNameBracketAdjacentLabel は強いラベルに鉤括弧・丸括弧が
// コロンなしで直結するケース（ご氏名「田中美咲」等）を検出することを確認する
// （#48）。personNameSepOrBracket は強いラベル専用で、弱いラベル（姓 等）には
// 適用しないことも確認する。
func TestPersonNameBracketAdjacentLabel(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line, wantMatch string
	}{
		{"日本語ラベル 鉤括弧直結", "ご氏名「田中太郎」", "田中太郎"},
		{"日本語ラベル 二重鉤括弧直結", "お名前『山田花子』", "山田花子"},
		{"ASCII強ラベル 丸括弧直結", "full_name(田中太郎)", "田中太郎"},
		{"ASCII強ラベル 全角丸括弧直結", "customer_name（山田花子）", "山田花子"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "person-name")
			if fs[0].Match != tt.wantMatch {
				t.Fatalf("match = %q, want %q", fs[0].Match, tt.wantMatch)
			}
		})
	}
	// スコープ外: 弱いラベル（姓）はコロン必須の personNameSep のままで、
	// 鉤括弧直結では検出しない。
	t.Run("弱いラベルは対象外", func(t *testing.T) {
		assertRules(t, d.ScanLine("f.txt", 1, "姓「田中」"))
	})
}

// TestPersonNameSingleCharSurnameAllowed は姓ラベル（姓/last_name）専用で、
// 辞書収録済みの実在 1 文字姓（林・東 等）を許可することを確認する（#48）。
// 名ラベル・姓名不定の name ラベルは「名: 東」のような方角語等との衝突を
// 避けるため、引き続き 1 文字を許可しない（validGivenField/validFullNameField
// は allow1CharSurname=false のまま）。
func TestPersonNameSingleCharSurnameAllowed(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"姓ラベル + 実在1字姓(林)", "姓: 林", []string{"person-name"}},
		{"姓ラベル + 実在1字姓(東)", "姓: 東", []string{"person-name"}},
		{"last_name + 実在1字姓", "last_name: 林", []string{"person-name"}},
		// 辞書未収録の1文字は従来どおり棄却する。
		{"姓ラベル + 辞書外1文字", "姓: 私", nil},
		// スコープ外: 名・姓名不定ラベルは1文字姓を許可しない。
		{"名ラベルは対象外", "名: 林", nil},
		{"nameラベルは対象外", "name: 林", nil},
		{"first_nameは対象外", "first_name: 東", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestAllowlist(t *testing.T) {
	stopword := testfixtures.MustGet(t, "detect.phone_mobile_stopword")
	phone := testfixtures.MustGet(t, "detect.phone_mobile_sep")
	d := newDetector(t, `
[allowlist]
stopwords = ["`+stopword+`"]
regexes = ["@home\\.arpa$"]
`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"stopword", "TEL: " + stopword, nil},
		{"regex 除外", testfixtures.MustGet(t, "detect.email_baneido"), nil},
		{"インラインマーカー", "TEL: " + phone + " // pii-allow ダミー", nil},
		{"ignore コメント", "TEL: " + phone + " # jp-pii-detector:ignore", nil},
		{"除外対象外は検出", "TEL: " + phone, []string{"jp-phone-number"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// ignore マーカーはトークン境界一致で判定する（#50）。単純な部分文字列一致
// だと、旧マーカー pii-allow が pii-allowlist のような無関係な識別子・
// ファイル名にも一致し、行ごと誤って不可視化されてしまう。フィクスチャ不要の
// 電話番号リテラル（090-1234-5678、区切りありなので Base High で単体検出）を
// 使い、外部データなしで実行できるようにしている。
func TestMarkerTokenBoundary(t *testing.T) {
	d := newDetector(t, "")
	phone := "090-1234-5678"
	tests := []struct {
		name, line string
		want       []string
	}{
		{"pii-allow 単独では従来通り抑制される", "TEL: " + phone + " // pii-allow", nil},
		{"pii-allowlist は無関係な文字列として抑制しない", "TEL: " + phone + " // pii-allowlist.md 参照", []string{"jp-phone-number"}},
		{"文字列リテラル内の pii-allow を含む識別子は抑制しない", `errCode := "pii-allowlist-violation"; TEL: ` + phone, []string{"jp-phone-number"}},
		{"prefix-pii-allow のようにハイフンで連結された継続文字は抑制しない", "TEL: " + phone + " // prefix-pii-allow", []string{"jp-phone-number"}},
		{"jp-pii-detector:ignore 単独では従来通り抑制される", "TEL: " + phone + " // jp-pii-detector:ignore", nil},
		{"jp-pii-detector:ignored のような接尾辞つき識別子は抑制しない", "TEL: " + phone + " // jp-pii-detector:ignored-reason", []string{"jp-phone-number"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

func TestDisabledRule(t *testing.T) {
	d := newDetector(t, `
[rules]
disabled = ["jp-phone-number"]
`)
	assertRules(t, d.ScanLine("f.txt", 1, "TEL: "+testfixtures.MustGet(t, "detect.phone_mobile_sep")))
}

func TestOverlapResolution(t *testing.T) {
	d := newDetector(t, "")
	// 「住所」コンテキスト下では郵便番号パターン \d{3}-\d{4} が電話番号
	// の先頭部分（例: "090-0000"）にもマッチし、範囲が重なる。長い方（電話番号）
	// だけが残ることを確認する（重複解決ロジックを実際に通るケース）。
	fs := d.ScanLine("f.txt", 1, "住所・電話: "+testfixtures.MustGet(t, "detect.phone_mobile_sep"))
	assertRules(t, fs, "jp-phone-number")
}

func TestResolveOverlaps(t *testing.T) {
	mk := func(id string, conf rule.Confidence, start, end int) Finding {
		return Finding{RuleID: id, Confidence: conf, start: start, end: end}
	}
	tests := []struct {
		name string
		in   []Finding
		want []string
	}{
		{"重複なしは全件残る", []Finding{mk("a", rule.High, 0, 5), mk("b", rule.High, 5, 10)}, []string{"a", "b"}},
		{"信頼度が高い方が勝つ", []Finding{mk("lo", rule.Medium, 0, 8), mk("hi", rule.High, 4, 10)}, []string{"hi"}},
		{"同率なら長い方が勝つ", []Finding{mk("short", rule.High, 0, 6), mk("long", rule.High, 4, 16)}, []string{"long"}},
		// Confidence・内部 score・長さが同率のときは RuleID の辞書順で決める（挿入順＝
		// Builtin() 定義順には依存しない、issue #64 の付随改善）。
		{"同率同長は RuleID の辞書順", []Finding{mk("first", rule.High, 0, 6), mk("second", rule.High, 3, 9)}, []string{"first"}},
		// 挿入順を逆にしても RuleID の辞書順という結果は変わらないことを
		// 確認する（旧実装は挿入順＝先勝ちだったため、ここが "zzz" になっていた）。
		{"同率同長は挿入順に依存しない", []Finding{mk("zzz", rule.High, 0, 6), mk("aaa", rule.High, 3, 9)}, []string{"aaa"}},
		// 後から来た 1 件が既存の複数と重なるケース（旧実装は最初の 1 件
		// としか比較せず重複が残った）。
		{"複数と重なる場合は全部置き換える",
			[]Finding{mk("a", rule.Medium, 0, 5), mk("b", rule.Medium, 6, 10), mk("big", rule.High, 0, 10)},
			[]string{"big"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, resolveOverlaps(tt.in), tt.want...)
		})
	}
}

// TestResolveOverlapsPerLine は resolveOverlapsPerLine 単体のテスト（issue #64）。
// File+Line でグループ化してから resolveOverlaps を再適用することを確認する。
func TestResolveOverlapsPerLine(t *testing.T) {
	mk := func(file string, line int, id string, conf rule.Confidence, start, end int) Finding {
		return Finding{File: file, Line: line, RuleID: id, Confidence: conf, start: start, end: end}
	}
	tests := []struct {
		name string
		in   []Finding
		want []string
	}{
		{
			"同一行で重なるパス間 finding は高信頼度のみ残る",
			[]Finding{
				mk("f.txt", 2, "jp-my-number", rule.Medium, 0, 12),
				mk("f.txt", 2, "jp-drivers-license", rule.High, 0, 12),
			},
			[]string{"jp-drivers-license"},
		},
		{
			"別の行にある finding は行を無視して統合されない（同じ列・同じ長さでも別行なら両方残る）",
			[]Finding{
				mk("f.txt", 1, "jp-phone-number", rule.High, 5, 18),
				mk("f.txt", 2, "jp-phone-number", rule.High, 5, 18),
			},
			[]string{"jp-phone-number", "jp-phone-number"},
		},
		{
			"別ファイルの finding も行を無視して統合されない",
			[]Finding{
				mk("a.txt", 1, "jp-phone-number", rule.High, 5, 18),
				mk("b.txt", 1, "jp-phone-number", rule.High, 5, 18),
			},
			[]string{"jp-phone-number", "jp-phone-number"},
		},
		{
			"重ならない finding は同一行でも両方残る",
			[]Finding{
				mk("f.txt", 1, "a", rule.High, 0, 5),
				mk("f.txt", 1, "b", rule.High, 5, 10),
			},
			[]string{"a", "b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, resolveOverlapsPerLine(tt.in), tt.want...)
		})
	}
}

// 境界ガードが区切り文字を消費しても、隣接する次の PII を
// 取りこぼさないこと（回帰テスト: 旧実装は 2 件目以降を見逃した）。
func TestAdjacentFindings(t *testing.T) {
	d := newDetector(t, "")
	pa := testfixtures.MustGet(t, "detect.phone_mobile_sep_a")
	pb := testfixtures.MustGet(t, "detect.phone_mobile_sep_b")
	pc := testfixtures.MustGet(t, "detect.phone_mobile_sep_c")
	na := testfixtures.MustGet(t, "detect.phone_mobile_nosep_a")
	nb := testfixtures.MustGet(t, "detect.phone_mobile_nosep_b")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"カンマ区切りの電話番号 2 件", pa + "," + pb,
			[]string{"jp-phone-number", "jp-phone-number"}},
		{"CSV 行の電話番号 3 件", testfixtures.MustGet(t, "detect.name_sei") + "," + pa + "," + pb + "," + pc,
			[]string{"jp-phone-number", "jp-phone-number", "jp-phone-number"}},
		{"区切りなし携帯の隣接", "tel: " + na + "," + nb,
			[]string{"jp-phone-number", "jp-phone-number"}},
		{"メールアドレス 2 件", testfixtures.MustGet(t, "detect.email_gmail_a") + "," + testfixtures.MustGet(t, "detect.email_gmail_b"),
			[]string{"email-address", "email-address"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// docs 4.4「4-4-4-4 グループ除外」: クレジットカード様式の数字列の先頭
// 12 桁が偶然マイナンバーの検査用数字を通過しても検出しない。
// TestMyNumberRejectsDaiGoPermitNumber は、古物商許可番号のように「第」と「号」で囲まれた
// 12 桁の許可・登録番号を、検査用数字を満たしてもマイナンバーとして報告しないことを固定する
// （2026-10-30 14:00 に企業サイトで実測した偽陽性）。同じ 12 桁でも「第…号」で囲まれて
// いなければ引き続き検出する。番号は検査用数字だけを合わせたダミー。
func TestMyNumberRejectsDaiGoPermitNumber(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"古物商許可番号 架空県公安委員会 第123456789018号",
		"許可番号：第 123456789018 号",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "jp-my-number" {
				t.Errorf("%q: マイナンバーとして検出した（%q）", line, f.Match)
			}
		}
	}
	assertRules(t, d.ScanLine("f.txt", 1, "個人番号 123456789018"), "jp-my-number")
}

// TestMyNumberRejectsYearSequence は、グラフの軸ラベル・表の見出しの連続した西暦年
// 「2019    2020 2021 2022 2023 年度」を 4-4-4 の番号と読まないことを確かめる
// （2026-10-31 02:00 に環境報告書 PDF で実測した jp-my-number の偽陽性。2020-2021-2022 と
// 2015-2016-2017 は検査用数字が偶然一致する）。
func TestMyNumberRejectsYearSequence(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"                               2019    2020 2021 2022 2023 年度",
		"排出量の推移 2015 2016 2017",
		"2019   2020 2021 2022    2023 年度",
		"個人番号 2020 2021 2022",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "jp-my-number" {
				t.Errorf("%q: マイナンバーとして検出した（%q）", line, f.Match)
			}
		}
	}
	assertRules(t, d.ScanLine("f.txt", 1, "個人番号 1234 5678 9018"), "jp-my-number")
}

func TestMyNumber4x4GroupExcluded(t *testing.T) {
	d := newDetector(t, "")
	// 有効なマイナンバー（区切りあり）は検査用数字を通過するが、後ろに -3456 が続く。
	assertRules(t, d.ScanLine("f.txt", 1, "code: "+testfixtures.MustGet(t, "detect.mynumber_valid_sep")+"-3456"))
}

// RequireContext のパターンはキーワードの存在が検出の前提のため High に
// 昇格せず、Base の信頼度のまま報告される（docs/detection-methods.md 4.3）。
// 旧実装は常に High へ昇格し、min_confidence = "high" で△ルールを
// 絞り込めなかった。
func TestContextRequiredConfidenceNotPromoted(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := testfixtures.MustGet(t, "detect.bank_account")
	license := testfixtures.MustGet(t, "detect.drivers_license")
	tests := []struct {
		name, line string
		want       string
		conf       rule.Confidence
	}{
		{"銀行口座は base の medium のまま", "口座番号: " + bankAccount, "jp-bank-account", rule.Medium},
		{"保険者番号は base の medium のまま", "保険者番号: " + testfixtures.MustGet(t, "detect.health_insurance"), "jp-health-insurance", rule.Medium},
		{"運転免許は base が high", "免許証番号: " + license, "jp-drivers-license", rule.High},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want)
			if fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
	// min_confidence = "high" で medium 止まりの△ルールが除外できる。
	dh := newDetector(t, `min_confidence = "high"`)
	assertRules(t, dh.ScanLine("f.txt", 1, "口座番号: "+bankAccount))
	assertRules(t, dh.ScanLine("f.txt", 1, "免許証番号: "+license), "jp-drivers-license")
}

func TestReasonRecordsPromotionAndContext(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, "tel: "+testfixtures.MustGet(t, "detect.phone_mobile_nosep"))
	assertRules(t, fs, "jp-phone-number")
	reason := fs[0].Reason
	if reason.BaseConfidence != "medium" || reason.FinalConfidence != "high" || !reason.ContextPromoted {
		t.Fatalf("reason = %+v, want medium->high promotion", reason)
	}
	if len(reason.ContextKeywords) != 1 || reason.ContextKeywords[0] != "tel" {
		t.Fatalf("context keywords = %v, want [tel]", reason.ContextKeywords)
	}
	if !reason.Validated {
		t.Fatalf("validated = false, want true")
	}
}

// issue #68 段階1(b): RequireContext のないパターンを Base から High へ昇格
// させる判定は、RequireContextWindow 未設定でも既定半径
// （defaultPromotionContextWindow = 40 ルーン）に制限される。昇格前は行全体を
// 無制限に探索していたため、長い行の遠方にある無関係な 1 語だけで行全体の
// マッチが昇格していた（FP 増幅要因）。マイナンバーの検査用数字
// "123456789018" は internal/checksum.TestMyNumber の genMyNumber("12345678901")
// と同じ値でフィクスチャなしに使える。
func TestPromotionRequiresNearbyContext(t *testing.T) {
	d := newDetector(t, "")
	const mynum = "123456789018"
	tests := []struct {
		name      string
		line      string
		wantConf  rule.Confidence
		wantPromo bool
	}{
		{
			name:      "直後40ルーン以内のキーワードは昇格する",
			line:      mynum + strings.Repeat("あ", 10) + "マイナンバー",
			wantConf:  rule.High,
			wantPromo: true,
		},
		{
			name:      "直後40ルーンを超えるキーワードは昇格しない",
			line:      mynum + strings.Repeat("あ", 50) + "マイナンバー",
			wantConf:  rule.Medium,
			wantPromo: false,
		},
		{
			name:      "直前40ルーン以内のキーワードは昇格する",
			line:      "マイナンバー" + strings.Repeat("あ", 10) + mynum,
			wantConf:  rule.High,
			wantPromo: true,
		},
		{
			name:      "直前40ルーンを超えるキーワードは昇格しない",
			line:      "マイナンバー" + strings.Repeat("あ", 50) + mynum,
			wantConf:  rule.Medium,
			wantPromo: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "jp-my-number")
			if fs[0].Confidence != tt.wantConf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.wantConf)
			}
			if fs[0].Reason.ContextPromoted != tt.wantPromo {
				t.Errorf("context promoted = %v, want %v", fs[0].Reason.ContextPromoted, tt.wantPromo)
			}
		})
	}
}

// マーカー付き番地（丁目/番/号）パターンには Validate が無い。マーカーなし
// ダッシュ連結パターンには日付誤検出対策の Validate（notCalendarDateBanchi）が
// あるため、区別できるよう固定のマーカー付き住所を使う（#55 でパターンが
// 2 つに分かれたため、実在するフィクスチャの表記に依存しないようにした）。
func TestReasonNotValidatedWhenNoValidator(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, "住所: 東京都渋谷区道玄坂2丁目10番7号")
	assertRules(t, fs, "jp-address")
	if fs[0].Reason.Validated {
		t.Fatalf("validated = true, want false (jp-address marker pattern has no validator)")
	}
}

func TestReasonRecordsRequiredNearbyContext(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, "口座番号: "+testfixtures.MustGet(t, "detect.bank_account"))
	assertRules(t, fs, "jp-bank-account")
	reason := fs[0].Reason
	if !reason.RequireContext || reason.ContextPromoted {
		t.Fatalf("reason = %+v, want required context without promotion", reason)
	}
	if reason.ContextWindow != 40 {
		t.Fatalf("context window = %d, want 40", reason.ContextWindow)
	}
	if len(reason.ContextKeywords) == 0 || reason.ContextKeywords[0] != "口座" {
		t.Fatalf("context keywords = %v, want first keyword 口座", reason.ContextKeywords)
	}
}

// High 昇格判定（RequireContext ではない Base<High パターン）は #54 以前は
// 行全体を無制限に探索していたため、minified JSON や長い 1 行ではラベルが
// 1 つあるだけで行内の全マッチが昇格してしまっていた（P12 #54 (a)）。
// 昇格は defaultPromotionContextWindow（既定 40 ルーン）の窓に限定される。
// 昇格対象は Base<High かつ RequireContext ではないパターンを持ち、かつ
// Context を設定している 3 ルール（jp-my-number・jp-phone-number・
// jp-address-high-recall）に限られる（他のルールは RequireContext か、
// Context 未設定のため昇格判定自体が働かない。#54 issue 記載の確認済み事項）。
func TestPromotionContextWindowBoundary(t *testing.T) {
	tests := []struct {
		name       string
		toml       string
		label      string
		value      string
		wantRuleID string
	}{
		{name: "jp-my-number", label: "個人番号", value: "123456789018", wantRuleID: "jp-my-number"},
		{name: "jp-phone-number", label: "電話", value: "09012345678", wantRuleID: "jp-phone-number"},
		{
			name: "jp-address-high-recall",
			toml: "[rules]\nhigh_recall = true\n",
			// 都道府県を含まない住所（jp-address の都道府県あり 2 エントリはここに
			// マッチしない。「住所: 渋谷区…」のようなラベル付き都道府県なし形は、
			// jp-address のラベル必須・市区町村辞書ゲート付き第 3 エントリ
			// （internal/rule/builtin.go）にもマッチしてしまうため、ラベルには
			// あえてその第 3 エントリの語彙（住所|所在地|自宅|居住|address）に
			// 含まれない「勤務地」を使い、この jp-address-high-recall 単独の
			// 昇格挙動だけを切り分けて観測する）。
			// 町名には「架空坂」という架空の町名を使う。ABR 町字マスター
			// （internal/dict/towns.txt）に前方一致しないことを go run で機械確認済み
			// （dict.MunicipalityThenTownMatch("渋谷区架空坂1-2-3") == false）。
			// jp-address-high-recall のマーカーなしダッシュ形には、コンテキスト窓とは
			// 独立に Base: High を返す町字辞書昇格 twin（dict.MunicipalityThenTownMatch）が
			// 別途あり、これはこのテストが検証したい「コンテキスト窓ちょうど外側では
			// 昇格しない」を混乱させる（twin が効くと窓の外でも Confidence が High に
			// なるが、Reason.ContextPromoted は false のままなので、このテストの
			// 昇格経路＝コンテキスト窓によるものだけを切り分けて見られなくなる）。
			// そのため、町字辞書に存在しない架空の町名を使い、このテストの対象を
			// コンテキスト窓による昇格だけに限定する。町字辞書 twin 自体の検証は
			// internal/detect/address_town_promotion_test.go
			// （TestAddressHighRecallDashFormPromotesWithRealTown 等）が担う。
			label:      "勤務地",
			value:      "渋谷区架空坂1-2-3",
			wantRuleID: "jp-address-high-recall",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newDetector(t, tt.toml)
			labelRunes := utf8.RuneCountInString(tt.label)
			// inN: ラベル終端がちょうど窓の起点に来る境界（内側）。
			// outN: そのすぐ外側（1 ルーンだけ超える）。
			inN := defaultPromotionContextWindow - labelRunes
			outN := inN + 1
			mk := func(n int) string {
				return tt.label + strings.Repeat(" ", n) + tt.value
			}

			inFs := d.ScanLine("f.txt", 1, mk(inN))
			assertRules(t, inFs, tt.wantRuleID)
			if inFs[0].Confidence != rule.High || !inFs[0].Reason.ContextPromoted {
				t.Fatalf("filler=%d(窓内): confidence=%v promoted=%v, want high/promoted",
					inN, inFs[0].Confidence, inFs[0].Reason.ContextPromoted)
			}

			outFs := d.ScanLine("f.txt", 1, mk(outN))
			assertRules(t, outFs, tt.wantRuleID)
			if outFs[0].Confidence == rule.High || outFs[0].Reason.ContextPromoted {
				t.Fatalf("filler=%d(窓外): confidence=%v promoted=%v, want base confidence / not promoted",
					outN, outFs[0].Confidence, outFs[0].Reason.ContextPromoted)
			}
		})
	}
}

// jp-postal-code は #54 以前 RequireContextWindow 未設定（行全体探索）だったため、
// 「品番 150-0002 は廃番。郵便での返送は不可。」のように離れた場所の「郵便」の
// 部分一致だけで Medium 成立していた（P12 #54 (b)）。他の digit 系 RequireContext
// ルール（jp-bank-account 等）と同じ 40 ルーン窓を追加したことを確認する。
func TestPostalCodeRequireContextWindowBoundary(t *testing.T) {
	d := newDetector(t, "")
	postal := "150-0043" // 渋谷区道玄坂（実在の郵便番号）

	tests := []struct {
		name      string
		label     string
		wantFound bool
	}{
		{"近傍の郵便番号は検出する", "郵便番号", true},
		{"近傍の郵便だけでも検出する", "郵便", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			labelRunes := utf8.RuneCountInString(tt.label)
			inN := digitRuleRequireContextWindowForTest - labelRunes
			line := tt.label + strings.Repeat(" ", inN) + postal
			fs := d.ScanLine("f.txt", 1, line)
			if tt.wantFound {
				assertRules(t, fs, "jp-postal-code")
			} else {
				assertRules(t, fs)
			}
		})
	}

	// 離れた場所（窓の外）の「郵便番号」「郵便」はどちらも検出しない
	// （#54 で報告された実例の一般形）。
	far := []struct {
		name  string
		label string
	}{
		{"離れた場所の郵便番号は検出しない", "郵便番号"},
		{"離れた場所の郵便だけでは検出しない", "郵便"},
	}
	for _, tt := range far {
		t.Run(tt.name, func(t *testing.T) {
			labelRunes := utf8.RuneCountInString(tt.label)
			outN := digitRuleRequireContextWindowForTest - labelRunes + 1
			line := tt.label + strings.Repeat(" ", outN) + postal
			assertRules(t, d.ScanLine("f.txt", 1, line))
		})
	}
}

// digitRuleRequireContextWindowForTest は jp-postal-code の RequireContextWindow
// （internal/rule 側の非公開定数 digitRuleRequireContextWindow）と同じ値。
// パッケージが異なり参照できないため、テスト側で値を複製する
// （internal/rule.digitRuleRequireContextWindow と乖離しないよう
// TestReasonRecordsRequiredNearbyContext が 40 を別途アサートしている）。
const digitRuleRequireContextWindowForTest = 40

func TestMinConfidenceHigh(t *testing.T) {
	d := newDetector(t, `min_confidence = "high"`)
	// 区切りなし携帯（コンテキストなし）は medium なので報告されない。
	assertRules(t, d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.phone_mobile_nosep")))
	// 区切りあり携帯は high なので報告される。
	assertRules(t, d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.phone_mobile_sep")), "jp-phone-number")
}

// stopword は全角表記とも正規化済みで照合される。
func TestStopwordNormalized(t *testing.T) {
	d := newDetector(t, `
[allowlist]
stopwords = ["`+testfixtures.MustGet(t, "detect.phone_mobile_stopword")+`"]
`)
	assertRules(t, d.ScanLine("f.txt", 1, "TEL: "+testfixtures.MustGet(t, "detect.phone_mobile_stopword_fullwidth")))
}

// 固定電話は 10 桁のみ。11 桁は携帯・IP（0[5-9]0）に限る。
func TestPhoneDigitCountStrict(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanLine("f.txt", 1, "0123-456-7890"))                                                        // 11 桁の固定様式は実在しない
	assertRules(t, d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.phone_intl_fixed")), "jp-phone-number")  // +81 + 9 桁 = 固定 OK
	assertRules(t, d.ScanLine("f.txt", 1, "+81-12-3456-7890"))                                                     // +81 + 10 桁で携帯以外は不正
	assertRules(t, d.ScanLine("f.txt", 1, testfixtures.MustGet(t, "detect.phone_intl_mobile")), "jp-phone-number") // +81 携帯
}

func TestPositionReporting(t *testing.T) {
	d := newDetector(t, "")
	phone := testfixtures.MustGet(t, "detect.phone_mobile_fullwidth")
	fs := d.ScanLine("f.txt", 7, "電話："+phone)
	assertRules(t, fs, "jp-phone-number")
	f := fs[0]
	if f.Line != 7 {
		t.Errorf("line = %d, want 7", f.Line)
	}
	if f.Column != 4 {
		t.Errorf("column = %d, want 4", f.Column)
	}
	if f.Match != phone {
		t.Errorf("match = %q (元テキストを保持すべき)", f.Match)
	}
}

func TestScanContent(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "line1\nTEL: "+testfixtures.MustGet(t, "detect.phone_mobile_sep")+"\r\nline3")
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Line != 2 {
		t.Errorf("line = %d, want 2", fs[0].Line)
	}
}

func TestScanContentSplitLabelAndValue(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := testfixtures.MustGet(t, "detect.bank_account")
	fs := d.ScanContent("f.txt", "口座番号:\n"+bankAccount)
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Line != 2 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 2:1", fs[0].Line, fs[0].Column)
	}
	if fs[0].Match != bankAccount {
		t.Fatalf("match = %q, want %q", fs[0].Match, bankAccount)
	}
}

func TestScanContentSplitValueAndLabel(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", testfixtures.MustGet(t, "detect.bank_account")+"\n口座番号:")
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Line != 1 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 1:1", fs[0].Line, fs[0].Column)
	}
}

func TestScanContentDoesNotDuplicateInlineContext(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "口座番号: "+testfixtures.MustGet(t, "detect.bank_account")+"\n備考")
	assertRules(t, fs, "jp-bank-account")
}

func TestScanContentPreservesDocumentOrderWithAdjacentLineFindings(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "口座番号:\n"+testfixtures.MustGet(t, "detect.bank_account")+"\nTEL: "+testfixtures.MustGet(t, "detect.phone_mobile_sep"))
	assertRules(t, fs, "jp-bank-account", "jp-phone-number")

	if fs[0].RuleID != "jp-bank-account" || fs[0].Line != 2 {
		t.Fatalf("first finding = %s at line %d, want jp-bank-account at line 2", fs[0].RuleID, fs[0].Line)
	}
	if fs[1].RuleID != "jp-phone-number" || fs[1].Line != 3 {
		t.Fatalf("second finding = %s at line %d, want jp-phone-number at line 3", fs[1].RuleID, fs[1].Line)
	}
}

func TestScanContentRejectsCrossLineNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := testfixtures.MustGet(t, "detect.bank_account")
	// 口座番号に見えるが、次の行に金額マーカーがある場合は検出しない。
	assertRules(t, d.ScanContent("f.txt", "口座番号: "+bankAccount+"\n円"))
	// 3 行にまたがるケースも、隣接行のネガティブコンテキストを抑制する。
	assertRules(t, d.ScanContent("f.txt", "口座番号:\n"+bankAccount+"\n円"))
	// ネガティブコンテキストが遠い場合は検出する。
	assertRules(t, d.ScanContent("f.txt", "口座番号: "+bankAccount+strings.Repeat("あ", 25)+"\n円"), "jp-bank-account")
}

// TestScanContentAdjacentLinesSkipBlankLines は issue #62 の「論理隣接」化を
// 検証する: ラベルと値の間に空行が 1〜2 行挟まっても相関が成立すること
// （j-i<=3。空行なしの物理隣接は既存テストで確認済み）。
func TestScanContentAdjacentLinesSkipBlankLines(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := "1234567"

	// 空行 1 行（j-i=2）。
	fs := d.ScanContent("f.txt", "口座番号:\n\n"+bankAccount)
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Line != 3 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 3:1", fs[0].Line, fs[0].Column)
	}
	if fs[0].Match != bankAccount {
		t.Fatalf("match = %q, want %q", fs[0].Match, bankAccount)
	}

	// 空行 2 行（j-i=3、許容される上限）。
	fs = d.ScanContent("f.txt", "口座番号:\n\n\n"+bankAccount)
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Line != 4 {
		t.Fatalf("line = %d, want 4", fs[0].Line)
	}
}

// TestScanContentAdjacentLinesTooFarNotDetected は j-i>3（空行 3 行以上）では
// 相関しないことを確認する負例。
func TestScanContentAdjacentLinesTooFarNotDetected(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := "1234567"
	assertRules(t, d.ScanContent("f.txt", "口座番号:\n\n\n\n"+bankAccount))
}

// TestScanContentAdjacentLabelPromotesNonRequireContextRuleWithinWindow は、
// RequireContext ではないルール（電話番号）も隣接行のラベルで High に昇格する
// ことを確認する。従来は scanAdjacentLines が RequireContext finding 以外を
// 一律に捨てていたため、min_confidence=high 運用ではこのケースを原理的に
// 見逃していた（issue #62 の問題(2)）。空行を 1 行挟んでも成立することも兼ねて
// 確認する。
func TestScanContentAdjacentLabelPromotesNonRequireContextRuleWithinWindow(t *testing.T) {
	d := newDetector(t, `min_confidence = "high"`)
	phone := "090" + "1234" + "5678"

	fs := d.ScanContent("f.txt", "電話番号:\n\n"+phone)
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Confidence != rule.High {
		t.Fatalf("confidence = %v, want high", fs[0].Confidence)
	}
	if !fs[0].Reason.ContextPromoted {
		t.Fatalf("reason.ContextPromoted = false, want true")
	}
}

// TestScanContentAdjacentBirthdateWithEmbeddedLabel は、ラベルを正規表現自体に
// 埋め込む非 RequireContext ルールも隣接行をまたいで検出できることを確認する。
// person-name の重複抑制用越境ガードを全ルールに適用すると、この正当なマッチまで
// 巻き添えで失われる。
func TestScanContentAdjacentBirthdateWithEmbeddedLabel(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "生年月日:\n1990/01/01")
	assertRules(t, fs, "jp-birthdate")
	if fs[0].Line != 2 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 2:1", fs[0].Line, fs[0].Column)
	}
	if fs[0].Match != "1990/01/01" {
		t.Fatalf("match = %q, want 1990/01/01", fs[0].Match)
	}
}

// TestScanContentDedupPrefersPromotedConfidenceOverUnpromoted は
// dedupAndSortFindings が同一 span の候補のうち信頼度の高い方を残すことを
// 確認する。単独行走査（ラベルなし・Medium）と隣接行相関（ラベルあり・High）が
// 同じ span を候補として生成するため、先勝ちのままだと min_confidence=medium
// 運用で昇格結果が捨てられてしまう（issue #62 の回帰項目）。
func TestScanContentDedupPrefersPromotedConfidenceOverUnpromoted(t *testing.T) {
	d := newDetector(t, "") // 既定の min_confidence = medium
	phone := "090" + "1234" + "5678"

	fs := d.ScanContent("f.txt", "電話番号:\n"+phone)
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Confidence != rule.High {
		t.Fatalf("confidence = %v, want high（dedup は高信頼度を優先すべき）", fs[0].Confidence)
	}
}

// TestScanContentAdjacentLabelIgnoreMarkerDoesNotSuppressValueLine は
// ignore マーカーの抑制判定が値の乗る行ごとであることを確認する。従来は
// 結合文字列全体に対して ignoredLine を判定していたため、ラベル行だけの
// マーカーが隣の値行の検出まで消していた（非対称バグ、issue #62）。
func TestScanContentAdjacentLabelIgnoreMarkerDoesNotSuppressValueLine(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := "1234567"
	fs := d.ScanContent("f.txt", "口座番号: // "+IgnoreMarker+"\n"+bankAccount)
	assertRules(t, fs, "jp-bank-account")
}

// TestScanContentAdjacentValueLineIgnoreMarkerStillSuppresses は、値行自体の
// マーカーは従来どおり抑制することを確認する（上のテストとの対称性）。
func TestScanContentAdjacentValueLineIgnoreMarkerStillSuppresses(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := "1234567"
	fs := d.ScanContent("f.txt", "口座番号:\n"+bankAccount+" // "+IgnoreMarker)
	assertRules(t, fs)
}

// TestScanContentRejectsCrossLineNegativeContextAcrossBlankLine は
// hasCrossLineNegativeContext も論理隣接（空行スキップ）に統一されていることを
// 確認する。空行を挟んだ先に負コンテキスト（円）があるケースを抑制できないと、
// 隣接行相関の到達範囲拡大に伴い新規の誤検出が増える（issue #62 のリスク項目）。
func TestScanContentRejectsCrossLineNegativeContextAcrossBlankLine(t *testing.T) {
	d := newDetector(t, "")
	bankAccount := "1234567"
	assertRules(t, d.ScanContent("f.txt", "口座番号: "+bankAccount+"\n\n円"))
}

// 実在の銀行名（辞書照合）は、既存の 8 語 Context が無い典型的な記載形式
// （銀行名＋支店＋普通/当座）でも jp-bank-account を発火させる。値は
// 辞書収録の銀行名（実在の固有名詞）とダミーの 7 桁を組み合わせただけで、
// 実在しうる口座番号ではないため外部フィクスチャなしでテストできる
// （internal/dict/names_test.go と同じ方針）。
func TestBankNameContextEnablesDetection(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"銀行名＋支店＋普通（既存 Context 語なし）", "三菱UFJ銀行 渋谷支店 普通 1234567", []string{"jp-bank-account"}},
		{"銀行名が行頭でなくても検出", "口座は みずほ銀行渋谷支店 普通預金 7654321 です", []string{"jp-bank-account"}},
		{"助詞が銀行名の直前に続いても検出", "取引銀行はみずほ銀行本店です 1234567", []string{"jp-bank-account"}},
		{"熟語が信用金庫名の直前に続いても検出", "取引先は京都信用金庫の支店です 2345678", []string{"jp-bank-account"}},
		{"地の文が英字混じり銀行名の直前に続いても検出", "先方の三菱UFJ銀行本店営業部 3456789", []string{"jp-bank-account"}},
		{"辞書未収録の架空銀行名は昇格しない", "架空銀行 渋谷支店 普通 1234567", nil},
		{"支店・普通単体はいまだに Context ではない", "支店 普通 1234567", nil},
		{"銀行名が 40 ルーン窓の外だと届かない", "みずほ銀行" + strings.Repeat("あ", 40) + "1234567", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// 銀行名の辞書照合は RequireContext の前提であり信頼度昇格の根拠にはならない
// （TestContextRequiredConfidenceNotPromoted と同じ不変条件）ため、Base の
// medium のまま報告される。
func TestBankNameContextDoesNotPromoteConfidence(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, "三菱UFJ銀行 渋谷支店 普通 1234567")
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Confidence != rule.Medium {
		t.Fatalf("confidence = %v, want medium", fs[0].Confidence)
	}
}

// 実在する金融機関コードを含む 4-3-7 桁の構造は、銀行名や一般語を
// Context に増やさず口座番号の文脈として使う。支店コードは辞書化せず、
// 金融機関コードだけを代表サブセット辞書で検証する。
func TestBankCodeContextEnablesDetection(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"ハイフン区切り", "0005-123-7654321", []string{"jp-bank-account"}},
		{"空白区切り", "0009 123 7654321", []string{"jp-bank-account"}},
		{"ゆうちょ銀行コード", "9900-123-7654321", []string{"jp-bank-account"}},
		{"未収録コード", "9999-123-7654321", nil},
		{"5桁コードの一部", "10005-123-7654321", nil},
		{"コードだけでは文脈にしない", "銀行コード0005 7654321", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestBankAccountSpaceSlashSeparatedVariant は空白・スラッシュ区切り（3+4）の
// 銀行口座番号表記をカバーする。normalize.Line が全角スラッシュ「／」を半角へ
// 畳むため、この 1 パターンで両方の表記に対応する。
func TestBankAccountSpaceSlashSeparatedVariant(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"空白区切り", "口座番号 123 4567", []string{"jp-bank-account"}},
		{"全角スラッシュ区切り", "口座番号 123／4567", []string{"jp-bank-account"}},
		{"半角スラッシュ区切り", "口座番号 123/4567", []string{"jp-bank-account"}},
		{"コンテキストなしは対象外", "123 4567", nil},
		{"全桁同一（空白区切り）ダミーは棄却", "口座番号 000 0000", nil},
		{"直後にさらに空白数字が続く場合は対象外", "口座番号 123 4567 8888", nil},
		{"直前にさらに空白数字がある場合は対象外", "口座番号 8888 123 4567", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestHealthInsuranceSpaceSeparated8Digit は空白区切り8桁（4+4）の健康保険
// 番号表記をカバーする。8桁連結パターンと同じ RequireContext・窓（ルール既定
// の40ルーン）を使う。
func TestHealthInsuranceSpaceSeparated8Digit(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"コンテキストあり", "保険者番号 1234 5678", []string{"jp-health-insurance"}},
		{"コンテキストなしは対象外", "1234 5678", nil},
		{"全桁同一ダミーは棄却", "保険者番号 0000 0000", nil},
		{"直後にさらに空白数字が続く場合は対象外", "保険者番号 1234 5678 9999", nil},
		{"直前にさらに空白数字がある場合は対象外", "保険者番号 9999 1234 5678", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// 銀行名の辞書照合を追加しても、既存の金額・数量ネガティブコンテキストは
// 引き続き検出を抑制する。
func TestBankNameContextStillRejectsNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanLine("f.txt", 1, "みずほ銀行の株価は1234567円です"))
	assertRules(t, d.ScanLine("f.txt", 1, "管理番号1234567（みずほ銀行の資料）"))
}

// ゆうちょ銀行の記号番号（記号5桁・先頭1・末尾0・4桁目の検査数字、
// 番号7〜8桁・末尾1をハイフンで相関）。
// 値はダミーの数字列と辞書収録の「ゆうちょ銀行」表記のみを使い、外部フィクスチャ
// なしでテストできる。
func TestYuchoAccountRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"記号番号＋ゆうちょ表記", "ゆうちょ銀行 記号12370-7654321", []string{"jp-yucho-account"}},
		{"地の文に埋め込まれたゆうちょ銀行名", "取引銀行はゆうちょ銀行本店です 12370-7654321", []string{"jp-yucho-account"}},
		{"記号番号＋記号ラベル", "記号12390-1234561 ゆうちょ口座", []string{"jp-yucho-account"}},
		{"記号番号＋日本郵政系文脈", "日本郵政 12330-12345671", []string{"jp-yucho-account"}},
		{"再発行区分1桁を挟む表記", "ゆうちょ銀行 記号12390-2-1234561", []string{"jp-yucho-account"}},
		{"再発行区分1桁＋検査数字不一致", "ゆうちょ 12340-2-7654321", nil},
		{"再発行区分が2桁は対象外", "ゆうちょ 12390-25-1234561", nil},
		{"スペース区切りの記号番号", "ゆうちょ銀行 記号番号 12390 1234561", []string{"jp-yucho-account"}},
		{"スペース区切り＋検査数字不一致", "ゆうちょ 12340 7654321", nil},
		{"スペース区切り・コンテキストなし", "12390 1234561", nil},
		{"スペース区切り・金額の負コンテキストで抑制", "ゆうちょ 12390 1234561円", nil},
		{"JSON同一行のラベルペア", `{"記号": "12390", "番号": "1234561"}`, []string{"jp-yucho-account"}},
		{"読点区切りのラベルペア", "記号 12390、番号 1234561（ゆうちょ）", []string{"jp-yucho-account"}},
		{"記号4桁目の検査数字が不一致", "ゆうちょ 12340-7654321", nil},
		{"通常銀行名はゆうちょ文脈にも通常口座にも汚染しない", "三菱UFJ銀行 12390-1234561", nil},
		{"コンテキストなしは検出しない", "12390-1234561", nil},
		{"記号が1始まりでない", "記号22345-1234561 ゆうちょ", nil},
		{"記号末尾が0でない", "記号12395-1234561 ゆうちょ", nil},
		{"番号が全桁同一のダミー値", "記号12360-1111111 ゆうちょ", nil},
		{"番号末尾が1以外", "記号12345-1234567 ゆうちょ", nil},
		{"金額の負コンテキストで抑制", "ゆうちょ記号12390-1234561円", nil},
		{"長い数字列の一部は対象外", "8" + "12390-1234561" + " ゆうちょ", nil},
		{"英数字トークン末尾への隣接は対象外", "ゆうちょ 12390-1234561A", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// 隣接行相関でも文脈は値行にだけ適用され、ゆうちょ形式の後半を通常の
// 7 桁口座として二重報告しない。ignore マーカーも値行単位で判定する。
func TestYuchoAccountAdjacentLinesDoNotContaminate(t *testing.T) {
	d := newDetector(t, "")

	fs := d.ScanContent("f.txt", "ゆうちょ口座:\n12370-7654321")
	assertRules(t, fs, "jp-yucho-account")
	if fs[0].Line != 2 || fs[0].Match != "12370-7654321" {
		t.Fatalf("finding = %+v, want value on line 2", fs[0])
	}

	// 通常銀行名だけでは、隣接行のゆうちょ形後半を通常口座として拾わない。
	assertRules(t, d.ScanContent("f.txt", "三菱UFJ銀行:\n12370-7654321"))

	// ラベル行のマーカーは値行を抑制せず、値行自身のマーカーは抑制する。
	assertRules(t, d.ScanContent("f.txt", "ゆうちょ口座: // "+IgnoreMarker+"\n12370-7654321"), "jp-yucho-account")
	assertRules(t, d.ScanContent("f.txt", "ゆうちょ口座:\n12370-7654321 // "+IgnoreMarker))
}

// jp-yucho-account が共有する銀行名 ContextPattern も、空白なしの地の文から
// 「ゆうちょ銀行」だけを回収する。通常 Context にも「ゆうちょ」があるため、
// ContextPattern 自体の回帰を直接検証する。
func TestYuchoAccountContextPatternFindsEmbeddedBankName(t *testing.T) {
	var patterns []rule.ContextPattern
	for _, r := range rule.Builtin() {
		if r.ID == "jp-yucho-account" {
			patterns = r.ContextPatterns
			break
		}
	}
	got := matchContextPatterns("取引銀行はゆうちょ銀行本店です", patterns)
	if len(got) != 1 || got[0] != "ゆうちょ銀行" {
		t.Fatalf("matching contexts = %q, want [ゆうちょ銀行]", got)
	}
}

// jp-yucho-account の RequireContext パターンも Base の High のまま報告される
// （RequireContext は昇格の根拠にならない不変条件）。
func TestYuchoAccountConfidenceIsBaseHigh(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, "ゆうちょ銀行 記号12370-7654321")
	assertRules(t, fs, "jp-yucho-account")
	if fs[0].Confidence != rule.High {
		t.Fatalf("confidence = %v, want high", fs[0].Confidence)
	}
	if fs[0].Match != "12370-7654321" {
		t.Fatalf("match = %q, want 12370-7654321", fs[0].Match)
	}
}

func TestScanContentUsesSourceContext(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanContent("user.ts", `const bankAccountNo = "1234567"`), "jp-bank-account")
}

func TestScanContentSourceContextIgnoresQuotedOperators(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanContent("user.ts", `const bankAccountNo = "version:1234567"`), "jp-bank-account")
}

func TestScanContentSourceNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanContent("user.ts", `const bankAccountId = "1234567"`))
}

func TestScanContentSourceContextDoesNotLeakAcrossCommaStatements(t *testing.T) {
	d := newDetector(t, "")
	content := `const values = { bankAccountNo: "none", orderId: "1234567" }`
	assertRules(t, d.ScanContent("user.ts", content))
}

func TestScanContentSourceContextSplitKeyValue(t *testing.T) {
	d := newDetector(t, "")
	content := "bankAccountNo:\n" + strings.Repeat(" ", 48) + `"1234567"`
	assertRules(t, d.ScanContent("user.yaml", content), "jp-bank-account")
}

func TestScanContentAdjacentKeepsSourceNegativeContextOnValueLine(t *testing.T) {
	d := newDetector(t, "")
	content := "bankAccountId:\n" + `bankAccountId: "1234567"`
	assertRules(t, d.ScanContent("user.yaml", content))
}

// 回帰テスト（#50）: scanAdjacentLines は隣接 2 行を結合した文字列に対して
// 旧実装では ScanLine（＝ignoredLine を結合文字列全体に適用）を呼んでいたため、
// ラベル行に残った ignore マーカーが、マーカーを持たない値行の検出まで
// 巻き添えで抑制してしまっていた。scanAdjacentLinesDiff と同じく
// scanLineNoIgnore ＋ 値が乗る行だけの ignoredLine チェックに揃えたことで、
// 値行（マーカーなし）の検出は巻き添えにされない。
func TestScanContentAdjacentIgnoreDoesNotSuppressOtherLine(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "口座番号 // jp-pii-detector:ignore\n1234567")
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Line != 2 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 2:1", fs[0].Line, fs[0].Column)
	}
}

// 逆方向: 値そのものが乗る行に ignore マーカーがあれば、従来どおり抑制される
// （巻き添え防止の修正が、値行自身の抑制まで壊していないことの確認）。
func TestScanContentAdjacentIgnoreSuppressesOwnLine(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "口座番号\n1234567 // jp-pii-detector:ignore")
	assertRules(t, fs)
}

func TestScanDiffHunkSourceContextFromContextLine(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("user.yaml", []DiffLine{
		{Text: "bankAccountNo:", Added: false},
		{Text: strings.Repeat(" ", 48) + `"1234567"`, Added: true},
	})
	assertRules(t, fs, "jp-bank-account")
}

func TestScanDiffHunkKeepsSourceNegativeContextOnAddedLine(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("user.yaml", []DiffLine{
		{Text: "bankAccountId:", Added: false},
		{Text: `bankAccountId: "1234567"`, Added: true},
	})
	assertRules(t, fs)
}

// TestScanDiffHunkAdjacentLinesSkipBlankLines は diff 走査経路でも論理隣接
// （空行スキップ）が効くことを確認する。git diff -U3 の文脈行に空行が
// 挟まっていても、追加行の値をラベルで正しく相関できる必要がある（issue #62）。
func TestScanDiffHunkAdjacentLinesSkipBlankLines(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "口座番号:", Added: false},
		{Text: "", Added: false},
		{Text: "1234567", Added: true},
	})
	assertRules(t, fs, "jp-bank-account")
	if fs[0].Line != 3 {
		t.Fatalf("line = %d, want 3", fs[0].Line)
	}
}

// TestScanDiffHunkAdjacentLinesTooFarNotDetected は diff 経路でも j-i>3 では
// 相関しないことを確認する負例。
func TestScanDiffHunkAdjacentLinesTooFarNotDetected(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "口座番号:", Added: false},
		{Text: "", Added: false},
		{Text: "", Added: false},
		{Text: "", Added: false},
		{Text: "1234567", Added: true},
	})
	assertRules(t, fs)
}

// TestScanDiffHunkAdjacentLabelPromotesNonRequireContextRule は diff 経路でも
// 非 RequireContext ルール（電話番号）が文脈行のラベルで昇格することを確認する
// （ScanContent 側の TestScanContentAdjacentLabelPromotesNonRequireContextRuleWithinWindow
// との full/diff 対称性）。
func TestScanDiffHunkAdjacentLabelPromotesNonRequireContextRule(t *testing.T) {
	d := newDetector(t, `min_confidence = "high"`)
	phone := "090" + "1234" + "5678"
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "電話番号:", Added: false},
		{Text: phone, Added: true},
	})
	assertRules(t, fs, "jp-phone-number")
	if fs[0].Confidence != rule.High {
		t.Fatalf("confidence = %v, want high", fs[0].Confidence)
	}
}

// TestScanDiffHunkAdjacentBirthdateWithEmbeddedLabel は、未変更のラベル行と追加した
// 値行を結合する diff 経路でも jp-birthdate のラベル埋め込み正規表現を維持する
// ことを確認する。
func TestScanDiffHunkAdjacentBirthdateWithEmbeddedLabel(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "生年月日:", Added: false},
		{Text: "1990/01/01", Added: true},
	})
	assertRules(t, fs, "jp-birthdate")
	if fs[0].Line != 2 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 2:1", fs[0].Line, fs[0].Column)
	}
	if fs[0].Match != "1990/01/01" {
		t.Fatalf("match = %q, want 1990/01/01", fs[0].Match)
	}
}

// TestScanDiffHunkAdjacentLabelIgnoreMarkerDoesNotSuppressAddedValue は、
// 文脈行（ラベル）だけの ignore マーカーが追加行の値を消さないことを確認する
// （diff 経路は元から scanLineNoIgnore + 値行ごとの判定だったため既存の挙動だが、
// ScanContent 側の対称性修正（issue #62）とセットで回帰確認する）。
func TestScanDiffHunkAdjacentLabelIgnoreMarkerDoesNotSuppressAddedValue(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "口座番号: // " + IgnoreMarker, Added: false},
		{Text: "1234567", Added: true},
	})
	assertRules(t, fs, "jp-bank-account")
}

// issue #68 段階1(a): 同一文にこのルール自身の正ラベルが（負文脈語を伴わずに）
// 明示されている場合、hasNegativeNear は離れた場所の一般的な負文脈語（連番等）
// で誤って値を棄却しない（正ラベル優先）。一方、ラベル自体が id 等の負文脈語を
// 伴う場合（bankAccountId）は対象外で、旧来どおり（無条件ハードドロップ）棄却
// され続ける。この2ケースを直接対比する。
func TestSourceContextPositiveLabelOverridesDistantNegativeContext(t *testing.T) {
	d := newDetector(t, "")

	// 正ラベル（bankAccountNo）+ 同一文内の離れた一般負文脈語（連番）。
	// 新方式では棄却されない（旧方式は無条件ドロップしていた＝FN）。
	positive := `bankAccountNo := "1234567 連番ではない"`
	assertRules(t, d.ScanContent("account.go", positive), "jp-bank-account")

	// ラベル自体が負文脈語を伴う（bankAccountId）→ 正ラベル優先の例外対象外。
	// 旧方式・新方式のいずれでも棄却される（回帰確認）。
	negativeLabel := `bankAccountId := "1234567 連番ではない"`
	assertRules(t, d.ScanContent("account.go", negativeLabel))
}

// issue #68 段階1(a) の続き: ScanContent の隣接行負コンテキストフィルタ
// （hasCrossLineNegativeContext, negative_context.go）にも同じ正ラベル優先の
// 例外が効くことを確認する。クロスライン統語（ラベル行＋値行）で作られた
// 正ラベルは、値の行と同一文ではない「さらに次の行」にある一般負文脈語
// （連番）では棄却されない。detect.go 側の hasNegativeNear だけを直しても、
// ここが直っていないと ScanContent 経路では結局棄却されてしまう
// （フルツリー走査 internal/source が使う経路のため実運用上重要）。
func TestScanContentSourceContextPositiveLabelOverridesAdjacentLineNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	content := "bankAccountNo:\n1234567\n連番"
	assertRules(t, d.ScanContent("account.yaml", content), "jp-bank-account")
}

// 構造化・複数行の氏名検出（person-name-structured）。値は埋め込み姓名辞書に
// 含まれる一般的な氏名（山田太郎 等）のリテラルを使い、外部フィクスチャ無しでも
// 実行できるようにしている（dict/names_test.go と同じ方針）。
const highRecallTOML = "[rules]\nhigh_recall = true\n"

func TestCrossLineNameLabelThenValue(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	fs := d.ScanContent("f.txt", "氏名:\n山田太郎")
	assertRules(t, fs, "person-name-structured")
	if fs[0].Line != 2 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 2:1", fs[0].Line, fs[0].Column)
	}
	if fs[0].Match != "山田太郎" {
		t.Fatalf("match = %q, want 山田太郎", fs[0].Match)
	}
	if fs[0].Confidence != rule.Medium {
		t.Fatalf("confidence = %v, want medium", fs[0].Confidence)
	}
}

func TestCrossLineNameNormalizationAndQuotes(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	cases := []struct {
		name       string
		content    string
		wantLine   int
		wantColumn int
		wantMatch  string
	}{
		// 全角コロン・全角スペースのインデントは正規化で半角になり、列位置は元行基準。
		{"全角コロン + 全角スペース", "お名前：\n　鈴木花子", 2, 2, "鈴木花子"},
		// JSON 風キー引用符と値の引用符・インデント。
		{"引用符付きキーと値", "\"customer_name\":\n  \"田中一郎\"", 2, 4, "田中一郎"},
		// ASCII の強いラベル。
		{"full_name", "full_name:\n山田太郎", 2, 1, "山田太郎"},
		// 値が空白区切りの姓名。
		{"空白区切りの姓名", "氏名:\n山田 太郎", 2, 1, "山田 太郎"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := d.ScanContent("f.txt", tc.content)
			assertRules(t, fs, "person-name-structured")
			if fs[0].Line != tc.wantLine || fs[0].Column != tc.wantColumn {
				t.Fatalf("location = %d:%d, want %d:%d", fs[0].Line, fs[0].Column, tc.wantLine, tc.wantColumn)
			}
			if fs[0].Match != tc.wantMatch {
				t.Fatalf("match = %q, want %q", fs[0].Match, tc.wantMatch)
			}
		})
	}
}

// メールアドレスの右境界ガード。直後が英数字・_ % + - で続く部分一致を棄却し、
// 文末ピリオドや句点で終わる正当なアドレスは検出する。実在 PII ではない
// home.arpa（RFC 8375 の予約ドメイン）の合成アドレスを inline で用いる。
func TestEmailRightBoundary(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       string // 期待する検出値。"" は非検出。
	}{
		{"通常", "連絡先: taro@mail.home.arpa", "taro@mail.home.arpa"},
		{"文末ピリオド", "連絡は taro@mail.home.arpa.", "taro@mail.home.arpa"},
		{"日本語句点", "連絡は taro@mail.home.arpa。", "taro@mail.home.arpa"},
		{"空白で区切り", "foo taro@mail.home.arpa bar", "taro@mail.home.arpa"},
		{"アンダースコアで継続は棄却", "value=taro@mail.home.arpa_suffix", ""},
		{"プラスで継続は棄却", "value=taro@mail.home.arpa+suffix", ""},
		{"英数字で継続は棄却", "id=taro@mail.home.arpa2", ""},
		{"ハイフンで継続は棄却", "x taro@mail.home.arpa-foo", ""},
		{"GitHub SSH URL は棄却", "repoURL: git@github.com:baneido/jp-pii-detecter.git", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			var got string
			for _, f := range fs {
				if f.RuleID == "email-address" {
					got = f.Match
				}
			}
			if got != tt.want {
				t.Errorf("ScanLine(%q) email = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

func TestCrossLineNameRejectsNonNames(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	// 組織名・プレースホルダ・辞書外の一般名詞は次行に来ても検出しない。
	for _, value := range []string{"株式会社", "未定", "プロジェクト", "該当なし"} {
		assertRules(t, d.ScanContent("f.txt", "氏名:\n"+value))
	}
}

func TestCrossLineNameExpandedDictionary(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	assertRules(t, d.ScanContent("f.txt", "氏名:\n越智凪沙"), "person-name-structured")
}

func TestCrossLineNameOnlyStrongLabels(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	// 弱いラベル（姓・名 の単一フィールド）のクロスライン結合は本スライスの対象外。
	// 姓:\n山田 は構造化ルールでは検出しない（姓名ペア結合は今後の拡張）。
	assertRules(t, d.ScanContent("f.txt", "姓:\n山田"))
}

func TestCrossLineNameDefaultUsesPersonName(t *testing.T) {
	d := newDetector(t, "")
	// 既定設定では、値を伴わない氏名ラベル行の次行を person-name として検出する
	// （person-name-structured は高再現率モード専用）。辞書を通らない値は拾わない。
	assertRules(t, d.ScanContent("f.txt", "氏名:\n山田太郎"), "person-name")
	assertRules(t, d.ScanContent("f.txt", "氏名:\n検査結果"))
}

func TestCrossLineNameSameLineUnaffected(t *testing.T) {
	// 同一行に値があるラベルは従来どおり person-name（Low）で検出し、構造化ルールでは
	// 二重に拾わない（ラベル行は値を伴わない場合のみマッチするため）。Low を見るため
	// min_confidence=low と高再現率を併用する。
	d := newDetector(t, "min_confidence = \"low\"\n[rules]\nhigh_recall = true\n")
	fs := d.ScanContent("f.txt", "氏名: 山田太郎")
	assertRules(t, fs, "person-name")
}

func TestCrossLineNameSuppressedByTrailingContent(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	// 値行は「氏名だけ」をアンカー付きで要求するため、行末コメント（ignore マーカー
	// 含む）が付くと検出しない。利用者はこれで個別の偽陽性を抑制できる。
	assertRules(t, d.ScanContent("f.txt", "氏名:\n山田太郎 // "+IgnoreMarker))
	assertRules(t, d.ScanContent("f.txt", "氏名:\n山田太郎（備考）"))
}

// 住所の番地連鎖（丁目→番→号）を最後まで捕捉する。合成住所を inline で用いる。
func TestAddressBanchiChain(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line, want string
	}{
		{"丁目番号の連鎖", "住所: 東京都渋谷区道玄坂2丁目10番7号", "東京都渋谷区道玄坂2丁目10番7号"},
		{"丁目とダッシュ", "住所: 大阪府大阪市北区梅田1丁目2-3", "大阪府大阪市北区梅田1丁目2-3"},
		{"ダッシュ連結3組", "住所: 東京都千代田区丸の内2-1-5", "東京都千代田区丸の内2-1-5"},
		// マーカーなしダッシュ連結は市区町村との間に助詞（で・に・は・を）以外の
		// ひらがな・漢字を挟んでもよい（「霞が関」の「が」・「小島町」は町名自体が
		// マーカー、いずれも助詞を含まない）。#55: banchiDash + notCalendarDateBanchi。
		{"ダッシュ連結（助詞以外のひらがなを挟む）", "住所: 東京都千代田区霞が関3-2-1", "東京都千代田区霞が関3-2-1"},
		{"ダッシュ連結（町名がそのままマーカー）", "住所: 神奈川県川崎市川崎区小島町2-10-7", "神奈川県川崎市川崎区小島町2-10-7"},
		{"番地の号", "住所: 神奈川県横浜市西区みなとみらい10番地の7", "神奈川県横浜市西区みなとみらい10番地の7"},
		{"番直後の号", "住所: 大阪府大阪市北区梅田10番7号", "大阪府大阪市北区梅田10番7号"},
		{"丁目のみ", "住所: 東京都渋谷区道玄坂2丁目", "東京都渋谷区道玄坂2丁目"},
		// 号は終端。号の後ろの部屋番号・電話番号、丁目の後ろの「階」の数字など、
		// 単位もダッシュも伴わない裸の数字列は吸収しない。
		{"号の後の部屋番号は含めない", "住所: 東京都渋谷区道玄坂2丁目10番7号101", "東京都渋谷区道玄坂2丁目10番7号"},
		{"号の後の電話番号は含めない", "住所: 大阪府大阪市北区梅田1丁目2番3号09012345678", "大阪府大阪市北区梅田1丁目2番3号"},
		{"丁目の後の階数は含めない", "住所: 東京都渋谷区道玄坂2丁目10階", "東京都渋谷区道玄坂2丁目"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			var got string
			for _, f := range fs {
				if f.RuleID == "jp-address" {
					got = f.Match
				}
			}
			if got != tt.want {
				t.Errorf("ScanLine(%q) jp-address = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

// マーカー（丁目/番/号）のないダッシュ連結番地は、市区町村直後の助詞
// 「で・に・は・を」を挟んだスコア表記・ISO 日付を番地と誤認しない（#55）。
// 助詞が市区町村に直結していない（間に別の語がある）場合は本スライスの対象外。
func TestAddressDashOnlyExcludesParticleGap(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ name, line string }{
		{"スコア表記（で）", "東京都調布市で行われた試合に3-2で勝利"},
		{"ISO日付（で）", "東京都渋谷区で2025-07-02に開催"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// 市区町村に助詞なしで直結する末尾ダッシュ番地は、3 成分かつ先頭が妥当な西暦
// （1900〜2100）で実在する暦日のときだけ棄却する（notCalendarDateBanchi）。
// 2 成分（大字直番地型）、存在しない日付、年として妥当でない先頭成分（実住所の
// 番地）は棄却しない（#55）。
func TestAddressDashOnlyValidateRejectsOnlyRealCalendarDates(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line, want string
	}{
		{"実在するISO日付（助詞なし直結）は棄却", "住所: 東京都渋谷区2025-07-02に開催", ""},
		{"2成分は棄却しない（大字直番地）", "住所: 東京都渋谷区大字直番地1993-1", "東京都渋谷区大字直番地1993-1"},
		{"存在しない日付（13月）は番地として許可", "住所: 東京都渋谷区2025-13-40に開催", "東京都渋谷区2025-13-40"},
		{"存在しない日付（2月30日）は番地として許可", "住所: 東京都渋谷区2025-02-30に開催", "東京都渋谷区2025-02-30"},
		{"年の範囲外（1900未満）は番地として許可", "住所: 東京都渋谷区1899-01-01に開催", "東京都渋谷区1899-01-01"},
		{"年として妥当でない先頭成分は許可（実住所）", "住所: 東京都千代田区霞が関3-2-1", "東京都千代田区霞が関3-2-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			var got string
			for _, f := range fs {
				if f.RuleID == "jp-address" {
					got = f.Match
				}
			}
			if got != tt.want {
				t.Errorf("ScanLine(%q) jp-address = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

// 高再現率住所ルールは、学区のように市区町村ではない語（通学区）を municipality
// と誤認した検出を辞書照合（dict.MunicipalitySuffixMatch）で棄却する。実在する
// 市区町村を含む住所は従来どおり検出する（#55）。
func TestHighRecallAddressRejectsUnknownMunicipality(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	assertRules(t, d.ScanLine("f.txt", 1, "通学区域は3丁目まで"))
	assertRules(t, d.ScanLine("f.txt", 1, "住所: 通学区域は3丁目まで"))
	assertRules(t, d.ScanLine("f.txt", 1, "勤務地: 渋谷区渋谷2-1-1"), "jp-address-high-recall")
}

// TestHighRecallAddressKanjiNumeralBanchi は、実測 FN「住所: 渋谷区神南一丁目
// 十九番十一号」（都道府県なし・漢数字番地の組み合わせが --high-recall でも
// 0 件だった事例）を受けて追加した jp-address-high-recall の漢数字番地
// エントリを検証する。既定 jp-address の漢数字対応（TestAddressKanjiNumeralBanchi）
// と同じ banchiKanji を使うため、辞書に無い語尾の棄却も同様に機能する。
func TestHighRecallAddressKanjiNumeralBanchi(t *testing.T) {
	d := newDetector(t, highRecallTOML)
	tests := []struct{ name, line, want string }{
		{"都道府県なし・漢数字番地", "住所: 渋谷区神南一丁目十九番十一号", "渋谷区神南一丁目十九番十一号"},
		{"辞書に無い語尾は棄却", "通学区域一丁目五番", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			var got string
			for _, f := range fs {
				if f.RuleID == "jp-address-high-recall" {
					got = f.Match
				}
			}
			if got != tt.want {
				t.Errorf("ScanLine(%q) jp-address-high-recall = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

// 漢数字番地（神南一丁目十九番十一号 等）。ASCII 数字を含まない行でも
// PrefilterCJK + 都道府県リテラルで検出する。ダッシュ形は持たない（#55）。
func TestAddressKanjiNumeralBanchi(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ name, line, want string }{
		{"丁目番号の連鎖（漢数字）", "住所: 東京都渋谷区神南一丁目十九番十一号", "東京都渋谷区神南一丁目十九番十一号"},
		{"丁目のみ（漢数字）", "住所: 東京都渋谷区神南三丁目", "東京都渋谷区神南三丁目"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			var got string
			for _, f := range fs {
				if f.RuleID == "jp-address" {
					got = f.Match
				}
			}
			if got != tt.want {
				t.Errorf("ScanLine(%q) jp-address = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

// TestAddressLabeledMissingPrefecture は jp-address の第 3 エントリ（都道府県なし・
// ラベル必須・市区町村辞書ゲート）を検証する。既定プロファイル唯一の住所 FN
// （probe-fn:address-missing-prefecture、TestProbeResolvedAddressMissingPrefecture
// 参照）を解消する新エントリで、jp-address-high-recall と異なりラベルを必須にする
// ことで既定プロファイルでも安全に使える。
func TestAddressLabeledMissingPrefecture(t *testing.T) {
	d := newDetector(t, "")

	t.Run("マーカーなしダッシュ形（神南は実在町字）", func(t *testing.T) {
		fs := d.ScanLine("f.txt", 1, "住所: 渋谷区神南1-2-3")
		assertRules(t, fs, "jp-address")
		if fs[0].Match != "渋谷区神南1-2-3" {
			t.Errorf("match = %q, want 渋谷区神南1-2-3", fs[0].Match)
		}
		// 神南は実在町字（dict.MunicipalityThenTownMatch）に加え、ラベルが値へ
		// 直結しているためコンテキスト昇格でも High に達する（実挙動確認済み）。
		if fs[0].Confidence != rule.High {
			t.Errorf("confidence = %v, want %v", fs[0].Confidence, rule.High)
		}
	})

	t.Run("マーカー付き番地形（丸の内は実在町字）", func(t *testing.T) {
		fs := d.ScanLine("f.txt", 1, "所在地: 千代田区丸の内2丁目7番")
		assertRules(t, fs, "jp-address")
		if fs[0].Match != "千代田区丸の内2丁目7番" {
			t.Errorf("match = %q, want 千代田区丸の内2丁目7番", fs[0].Match)
		}
		if fs[0].Confidence != rule.High {
			t.Errorf("confidence = %v, want %v", fs[0].Confidence, rule.High)
		}
	})

	negatives := []struct{ name, line string }{
		// ラベルが必須のため、ラベルなしの都道府県なし住所は既定では検出しない
		// （jp-address-high-recall 限定。TestHighRecallRulesOptIn 参照）。
		{"ラベルなしは非検出", "渋谷区神南1-2-3"},
		// 「通学区」は市区町村として辞書に実在しないため、辞書ゲート
		// （addressLabeledMunicipalityValid、dict.MunicipalitySuffixMatch）で棄却する。
		{"実在しない市区町村は非検出", "住所: 通学区1-2-3"},
		// 「大手町」は町名であって市区町村そのものではない
		// （dict.MunicipalitySuffixMatch は市区町村名だけを見るため一致しない）。
		{"町名は市区町村ではないため非検出", "住所: 大手町2-1-1"},
		// 末尾が実在する暦日形（YYYY-MM-DD）のダッシュ番地は notCalendarDateBanchi で
		// 棄却する（既存 jp-address / jp-address-high-recall と同じ日付誤検出対策）。
		{"実在暦日形は非検出", "住所: 渋谷区2024-04-01"},
	}
	for _, tt := range negatives {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestAddressLabeledMissingPrefectureHighRecallAttribution は、high-recall
// プロファイルで「住所: 渋谷区神南1-2-3」のようなラベル付き都道府県なし住所が、
// jp-address-high-recall ではなく jp-address（第 3 エントリ）として 1 件だけ
// 報告されることを確認する（帰属テスト）。jp-address-high-recall の High twin も
// 同じ値に発火しうるが、resolveOverlaps の優先順位（confidence → 内部スコア。
// 高再現率ルールは finalizeFindingScore で -20 の prior）により、prior の無い
// jp-address 側が常に勝つ設計（internal/rule/builtin.go の jp-address 第 3
// エントリのコメント参照）。ラベルなしの同じ住所は、従来どおり
// jp-address-high-recall として検出される。
func TestAddressLabeledMissingPrefectureHighRecallAttribution(t *testing.T) {
	d := newDetector(t, highRecallTOML)

	t.Run("ラベル付きは jp-address に帰属する", func(t *testing.T) {
		fs := d.ScanLine("f.txt", 1, "住所: 渋谷区神南1-2-3")
		assertRules(t, fs, "jp-address")
	})

	t.Run("ラベルなしは jp-address-high-recall のまま", func(t *testing.T) {
		fs := d.ScanLine("f.txt", 1, "渋谷区神南1-2-3")
		assertRules(t, fs, "jp-address-high-recall")
	})
}

// jp-birthdate ルール全体として、無効な暦日が検出されないことを確認する
// （validBirthdate の単体テストは internal/rule/builtin_test.go）。
func TestBirthdateRejectsInvalidDates(t *testing.T) {
	d := newDetector(t, "")
	assertRules(t, d.ScanLine("f.txt", 1, "生年月日: 2023-99-99"))
	assertRules(t, d.ScanLine("f.txt", 1, "生年月日: 2023-02-29"))
	assertRules(t, d.ScanLine("f.txt", 1, "生年月日: 2000-01-01"), "jp-birthdate")
}

// jp-birthdate の表記ゆれ（元号アルファベット略記・元年・区切りなし8桁・
// 英語ラベル・ラベル直後の注記）が検出されることを確認する（issue #45）。
func TestBirthdateNotationVariants(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"元号の単字略記（ドット区切り）", "生年月日: S60.1.2"},
		{"元号の単字略記（スラッシュ区切り）", "誕生日: H5/4/1"},
		{"元年（漢字元号）", "生年月日: 令和元年5月1日"},
		{"元年（単字略記）", "生年月日: R元.5.1"},
		{"区切りなし8桁（YYYYMMDD）", "生年月日: 19850102"},
		{"区切りなし8桁（コロンなし直結）", "生年月日19850102"},
		{"英語ラベル birthday", "birthday: 1985-01-02"},
		{"英語ラベル birth date（スペース区切り）", "birth date: 1985-01-02"},
		{"英語ラベル date_of_birth", "date_of_birth: 1985-01-02"},
		{"英語ラベル DOB（大文字）", "DOB: 1985-01-02"},
		{"ラベル直後に注記が挟まる（西暦）", "生年月日(西暦): 1985-01-02"},
		{"ラベル直後に注記が挟まる（8桁形式）", "生年月日（西暦）: 19850102"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), "jp-birthdate")
		})
	}
}

// jp-birthdate は表記ゆれを拡充しても、以下は誤って拾わないことを確認する:
//   - ラベルの前方境界チェックで除外されるべき、英語ラベルが別の単語の一部
//     になっているケース（adobe: など）
//   - ラベルなしの裸 8 桁（処理日・有効期限などと同形のため、ラベル直結を
//     必須とする設計を維持）
//   - 月日のレンジ外の区切りなし8桁（生年月日: 20259999 等）
func TestBirthdateVariantsNegative(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"dob が adobe の一部", "adobe: 1985-01-02"},
		{"dob が wardrobe_id の一部", "wardrobe_id: 19850102"},
		{"ラベルなしの裸8桁", "19850102"},
		{"無関係なラベルの8桁（有効期限）", "有効期限: 20250101"},
		{"区切りなし8桁で月がレンジ外", "生年月日: 20259999"},
		{"区切りなし8桁で日がレンジ外", "生年月日: 19850132"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// jp-birthdate ラベル直結の8桁と jp-health-insurance の文脈依存8桁
// （保険者番号などのラベルが 40 ルーン以内にある）が同一行・同一箇所で
// 重なった場合の帰属を固定する。両ルールとも Base: Medium かつ検出値が
// 同じ長さのため resolveOverlaps は「先勝ち」で決着する。ラベル直結という
// より強いシグナルを持つ jp-birthdate 側を優先させるため、internal/rule
// の Builtin() では jp-birthdate を jp-health-insurance より前に登録している。
// 少なくとも検出漏れにならないことも合わせて確認する。
func TestBirthdateWinsOverHealthInsuranceOverlap(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("f.txt", 1, "保険者番号 生年月日: 19850102")
	assertRules(t, fs, "jp-birthdate")
}

// TestBirthdatePostLabelUmare は、実測 FN「1985年1月2日生まれ」（値→ラベル順で
// 前置ラベルが無いケース）を受けて追加した後置ラベル「生まれ」パターンを検証する。
// 区切りあり値パターンの捕捉本体を流用しているため、和暦・実在しない暦日の棄却も
// 前置ラベル版と同じ挙動になる。
func TestBirthdatePostLabelUmare(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"西暦・後置ラベル", "1985年1月2日生まれ", []string{"jp-birthdate"}, rule.Medium},
		{"和暦・後置ラベル", "平成2年3月4日生まれ", []string{"jp-birthdate"}, rule.Medium},
		{"実在しない暦日（閏年でない2月29日）は棄却", "2023年2月29日生まれ", nil, 0},
		{"年なしは対象外（後置ラベルだけでは不成立）", "8月15日生まれ", nil, 0},
		// 入園・入学・受験資格の対象期間の端と、記入例は個人の生年月日ではない
		// （2026-10-30 22:00 に幼稚園・学習塾・自動車教習所のサイトで実測した偽陽性）。
		{"期間の終端（～の後）は棄却", "令和7年4月2日～令和8年4月1日生まれ", nil, 0},
		{"期間の終端（全角空白・コロン付き）は棄却", "新年長児 ： 2021年4月2日～2022年4月1日生まれのお子さま", nil, 0},
		{"期間の始端（生まれ～）は棄却", "2004年4月2日生まれ～2008年4月1日生まれの方", nil, 0},
		{"括弧内の期間は棄却", "（平成16年4月2日生まれ～平成20年4月1日生まれ）", nil, 0},
		{"記入例は棄却", "例：2000年1月1日生まれの場合 【20000101】", nil, 0},
		{"単独の日付 + 生まれ + 句点は検出", "1990年1月1日生まれ。架空県出身。", []string{"jp-birthdate"}, rule.Medium},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// --- ComputeOffsets（scan --stdin 用の文字オフセット付与）---

// TestComputeOffsets は行・列ベースの検出位置を、テキスト全体先頭からの
// ルーン単位の半開区間 [Offset, EndOffset) へ正しく変換することを確認する。
// マルチバイト文字・複数行・CRLF・先頭一致を網羅する。
func TestComputeOffsets(t *testing.T) {
	tests := []struct {
		name    string
		content string
		f       Finding
		want    string // content のルーン列を [Offset:EndOffset) で切り出した結果
	}{
		{
			name:    "マルチバイト＋複数行",
			content: "あいう\nname: 山田太郎!\n",
			f:       Finding{Line: 2, Column: 7, Match: "山田太郎"},
			want:    "山田太郎",
		},
		{
			name:    "先頭一致（offset 0）",
			content: "taro@home.arpa\n",
			f:       Finding{Line: 1, Column: 1, Match: "taro@home.arpa"},
			want:    "taro@home.arpa",
		},
		{
			name:    "CRLF 改行",
			content: "ヘッダ\r\nmail: a@home.arpa\r\n",
			f:       Finding{Line: 2, Column: 7, Match: "a@home.arpa"},
			want:    "a@home.arpa",
		},
		{
			// 非BMP（サロゲートペア）。Go の rune と Python のコードポイントは
			// どちらも 1 文字＝1 とする。UTF-16 単位で数える回帰を弾く。
			// 𠮷(U+20BB7) と 😀(U+1F600) を前置し、Column はルーン基準。
			name:    "非BMP文字を含む行",
			content: "前置 𠮷😀\nname: a@home.arpa\n",
			f:       Finding{Line: 1, Column: 4, Match: "𠮷😀"},
			want:    "𠮷😀",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ComputeOffsets(tt.content, []Finding{tt.f})[0]
			if !got.HasOffset {
				t.Fatal("HasOffset = false, want true")
			}
			runes := []rune(tt.content)
			if got.Offset < 0 || got.EndOffset > len(runes) || got.Offset > got.EndOffset {
				t.Fatalf("offset 範囲外: [%d, %d) len=%d", got.Offset, got.EndOffset, len(runes))
			}
			if s := string(runes[got.Offset:got.EndOffset]); s != tt.want {
				t.Errorf("content[%d:%d] = %q, want %q", got.Offset, got.EndOffset, s, tt.want)
			}
		})
	}
}

// TestComputeOffsetsOutOfRange は範囲外の行・Column<1 では panic せず、HasOffset を
// 付けず、Offset/EndOffset も 0 のまま（ゴミ値が漏れない）ことを確認する。
func TestComputeOffsetsOutOfRange(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
	}{
		{"行が範囲外", Finding{Line: 99, Column: 1, Match: "x"}},
		{"Column<1", Finding{Line: 1, Column: 0, Match: "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeOffsets("一行のみ\n", []Finding{tc.f})[0]
			if got.HasOffset {
				t.Errorf("無効な位置に HasOffset が付いた: %+v", got)
			}
			if got.Offset != 0 || got.EndOffset != 0 {
				t.Errorf("無効な位置で Offset/EndOffset が 0 でない: %d/%d", got.Offset, got.EndOffset)
			}
		})
	}
}

// 以下、issue #60（公的番号のカバレッジ拡充）で追加したルールのテスト。
// JP_PII_FIXTURES を要求する既存ルールと異なり、値はチェックディジット計算や
// 桁数・区切り文字だけで妥当性が決まる架空のダミー値のため、インラインの
// リテラルで完結させる（testfixtures 不要）。

// TestEmploymentInsuranceRule は雇用保険被保険者番号（4桁-6桁-1桁 / 11桁）を検証する。
// TestEmploymentInsuranceRule は、実測で確認された FP（「リビジョン
// 2024-123456-7 をデプロイ」「部品ロット 8907-654321-3」が区切りあり（4-6-1）
// パターンに誤検出していた事例）を受け、当該パターンへ RequireContext を追加した
// ことを確認する。以前はコンテキストなしでも High としていたが、書式（4桁-6桁-1桁）
// だけではリビジョン表記・業務ロット番号と衝突するため、他の桁ベースパターンと
// 同様にラベル必須へ変更した。
func TestEmploymentInsuranceRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
		conf       rule.Confidence
	}{
		{"区切りあり（4-6-1）はラベル付きで high", "雇用保険被保険者番号: 1234-567890-1", []string{"jp-employment-insurance"}, rule.High},
		{"区切りあり（4-6-1）はラベルなしでは不成立", "value = 1234-567890-1", nil, 0},
		{"区切りあり（4-6-1）はリビジョン表記と衝突しない（実測FP）", "リビジョン 2024-123456-7 をデプロイ", nil, 0},
		{"区切りあり（4-6-1）は業務ロット番号と衝突しない（実測FP）", "部品ロット 8907-654321-3", nil, 0},
		{"区切りなし 11 桁はコンテキストが必要", "雇用保険被保険者番号: 12345678901", []string{"jp-employment-insurance"}, rule.Medium},
		{"区切りなし 11 桁はコンテキストなしでは不成立", "value = 12345678901", nil, 0},
		{"英語コンテキスト", "employment insurance no: 12345678901", []string{"jp-employment-insurance"}, rule.Medium},
		// 全桁同一のダミー値は Validate（validEmploymentInsurance）で棄却される
		// （ラベルを付けて RequireContext を満たした上で検証する）。
		{"区切りあり全桁同一は棄却", "雇用保険被保険者番号: 0000-000000-0", nil, 0},
		{"区切りなし全桁同一は棄却", "雇用保険被保険者番号: 00000000000", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, tt.want...)
			if len(fs) == 1 && fs[0].Confidence != tt.conf {
				t.Errorf("confidence = %v, want %v", fs[0].Confidence, tt.conf)
			}
		})
	}
}

// ---- issue #58: 半角カナ折り畳み・カタカナ/ひらがな氏名・4 文字姓・ローマ字氏名 ----
//
// 以下のテストは JP_PII_FIXTURES に依存しない（値は internal/dict/gen-names で
// 生成した辞書エントリ、または人手追加のダミー氏名を直接使う）。

// TestPersonNameHalfwidthKatakana は半角カナのフリガナラベル・値
// （振込明細・レガシー CSV に頻出）を検出することを確認する。normalize.Line が
// 半角カナを未合成の結合文字つき全角カナへ折り畳み、katakana 文字クラス
// （internal/rule）が結合文字 \x{3099}\x{309A} を許容することで検出できる。
func TestPersonNameHalfwidthKatakana(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"半角カナ フリガナラベル・値（濁点あり）", "ﾌﾘｶﾞﾅ: ﾔﾏﾀﾞ ﾀﾛｳ", []string{"person-name"}},
		{"半角カナ フリガナラベル 全角＝区切り", "ﾌﾘｶﾞﾅ＝ﾔﾏﾀﾞ ﾀﾛｳ", []string{"person-name"}},
		{"全角フリガナラベル・半角カナ値", "フリガナ: ﾔﾏﾀﾞ ﾀﾛｳ", []string{"person-name"}},
		{"半角カナラベル・全角カナ値", "ﾌﾘｶﾞﾅ: ヤマダ タロウ", []string{"person-name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameHalfwidthKatakanaPreservesOriginalMatchText は、検出値が
// 正規化前の元の半角カナ表記のまま報告される（マスク・報告は生テキスト基準）
// ことを確認する。internal/normalize の 1 ルーン = 1 ルーン不変条件の直接的な帰結。
func TestPersonNameHalfwidthKatakanaPreservesOriginalMatchText(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	fs := d.ScanLine("f.txt", 1, "ﾌﾘｶﾞﾅ: ﾔﾏﾀﾞ ﾀﾛｳ")
	assertRules(t, fs, "person-name")
	if fs[0].Match != "ﾔﾏﾀﾞ ﾀﾛｳ" {
		t.Errorf("Match = %q, want original half-width text %q", fs[0].Match, "ﾔﾏﾀﾞ ﾀﾛｳ")
	}
}

// TestPersonNameKatakanaDictionaryWeakFields はカタカナ読みの姓・名
// （internal/dict/gen-names で生成）が弱いラベル（姓・名）で検出されることを
// 確認する。辞書拡充前はカタカナ単独の値がすべて false になっていた
// （issue #58 の問題 (2)）。
func TestPersonNameKatakanaDictionaryWeakFields(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"姓（カタカナ）", "姓: サトウ", []string{"person-name"}},
		{"名（カタカナ）", "名: サクラ", []string{"person-name"}},
		{"フリガナ（姓+名 空白区切り）", "フリガナ: サトウ サクラ", []string{"person-name"}},
		{"フリガナ（姓+名 区切りなし）", "フリガナ: サトウサクラ", []string{"person-name"}},
		// 辞書外のカタカナ語は弱いラベルでは棄却する。
		{"名 + 辞書外カタカナ", "名: サービス", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameExtendedKatakanaHighRecall は org 版のカタカナ名が既定
// person-name の Medium 判定へ混ざらず、高再現率の敬称アンカーと構造化経路だけで
// 有効になることを確認する（issue #131）。
func TestPersonNameExtendedKatakanaHighRecall(t *testing.T) {
	defaultDetector := newDetector(t, `min_confidence = "medium"`)
	assertRules(t, defaultDetector.ScanLine("f.txt", 1, "名: カレン"))
	assertRules(t, defaultDetector.ScanLine("f.txt", 1, "カレンさんと話した"))

	highRecall := newDetector(t, `
min_confidence = "medium"
[rules]
high_recall = true
`)
	assertRules(t, highRecall.ScanLine("f.txt", 1, "カレンさんと話した"), "person-name-high-recall")
	assertRules(t, highRecall.ScanContent("f.txt", "フリガナ:\nサトウ カレン"), "person-name-structured")
}

// TestPersonNameFourCharacterSurname は 4 文字姓（issue #58 で人手追加。従来の
// 辞書は最長 3 文字だった）が弱いラベルで検出されることを確認する。
func TestPersonNameFourCharacterSurname(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	tests := []struct {
		name, line string
	}{
		{"4文字姓（漢字）", "姓: 勅使河原"},
		{"4文字姓（カタカナ読み）", "姓: テシガハラ"},
		{"IPADIC由来4文字姓（漢字）", "姓: 武者小路"},
		{"IPADIC由来4文字姓（カタカナ読み）", "姓: ムシャノコウジ"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), "person-name")
		})
	}
}

// TestPersonNameRomajiHighRecall は person-name-romaji ルール（issue #58 段階
// 3）の検出を確認する。ASCII の強いラベル・裸の name ラベルの両方で、姓名
// ローマ字辞書の共起（語順不問）を必須にする。既定では無効（高再現率モード限定）。
func TestPersonNameRomajiHighRecall(t *testing.T) {
	d := newDetector(t, `
min_confidence = "low"
[rules]
high_recall = true
`)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"name ラベル 姓→名の順", "name: Yamada Tarou", []string{"person-name-romaji"}},
		{"name ラベル 名→姓の順（語順不問）", "name: Tarou Yamada", []string{"person-name-romaji"}},
		{"full_name ラベル", "full_name: Yamada Tarou", []string{"person-name-romaji"}},
		{"JSON 風キー引用符", `{"full_name": "Yamada Tarou"}`, []string{"person-name-romaji"}},
		{"name ラベル 3 語は先頭 2 語だけ検出しない", "name: Yamada Tarou Extra", nil},
		{"full_name ラベル 3 語は先頭 2 語だけ検出しない", "full_name: Yamada Tarou Extra", nil},
		{"2 語目に数字が直結する場合は検出しない", "name: Yamada Tarou2023", nil},
		{"2 語目に underscore が直結する場合は検出しない", "name: Yamada Tarou_id", nil},
		// 辞書外の英単語は棄却する。
		{"辞書外の英単語 2 語", "name: Hello World", nil},
		// 裸の name ラベルの前方境界（kebab-case・dotted key）は除外する。
		{"project-name（非人物キー）", "project-name: Yamada Tarou", nil},
		{"filename（複合識別子）", "filename: Yamada Tarou", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestPersonNameRomajiDisabledByDefault は person-name-romaji が高再現率
// モード限定（既定オフ）であることを確認する。
func TestPersonNameRomajiDisabledByDefault(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	assertRules(t, d.ScanLine("f.txt", 1, "name: Yamada Tarou"))
}

// TestAddressStillDetectedAfterKatakanaClassExpansion は、katakana 文字クラス
// （internal/rule）へ結合濁点・半濁点を追加した変更（issue #58）が、通常の
// 全角住所検出を壊していないことを確認する回帰テスト。
func TestAddressStillDetectedAfterKatakanaClassExpansion(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ name, line string }{
		{"都道府県+市区+番地", "住所: 東京都千代田区丸の内1-1-1"},
		{"府+市+区+番地", "勤務地: 大阪府大阪市北区梅田2-2-2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), "jp-address")
		})
	}
}

// --- P23: 複数エンティティ共起ブースト（[rules] cooccurrence_boost）---
//
// testfixtures を使わず inline literal のみでテストする（外部データセットが
// 無い CI/開発機でも走る）。氏名は「架空太郎」（人名らしい形だが姓名辞書には
// 無く dict.IsPersonName は false になるため、person-name の twin のうち
// Base:Low 側だけがヒットする。notPlaceholderName は通るので Reason.Validated
// は true になる）、電話番号は区切りあり携帯（0[5-9]0-\d{4}-\d{4}）で
// Base:High・Validated（validPhone）な高信頼アンカーに使う。min_confidence は
// 既定の "medium" を明示して氏名（Base:Low）が昇格なしでは報告されないことを
// 前提にする。

func TestCooccurrenceBoostPromotesNearbyPersonName(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	content := "氏名: 架空太郎\n電話: 090-1234-5678"
	fs := d.ScanContent("f.txt", content)
	assertRules(t, fs, "person-name", "jp-phone-number")
	for _, f := range fs {
		if f.RuleID != "person-name" {
			continue
		}
		if f.Confidence != rule.Medium {
			t.Errorf("person-name confidence = %v, want %v（Low→Medium の 1 段昇格）", f.Confidence, rule.Medium)
		}
		if !f.Reason.CooccurrenceBoosted {
			t.Error("Reason.CooccurrenceBoosted = false, want true")
		}
	}
}

func TestCooccurrenceBoostIgnoresCrossLineNegativeAnchor(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	content := "氏名: 架空太郎\n免許証番号: 123456789012\n円"
	assertRules(t, d.ScanContent("f.txt", content))
}

// TestCooccurrenceBoostDisabledByDefault は opt-in していない既定設定では、
// 辞書不一致の氏名+電話が近接していても氏名が既定どおり非表示のままであることを
// 確認する。
func TestCooccurrenceBoostDisabledByDefault(t *testing.T) {
	d := newDetector(t, "") // 既定 min_confidence=medium, cooccurrence_boost=false
	content := "氏名: 架空太郎\n電話: 090-1234-5678"
	assertRules(t, d.ScanContent("f.txt", content), "jp-phone-number")
}

// TestCooccurrenceBoostIsolatedNameNotPromoted は近傍に異なるカテゴリの高信頼
// PII が無い単発の氏名は昇格しないことを確認する（負例）。
func TestCooccurrenceBoostIsolatedNameNotPromoted(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	content := "氏名: 架空太郎\n備考: 特になし\n備考: 特になし"
	assertRules(t, d.ScanContent("f.txt", content))
}

// TestCooccurrenceBoostFarApartEntitiesNotPromoted は大きなファイルで氏名と
// 電話番号がウィンドウ（±cooccurrenceWindowLines 行）を大きく超えて離れている
// 場合、無関係な PII 同士を誤って共起昇格させないことを確認する（負例）。
func TestCooccurrenceBoostFarApartEntitiesNotPromoted(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	content := "氏名: 架空太郎\n" + strings.Repeat("filler line\n", 50) + "電話: 090-1234-5678"
	assertRules(t, d.ScanContent("f.txt", content), "jp-phone-number")
}

// TestCooccurrenceBoostWindowBoundary は cooccurrenceWindowLines（±5 行）の
// 境界ちょうどで昇格する/しないが切り替わることを確認する。
func TestCooccurrenceBoostWindowBoundary(t *testing.T) {
	tests := []struct {
		name  string
		gap   int // 氏名行と電話番号行の間に挟む空行数
		boost bool
	}{
		{"ウィンドウ内（5行差）", 4, true},
		{"ウィンドウ外（6行差）", 5, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
			content := "氏名: 架空太郎\n" + strings.Repeat("\n", tt.gap) + "電話: 090-1234-5678"
			fs := d.ScanContent("f.txt", content)
			hasName := false
			for _, f := range fs {
				if f.RuleID == "person-name" {
					hasName = true
				}
			}
			if hasName != tt.boost {
				t.Errorf("person-name present = %v, want %v (findings=%v)", hasName, tt.boost, ruleIDs(fs))
			}
		})
	}
}

// TestEmploymentInsuranceBoundaryAndNegativeContext は、より長い数字列の一部を
// 誤検出しないこと、および金額・件数文脈で抑制されることを確認する。
func TestEmploymentInsuranceBoundaryAndNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
	}{
		{"区切りありの一部は対象外（前後に数字が連結）", "id = 91234-567890-12"},
		{"区切りなし 11 桁がより長い数字列の一部は対象外", "雇用保険 id=912345678901 番"},
		// NegativeContext（件）が直後にあれば、コンテキスト語（雇用保険）が
		// 同一行にあっても検出を棄却する。
		{"件数文脈は NegativeContext で棄却される", "雇用保険の加入者数は 12345678901 件"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestKaigoInsuranceRule は介護保険被保険者番号（10桁）を検証する。
// 桁数は基礎年金番号（4桁-6桁、区切りなしでも同じ10桁形状）と衝突するが、
// 両ルールとも RequireContext:true のため、コンテキスト語が異なる限り
// 同一の10桁値に対してどちらか一方だけが成立する（同時発火しない）。
func TestKaigoInsuranceRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line string
		want       []string
	}{
		{"介護保険コンテキストで成立", "介護保険 被保険者証番号: 9876543210", []string{"jp-kaigo-insurance"}},
		{"年金コンテキストでは基礎年金番号側が成立", "年金番号: 9876543210", []string{"jp-pension-number"}},
		{"コンテキストなしでは不成立", "value = 9876543210", nil},
		{"より長い数字列の一部は対象外", "介護保険 被保険者証番号: 912345678901", nil},
		{"要介護コンテキスト", "要介護認定 被保険者番号 9876543210", []string{"jp-kaigo-insurance"}},
		// 全桁同一のダミー値は Validate（validKaigoInsurance）で棄却される。
		{"全桁同一は棄却", "介護保険 被保険者証番号: 0000000000", nil},
		// 事業所に付く「介護保険事業所番号」「指定番号」は施設の識別子で、個人の
		// 被保険者番号ではない（2026-10-30 20:00 実測）。値に直接続く場合だけ抑制し、
		// 同じ行に事業所番号があっても被保険者番号の検出は残す。
		{"事業所番号は施設の番号", "（架空県指定介護保険事業所番号：9876543210）", nil},
		{"事業所番号は施設の番号（区切りなし）", "架空県指定介護保険事業所番号9876543210", nil},
		{"指定番号は施設の番号", "介護保険指定番号 9876543210", nil},
		{"事業所番号と並ぶ被保険者番号は検出", "介護保険 被保険者番号: 9876543210 事業所番号: 1234", []string{"jp-kaigo-insurance"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestJuminhyoCodeRule は住民票コード（無作為な10桁 + 検査数字1桁）を検証する。
// 検査数字の公式算式を一次資料から独立検証できていないため、未検証の算式による
// false negative を避け、11桁の形状・周辺語・全桁同一でないことだけを判定する。
func TestJuminhyoCodeRule(t *testing.T) {
	d := newDetector(t, "")
	const value = "55512345670"
	tests := []struct {
		name, line string
		want       []string
	}{
		{"住民票コードコンテキストで成立", "住民票コード: " + value, []string{"jp-juminhyo-code"}},
		{"住民票コンテキストでも成立", "住民票の写しに記載のコード " + value, []string{"jp-juminhyo-code"}},
		{"末尾桁の値にかかわらず形状とコンテキストで成立", "住民票コード: 55512345679", []string{"jp-juminhyo-code"}},
		{"コンテキストなしでは不成立", "value = " + value, nil},
		{"全桁同一は無効", "住民票コード: 11111111111", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestInvoiceNumberRule は適格請求書発行事業者登録番号（T + 13桁）を検証する。
// 値は国税庁公表の検査用数字（チェックデジット）計算例（会社法人等番号
// 700110005901 → 検査用数字 8）を使う。
// https://www.houjin-bangou.nta.go.jp/documents/checkdigit.pdf
func TestInvoiceNumberRule(t *testing.T) {
	d := newDetector(t, "")
	const valid = "T8700110005901"
	tests := []struct {
		name, line string
		want       []string
	}{
		{"登録番号コンテキスト", "登録番号: " + valid, []string{"jp-invoice-number"}},
		{"インボイスコンテキスト", "インボイス登録番号 " + valid, []string{"jp-invoice-number"}},
		{"英語コンテキスト", "invoice number: " + valid, []string{"jp-invoice-number"}},
		{"コンテキストなしでは不成立", "value = " + valid, nil},
		{"桁数不足（12桁）は対象外", "登録番号: T123456789012", nil},
		{"より長い数字列の一部は対象外", "登録番号: " + valid + "4", nil},
		{"英数字トークンに埋め込まれた場合は対象外", "登録番号: aT8700110005901b", nil},
		// 検査用数字が不一致（末尾を 1 破壊）の値は棄却される。
		{"検査用数字が不一致は対象外", "登録番号: T8700110005900", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestResidenceCardSpecialPermanentContext は特別永住者証明書番号
// （在留カードと同一形式）を、追加したコンテキスト語で検出できることを確認する。
func TestResidenceCardSpecialPermanentContext(t *testing.T) {
	d := newDetector(t, "")
	const value = "AB12345678CD"
	tests := []struct {
		name, line string
		want       []string
	}{
		{"特別永住", "特別永住の在留資格に係る番号: " + value, []string{"jp-residence-card"}},
		{"特別永住者証明書", "特別永住者証明書番号: " + value, []string{"jp-residence-card"}},
		{"永住者証明書", "永住者証明書 " + value, []string{"jp-residence-card"}},
		{"special permanent", "special permanent resident certificate: " + value, []string{"jp-residence-card"}},
		{"コンテキストなしでは不成立", value, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestCooccurrenceBoostRejectsPlaceholderName はプレースホルダ値（未定 等）が
// notPlaceholderName で最初から候補にすらならないため、近傍に高信頼 PII が
// あっても昇格・報告されないことを確認する（Validated でない候補は昇格しない）。
func TestCooccurrenceBoostRejectsPlaceholderName(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	content := "氏名: 未定\n電話: 090-1234-5678"
	assertRules(t, d.ScanContent("f.txt", content), "jp-phone-number")
}

// TestCooccurrenceBoostExcludesAddressAnchor は jp-address がチェックサム検証も
// RequireContext によるラベル必須化も無いため、現時点では昇格の根拠（アンカー）
// に含めないことを確認する（試合スコア・日付住所等のボーダー FP を道連れに
// 昇格させるリスクを避けるための意図的なスコープ限定。P11 の住所誤検出対策が
// 先行してから再検討する）。
func TestCooccurrenceBoostExcludesAddressAnchor(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	content := "氏名: 架空太郎\n住所: 東京都渋谷区道玄坂2丁目10番7号"
	assertRules(t, d.ScanContent("f.txt", content), "jp-address")
}

// TestCooccurrenceBoostHighRecallMediumToHigh は担当ラベルの氏名検出
// （person-name-role-label、Base:Medium）が近傍アンカーで Medium→High まで
// 昇格しうることを確認する（「まれに Medium→High」の 1 段昇格）。
func TestCooccurrenceBoostHighRecallMediumToHigh(t *testing.T) {
	d := newDetector(t, `
min_confidence = "high"

[rules]
high_recall = true
cooccurrence_boost = true
`)
	content := "担当: 田中太郎\n電話: 090-1234-5678"
	fs := d.ScanContent("f.txt", content)
	assertRules(t, fs, "person-name-role-label", "jp-phone-number")
	for _, f := range fs {
		if f.RuleID == "person-name-role-label" && f.Confidence != rule.High {
			t.Errorf("person-name-role-label confidence = %v, want %v", f.Confidence, rule.High)
		}
	}
}

// TestScanDiffHunkDoesNotApplyCooccurrenceBoost は ScanDiffHunk（git diff 走査）が
// cooccurrence_boost の対象外であることを確認する。ScanDiffHunk は文脈行を
// 昇格の根拠にしない設計を維持するため、フルスキャン専用の ScanContent とは
// 意図的に別経路のまま扱う。
func TestScanDiffHunkDoesNotApplyCooccurrenceBoost(t *testing.T) {
	d := newDetector(t, `
min_confidence = "medium"

[rules]
cooccurrence_boost = true
`)
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "氏名: 架空太郎", Added: true},
		{Text: "電話: 090-1234-5678", Added: true},
	})
	assertRules(t, fs, "jp-phone-number")
}

// --- パスをまたぐ finding の重複解決（issue #64）---
//
// resolveOverlaps は単行走査 1 回分の候補にしか適用されておらず、単行パス・
// 隣接行ペアパス・クロスライン氏名パスが独立に出す候補は findingKey
// （RuleID+行+範囲の完全一致）でしか dedup されなかった。異なるルールが同じ
// 値・重なる範囲に別々のパスからマッチすると、矛盾する複数 finding が
// 二重報告される。以下は resolveOverlapsPerLine 追加の回帰テスト。

// 12345678901 から検査用数字を計算した既知のマイナンバー値（internal/checksum の
// TestMyNumberKnownValue と同じ値）。運転免許証番号の Validate
// （先頭 2 桁が公安委員会コードで 0 以外・全桁同一でない）も満たすため、
// 「免許番号:」ラベルの次行に置くと jp-my-number（単行パス、Medium）と
// jp-drivers-license（隣接行ペアパス、High）の双方の候補になる。
const knownMyNumberDriversLicenseCollision = "123456789018"

// TestScanContentCrossPassDedupDriversLicenseVsMyNumber は本 issue で確認された
// 再現ケース: 前行「免許番号:」＋次行に MyNumber の検査用数字も満たす 12 桁。
// 単行パスが吐く jp-my-number（Medium）と隣接行ペアパスが吐く
// jp-drivers-license（High, RequireContext 充足）が同じ範囲に重なるが、
// ScanContent の結果は confidence の高い jp-drivers-license のみを含み、
// jp-my-number を含まないこと。
func TestScanContentCrossPassDedupDriversLicenseVsMyNumber(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "免許番号:\n"+knownMyNumberDriversLicenseCollision)
	assertRules(t, fs, "jp-drivers-license")
	if fs[0].Confidence != rule.High {
		t.Fatalf("confidence = %v, want high", fs[0].Confidence)
	}
	if fs[0].Line != 2 || fs[0].Column != 1 {
		t.Fatalf("location = %d:%d, want 2:1", fs[0].Line, fs[0].Column)
	}
	if fs[0].Match != knownMyNumberDriversLicenseCollision {
		t.Fatalf("match = %q, want %q", fs[0].Match, knownMyNumberDriversLicenseCollision)
	}
}

// TestScanDiffHunkCrossPassDedupDriversLicenseVsMyNumber は同じ衝突ケースを
// ScanDiffHunk（単行パス＋隣接行ペアパスの 2 系統）でも確認する。
func TestScanDiffHunkCrossPassDedupDriversLicenseVsMyNumber(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanDiffHunk("f.txt", []DiffLine{
		{Text: "免許番号:", Added: false},
		{Text: knownMyNumberDriversLicenseCollision, Added: true},
	})
	assertRules(t, fs, "jp-drivers-license")
	if fs[0].Confidence != rule.High {
		t.Fatalf("confidence = %v, want high", fs[0].Confidence)
	}
}

// TestScanContentCrossPassDedupKeepsUnrelatedFindingsOnDifferentLines は
// resolveOverlapsPerLine が File+Line でグループ化せずグローバルに
// resolveOverlaps を適用してしまう回帰を防ぐ。Finding.start/end は行内
// オフセットのため、たまたま同じ列位置・同じ長さの無関係な finding が
// 別々の行にあると、行を無視した重複解決では誤って片方だけに間引かれて
// しまう。ここでは 2 行それぞれの電話番号が同じ列・同じ長さで検出される
// ケースを使い、両方とも残ることを確認する。
func TestScanContentCrossPassDedupKeepsUnrelatedFindingsOnDifferentLines(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("f.txt", "TEL: 090-1234-5678\nTEL: 080-9876-5432")
	assertRules(t, fs, "jp-phone-number", "jp-phone-number")
	if fs[0].Line != 1 || fs[0].Column != 6 || fs[0].Match != "090-1234-5678" {
		t.Fatalf("finding[0] = %+v, want line 1 col 6 090-1234-5678", fs[0])
	}
	if fs[1].Line != 2 || fs[1].Column != 6 || fs[1].Match != "080-9876-5432" {
		t.Fatalf("finding[1] = %+v, want line 2 col 6 080-9876-5432", fs[1])
	}
}

// TestScanContentCrossPassDedupKeepsSinglePassFinding は、1 つのパスからしか
// 出ない finding（他パスと重ならない）が resolveOverlapsPerLine の追加後も
// 素通りで残ることを確認する（単行パスのみ・隣接行ペアパスのみ・
// クロスライン氏名パスのみのケースを 1 つずつ）。
func TestScanContentCrossPassDedupKeepsSinglePassFinding(t *testing.T) {
	t.Run("単行パスのみ", func(t *testing.T) {
		d := newDetector(t, "")
		fs := d.ScanContent("f.txt", "TEL: 090-1234-5678")
		assertRules(t, fs, "jp-phone-number")
	})
	t.Run("隣接行ペアパスのみ", func(t *testing.T) {
		d := newDetector(t, "")
		fs := d.ScanContent("f.txt", "口座番号:\n1234567")
		assertRules(t, fs, "jp-bank-account")
	})
	t.Run("クロスライン氏名パスのみ", func(t *testing.T) {
		d := newDetector(t, highRecallTOML)
		fs := d.ScanContent("f.txt", "氏名:\n山田太郎")
		assertRules(t, fs, "person-name-structured")
	})
}

// --- [[rules.custom]]（.jp-pii.toml の利用者定義ルール）---

// TestCustomRuleDetectsMatch は digit_boundary 付きカスタムルールが
// builtin ルールと同様に検出し、より長い数字列の一部は対象外になることを確認する。
func TestCustomRuleDetectsMatch(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "student-id"
description = "学籍番号"
pattern = 'S\d{8}'
digit_boundary = true
base_confidence = "high"
`)
	findings := d.ScanLine("f.go", 1, "学籍番号: S12345678")
	assertRules(t, findings, "student-id")
	if findings[0].Confidence != rule.High {
		t.Errorf("Confidence = %v, want High", findings[0].Confidence)
	}
	if findings[0].Match != "S12345678" {
		t.Errorf("Match = %q, want S12345678", findings[0].Match)
	}
	if findings[0].Description != "学籍番号" {
		t.Errorf("Description = %q, want 学籍番号", findings[0].Description)
	}

	// 8 桁ちょうどではなく、より長い数字列の一部は対象外（digit_boundary の境界ガード）。
	assertRules(t, d.ScanLine("f.go", 1, "S123456789"))
}

// TestCustomRuleWithoutDigitBoundaryUsesWholeMatch は digit_boundary を
// 指定しない場合、パターンにキャプチャグループが無ければマッチ全体を検出値とすることを確認する。
func TestCustomRuleWithoutDigitBoundaryUsesWholeMatch(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "custom-token"
description = "カスタムトークン"
pattern = 'TOKEN-[A-Z0-9]{8}'
base_confidence = "high"
`)
	findings := d.ScanLine("f.go", 1, "key=TOKEN-AB12CD34;")
	assertRules(t, findings, "custom-token")
	if findings[0].Match != "TOKEN-AB12CD34" {
		t.Errorf("Match = %q, want TOKEN-AB12CD34", findings[0].Match)
	}
}

// TestCustomRuleRequireContext は RequireContext がキーワード無しで検出を破棄し、
// キーワードがあっても（builtin と同じ規約で）Base の信頼度のまま昇格しないことを確認する。
func TestCustomRuleRequireContext(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "staff-id"
description = "社員番号"
pattern = 'E\d{6}'
digit_boundary = true
context = ["社員番号"]
require_context = true
base_confidence = "medium"
`)
	assertRules(t, d.ScanLine("f.go", 1, "E123456")) // キーワード無し: 破棄

	withCtx := d.ScanLine("f.go", 1, "社員番号: E123456")
	assertRules(t, withCtx, "staff-id")
	if withCtx[0].Confidence != rule.Medium {
		t.Errorf("Confidence = %v, want Medium（RequireContext は昇格しない）", withCtx[0].Confidence)
	}
}

// TestCustomRuleNegativeContext は近傍の否定文脈語が検出を棄却することを確認する。
func TestCustomRuleNegativeContext(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "ticket-id"
description = "チケット番号"
pattern = 'T\d{6}'
digit_boundary = true
negative_context = ["サンプル"]
base_confidence = "medium"
`)
	assertRules(t, d.ScanLine("f.go", 1, "サンプル: T123456")) // 否定文脈: 棄却
	assertRules(t, d.ScanLine("f.go", 1, "チケット番号: T123456"), "ticket-id")
}

// TestCustomRuleDisabledViaConfig は rules.disabled がカスタムルールにも
// builtin ルールと同様に効くことを確認する。
func TestCustomRuleDisabledViaConfig(t *testing.T) {
	d := newDetector(t, `
[rules]
disabled = ["staff-id"]

[[rules.custom]]
id = "staff-id"
description = "社員番号"
pattern = 'E\d{6}'
digit_boundary = true
base_confidence = "high"
`)
	assertRules(t, d.ScanLine("f.go", 1, "E123456"))
}

// TestCustomRuleInvalidRegexIsConfigError はコンパイル不能な正規表現が
// panic ではなく New() のエラーとして返ることを確認する（セキュリティ境界の回帰防止）。
func TestCustomRuleInvalidRegexIsConfigError(t *testing.T) {
	cfg, err := config.Parse(`
[[rules.custom]]
id = "bad"
pattern = "("
`)
	if err == nil {
		t.Fatal("config.Parse should reject an uncompilable custom rule pattern")
	}
	if cfg != nil {
		t.Errorf("cfg = %v, want nil on error", cfg)
	}
}

// --- 棄却候補記録（DroppedCandidate、--explain-dropped 用。issue #43 段階4）のテスト ---
//
// 既定では CollectDropped を呼ばない限り完全に無効（TakeDropped は常に空）で
// あることが最重要の不変条件なので、各テストは明示的に CollectDropped(true) を
// 呼んでから検証する。findDropped は dropped の中から ruleID・reason が一致する
// 最初の要素を返すヘルパー（他の棄却候補が同時に記録されていても頑健に検証する
// ため、スライス全体の完全一致ではなく部分一致で確認する）。

func findDropped(dropped []DroppedCandidate, ruleID, reason string) (DroppedCandidate, bool) {
	for _, c := range dropped {
		if c.RuleID == ruleID && c.Reason == reason {
			return c, true
		}
	}
	return DroppedCandidate{}, false
}

// TestDroppedCandidatesDisabledByDefault は CollectDropped を呼ばない限り
// TakeDropped が常に空を返すこと（無効時は挙動・性能・出力とも従来と完全に
// 不変という既定の安全側動作）を、棄却が実際に起きるケースで確認する。
func TestDroppedCandidatesDisabledByDefault(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "ticket-id"
description = "チケット番号"
pattern = 'T\d{6}'
digit_boundary = true
negative_context = ["サンプル"]
base_confidence = "medium"
`)
	fs := d.ScanLine("f.go", 1, "サンプル: T123456")
	assertRules(t, fs) // 負文脈で棄却され検出なし
	if got := d.TakeDropped(); len(got) != 0 {
		t.Fatalf("CollectDropped 未呼び出しなのに TakeDropped = %+v, want 空", got)
	}
	if d.DroppedTruncated() {
		t.Error("CollectDropped 未呼び出しなのに DroppedTruncated() = true")
	}
}

// TestDroppedCandidateRequireContextMissing は RequireContext のパターンで
// 近傍にコンテキストキーワードが無い候補が require-context-missing として
// 記録されることを確認する（TestCustomRuleRequireContext と同じ入力）。
func TestDroppedCandidateRequireContextMissing(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "staff-id"
description = "社員番号"
pattern = 'E\d{6}'
digit_boundary = true
context = ["社員番号"]
require_context = true
base_confidence = "medium"
`)
	d.CollectDropped(true)
	fs := d.ScanLine("f.go", 1, "E123456") // ラベル無し
	assertRules(t, fs)
	dropped := d.TakeDropped()
	c, ok := findDropped(dropped, "staff-id", DropReasonRequireContextMissing)
	if !ok {
		t.Fatalf("require-context-missing が記録されていない: %+v", dropped)
	}
	if c.File != "f.go" || c.Line != 1 || c.Column != 1 {
		t.Errorf("位置が不正: %+v, want File=f.go Line=1 Column=1", c)
	}
	if c.PatternBase != rule.Medium {
		t.Errorf("PatternBase = %v, want Medium", c.PatternBase)
	}
}

// TestDroppedCandidateNegativeContext は同一行の負文脈語で棄却された候補が
// negative-context として記録されることを確認する（TestCustomRuleNegativeContext
// と同じ入力）。
func TestDroppedCandidateNegativeContext(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "ticket-id"
description = "チケット番号"
pattern = 'T\d{6}'
digit_boundary = true
negative_context = ["サンプル"]
base_confidence = "medium"
`)
	d.CollectDropped(true)
	fs := d.ScanLine("f.go", 1, "サンプル: T123456")
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "ticket-id", DropReasonNegativeContext); !ok {
		t.Fatalf("negative-context が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidateValidateFailed は My Number の検査用数字不一致
// （Rule.Validate 失敗）が validate-failed として記録されることを確認する
// （TestMyNumberRule の「検査用数字不一致」ケースと同じ入力）。
func TestDroppedCandidateValidateFailed(t *testing.T) {
	d := newDetector(t, "")
	d.CollectDropped(true)
	fs := d.ScanLine("f.txt", 1, "value = 123456789012") // 検査用数字不一致
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "jp-my-number", DropReasonValidateFailed); !ok {
		t.Fatalf("validate-failed が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidateValidateLineFailed は Pattern.ValidateLine
// （rejectSeparatedDigitGroup）失敗で棄却された候補が validate-line-failed
// として記録されることを確認する
// （TestNumericSeparatorVariantsRejectLongTokenPrefixes と同じ入力）。
func TestDroppedCandidateValidateLineFailed(t *testing.T) {
	d := newDetector(t, "")
	d.CollectDropped(true)
	fs := d.ScanLine("f.txt", 1, "パスポート番号: AB 1234567 8") // 末尾にさらに数字
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "jp-passport", DropReasonValidateLineFailed); !ok {
		t.Fatalf("validate-line-failed が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidateAllowlisted は allowlist.stopwords に一致して棄却された
// 候補が allowlisted として記録されることを確認する。
func TestDroppedCandidateAllowlisted(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "allow-test"
description = "テスト用"
pattern = 'ALLOWME\d{3}'
base_confidence = "high"

[allowlist]
stopwords = ["ALLOWME123"]
`)
	d.CollectDropped(true)
	fs := d.ScanLine("f.txt", 1, "ALLOWME123")
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "allow-test", DropReasonAllowlisted); !ok {
		t.Fatalf("allowlisted が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidateKindExcluded は jp-phone-number のサービス番号
// （0120 等、PhoneKind が "service" を返す）が [rules] exclude_kinds=["service"]
// で kind-excluded として記録されることを確認する。
func TestDroppedCandidateKindExcluded(t *testing.T) {
	d := newDetector(t, `
[rules]
exclude_kinds = ["service"]
`)
	d.CollectDropped(true)
	fs := d.ScanLine("f.txt", 1, "0120-000-000")
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "jp-phone-number", DropReasonKindExcluded); !ok {
		t.Fatalf("kind-excluded が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidateBelowMinConfidence は最終信頼度が既定の
// min_confidence=medium 未満（Low）で棄却された候補が below-min-confidence
// として記録されることを確認する。
func TestDroppedCandidateBelowMinConfidence(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "low-conf"
description = "低信頼度テスト"
pattern = 'LOWCONF\d{3}'
base_confidence = "low"
`)
	d.CollectDropped(true)
	fs := d.ScanLine("f.txt", 1, "LOWCONF123")
	assertRules(t, fs)
	dropped := d.TakeDropped()
	c, ok := findDropped(dropped, "low-conf", DropReasonBelowMinConfidence)
	if !ok {
		t.Fatalf("below-min-confidence が記録されていない: %+v", dropped)
	}
	if c.PatternBase != rule.Low {
		t.Errorf("PatternBase = %v, want Low", c.PatternBase)
	}
}

// TestDroppedCandidateOverlapLost は同一スパンで重なる 2 候補のうち、
// resolveOverlaps で信頼度の低い側が敗れて棄却された場合に overlap-lost として
// 記録されることを確認する。2 つの custom ルールに全く同じパターンを与え、
// 信頼度だけを変えることでチェックサム等に依存しない決定的な重複を作る。
func TestDroppedCandidateOverlapLost(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "overlap-high"
description = "重複解決テスト（高信頼度）"
pattern = 'ZZZ999'
base_confidence = "high"

[[rules.custom]]
id = "overlap-low"
description = "重複解決テスト（中信頼度）"
pattern = 'ZZZ999'
base_confidence = "medium"
`)
	d.CollectDropped(true)
	fs := d.ScanLine("f.txt", 1, "ZZZ999")
	assertRules(t, fs, "overlap-high")
	dropped := d.TakeDropped()
	c, ok := findDropped(dropped, "overlap-low", DropReasonOverlapLost)
	if !ok {
		t.Fatalf("overlap-lost が記録されていない: %+v", dropped)
	}
	if c.PatternBase != rule.Medium {
		t.Errorf("PatternBase = %v, want Medium", c.PatternBase)
	}
}

// TestDroppedCandidateCrossLineNegativeContext は値の行とは別の論理隣接行に
// ある汎用負文脈語（伝票 等）で棄却された候補が cross-line-negative-context
// として記録されることを確認する（ScanContent 経由の隣接行相関のみが持つ
// 経路。同一行の負文脈は negative-context になる）。
func TestDroppedCandidateCrossLineNegativeContext(t *testing.T) {
	d := newDetector(t, "")
	d.CollectDropped(true)
	fs := d.ScanContent("f.txt", "口座番号: 1234567\n伝票番号です")
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "jp-bank-account", DropReasonCrossLineNegativeContext); !ok {
		t.Fatalf("cross-line-negative-context が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidatePathDemotionBelowMin はテスト経路（testdata/）の
// Medium 系検出が path_profile.go の降格で Low になり、既定の
// min_confidence=medium 未満になって棄却された場合に path-demotion-below-min
// として記録されることを確認する。
func TestDroppedCandidatePathDemotionBelowMin(t *testing.T) {
	d := newDetector(t, "")
	d.CollectDropped(true)
	fs := d.ScanContent("testdata/sample.txt", "口座番号: 1234567")
	assertRules(t, fs) // Low へ降格し既定 min_confidence=medium では非表示
	dropped := d.TakeDropped()
	c, ok := findDropped(dropped, "jp-bank-account", DropReasonPathDemotionBelowMin)
	if !ok {
		t.Fatalf("path-demotion-below-min が記録されていない: %+v", dropped)
	}
	if c.PatternBase != rule.Low {
		t.Errorf("PatternBase = %v, want Low（降格後の値）", c.PatternBase)
	}
}

// TestDroppedCandidateUUIDToken は UUIDv4 トークン内部に完全に含まれる数字列が
// uuid-token として記録されることを確認する。custom ルールは
// digit_boundary=false（既定）で builtin の dg() 系境界ガードを経由しないため、
// insideUUIDv4Token 自体の判定を直接検証できる。
func TestDroppedCandidateUUIDToken(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "any-7-digits"
description = "UUID 内部判定テスト"
pattern = '\d{7}'
base_confidence = "high"
`)
	d.CollectDropped(true)
	// 有効な UUIDv4（バージョン桁 '4'、バリアント桁は 8/9/a/b のいずれか）。
	fs := d.ScanLine("f.txt", 1, "12345678-1234-4000-8000-123456789012")
	assertRules(t, fs)
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "any-7-digits", DropReasonUUIDToken); !ok {
		t.Fatalf("uuid-token が記録されていない: %+v", dropped)
	}
}

// TestDroppedCandidatesCappedWithTruncationFlag は上限（maxDroppedCandidates）に
// 達した場合、超過分を黙って捨てず DroppedTruncated で分かることを確認する。
// DroppedTruncated は drain 方式（TakeDropped と対）なので 2 回目の呼び出しは
// false に戻ることも確認する。
func TestDroppedCandidatesCappedWithTruncationFlag(t *testing.T) {
	d := newDetector(t, `
[[rules.custom]]
id = "many-drops"
description = "上限テスト"
pattern = 'DROP\d{3}'
base_confidence = "low"
`)
	d.CollectDropped(true)
	// 上限より十分多い件数の候補（既定 min_confidence=medium 未満で全て棄却
	// される）を 1 行にまとめて生成する。
	line := strings.Repeat("DROP000 ", maxDroppedCandidates+50)
	d.ScanLine("f.txt", 1, line)
	dropped := d.TakeDropped()
	if len(dropped) != maxDroppedCandidates {
		t.Fatalf("len(dropped) = %d, want %d（上限）", len(dropped), maxDroppedCandidates)
	}
	if !d.DroppedTruncated() {
		t.Error("DroppedTruncated() = false, want true（上限超過）")
	}
	if d.DroppedTruncated() {
		t.Error("2 回目の DroppedTruncated() は false であるべき（drain 方式）")
	}
}

// ゆうちょ銀行の記号・番号ラベルが同一行で別々に書かれる表記（記号: 14030
// 番号: 12345671 等。ラベル直結・コロン・スペース区切りいずれも許容）。
// 別行に分かれるラベル形式はレコードスコープ実装後の拡張対象で対象外のまま。
// 値はダミーの数字列のみを使い、外部フィクスチャなしでテストできる。
func TestYuchoLabeledAccountRule(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, line, wantMatch string
	}{
		{"スペース区切り", "記号 14030 番号 12345671", "14030 番号 12345671"},
		{"コロン区切り", "記号:14030 番号:12345671", "14030 番号:12345671"},
		{"ラベル直結", "記号14030番号12345671", "14030番号12345671"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "jp-yucho-account")
			if fs[0].Confidence != rule.High {
				t.Fatalf("confidence = %v, want high", fs[0].Confidence)
			}
			if fs[0].Match != tt.wantMatch {
				t.Fatalf("match = %q, want %q", fs[0].Match, tt.wantMatch)
			}
		})
	}
}

// 記号先頭が "1" でない・番号末尾が "1" でない・全桁同一のダミー値・番号ラベルが
// 存在しない（別々の数字列がたまたま同一行にあるだけ）場合は検出しない。
func TestYuchoLabeledAccountRuleNegative(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ name, line string }{
		{"記号が1始まりでない", "記号 24040 番号 12345671"},
		{"番号末尾が1以外", "記号 14030 番号 12345670"},
		{"記号・番号とも全桁同一のダミー値", "記号 11111 番号 11111111"},
		{"番号ラベルがなく無関係な数字列が並ぶだけ", "付録の記号 14030 は図 12345671 を参照"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line))
		})
	}
}

// TestLiteralsNeedCaseFold はリテラルプレフィルタの小文字化が必要かの判定
// （New で 1 回だけ行い、行ごとの再判定を避けるためのフラグ）を確認する。
// 電話番号ルールのように数字・記号だけのリテラルでは小文字化しても照合結果が
// 変わらないため、小文字化コピーの確保を省略できる。
func TestLiteralsNeedCaseFold(t *testing.T) {
	tests := []struct {
		name     string
		literals []string
		want     bool
	}{
		{"空", nil, false},
		{"数字と記号のみ（電話・区切りあり携帯）", []string{"0-"}, false},
		{"括弧・国際表記", []string{"(0", "+81"}, false},
		{"かな漢字のみ（住所の都道府県）", []string{"都", "道", "府", "県"}, false},
		{"ASCII 小文字を含む（裸の name ラベル）", []string{"name"}, true},
		{"一部だけ ASCII 小文字を含む（住所）", []string{"住所", "所在地", "address"}, true},
		{"ASCII 大文字のみ（小文字化しても一致し得ない）", []string{"NAME"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := literalsNeedCaseFold(tt.literals); got != tt.want {
				t.Errorf("literalsNeedCaseFold(%q) = %v, want %v", tt.literals, got, tt.want)
			}
		})
	}
}

// TestPrefilterFoldPreservesLiteralMatching は、小文字化を省略するルール
// （prefilterFold が false）について「常に小文字化していた従来の判定」と結果が
// 完全に一致することを、有効な全ルール×大文字を含む行の組合せで確認する。
// これが崩れると正規表現に到達する前に検出が落ちる（プレフィルタは必要条件の
// 事前判定なので、取りこぼしは即 FN になる）。
func TestPrefilterFoldPreservesLiteralMatching(t *testing.T) {
	d := newDetector(t, `
min_confidence = "low"
[rules]
high_recall = true
`)
	lines := []string{
		"const maxRetries = 3; timeout := 250 * time.Millisecond // v1.2.3 build 4567",
		"FULL_NAME: 田中太郎",
		"Name: 山田花子",
		"ADDRESS: 東京都千代田区1-2-3",
		"TEL: 090-1234-5678",
		"Phone=+81-90-1234-5678",
		"DOB: 1990/01/02",
		"BIRTH_DATE = 1990-01-02",
		"CustomerName,Address,Tel",
		"担当: 山田太郎（TEL (03)1234-5678）",
		"MUNICIPALITY: 札幌市中央区",
		"",
	}
	for ri := range d.rules {
		r := &d.rules[ri]
		if len(r.PrefilterLiterals) == 0 {
			continue
		}
		for _, line := range lines {
			norm := normalize.Line(line)
			// 常に小文字化する従来実装（fold=true）を期待値とする。
			want := containsAnyLiteralFold(norm, r.PrefilterLiterals, true, nil)
			got := containsAnyLiteralFold(norm, r.PrefilterLiterals, d.prefilterFold[ri], nil)
			if got != want {
				t.Errorf("rule %q literals %q, line %q: fold 省略で結果が変化した (got %v, want %v)",
					r.ID, r.PrefilterLiterals, line, got, want)
			}
		}
	}
}

// TestPrefilterFoldAvoidsLowerCopy は、小文字を含まないリテラル集合の照合が
// 小文字化コピーを一切確保しないこと（＝ホットパスの無駄な確保が復活していない
// こと）と、小文字化が必要なルールが複数あっても lowerCache で行あたり 1 回に
// 収まることを固定する。以前は containsAnyLiteral がリテラル不一致かつ行に ASCII
// 大文字がある全ルールで strings.ToLower を呼んでいたため、数字を含む ASCII の
// コード行 1 行あたり 9 回の確保が発生していた
// （BenchmarkScanLineASCIIDigitsNoMatch: 9 allocs/op・868 B/op）。
//
// ScanLine 全体の allocs を数える形にしないのは、-race では正規表現エンジン側の
// 確保が支配的になり（本修正後も 8 allocs/op・約 56 KB/op）閾値が意味を持たない
// ため。プレフィルタの照合単体を測ることで race 有無に依存しない検査になる。
func TestPrefilterFoldAvoidsLowerCopy(t *testing.T) {
	// ASCII 大文字を含む（＝従来なら小文字化していた）典型的なコード行。
	line := normalize.Line(`const maxRetries = 3; timeout := 250 * time.Millisecond // retry budget v1.2.3 build 4567`)
	if !hasASCIIUpper(line) {
		t.Fatal("前提が崩れている: 行に ASCII 大文字が含まれない")
	}
	// 電話番号ルールのリテラル（数字・記号のみ）は小文字化不要と判定される。
	phoneLits := []string{"0-"}
	if literalsNeedCaseFold(phoneLits) {
		t.Fatalf("前提が崩れている: %q が小文字化必要と判定された", phoneLits)
	}
	if n := testing.AllocsPerRun(50, func() {
		containsAnyLiteralFold(line, phoneLits, false, nil)
	}); n != 0 {
		t.Errorf("fold=false の allocs/op = %v, want 0（無駄な小文字化が復活している）", n)
	}
	// 小文字化が必要なルールが複数あっても、lowerCache を共有すれば確保は 1 回。
	var lc lowerCache
	for _, lits := range [][]string{{"address"}, {"name"}, {"birth", "dob"}} {
		containsAnyLiteralFold(line, lits, true, &lc)
	}
	if !lc.cached || lc.lower != strings.ToLower(line) {
		t.Errorf("lowerCache が共有されていない: cached=%v", lc.cached)
	}
}

// TestPhoneRulePrefilterFoldDisabled は、電話番号ルールの全エントリで小文字化が
// 省略される（フラグの配線が効いている）ことを確認する。リテラルが数字・記号のみ
// という前提が崩れた場合はここで気付ける。
func TestPhoneRulePrefilterFoldDisabled(t *testing.T) {
	d := newDetector(t, "")
	found := 0
	for ri := range d.rules {
		r := &d.rules[ri]
		if r.ID != "jp-phone-number" || len(r.PrefilterLiterals) == 0 {
			continue
		}
		found++
		if d.prefilterFold[ri] {
			t.Errorf("jp-phone-number のリテラル %q が小文字化必要と判定された", r.PrefilterLiterals)
		}
	}
	if found == 0 {
		t.Fatal("リテラルプレフィルタを持つ jp-phone-number エントリが見つからない")
	}
}

// TestNumericContextGuard は、数字列ルール（電話番号・口座番号・マイナンバー・
// クレジットカード）が、小数・16 進トークン・URL の ID・Firebase アプリ ID の
// 一部を番号として報告しないこと、かつ同じ値の通常の記載は引き続き検出することを
// 固定する（internal/rule/numeric_context_guard.go）。値はすべてダミー。
func TestNumericContextGuard(t *testing.T) {
	d := newDetector(t, "")
	mobile := testfixtures.MustGet(t, "detect.phone_mobile_nosep_a")
	mynum := testfixtures.MustGet(t, "detect.mynumber_valid")
	const card = "4000001234567899"
	tests := []struct {
		name, line string
		want       []string
	}{
		// 検出を維持する（再現率）。
		{"口座番号", "口座番号 1234567", []string{"jp-bank-account"}},
		{"口座番号（英字ラベル連結）", "口座 No1234567", []string{"jp-bank-account"}},
		{"携帯", "電話 " + mobile, []string{"jp-phone-number"}},
		{"携帯（smartphone 連結）", "smartphone" + mobile, []string{"jp-phone-number"}},
		{"携帯（URL のクエリ、キー名が電話）", "https://example.com/form?tel=" + mobile, []string{"jp-phone-number"}},
		{"マイナンバー", "マイナンバー " + mynum, []string{"jp-my-number"}},
		{"カード", "card " + card, []string{"credit-card"}},
		{"エポックミリ秒は元々どのルールにも一致しない", `"created_at_ms": 1712345678901`, nil},
		// 棄却する（偽陽性）。
		{"口座: 小数部", "bank account ratio: 0.1234567", nil},
		{"口座: mtime の小数部", "口座 mtime: 1712345678.9876543", nil},
		{"口座: 16 進トークン", "bank account digest: 3fa1234567bd", nil},
		{"口座: URL のパス", "bank account help: https://support.example.com/accounts/answer/1234567", nil},
		{"口座: URL のクエリ", "bank account help: https://example.com/help?topic=1234567&lang=ja", nil},
		{"電話: 16 進トークン", "phone hash: deadbeef" + mobile, nil},
		{"電話: URL のパス", "tel ref: https://example.com/item/" + mobile, nil},
		{"マイナンバー: Firebase アプリ ID", `"mobilesdk_app_id": "1:` + mynum + `:android:0a1b2c3d4e5f6789"`, nil},
		{"マイナンバー: 小数部", "0." + mynum, nil},
		{"カード: 小数部", "card 0." + card, nil},
		{"カード: URL のクエリ", "card https://example.com/r?ref=" + card, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.want...)
		})
	}
}

// TestEmailNonPersonal は、SSH の暗号・拡張名、GCP のサービスアカウント、
// 送信専用アドレスをメールアドレスとして報告しないことを固定する。
func TestEmailNonPersonal(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"KexAlgorithms curve25519-sha256@libssh.org",
		"serviceAccount: deploy@my-proj.iam.gserviceaccount.com",
		"123456789012-compute@developer.gserviceaccount.com",
		"From: noreply@home.arpa",
		"-c user.email=ai-review-feedback@users.noreply.github.com",
		"Author: 12345678+octocat@users.noreply.github.com",
		"git config --global user.email 'github-actions@github.com'",
		"git config user.email actions@github.com",
		`git config --local user.email "action@github.com"`,
		"From: No-Reply@home.arpa",
		"From: do_not_reply@home.arpa",
		"From: drive-shares-noreply@home.arpa",
		"From: MAILER-DAEMON@home.arpa",
		"From: postmaster@home.arpa",
		"From: root@home.arpa",
		"From: notifications@home.arpa",
		"Author: bot@home.arpa",
		"Author: semantic-release-bot@home.arpa",
		"Author: 1234-octocat@users.noreply.gitlab.com",
		"Author: project_123_bot@noreply.gitlab.com",
		"Author: octocat@noreply.codeberg.org",
		"Author: abcd1234@bots.bitbucket.org",
		"Reply-To: reply+ABCDEF@reply.github.com",
		"calendarId: abc123def@group.calendar.google.com",
		"calendarId: abc123def@resource.calendar.google.com",
		`  dev_group = "group:dev@home.arpa"`,
		`  members = ["deleted:group:old@home.arpa?uid=123"]`,
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line))
	}
	assertRules(t, d.ScanLine("f.txt", 1, "To: taro.yamada@home.arpa"), "email-address")
	assertRules(t, d.ScanLine("f.txt", 1, `  member = "user:taro.yamada@home.arpa"`), "email-address")
	assertRules(t, d.ScanLine("f.txt", 1, `owner_group:taro.yamada@home.arpa`), "email-address")
	assertRules(t, d.ScanLine("f.txt", 1, "To: taro.yamada@noreply-github.home.arpa"), "email-address")
	// 語の先頭や途中に含むだけの形、人のアドレスもあるドメイン、似たドメイン、人が読む窓口は検出する。
	for _, line := range []string{
		"To: taro.github-actions@home.arpa",
		"To: taro.noreply.yamada@home.arpa",
		"To: noreply-dmarc-support@home.arpa",
		"To: abbot@home.arpa",
		"To: bot.yamada@home.arpa",
		"To: actions@home.arpa",
		"To: taro.yamada@github.com",
		"To: taro.yamada@gitlab.com",
		"To: taro.yamada@calendar.google.com",
		"To: taro.yamada@noreply.gitlab.com.home.arpa",
		"To: support@home.arpa",
		"To: webmaster@home.arpa",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "email-address")
	}
}

// TestRepresentativeLabelRoleLabel は、法人代表者の「代表者:」ラベル（役職名を挟む
// 表記・PDF 抽出の字間スペースを含む）で氏名を既定ルールが検出することを固定する。
// 行政処分の公表文書で「代表者：代表取締役 <姓> <名>」を既定モードで取りこぼす
// 見逃しを実測した（法人役員の氏名も生存する個人を識別でき個人情報に当たる）。
// 値はダミー（山田 太郎）のみを使う。
func TestRepresentativeLabelRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"代表者: 山田 太郎",
		"代表者：代表取締役 山田 太郎",
		"（３）代 表 者：代表取締役 山田 太郎",
		"代表者：代表理事　山田太郎",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	// 役職名だけ・組織名・未定の値は人名ではないので報告しない。
	for _, line := range []string{
		"代表者: 代表取締役",
		"代表者：株式会社サンプル",
		"代表者: 未定",
		"代表者番号: 12",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: person-name-role-label を検出した（%q）", line, f.Match)
			}
		}
	}
}

// TestProfessionalTitleRoleLabel は、士業・裁判官の肩書の直後に空白区切りで続く
// 氏名（判決書の当事者欄「訴訟代理人弁護士　<姓> <名>」、「裁判長裁判官　<姓><名>」、
// 登記の「司法書士 <姓><名>」）を既定ルールが検出することを固定する。公開判決文で
// コロンのない肩書表記の氏名を全モードで取りこぼす見逃しを実測した（弁護士・裁判官の
// 氏名も生存する個人を識別でき個人情報に当たる）。値はダミー（山田 太郎 等）のみ。
func TestProfessionalTitleRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"同訴訟代理人弁護士　山田　太郎",
		"訴訟代理人弁理士　山田花子",
		"裁判長裁判官　山田一郎",
		"申請代理人 司法書士 山田太郎",
		"税理士 山田 太郎",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	// 肩書に漢字が直結する語・一般語・姓のみは人名として報告しない。
	for _, line := range []string{
		"弁護士法人サンプル",
		"弁護士会 会長",
		"弁護士 費用の負担",
		"裁判官 全員一致の意見",
		"顧問弁護士 未定",
		"税理士 事務所",
		"弁護士 山田",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: person-name-role-label を検出した（%q）", line, f.Match)
			}
		}
	}
}

// TestPressContactTitleRoleLabel は、報道発表資料の問合せ先欄「<部署>課長　<姓>　Tel
// <番号>」の担当者名を既定ルールが検出することを固定する。自治体の記者発表 PDF で
// 全モードが取りこぼす見逃しを実測した（組織・役職・電話番号と結合して特定の職員を
// 識別でき、姓のみでも個人情報に当たる）。値と番号はダミー（山田・000 系）のみ。
func TestPressContactTitleRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		" 人事課長   山田   Tel 000-000-0000",
		"                            消費経済課長           佐藤      Tel 000-000-0000",
		"学校連携・こども担当課長　　山田　　TEL 000-000-0000",
		"総務課長 山田 太郎 電話 000-000-0000",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	// 役職と電話ラベルの間が人名でない（一般語・空欄・部署名）場合は報告しない。
	for _, line := range []string{
		"課長 代理 Tel 000-000-0000",
		"総務課長 不在 電話 000-000-0000",
		"人事課長 Tel 000-000-0000",
		"所長 室内 電話あり",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: person-name-role-label を検出した（%q）", line, f.Match)
			}
		}
	}
}

// TestExecTitleAndPartyLabelRoleLabel は、行政処分の公表文書の本文に現れる
// 「代表取締役である<姓><名>は」「代表取締役（<姓><名>）」と、裁決書・判決書の当事者欄
// 「審査申立人 <姓> <名>」「（総代）<姓> <名>」「原告 <姓> <名>」の氏名を既定ルールが
// 検出することを固定する。公開の行政処分・裁決資料で全ルールモードが取りこぼす見逃しを
// 実測した（法人役員・審査申立人の氏名も生存する個人を識別でき個人情報に当たる）。
// 値はダミー（山田 太郎 等）のみ。
func TestExecTitleAndPartyLabelRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"また、同社の代表取締役である山田太郎は、法第16条違反により刑が確定した。",
		"（3）代表取締役（山田太郎）に対する業務禁止命令3か月",
		"代表取締役社長　山田　太郎",
		"代表理事 山田花子",
		"審査申立人　（総代）山田　太郎",
		"                                （総代）山田 太郎",
		"申立人ら     審査申立人 （総代）山田 太郎",
		"原告 山田 太郎",
		"審査請求人　山田花子",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	// 役職名・当事者ラベルの後が人名でない（一般語・法人名・住所・姓のみ）場合は報告しない。
	for _, line := range []string{
		"代表取締役 就任のお知らせ",
		"代表取締役である者は",
		"代表取締役（代表権を有する者）",
		"代表理事 選任の件",
		"原告 主張の要旨",
		"被告 株式会社サンプル",
		"審査申立人      架空市本町１番地",
		"申立人 山田",
		"（総代）未定",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: person-name-role-label を検出した（%q）", line, f.Match)
			}
		}
	}
}

// TestDirectorTitleAndLayoutSpacesRoleLabel は、監督処分の公表文書の相手方欄
// 「<法人名>   取締役   <姓>   <名>」のように、代表権のない役員（取締役・監査役）の役職名に
// 続く氏名と、PDF のレイアウト抽出で姓と名の間が複数空白になった氏名を既定ルールが
// 検出することを固定する。市の公表 PDF で全ルールモードが取りこぼす見逃しを実測した
// （法人役員の氏名は登記事項でもあり、生存する個人を識別でき個人情報に当たる）。
// 値はダミー（山田 太郎 等）のみ。
func TestDirectorTitleAndLayoutSpacesRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"    有限会社サンプル観光   取締役   山田   太郎   ※同社代理人弁護士同席",
		"株式会社テスト 取締役 山田 花子",
		"社外取締役　山田太郎",
		"監査役 山田 花子",
		"取締役社長（山田太郎）",
		"有限会社テスト観光   代表取締役   山田   太郎",
		"訴訟代理人弁護士   山田   太郎",
		"審査申立人   山田  花子",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	// 役職名の後が人名でない（一般語・会議体・姓のみ）場合や、空白が 4 個以上離れた
	// 別カラムの語は報告しない。
	for _, line := range []string{
		"取締役 選任の件",
		"取締役会 決議事項",
		"取締役 会長 退任",
		"取締役である者",
		"監査役 監査報告",
		"取締役   山田",
		"取締役 山田    太郎",
		"取締役（社外）",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: person-name-role-label を検出した（%q）", line, f.Match)
			}
		}
	}
}

// TestYagoKotoAndKojinSuffixRoleLabel は、特定商取引法に基づく行政処分の公表文書に頻出する
// 個人事業主の「<屋号>こと<姓><名>」と、処分対象が自然人であることを示す「<姓><名>（個人）」
// 「（個人事業主）」の氏名を既定ルールが検出することを固定する。県の処分公表資料で全ルール
// モードが取りこぼす見逃しを実測した（個人事業主の氏名は生存する個人を識別でき個人情報に
// 当たる）。値はダミー（山田 太郎 等）のみ。
func TestYagoKotoAndKojinSuffixRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"事業者名：サンプル設備こと山田太郎",
		"事業者であるテストアシスタンスこと山田太郎（個人事業主）に対し、業務停止命令の処分を行いました。",
		"架空リユースセンターこと山田　花子",
		"Sample工房こと山田太郎に対し指示を行った。",
		"また、県は、山田太郎（個人）に対し、業務禁止命令の処分を行いました。",
		"山田 花子（個人事業主）",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	// 一般文の「こと」・括弧書きの前が人名でない場合は報告しない。
	for _, line := range []string{
		"契約を締結することを停止するよう命じました。",
		"大切なことは確認です",
		"同様のこと自体が問題",
		"事業者（個人）に対する指示",
		"架空市民（個人）の意見",
		"サンプル設備こと未定",
		"テスト工房こと山田",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: person-name-role-label を検出した（%q）", line, f.Match)
			}
		}
	}
}

// TestHonorificCommonNounHighRecall は、高再現率モードの敬称アンカーで
// 「初見さん」「常連さん」「社員皆さん」のような一般語 + 敬称と、
// 「仕様」「同様」の「様」を氏名として報告しないことを固定する。
func TestHonorificCommonNounHighRecall(t *testing.T) {
	d := newDetector(t, "[rules]\nhigh_recall = true\n")
	for _, line := range []string{
		"初見さん歓迎", "常連さんに感謝", "社員皆さんへ", "大家さんへ", "旦那さんと", "親御さんへ",
		"新規さん", "運営さんへ", "常連客様", "「お客さん」", "皆さんへ", "お疲れさんでした",
		"構文仕様です", "新品同様",
		// 行政文書の「〇〇様式」（書式名）。様式は一般名詞で人を指さない。
		"申請書様式を使用する", "共通様式により報告", "別添様式２のとおり", "届書様式",
		// 個人情報漏えいの公表文書の項目名「生徒氏名」「職員氏名」。氏名は項目名で直前の語は人を指さない。
		"生徒氏名、学年、報告内容", "職員氏名の一覧",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-high-recall" {
				t.Errorf("%q: person-name-high-recall を検出した（%q）", line, f.Match)
			}
		}
	}
	// 「<姓><名>さんへ」は 2026-11-12 から既定の person-name-role-label（敬称の後に助詞が続く形）でも拾い、
	// 重なりの解消でどちらかの ID になるため、どちらでもよい。
	for _, line := range []string{"山田太郎さんへ", "佐藤さん", "初見太郎さん", "山田氏名義の口座", "山田氏は"} {
		found := false
		for _, f := range d.ScanLine("f.txt", 1, line) {
			found = found || f.RuleID == "person-name-high-recall" || f.RuleID == "person-name-role-label"
		}
		if !found {
			t.Errorf("%q: person-name-high-recall を検出しなかった", line)
		}
	}
}

// TestCJKRadicalsAndOperatorLabelRoleLabel は、官公庁の処分公表・記者発表 PDF で
// 全ルールモードが取りこぼした次の表記を既定ルールが検出することを固定する。
//   - pdftotext の抽出で康熙部首・部首補助（⼤ ⽬ ⻄ ⼭ ⽥ 等）が混入した住所・氏名
//   - 均等割付の役職名「代 表 取 締 役」に続く氏名
//   - 処分対象欄「事業者：<姓> <名>」（字間スペース付き「事  業  者：」を含む）と
//     「「<姓><名>」（以下「事業者」という。）」の定義表記（個人事業者の氏名は個人情報）
//   - 問合せ先欄「<役職> <姓> <名> （内線…）」（電話ラベルの代わりに内線番号が続く）
//
// 値はダミー（架空市・山田 太郎・0 番台の内線）のみ。
func TestCJKRadicalsAndOperatorLabelRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, tc := range []struct{ line, rule string }{
		{"所在地：⼤阪府架空市本町１丁⽬２番３号", "jp-address"},
		{"住所：東京都架空区⻄町１丁⽬２番３号", "jp-address"},
		{"代表者：⼭⽥ 太郎", "person-name-role-label"},
		{"株式会社サンプル 代 表 取 締 役   山田   太郎", "person-name-role-label"},
		{"事業者：山田 太郎（65 歳）", "person-name-role-label"},
		{"事  業  者：山田 花子（65 歳）", "person-name-role-label"},
		{"「山田太郎」（以下「事業者」という。）に対し", "person-name-role-label"},
		{"総務部 人事課長            山田    太郎         （内線0000）", "person-name-role-label"},
		{"品質確保室長 山田 （内線０００）", "person-name-role-label"},
	} {
		assertRules(t, d.ScanLine("f.txt", 1, tc.line), tc.rule)
	}
	// 値が法人名・未定・一般語の場合や、役職名の後が氏名でない場合は報告しない。
	for _, line := range []string{
		"事業者：株式会社サンプル",
		"「株式会社サンプル」（以下「事業者」という。）",
		"事業者：未定",
		"「事業者」（以下「事業者」という。）",
		"人事課長 会議 （内線0000）",
		"代 表 取 締 役 選任の件",
		"⻑期計画の策定",
	} {
		if fs := d.ScanLine("f.txt", 1, line); len(fs) != 0 {
			t.Errorf("%q: 検出した（%v）", line, ruleIDs(fs))
		}
	}
}

// TestRepNameLabelAndBanOrderRoleLabel は、都道府県・国の処分公表と記者発表の資料で
// 全ルールモードが取りこぼした次の表記を既定ルールが検出することを固定する。
//   - 建設業者監督処分簿の表組み「代表者氏名     <姓> <名>」（コロンなし）と
//     「代表者名：<姓>　<名>」（法人代表者の氏名は生存する個人を識別でき個人情報）
//   - 「代表取締役であった<姓><名>」
//   - 特定商取引法の「<姓><名>に対する業務禁止命令」（業務禁止命令の名宛人は個人）
//   - 問合せ先欄「<〜官> <姓> <名>（内線…）」（国の機関の職名）
//
// 値はダミー（株式会社サンプル・山田 太郎・0 番台の内線）のみ。
func TestRepNameLabelAndBanOrderRoleLabel(t *testing.T) {
	d := newDetector(t, "")
	for _, tc := range []struct{ line, rule string }{
		{"代表者氏名                  山田 太郎", "person-name-role-label"},
		{"代表者の氏名   山田   花子", "person-name-role-label"},
		{"代表者名：山田　太郎（やまだ　たろう）", "person-name-role-label"},
		{"同社の代表取締役であった山田太郎及び従業員", "person-name-role-label"},
		{"山田太郎に対する業務禁止命令", "person-name-role-label"},
		{"上下水道調整官 山田 太郎（内線0000）", "person-name-role-label"},
		{"総務部契約管理官      山田 太郎  （内線 ０００）", "person-name-role-label"},
	} {
		assertRules(t, d.ScanLine("f.txt", 1, tc.line), tc.rule)
	}
	// 汎用「氏名」のコロンなし（#48）、法人名・一般語の値、業務停止命令（法人宛）は報告しない。
	for _, line := range []string{
		"氏名 山田 太郎",
		"代表者氏名 変更届",
		"代表者名 記載例",
		"株式会社サンプルに対する業務禁止命令",
		"株式会社サンプルに対する業務停止命令",
		"上下水道調整官 会議 （内線0000）",
		"代表取締役      選任      決議",
	} {
		if fs := d.ScanLine("f.txt", 1, line); len(fs) != 0 {
			t.Errorf("%q: 検出した（%v）", line, ruleIDs(fs))
		}
	}
}

// TestContactReadingAndVariantKanjiNames は、国の地方整備局の記者発表と県の特定商取引法の
// 処分公表で全ルールモードが取りこぼした次の表記を既定ルールが検出することを固定する。
//   - 問合せ先欄で氏名の直後にひらがなの読み括弧が入る「課長補佐 <姓>（<よみ>） （内線…）」
//     （読みは氏名であることを補強する。報告スパンは氏名のみで読みは含めない）
//   - 「〜推進官 <姓> （内線…）」（国の機関の職名）
//   - 異体字（﨑・髙）で書かれた個人事業者の氏名「<屋号>こと<姓><名>（個人事業者）」
//     （辞書は新字体で収録しているため、照合キーだけ畳む）
//
// 氏名は生存する個人を識別でき、個人情報保護法上の個人情報に当たる。
// 値はダミー（山田・山﨑 花子・髙橋 太郎・0 番台の内線）のみ。
func TestContactReadingAndVariantKanjiNames(t *testing.T) {
	d := newDetector(t, "")
	for _, tc := range []struct{ line, rule, match string }{
		{"建設産業第一課 課長補佐   山田（やまだ） （内線００００）", "person-name-role-label", "山田"},
		{"専門調査官 山田 太郎（やまだ たろう） （内線0000）", "person-name-role-label", "山田 太郎"},
		{"不動産業適正化推進官 山田 （内線００００）", "person-name-role-label", "山田"},
		{"名 称 サンプル塗装こと山﨑花子（個人事業者）", "", "山﨑花子"},
		{"代表者名：髙橋　太郎", "person-name-role-label", "髙橋　太郎"},
	} {
		fs := d.ScanLine("f.txt", 1, tc.line)
		found := false
		for _, f := range fs {
			if (tc.rule == "" || f.RuleID == tc.rule) && f.Match == tc.match {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: %q を検出しなかった（%v）", tc.line, tc.match, ruleIDs(fs))
		}
	}
	// 読み括弧の後に内線・電話がない場合や、役職名の後が氏名でない場合は報告しない。
	for _, line := range []string{
		"課長補佐   会議（かいぎ） （内線0000）",
		"不動産業適正化推進官 会議 （内線0000）",
		"課長補佐 山田（やまだ）が出席した",
	} {
		if fs := d.ScanLine("f.txt", 1, line); len(fs) != 0 {
			t.Errorf("%q: 検出した（%v）", line, ruleIDs(fs))
		}
	}
}

// TestNameReadingAndTitleLineEnd は、県・市・国の記者発表で全ルールモードが取りこぼした
// 次の表記を既定ルールが検出することを固定する。
//   - 空白区切りの姓名の直後に、空白区切りのひらがなの読み括弧が続く「<姓> <名>（<せい> <めい>）」
//     （委員名簿・講演者紹介・あいさつ文。報告スパンは氏名のみで読みは含めない）
//   - コロンのない担当欄の「担当 <姓>(<よみ>)」
//   - 職名の直後に空白区切りの姓名が来て行が終わる「課長補佐 <姓> <名>」「〜長官 <姓> <名>」
//   - 「〜課長 <姓>」の直後に電話番号が続く問合せ先（Tel・電話の前置きなし）
//
// 氏名は生存する個人を識別でき、個人情報保護法上の個人情報に当たる（公務員の職名と氏名も同じ）。
// 値はダミー（山田 太郎・鈴木・0 だけの番号）のみ。
func TestNameReadingAndTitleLineEnd(t *testing.T) {
	d := newDetector(t, "")
	for _, tc := range []struct{ line, match string }{
		{"山田　太郎（やまだ　たろう）", "山田　太郎"},
		{"管理第一課長 山田 太郎（やまだ たろう） （内線0000）", "山田 太郎"},
		{"担当　鈴木(すずき)、山田(やまだ)", "鈴木"},
		{"河川技術部門担当 課長補佐 山田 太郎", "山田 太郎"},
		{"架空庁長官    山田 太郎", "山田 太郎"},
		{"共生社会推進課長 山田 ０００－０００－００００", "山田"},
		// 「電話」の前置きがある既存の形が、電話番号を右アンカーにした後も検出され続けること
		{"課長補佐兼係長 山田 電話 000-000-0000", "山田"},
		{"雇用推進課        課長 山田 電話 000-000-0000", "山田"},
		{"課長補佐兼係長 山田 電話", "山田"},
		// 団体の長・自治体の長・入札公告の発信者欄（2026-10-30 実測の見逃し）
		{"理事長　山田　太郎", "山田　太郎"},
		{"架空県知事　鈴木　一郎", "鈴木　一郎"},
		{"                    契約責任者 山田 太郎", "山田 太郎"},
		// 担当欄の「部署／姓」（2026-10-30 実測の見逃し）
		{"【調査主体】架空機構（担当：調査部／山田)", "山田"},
		{"株式会社サンプル（担当：社会情報部／鈴木、山田)", "鈴木"},
		{"株式会社サンプル（担当：社会情報部／鈴木、山田)", "山田"},
		// 講師紹介・社労士法人の「<職名> <姓>    <名> 氏」（姓名間 4 空白・行末の敬称。2026-10-30 04:00 実測の見逃し）
		{"架空機構 施設長             山田    太郎氏", "山田    太郎"},
		{"架空法人       代表社員     鈴木    一郎 氏", "鈴木    一郎"},
		{"架空大学    人間福祉学部    教授    山田    花子 氏", "山田    花子"},
		// 担当欄に複数の姓を並べた表記の 2 人目以降（2026-10-30 04:00 実測の見逃し）
		// 敬称のない「講師 <姓> <名>（<所属>）」、作品一覧の「「<作品名>」監督 <姓名>」、講師一覧の
		// 「<姓> <名> 先生」の行（2026-10-30 16:00 に博物館・芸能事務所のサイトで実測した見逃し）
		{"・講師 山田 太郎（架空センター副主幹）", "山田 太郎"},
		{"・講師 鈴木 一郎（架空センター学芸主事）            ●第２回", "鈴木 一郎"},
		{"講師 山田　太郎氏（架空大学教授、元架空支社長）", "山田　太郎"}, // 敬称は値に含めない
		{"’22年   「架空の物語」 監督：山田太郎", "山田太郎"},
		{"「架空の夜」監督　鈴木一郎", "鈴木一郎"},
		{"’24年　「架空」監督　佐藤花子　※声の出演のみ", "佐藤花子"},
		{"山田 太郎 先生", "山田 太郎"},
		{"鈴木 はな子 先生・", "鈴木 はな子"},
		// 均等割付の「講 師」、スラッシュ区切りの「講 師／<姓> <名>さん（<肩書>）」、催しの「ゲスト <姓> <名>さん(<職業>)」
		// （2026-10-30 20:00 にプラネタリウム・財団の催し案内で実測した Medium の見逃し）
		{" 定 員 20名 講 師 山田 花子さん(弁理士)", "山田 花子"},
		{"講 師／佐藤 次郎さん（架空研究家）", "佐藤 次郎"},
		{"ゲスト 鈴木 一郎さん(架空デザイナー)              定 員 220名", "鈴木 一郎"},
		{"講 師 田中 太郎 さん(架空大学)", "田中 太郎"},
		// 書店・映画館の催し案内の「<姓><名>さん×<姓><名>さん」「登壇：」「聞き手：」「進行役：」と、
		// 「<職名>　<姓> <名>さん」（2026-10-31 00:00 に書店・映画館・文書館のサイトで実測した Medium の見逃し）
		{"【10/16開催】山田太郎さん×鈴木花子さん トーク＆サイン会", "山田太郎"},
		{"【10/16開催】山田太郎さん×鈴木花子さん トーク＆サイン会", "鈴木花子"},
		{"1/19 架空カフェ　佐藤一郎さん×田中花子さん　進行役：山田次郎さん", "佐藤一郎"},
		{"1/19 架空カフェ　佐藤一郎さん×田中花子さん　進行役：山田次郎さん", "田中花子"},
		{"1/19 架空カフェ　佐藤一郎さん×田中花子さん　進行役：山田次郎さん", "山田次郎"},
		{"登壇：鈴木一郎さん（『架空の作品』）", "鈴木一郎"},
		{"聞き手：佐藤花子さん", "佐藤花子"},
		{"上席公文書専門官　山田 太郎さん", "山田 太郎"},
		// IR 資料の注記「取締役 <姓><名>氏、<姓><名>氏および<姓><名>氏」（2026-10-31 02:00 に自動車メーカー・
		// 持株会社の IR 資料で実測した Medium の見逃し）
		{"2.\t取締役 山田太郎氏、佐藤花子氏、鈴木一郎氏および高橋次郎氏は社外取締役です。", "山田太郎"},
		{"2.\t取締役 山田太郎氏、佐藤花子氏、鈴木一郎氏および高橋次郎氏は社外取締役です。", "佐藤花子"},
		{"2.\t取締役 山田太郎氏、佐藤花子氏、鈴木一郎氏および高橋次郎氏は社外取締役です。", "鈴木一郎"},
		{"2.\t取締役 山田太郎氏、佐藤花子氏、鈴木一郎氏および高橋次郎氏は社外取締役です。", "高橋次郎"},
		{"9. 監査役 田中裕子氏および伊藤健一氏は社外監査役です。", "田中裕子"},
		{"9. 監査役 田中裕子氏および伊藤健一氏は社外監査役です。", "伊藤健一"},
		{"13. 常勤監査役 山田花子氏の戸籍上の氏名は架空花子氏です。", "山田花子"},
		// スタッフ紹介のカタカナ読み「<姓> <名>(<セイ> <メイ>)」、映画祭の審査員・選手名鑑のローマ字併記
		// 「<姓><名>（<SEI> <Mei>）」、チームのお知らせの「<姓><名>選手　退団のお知らせ」
		// （2026-10-31 04:00 にアイスホッケー・映画祭・バレーボールのサイトで実測した Medium の見逃し）
		{"ゼネラルマネージャー　山田 太郎(ヤマダ タロウ)", "山田 太郎"},
		{"鈴木 花子（スズキ　ハナコ）", "鈴木 花子"},
		{"審査員 山田太郎（YAMADA Taro ）", "山田太郎"},
		{"佐藤 一郎（SATO Ichiro）", "佐藤 一郎"},
		{"鈴木花子選手　退団のお知らせ", "鈴木花子"},
		{"2026.10.01 山田太郎選手の契約更新について", "山田太郎"},
		// 年報の学外活動一覧「<学会名> 編集委員会編集委員：<姓><名>」「代議員： <姓><名>、<姓><名>」
		// （2026-10-31 06:00 に天文台の年報で実測した Medium の見逃し）
		{"・ 架空学会 将来計画委員会委員： 山田太郎", "山田太郎"},
		{"・ 架空学会 代議員： 鈴木花子、佐藤一郎", "鈴木花子"},
		{"・ 架空学会 代議員： 鈴木花子、佐藤一郎", "佐藤一郎"},
		{"・ 架空法人 評議員：山田 太郎", "山田 太郎"},
		{"・ 架空研究所 運営協議会 所外委員: 高橋次郎", "高橋次郎"},
		// 寄付者一覧の「<姓>　<名>　様」と役員名簿の「<姓>　<名>(理事長)」だけの行
		// （2026-10-31 08:00 に運動公園・博物館のサイトで実測した Medium の見逃し）
		{"山田　太郎　様", "山田　太郎"},
		{"鈴木　花　  様", "鈴木　花"},
		{"佐藤　一郎(理事長)", "佐藤　一郎"},
		{"高橋　次郎（外部理事）", "高橋　次郎"},
		{"山田太郎（評議員）", "山田太郎"},
		{"報 道 発 表 資 料      担当：山田・鈴木・佐藤", "鈴木"},
		{"報 道 発 表 資 料      担当：山田・鈴木・佐藤", "佐藤"},
		{"架空機構 広報課（担当者：山田、鈴木）", "鈴木"},
		{"架空市高齢福祉課      担当：山田（やまだ）・鈴木（すずき）", "鈴木"},
		{"道路交通課 担当：山田・鈴木・佐藤 TEL：000-000-0000", "佐藤"},
		// 報道発表冒頭の法人紹介「（…、理事長：<姓><名>、以下…）」（2026-10-30 04:00 実測の見逃し）
		{"架空研究機構（架空県架空市、理事長：山田太郎、以下「機構」）は", "山田太郎"},
		{"架空機構（理事長：鈴木一郎    本部：架空県）", "鈴木一郎"},
		// 講座・催しの案内の「講師：<姓><名>先生・<姓><名>先生」「講師／<姓><名>氏〔<所属>〕」
		// （2026-10-30 06:00 実測の見逃し。敬称なし・先生付きは全モードで取りこぼしていた）
		{"講師：山田太郎先生・鈴木花子先生", "山田太郎"},
		{"講師：山田太郎先生・鈴木花子先生", "鈴木花子"},
		{"◆講師：佐藤一郎", "佐藤一郎"},
		{"講師：山田　太郎氏（株式会社架空）", "山田　太郎"},
		{"講師／鈴木一郎氏〔架空大学教授〕", "鈴木一郎"},
		{"審査員：田中花子さん", "田中花子"},
		// 人物紹介の「<姓><名>氏（<所属>）」（2026-10-30 06:00 実測の見逃し）
		{"会長に山田太郎氏（架空協会）が就任しました", "山田太郎"},
		{"鈴木 一郎 氏 〔架空大学〕", "鈴木 一郎"},
		// 広報紙の戸籍の届出欄（2026-10-30 06:00 実測の見逃し。名はカナ・かなも混じる）
		{"死亡届（山田　ハナさん）", "山田　ハナ"},
		{"出生届（鈴木　ゆいちゃん）", "鈴木　ゆい"},
		{"婚姻届（山田　太郎さん・佐藤　花子さん）", "山田　太郎"},
		{"婚姻届（山田　太郎さん・佐藤　花子さん）", "佐藤　花子"},
		// 宛名欄の均等割付「<村>長 <姓>      <名>   様」（姓名間 5 空白以上。2026-10-30 06:00 実測の見逃し）
		{"架空村長 山田      太郎   様", "山田      太郎"},
		{"架空町長 鈴木           一郎   殿", "鈴木           一郎"},
		// 会議録の出席者欄「<姓><名>会長、<姓><名>委員、」（2026-10-30 08:00 実測の見逃し）
		{"出席委員 山田太郎会長、鈴木一郎委員、佐藤花子委員、", "山田太郎"},
		{"出席委員 山田太郎会長、鈴木一郎委員、佐藤花子委員、", "鈴木一郎"},
		{"出席委員 山田太郎会長、鈴木一郎委員、佐藤花子委員、", "佐藤花子"},
		{"＜委員＞ 田中一郎副会長、山田花子委員", "田中一郎"},
		// 空白区切りの「講師 <姓> <名>さん」と様式の「担当者 <職> <姓> <名>」（2026-10-30 08:00 実測の見逃し）
		{"（１）講師 山田 太郎さん", "山田 太郎"},
		{"担当者 教頭 鈴木 一郎           担当者 佐藤 花子", "鈴木 一郎"},
		{"担当者 教頭 鈴木 一郎           担当者 佐藤 花子", "佐藤 花子"},
		// 担当欄・代表者欄で姓と名の間が広く空いた表記と、所属括弧付きの「<姓>   <名>     氏（<所属>）」
		// （2026-10-30 10:00 実測の見逃し。以前は姓だけを Low で報告するか、全モードで取りこぼしていた）
		{"担当：山田       太郎", "山田       太郎"},
		{"○担当者名：佐藤         花子", "佐藤         花子"},
		{"架空建設株式会社 代表取締役     山田      太郎", "山田      太郎"},
		{"代表理事    鈴木   虹斗     氏（架空協会）", "鈴木   虹斗"},
		{"架空協会    代表理事   佐藤     虹斗   氏（架空型）", "佐藤     虹斗"},
		// 報道発表の法人紹介で職名とコロンの間に「CEO」「グループ」「兼社長」や空白が入る表記、
		// 「<姓><名> 以下」、会議録の議席番号 + 姓名、助詞「の」に続く読み括弧付きの姓名
		// （2026-10-30 12:00 実測の見逃し。以前は全ルールモードで取りこぼしていた。値はすべて架空）
		{"架空製薬株式会社（本社：東京、代表取締役社長 CEO：山田 太郎）は、", "山田 太郎"},
		{"架空ホールディングス（代表取締役会長兼社長CEO：鈴木 一郎、以下「当社」）", "鈴木 一郎"},
		{"架空水産株式会社（代表取締役 社長執行役員 CEO：佐藤花子、以下 架空水産）", "佐藤花子"},
		{"架空ライフグループ（代表取締役社長 グループ CEO：田中 次郎、以下「当社」）", "田中 次郎"},
		{"架空機構(理事長 : 山田 虹斗、以下「架空機構」)", "山田 虹斗"},
		{"架空通信株式会社（代表取締役社長：鈴木一郎 以下、架空通信）", "鈴木一郎"},
		{"出席   委    員     1番     山田    太郎", "山田    太郎"},
		{"会長        ５番   佐藤   花子", "佐藤   花子"},
		{"当日は、架空大学の田中 大（たなか まさる）教授による講演", "田中 大"},
		// 決算短信・適時開示の表紙の「(役職名) … (氏名) <姓> <名>」と、役職名と氏名の間に CEO・COO が入る表記
		// （2026-10-30 14:00 実測の見逃し。以前は全ルールモードで取りこぼしていた。値はすべて架空）
		{"代   表   者 (役職名) 代表取締役社長  (氏名) 山田 太郎", "山田 太郎"},
		{"問合せ先責任者 (役職名) 常務取締役  (氏名) 佐藤 花子   (TEL) 00-0000-0000", "佐藤 花子"},
		{"代表者 （役職名）代表取締役社長 （氏名）鈴木一郎", "鈴木一郎"},
		{"架空製作所 代表取締役社長 ＣＯＯ 田中 次郎", "田中 次郎"},
		{"代表取締役社長兼CEO 山田 太郎", "山田 太郎"},
		{"代表者     （役職名） 代表取締役社長       （氏名）高橋                 健太", "高橋                 健太"},
		{"問合せ先責任者 (役職名) 総務部長 (氏名) 伊藤 直樹 TEL 00-0000-0000", "伊藤 直樹"},
	} {
		fs := d.ScanLine("f.txt", 1, tc.line)
		found := false
		for _, f := range fs {
			if f.RuleID == "person-name-role-label" && f.Match == tc.match {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: %q を検出しなかった（%v）", tc.line, tc.match, ruleIDs(fs))
		}
	}
	// 読みが地名・一般語、職名の後が一般語、姓名の後に文が続く行は報告しない。
	for _, line := range []string{
		"東京　都庁（とうきょう　とちょう）",
		"会議 資料（かいぎ しりょう）",
		"担当　窓口(まどぐち)",
		"課長 会議 室長",
		"課長補佐 山田 担当",
		"所長 山田 太郎 が出席した",
		"共生社会推進課長 会議 ０００－０００－００００",
		"会長 挨拶 全文",
		"理事長 山田 太郎 が出席した",
		"（担当：調査部／窓口)",
		"担当：総務・企画",
		"教授 山田 太郎 が講演した",
		"（理事長：未定、以下「機構」）",
		// 講師欄が所属・団体名、氏族名 + 氏、届出の案内文、表の列が離れて並ぶ行は報告しない
		"講師：教育委員会主事（学芸員）",
		"講師：架空警察署 生活安全課",
		"講師：架空クラブ",
		"足利尊氏（室町幕府の初代将軍）",
		"出生届（記入例）",
		"架空村長 会議      資料",
		// 制度名 + 委員、氏名 + 委員会、敬称のない講師欄、担当者欄の部署名は報告しない
		"人権擁護委員、民生委員、主任児童委員、社会教育委員、",
		"山田太郎委員会の開催について",
		"講師 派遣事業のご案内",
		"担当者 総務 企画",
		// 姓の後が職名だけの担当欄、役職名の後が一般語だけの行は報告しない（2026-10-30 10:00）
		"担当：鈴木       主査",
		"代表取締役     就任      挨拶",
		// 議席番号の後が氏名でない行、職名の後が氏名でない法人紹介は報告しない（2026-10-30 12:00）
		"３番   議案   説明",
		"日程第１番   報告   事項",
		"代表取締役社長 CEO：就任挨拶のお知らせ",
		"架空市の中央 公園（ちゅうおう こうえん）の整備",
		// 決算短信の様式で氏名欄が未定、ラベルの説明文、CEO の後が氏名でない行は報告しない（2026-10-30 14:00）
		"代表者 (役職名) 代表取締役社長  (氏名) 未定",
		"(役職名)及び(氏名)を記入してください",
		"代表取締役社長 ＣＯＯ 就任のお知らせ",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if strings.HasPrefix(f.RuleID, "person-name") {
				t.Errorf("%q: 氏名として検出した（%s %q）", line, f.RuleID, f.Match)
			}
		}
	}
}

// TestPersonNameLowFormWords は、申込・届出の案内文で氏名ラベルの括弧内や値が記入方法の
// 説明である行を、辞書に一致しない値を Low で拾う強ラベルが氏名として報告しないことを
// 固定する（自治体・国の案内ページで実測した偽陽性）。辞書に一致しない実在しうる氏名
// （架空の珍しい姓名）は引き続き Low で報告する。値はダミーのみ。
// TestRoleLabelLecturerDirectorSenseiNegatives は 2026-10-30 16:00 に追加した講師（括弧付き）・
// 作品一覧の監督・「先生」行のパターンが、一般語や氏名でない値を報告しないことを固定する（合成値）。
func TestRoleLabelLecturerDirectorSenseiNegatives(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"講師 派遣事業（予定）",   // 空白で 2 語に分かれていない
		"講師 架空 協会（予定）",  // 姓が辞書にない
		"「架空法」監督官庁への届出", // 監督の後が一般語
		"「架空展」監督 指導のもと", // 姓名辞書の完全分割を通らない
		"校長 先生",         // 行に姓名がない
		"担任の 先生",        // 2 語目がひらがなの一般語
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-role-label" {
				t.Errorf("%q: 氏名として検出した（%q）", line, f.Match)
			}
		}
	}
}

func TestPersonNameLowFormWords(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"`)
	for _, line := range []string{
		"氏名（ふりがな）",
		"氏名：団体名・職・氏名",
		"氏名（法人にあっては名称及び代表者の氏名）",
		"氏名（複数名の場合は代表者）",
		"氏名：カタカナで記入",
		"氏名（社名）", // 申込様式の「氏名（社名）」欄の見出し（2026-10-30 実測）
		// 申込フォームの「お名前（かな）」、名簿見出しの「氏名（敬称略）」、届出様式の記入説明
		// （2026-10-30 04:00 実測。「かな」は名として辞書に載るため Medium でも報告していた）
		"お名前（かな）",
		"氏名（カナ）",
		"氏名（敬称略）",
		"氏名(名称及び代表者職氏名)",
		// 空欄の様式で値の位置に次の項目ラベルが来る行と、「氏名（法人」で改行された記入説明
		// （2026-10-30 06:00 実測。「法人」は辞書に一致して Medium で報告していた）
		"氏名：      電話番号：",
		"氏名：　　　住所：",
		"入札者の住所（所在地）、氏名（法人",
		"お名前（フルネーム、フリガナ）、生年月日を入力", // 2026-10-30 16:00 実測
		"ご住所・お名前(ﾌﾘｶﾞﾅ)を明記の上",     // 半角カナの指示語（2026-10-30 18:00 実測）
		"■ 氏名（ペンネーム可）",            // 作品募集の応募欄（2026-10-30 18:00 実測）
		// 2026-10-30 20:00 実測: 申込フォームの「(必須)」「（ニックネーム可）」、照会の「（旧氏、可）」、
		// 緊急連絡先欄の「氏名：　続柄（　）」、入賞者一覧の「学校・氏名：<学校名>　<学年>　<姓名>　さん」の学校名
		"ふりがな(必須) （例：たなか たろう）",
		"お名前(必須)",
		"お名前（ニックネーム可）(必須):",
		"住所、氏名（旧氏、可）、電話番号をお知らせください。",
		"連絡先   氏名：                    続柄（        ） 携帯番号",
		"学校・氏名：架空市立架空小学校　３年",
		"学校・氏名：架空町立架空学園　１年",
		"・担当者名（部署・役職等）", // 問い合わせ案内の記入指示（2026-10-31 00:00 実測の Low の偽陽性）
		// 入力形式・共同利用項目の括弧書き（2026-10-31 02:00 実測の Low の偽陽性）
		"フリガナ（全角）",
		// 資格試験の証明書申請の「氏名（受験時のもの）」（2026-10-31 04:00 実測の Low の偽陽性）
		"氏名（受験時のもの）",
		"氏名（婚姻前のもの）",
		"クラス、カーNo.氏名（ドライバー名）、使用目的を明記", // 走行申込の記入指示（2026-10-31 06:00）
		// 申込様式の記入の指示（2026-10-31 08:00 実測の Low の偽陽性）
		"氏名（署名）",
		"氏名(署名)",
		"氏名（代表）",
		"①氏名（参加人数分）、②年齢、③電話番号をご記載ください。",
		"氏名（会員番号その他管理ID）",
		"入札者の住所（所在地）、氏名（法人名、代表者名）を記入",
		// 申請様式の「氏名（自署）」は自筆で書く欄の指示（2026-10-30 14:00 実測の Low の偽陽性）
		"氏名（自署）",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if strings.HasPrefix(f.RuleID, "person-name") {
				t.Errorf("%q: 氏名として検出した（%s %q）", line, f.RuleID, f.Match)
			}
		}
	}
	// 決算短信の表紙の「(氏名)」欄は、姓が辞書にない空白区切りの 2 語も Low で報告する
	// （2026-10-30 14:00 実測の見逃し。値は辞書にない架空の語）。プレースホルダは報告しない。
	assertRules(t, d.ScanLine("f.txt", 1, "問合せ先責任者 (役職名) 取締役  (氏名) 架空 一郎   (TEL) 00-0000-0000"), "person-name-role-label")
	for _, f := range d.ScanLine("f.txt", 1, "代表者 (役職名) 代表取締役社長  (氏名) 未定 未定") {
		if strings.HasPrefix(f.RuleID, "person-name") {
			t.Errorf("プレースホルダを氏名として検出した（%s %q）", f.RuleID, f.Match)
		}
	}
	assertRules(t, d.ScanLine("f.txt", 1, "氏名：山田 太郎"), "person-name")
}

// TestHonorificWordCompounds は、敬称アンカー（様・さん・氏・殿）と同じ字を含む一般語
// （多様性・編さん・炊さん・両殿下・夫婦別氏・〜氏遺跡・〜氏庭園・自治体名 + 様・社殿/本殿/御殿・
// 沈殿・殿ケ谷・さんぽ・故人の「故・〜氏」）を高再現率の
// person-name-high-recall が氏名として報告しないことを固定する（県・市の公開ページで
// 実測した偽陽性）。「本多様」「喜多さん」のような姓 + 敬称と、名を含む「<宮家>妃<名>殿下」は引き続き報告する。値はダミーのみ。
func TestHonorificWordCompounds(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"

[rules]
high_recall = true
`)
	for _, line := range []string{
		"生物多様性の保全",
		"総合企画部多様性社会推進課",
		"県史編さんだより",
		"野外炊さん体験",
		"女王殿下の御来県",
		"皇族各殿下の御健勝",
		"選択的夫婦別氏制度",
		"架空朝倉氏遺跡の保存",
		"西山氏庭園の公開",
		// 2026-10-30 実測: 自治体名 + 敬称、殿を含む建物・地名、さんぽ、故人
		"北九州市様にご導入いただきました",
		"兵庫県様との協定",
		"横須賀市さんとの連携",
		"荒川さんぽ",
		"架空東照宮社殿特別公開",
		"架空神社本殿",
		"川越城本丸御殿",
		"静岡県御殿場市",
		"同町殿ヶ谷の調査",
		// 2026-11-11 実測: 「殿」を含む実在の町字名。姓名辞書の SudachiDict 追加分で「一乗寺」「大聖寺」が
		// 姓になり、町名の頭が宛名の「<姓>殿」に見えるようになった。
		"一乗寺払殿町",
		"所在地（大聖寺殿町）",
		"浄水場沈殿池清掃",
		"故・山田太郎氏",
		// 2026-10-30 04:00 実測: 立場を表す一般語 + 敬称、法人格が前に付く組織名 + 様
		"株主様向けイベントのご案内",
		"個人投資家様向けオンライン会社説明会",
		"里親さんを知る日",
		"株式会社架空建設様から寄附をいただきました",
		// 2026-10-30 06:00 実測: 広報紙名「広報さん…」、子供さん、サンタさん
		"広報さんむ 10月号",
		"子供さんの健康相談",
		"サンタさんがやってくる",
		"足利尊氏の生涯を学ぶ講座", // 歴史上の人物（名の末字が「氏」）
		// 2026-10-30 08:00 実測: 立場を指す一般語・団体名 + 敬称、「様子」、学年付きの範囲
		"出荷農家さん募集中",
		"嫁入り舟の「架空花嫁さん」募集",
		"妊婦さんや産婦さんの健康",
		"架空神社宮司さんによる解説",
		"架空市災害協力会様に感謝状を贈呈しました",
		"旧山田印刷さんのところを整備しました",
		"5年間様子を見た中で",
		"2年担任さんへ", // 学年 + 2 字の一般語（学年の後は 3 字以上だけ拾う）
		"3年生徒会さんの発表",
		// 2026-10-30 10:00 実測: 社殿の名前（中央殿・右脇殿）と「市町村さん」
		"中央殿・右脇殿・左脇殿の3棟",
		"市町村さんの方から意見がありました",
		// 2026-10-30 14:00 実測: 立場・続柄を指す一般語 + 敬称、工場・販売店（事業所）+ 様
		"法人・事業主様の不動産のご相談",
		"対象株主様へのご案内",
		"新TVCM「義姉さんの家」篇",
		"架空紡績(株) 架空川工場様　隣接地",
		"販売店様向けサービス",
		"売主様にお手間もご負担も掛けません",
		"ページをご覧ください（架空製紙連合会様HPより）",
		// 2026-10-30 16:00 実測: 組織・職業・立場を指す一般語 + 敬称と、「源氏」の「氏」
		"企業様・団体様の販促イベント",
		"放送局様などの公開録画イベント",
		"参加企業様の一覧",
		"神父様、ありがとうございました",
		"声優さんによる読み聞かせ",
		// 2026-10-30 18:00 実測: 社殿名 + 殿、神仏・歴史上の天皇の尊称 + 様、立場・続柄の一般語 + さん、「杜氏」
		"祖霊殿内には納骨壇を設けています",
		"架空神社 祖霊殿（納骨堂）",
		"参集殿・宝物殿・神楽殿",
		"架空院霊明殿に安置",
		"架空杜氏の受け継がれた技術",
		"聖天様や不動明王様が祀られる",
		"菅公様（天神様）の合祀記念祭",
		"架空天皇様が都をお造りになりました",
		"秘仏毘沙門天様とご縁を深め",
		"檀家さんはもちろんのこと",
		"叔父さんの家",
		"氏神様にお参りします",
		"書店様向けのご案内",
		// 2026-10-30 20:00 実測: 取引先・続柄の一般語 + 敬称、時代劇の通称 + 様、「<市>立殿<地名>小学校」
		"加盟店さんこんにちは！",
		"息子さんが通い",
		"黄門様も会員のカード",
		// 2026-10-30 22:00 実測: 神仏・聖職の尊称、職業・取引先・施設・神社の名称、幼稚園のクラス名 + 敬称
		"観音様のお年夜",
		"大黒様のお歳夜",
		"教皇様にもお会いできる",
		"職人さんの謡曲教室",
		"飲食店様からのお問い合わせ",
		"別途作家様への申請をご案内します",
		"架空刑務所さんとの官学連携事業",
		"大丈夫桃組さんの分も掘ってきてあげる",
		"架空川上神社下社様 例祭",
		// 2026-10-31 00:00 実測: 文書館の近世文書目録の院号・戒名・官職名、「新撰姓氏録」、
		// 施設名 + さん、「伏魔殿」
		"架空院様五拾回御忌御法事之節御香奠等之儀",
		"架空寺架空院様架空院様御霊前御取繕御修復御用",
		"架空院殿直指宗心居士",
		"山田主殿頭御代替之御祝儀以使者差上候段覚",
		"架空殿内文庫の目録データ",
		"２６７－００３０           4       新撰姓氏録",
		"架空記念館さんのご協力により",
		"架空市博物館様より資料をお借りしました",
		"黒石藩藩主は伏魔殿・おけら長屋に送り込む",
		// 2026-10-31 02:00 実測: 宗教団体・道の駅・住宅会社のサイトの立場・神の尊称 + 敬称と社殿名
		"架空教の教主様のお言葉",
		"お1家族様につき1枚限り",
		"施工店様向けの説明会",
		"月日御両神様のご守護",
		"御神殿の前で参拝する",
		"架空市立殿田小学校の児童が施設見学に訪れました。",
		"代理人様の場合は代理人確認書類",
		"将軍様の包囲網",
		"〔講演会〕白描源氏絵の美",
		// 2026-10-31 04:00 実測: 祭り・アリーナ・和菓子店のサイトの「氏子」「大さん橋」と、取引先・神・皇族の尊称 + 敬称
		"架空神社氏子青年崇敬会",
		"架空地区氏子の皆さんが参加",
		"架空港大さん橋ふ頭ビル",
		"同業他社さんとのお付き合い",
		"大国様の御神徳",
		"親王様はその句を詠まれ",
		// 2026-10-31 06:00 実測: 競艇場・キャンプ場・天文台・企業のサイトの「殿堂」、人数 + 名様、取引先・立場の一般語 + 敬称
		"架空殿堂選考委員会を開催",
		"二名様からのご利用となります",
		"３名様まで",
		"教育機関様専用ご注文用紙",
		"取扱店様一覧",
		"各社様のご協力",
		"生徒さんがデザインした",
		"架空中学校生徒さん制作のポスター",
		"風邪様症状の発生",
		// 2026-10-31 08:00 実測: 治水施設・霊屋・遺跡・商店街・ウェブコミック・不動産のサイトの
		// 建物名の「殿」、通りの名前、物語の呼び名と一般語 + 敬称
		"地下神殿コース 55分",
		"防災地下神殿を見学",
		"架空鳳殿では秋の特別公開を",
		"架空鳳殿特別御開帳",
		"架空応殿副葬品の調査",
		"平城宮第一次大極殿院",
		"架空乃木さん通り商店街",
		"溺愛彼氏と私",
		"取引態様",
		"竜神様に奉納",
		"魔王様の城",
		"王子様専用",
		"女王様の忠犬",
		"住人さんたちが集まり",
		"御愁傷様でした",
		"地方自治体様向け",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-high-recall" {
				t.Errorf("%q: 氏名として検出した（%q）", line, f.Match)
			}
		}
	}
	for _, line := range []string{"本多様より御連絡がありました", "喜多さんに確認した", "架空宮妃花子殿下の御来県",
		"山田源氏の新しい作品集", // 名が「源」の「<姓>源 氏」は「源氏」の除外に当たらない（2026-10-30 16:00）
		"山本殿", "交通事故 山田太郎様", "中村様",
		"山田太郎氏子育て講演会",            // 「氏子」の除外は「<姓><名>氏」+「子育て」に当たらない（2026-10-31 04:00）
		"山田名様",                   // 人数の除外は数字 + 「名」だけ（2026-10-31 06:00）
		"山田太郎殿", "鈴木 花子殿", "佐藤殿", // 宛名の殿は辞書の姓・姓名なら残す（2026-10-31 08:00）
		"高橋凛々殿",                      // 名が辞書に無くても「<姓><名>殿」は残す
		"代表取締役   德架正和殿", "理事長 德架正和殿", // 職名の直後の宛名は姓が辞書に無くても残す（2026-10-31 20:00）
	} {
		found := false
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-high-recall" {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: 姓 + 敬称を検出しなかった", line)
		}
	}
}

// TestHonorificGradePrefixBoundary は「6年生<姓><名>さん」「2年<姓><名>さん」で、学年表記を
// 値に含めず氏名だけを報告することを確かめる（2026-10-30 08:00 実測の範囲の誤り。以前は
// 「年生山田太郎」を報告していた）。
func TestHonorificGradePrefixBoundary(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"

[rules]
high_recall = true
`)
	for _, tc := range []struct{ line, want string }{
		{"架空小学校6年生山田太郎さんが訪れました", "山田太郎"},
		{"2年鈴木花子さんの作品", "鈴木花子"},
	} {
		var got []string
		for _, f := range d.ScanLine("f.txt", 1, tc.line) {
			if f.RuleID == "person-name-high-recall" {
				got = append(got, f.Match)
			}
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%q: got %q, want [%q]", tc.line, got, tc.want)
		}
	}
}

// TestHonorificTitlePrefixBoundary は「<町名>町長<姓><名>様」「委員長<姓><名>氏」で、職名を値に
// 含めず氏名だけを報告することを確かめる（2026-10-30 10:00 実測の範囲の誤り）。
func TestHonorificTitlePrefixBoundary(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"

[rules]
high_recall = true
`)
	for _, tc := range []struct{ line, want string }{
		{"架空町長山田太郎様", "山田太郎"},
		{"（委員長鈴木一郎氏）", "鈴木一郎"},
	} {
		var got []string
		for _, f := range d.ScanLine("f.txt", 1, tc.line) {
			if f.RuleID == "person-name-high-recall" {
				got = append(got, f.Match)
			}
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%q: got %q, want [%q]", tc.line, got, tc.want)
		}
	}
	// 「株式会社長<社名>様」の「社長」は職名ではない（2026-10-30 10:00 の全文書比較で実測した誤検出）。
	for _, line := range []string{"寄付ありがとうございます（株式会社長浜架空電機様）"} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "person-name-high-recall" {
				t.Errorf("%q: unexpected person-name-high-recall %q", line, f.Match)
			}
		}
	}
}

// TestAddressHighRecallNonAddressNumber は、高再現率の住所ルールが例規・告示の番号（<町>条例第 N 号）
// と道路の路線名（<町> N 号線）を住所として報告しないことを確かめる（2026-10-30 10:00 実測の偽陽性。
// 新規分の住所（高再現率）の 15% がこの形だった）。丁目・番を含む番地は従来どおり報告する。
// 自治体名は公開情報で、個人を識別しない。
func TestAddressHighRecallNonAddressNumber(t *testing.T) {
	d := newDetector(t, `min_confidence = "low"

[rules]
high_recall = true
`)
	for _, line := range []string{
		"大槌町告示第120号",
		"令和6年小豆島町条例第１１号",
		"市道長島町252号線の改良",
		"福生市議会だより第248号",
		"富岡町暴力団排除条例第2条第3号",
	} {
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "jp-address-high-recall" {
				t.Errorf("%q: unexpected %s %q", line, f.RuleID, f.Match)
			}
		}
	}
	for _, line := range []string{"長島町1丁目2番3号", "大井町金子123番地"} {
		found := false
		for _, f := range d.ScanLine("f.txt", 1, line) {
			if f.RuleID == "jp-address-high-recall" {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: jp-address-high-recall not reported", line)
		}
	}
}

// TestServiceAccountEmailNotDetected は、Google Cloud のサービスアカウントの
// メールアドレス（ドメインが gserviceaccount.com またはそのサブドメイン）を、
// どのモード（low / medium / high-recall / 名簿ファイル判定を含む全 opt-in）でも
// 個人情報として報告しないことを固定する。ローカル部のプロジェクト番号
// （マイナンバーの検査数字を満たす 12 桁を含む）も数値ルールとして報告しない。
// 一方、個人のアドレス（home.arpa・サブドメイン・+タグ）と、
// 末尾一致しない似たドメインは従来どおり検出する。値はすべて架空。
func TestServiceAccountEmailNotDetected(t *testing.T) {
	modes := map[string]string{
		"low":         `min_confidence = "low"`,
		"medium":      ``,
		"high-recall": "[rules]\nhigh_recall = true",
		"all-opt-in":  "min_confidence = \"low\"\n[rules]\nhigh_recall = true\nname_roster = true",
	}
	sa := []string{
		"deploy-bot@kairo-proj-482913.iam.gserviceaccount.com",
		"123456789018-compute@developer.gserviceaccount.com",
		"service-987654321093@gcp-sa-pubsub.iam.gserviceaccount.com",
		"service-400000000009@compute-system.iam.gserviceaccount.com",
		"kairo-proj-482913@appspot.gserviceaccount.com",
		"300000000012@cloudbuild.gserviceaccount.com",
		"runner@gserviceaccount.com",
		"Deploy-Bot@Kairo-Proj.IAM.GServiceAccount.COM",
		"サービスアカウント: deploy-bot@kairo-proj-482913.iam.gserviceaccount.com",
		"メール：123456789018-compute@developer.gserviceaccount.com",
		"担当者メール service-987654321093@gcp-sa-cloudbuild.iam.gserviceaccount.com",
		`"client_email": "taro-yamada@kairo-proj.iam.gserviceaccount.com",`,
		"member: serviceAccount:runner@kairo-proj.iam.gserviceaccount.com",
		"gcloud iam service-accounts keys create key.json --iam-account=runner@kairo-proj.iam.gserviceaccount.com.",
		"やまだ@kairo-proj.iam.gserviceaccount.com",
	}
	personal := []string{
		"taro.yamada@mail.home.arpa",
		"taro.yamada+gcp@mail.home.arpa",
		"t-yamada@home.arpa",
		"hanako.sato@home.arpa",
		// 似たドメイン（後ろに続く・ラベルの途中・TLD 違い・ドメイン名に含むだけ）
		"deploy@kairo-proj.gserviceaccount.com.evil.home.arpa",
		"deploy@xgserviceaccount.com",
		"deploy@gserviceaccount.co",
		"deploy@gserviceaccount.com-mail.home.arpa",
		"gserviceaccount.com.taro@mail.home.arpa",
	}
	for name, toml := range modes {
		t.Run(name, func(t *testing.T) {
			d := newDetector(t, toml)
			for _, line := range sa {
				if fs := d.ScanLine("f.txt", 1, line); len(fs) != 0 {
					t.Errorf("%q: findings = %v, want none", line, ruleIDs(fs))
				}
			}
			for _, line := range personal {
				assertRules(t, d.ScanLine("f.txt", 1, line), "email-address")
			}
			// 同じ行にサービスアカウントと個人のアドレスがあれば、個人のほうだけを報告する。
			fs := d.ScanLine("f.txt", 1, "連絡先 taro.yamada@mail.home.arpa / SA: deploy-bot@kairo-proj.iam.gserviceaccount.com")
			if len(fs) != 1 || fs[0].Match != "taro.yamada@mail.home.arpa" {
				t.Errorf("mixed line: findings = %+v, want only taro.yamada@mail.home.arpa", fs)
			}
			// 日本語ローカル部（high-recall の email-address-eai）も個人ドメインなら検出する。
			if strings.Contains(toml, "high_recall") {
				assertRules(t, d.ScanLine("f.txt", 1, "やまだ@home.arpa"), "email-address-eai")
			}
		})
	}
}

// TestServiceAccountEmailSpans は insideServiceAccountEmail の境界判定を固定する。
func TestServiceAccountEmailSpans(t *testing.T) {
	cases := []struct {
		line, m string
		want    bool
	}{
		{"id 300000000012@cloudbuild.gserviceaccount.com", "300000000012", true},
		{"a@b.iam.gserviceaccount.com, 300000000012", "300000000012", false},
		{"300000000012@cloudbuild.gserviceaccount.com.evil.home.arpa", "300000000012", false},
		{"300000000012@xgserviceaccount.com", "300000000012", false},
		{"300000000012@gserviceaccount.co", "300000000012", false},
		{"@gserviceaccount.com 300000000012", "300000000012", false},
		{"x@.gserviceaccount.com", "x", false},
		{"末尾ピリオド x@p.iam.gserviceaccount.com.", "x@p.iam.gserviceaccount.com", true},
		{"担当: やまだ@kairo-proj.iam.gserviceaccount.com", "やまだ", true},
		{"担当: やまだ@kairo-proj.iam.gserviceaccount.com", "担当", false},
	}
	for _, c := range cases {
		s := strings.Index(c.line, c.m)
		if got := insideServiceAccountEmail(c.line, s, s+len(c.m)); got != c.want {
			t.Errorf("insideServiceAccountEmail(%q, %q) = %v, want %v", c.line, c.m, got, c.want)
		}
	}
}

// TestMergeExternalFindingsDropsServiceAccountEmail は、モデル・外部レコグナイザの
// 候補がサービスアカウントのアドレスの内部に収まる場合も報告しないことを固定する。
func TestMergeExternalFindingsDropsServiceAccountEmail(t *testing.T) {
	d := newDetector(t, "")
	content := "SA: 300000000012@cloudbuild.gserviceaccount.com\nmail: 300000000012@home.arpa\n"
	cands := []external.Candidate{
		{File: "f.go", RuleID: "jp-my-number-external", Line: 1, Column: 5, Length: 12, Confidence: "high"},
		{File: "f.go", RuleID: "email-address-external", Line: 1, Column: 5, Length: 43, Confidence: "high"},
		{File: "f.go", RuleID: "jp-my-number-external", Line: 2, Column: 7, Length: 12, Confidence: "high"},
	}
	// 日本語のローカル部をモデルが人名とみなした場合も棄却する。
	content += "SA: やまだ@kairo-proj.iam.gserviceaccount.com\n"
	cands = append(cands, external.Candidate{File: "f.go", RuleID: "person-name-external", Line: 3, Column: 5, Length: 3, Confidence: "high"})
	got := d.MergeExternalFindings("f.go", content, nil, cands)
	if len(got) != 1 || got[0].Line != 2 {
		t.Fatalf("got = %+v, want only the line-2 candidate", got)
	}
}

// TestServiceAccountEmailDroppedReason は、サービスアカウントのアドレス内部の
// 数値一致が service-account-email として棄却記録されることを確認する。
func TestServiceAccountEmailDroppedReason(t *testing.T) {
	d := newDetector(t, "")
	d.CollectDropped(true)
	assertRules(t, d.ScanLine("f.txt", 1, "300000000012@cloudbuild.gserviceaccount.com"))
	dropped := d.TakeDropped()
	if _, ok := findDropped(dropped, "jp-my-number", DropReasonServiceAccountEmail); !ok {
		t.Fatalf("service-account-email が記録されていない: %+v", dropped)
	}
}

// 2026-10-31 20:00 の回: Pro の匿名化評価（challenge）で見逃していた形と、
// 出荷番号の一部を被保険者番号と誤検出していた形を合成した例で固定する。
// 値は自己走査で検出されないよう分割して組み立てる（すべて架空）。
func TestApplicantLabelAndIDLabelGuards20261031(t *testing.T) {
	d := newDetector(t, "")
	sur, given := "鈴"+"木", "由"+"美"
	tests := []struct {
		name, content string
		want          []string
	}{
		{"申請者 + 空白 + 姓名", "申請者 " + sur + " " + given, []string{"person-name"}},
		{"届出人 + コロン", "届出人：" + sur + " " + given, []string{"person-name"}},
		{"お客様氏名 + 1 文字の姓 + ひらがなの名", "お客様氏名：林 " + "ひな" + "た 様", []string{"person-name"}},
		{"申請者 + 一般語", "申請者 各位", nil},
		{"申請者 + 本人", "申請者 本人", nil},
		{"申請者 + 市町村名", "毎年 申請者 中川" + "町", nil},
		{"申請者 + 字間を空けた項目名", "申請者 所 在 地", nil},
		{"申請者 + 空白を並べた表組み", "申請者      " + sur + " " + given, nil},
		{"申請者 + 姓名 + 様", "申請者 " + sur + " " + given + " 様", []string{"person-name"}},
		{"年金番号の次の行に注文", "基礎年金番号：" + "7034-30" + "4059\n注文の控えは別に送ります。", []string{"jp-pension-number"}},
		{"口座番号の次の行に伝票（従来どおり棄却）", "口座番号: " + "12345" + "67\n伝票番号です", nil},
		{"空白区切りの免許証番号", "免許証番号 " + "5649 0078 30" + "71", []string{"jp-drivers-license"}},
		{"空白区切りの西暦の並び", "免許の更新 2023 2024 2025 年度", nil},
		{"出荷番号の一部（被保険者番号の次の行）", "被保険者証を同封します\n出荷番号 A-" + "2026" + "1105-0042 の荷物", nil},
		{"数字で始まる記号-番号は従来どおり", "被保険者証 記号 1234-" + "2345" + "6789", []string{"jp-health-insurance"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, d.ScanContent("f.txt", tt.content), tt.want...)
		})
	}
}

// TestParticleHonorificAndCommonNounGuards20261031 は 2026-10-31 20:00 の回に公開文書で実測した
// 見逃し・誤検出を合成データで固定する（実在の氏名・文書は使わない）。
//   - 見逃し: ひらがな（助詞・活用語尾）に地続きの「…のある<姓><名>氏より」。氏名は個人情報保護法
//     2 条 1 項の「特定の個人を識別することができるもの」に当たるため、高再現率モードで拾う。
//   - 誤検出: 「鳳凰文様」（模様の一般語）、「檀信徒様」（寺の信者の総称）、「水神様」（神の尊称）、
//     掲示板の「分析さん」（投稿の内容から付けた呼び名）、「氏名（英語表記で入力）」「氏名(学年)」
//     （記入の指示）。どれも特定の個人を識別しないため、報告しない。
func TestParticleHonorificAndCommonNounGuards20261031(t *testing.T) {
	hr := newDetector(t, "min_confidence = \"low\"\n[rules]\nhigh_recall = true\n")
	sur, given := "鈴"+"木", "一"+"郎"
	tests := []struct {
		name, content string
		want          []string
	}{
		{"ひらがなに地続きの姓名 + 氏", "ゆかりのある" + sur + given + "氏より寄贈", []string{"person-name-high-recall"}},
		// 「の<姓><名>さんが」は 2026-11-12 から既定の person-name-role-label が拾う（重なりの解消で既定ルールが残る）。
		{"助詞の後の姓名 + さん", "研究科の" + sur + given + "さんが受賞", []string{"person-name-role-label"}},
		{"助詞の後の姓名 + さん（見出し）", "研究科の" + sur + given + "さん受賞", []string{"person-name-high-recall"}},
		{"ひらがなの後の一般語 + 様（姓名に分割できない）", "これは見本品様式です", nil},
		// 姓と名の間に空白がある形は、既定の person-name-role-label が拾う。
		{"名の末字が文の 2 字 + 様", sur + "　美" + "文様", []string{"person-name-role-label"}},
		{"姓名 + 文 + 様", sur + "博" + "文様", []string{"person-name-high-recall"}},
		{"模様の文様", "鳳凰文様の大皿", nil},
		{"檀信徒様", "檀信徒様へのお知らせ", nil},
		{"水神様", "境内の水神様をお祀り", nil},
		{"掲示板の呼び名", "分析さんの投稿", nil},
		{"氏名（英語表記で入力）", "氏名（英語表記で入力）", nil},
		{"氏名(学年)", "氏名(学年)", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, hr.ScanContent("f.txt", tt.content), tt.want...)
		})
	}
}

// TestRosterSpacedAndFamilyHonorificGuards20261101 は 2026-11-01 08:00 の回に公開文書で実測した
// 見逃し・誤検出を合成データで固定する（実在の氏名・文書は使わない）。
//   - 見逃し: 役員名簿の字間を空けた氏名「<県名>知事     <姓> <姓> <名> <名>」、委員名簿の
//     「<姓> <名>（<所属>教授）」、担当欄の「担当：<辞書にない姓>（<よみ>）」、職名も字間を空けた
//     「<県> 知 事   <姓> <名>」、姓が辞書にない「<姓3字> <名> <名>」。法人の役員・委員・
//     担当者の氏名も個人情報保護法 2 条 1 項の「特定の個人を識別することができるもの」に当たる。
//   - 誤検出: 「長男様」「担当さん」「支配人さん」（続柄・職名）、「御眷属様」（神の使い）、
//     「鎌倉殿」（大河ドラマの題名）、「高慢殿下」（漫画の題名）、「名前（姓・名）」
//     「お名前（パスポートの英字名）」（記入の指示）、「担当：総務課（そうむか）」（部署名）。
//     どれも特定の個人を識別しないため、報告しない。
func TestRosterSpacedAndFamilyHonorificGuards20261101(t *testing.T) {
	med := newDetector(t, "")
	hr := newDetector(t, "min_confidence = \"low\"\n[rules]\nhigh_recall = true\n")
	tests := []struct {
		name, content string
		want          []string
	}{
		{"字間を空けた役員名簿の氏名", "評議員         架空県知事     鈴 木 一 郎", []string{"person-name-role-label"}},
		{"字間を空けた事務所長の氏名", "理事        架空県東京事務所長   佐 藤 花 子", []string{"person-name-role-label"}},
		{"空白の幅がまちまちの字間", "◎ 架空県知事          山    田       太   郎   （◎：委員長）", []string{"person-name-role-label"}},
		{"所属括弧が続く委員名簿", "高橋 健太（全国架空教育連盟専門委員長）", []string{"person-name-role-label"}},
		{"委員 + 所属括弧", "委員 田中  美咲（架空大学名誉教授）（座長）", []string{"person-name-role-label"}},
		{"担当：辞書にない姓 + 読み", "担当：架野" + "迫（かのさこ）まで", []string{"person-name-role-label"}},
		{"担当者 + 空白 + 読み", "担当者　　架野" + "迫（かのさこ）", []string{"person-name-role-label"}},
		{"字間を空けた職名の後の氏名", "架 空 県 知 事         山 田 花 子", []string{"person-name-role-label"}},
		{"辞書にない姓 + 辞書の名（字間）", "架空県知事     架 野 迫 " + "太 郎", []string{"person-name-role-label"}},
		{"字間を空けた職名の後の見出し語", "架 空 県 知 事   挨 拶 文 書", nil},
		{"担当：部署名 + 読み", "担当：総務課（そうむか）まで", nil},
		{"担当：業務名 + 読み", "担当：総務（そうむ）", nil},
		{"字間を空けた職名", "東京事務所長   総 務 課 長", nil},
		{"地名 + 所属括弧", "大阪 市（全国市長会会長）", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, med.ScanContent("f.txt", tt.content), tt.want...)
		})
	}
	negs := []string{
		"喪主の長男様と長女様にご挨拶",
		"担当さんが的確で、支配人さんも親切でした。",
		"お犬さま・御眷属様と親しまれ",
		"大河ドラマ「鎌倉殿の13人」の放映に合わせ",
		"ピュア姫×高慢殿下、新婚逆転ラブ！",
		"名前（姓・名）の字画数を判断します",
		"件名には、1）お名前（パスポートの英字名） 2）受験学科名",
	}
	for _, c := range negs {
		t.Run("hr:"+c, func(t *testing.T) {
			assertRules(t, hr.ScanContent("f.txt", c))
		})
	}
}

// TestRosterSpanExcludesHonorific20261101 は、字間を空けた名簿・所属括弧のパターンが敬称まで
// 値に含めないこと（範囲のずれがないこと）を合成データで固定する。
func TestRosterSpanExcludesHonorific20261101(t *testing.T) {
	med := newDetector(t, "")
	tests := []struct{ content, want string }{
		{"架空村長    田中   守   様", "田中   守"},
		{"架空町議会議長     山田    衛 様", "山田    衛"},
		{"高橋 健太氏（架空新聞社論説委員長）", "高橋 健太"},
	}
	for _, tt := range tests {
		t.Run(tt.content, func(t *testing.T) {
			fs := med.ScanContent("f.txt", tt.content)
			if len(fs) != 1 || fs[0].RuleID != "person-name-role-label" || fs[0].Match != tt.want {
				var got []string
				for _, f := range fs {
					got = append(got, f.RuleID+":"+f.Match)
				}
				t.Fatalf("findings = %v, want person-name-role-label:%q", got, tt.want)
			}
		})
	}
}

func TestHeadColonAndLecturerTitle20261101(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"架空県架空市（市長：高橋健太）、架空農協",     // jp-pii-detector:ignore
		"JA 架空（架空市 代表理事組合長：田中美咲）、", // jp-pii-detector:ignore
		"架空県民局（架空市 局長：伊藤直樹）",       // jp-pii-detector:ignore
		"講師：樹木医 山田 太郎",             // jp-pii-detector:ignore
		"講師：弁護士 佐藤花子氏（架空法律事務所）",    // jp-pii-detector:ignore
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line), "person-name-role-label")
	}
	for _, line := range []string{"市長：挨拶", "講師：樹木医 未定"} {
		assertRules(t, d.ScanLine("f.txt", 1, line))
	}
}

func TestShrineAndRetailHonorificFP20261101(t *testing.T) {
	d := newDetector(t, "min_confidence = \"low\"\n"+highRecallTOML)
	for _, line := range []string{
		"庚申さんの縁結び", "地蔵様にお参りいただき", "仁王像様　修繕を終えお戻りになられました",
		"「御堂さんの屋根が見える」", "皆々様を幸せに", "小売店様やホームセンター様など",
		"架空石材店様より蓮をご寄附戴きました",
		"申請者    氏名：                     当日可能連絡先（携帯）：",
	} {
		assertRules(t, d.ScanLine("f.txt", 1, line))
	}
}

func TestFormHintBracketAndDeityHonorificFP20261101Evening(t *testing.T) {
	for _, toml := range []string{"", "min_confidence = \"low\"\n", "min_confidence = \"low\"\n" + highRecallTOML} {
		d := newDetector(t, toml)
		for _, line := range []string{
			"氏名（ヨミガナ）", "名前（事業者名）", "氏名(責任者)", "④ふりがな（全員分）", "お名前(カナ/Alphabet)",
			"大仏様に歌を奉納", "福娘さんの選考", "弁天さんと言えば", "オキツネさん、女性守護", "裏千家様の茶会",
		} {
			assertRules(t, d.ScanLine("f.txt", 1, line))
		}
	}
	// 括弧書きの指示を除いても、実際の氏名の値は従来どおり検出する。
	d := newDetector(t, "min_confidence = \"low\"\n")
	assertRules(t, d.ScanLine("f.txt", 1, "氏名（ヨミガナ）：山田 太郎（ヤマダ タロウ）"), "person-name-role-label") // jp-pii-detector:ignore
}

func TestEmailFollowedByJapanese20261101(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ line, match string }{
		{"お申し込みは hanako@home.arpa宛にお送りください。", "hanako@home.arpa"}, // jp-pii-detector:ignore
		{"【連絡】seminar@home.arpaまでご連絡ください。", "seminar@home.arpa"},  // jp-pii-detector:ignore
		{"窓口 info@home.arpaへ。", "info@home.arpa"},                 // jp-pii-detector:ignore
	}
	for _, tt := range tests {
		fs := d.ScanLine("f.txt", 1, tt.line)
		assertRules(t, fs, "email-address")
		if fs[0].Match != tt.match {
			t.Errorf("match = %q, want %q", fs[0].Match, tt.match)
		}
	}
	// 日本語を含むドメインラベルの途中（EAI の ASCII 部分）は通常のメールとして切り出さない。
	for _, line := range []string{"連絡先: user@home.arpa例え.jp", "user@home.arpa例.jp"} {
		assertRules(t, d.ScanLine("f.txt", 1, line))
	}
}

func TestPostTitleCreditAndRowNames20261101Evening(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct{ line, match string }{
		{"架空大学の渡辺四郎教授が受賞しました", "渡辺四郎"}, // jp-pii-detector:ignore
		{"・中村五郎特任准教授（情報学）", "中村五郎"},    // jp-pii-detector:ignore
		{"山本三郎弁護士が登壇します", "山本三郎"},      // jp-pii-detector:ignore
		{"小林六郎理事長・学長のあいさつ", "小林六郎"},    // jp-pii-detector:ignore
		{"加藤七郎市長と面会", "加藤七郎"},          // jp-pii-detector:ignore
		{"会長 山田太郎", "山田太郎"},            // jp-pii-detector:ignore
		{"施設長佐藤一郎へ花束を贈呈", "佐藤一郎"},      // jp-pii-detector:ignore
		{"プロジェクト代表鈴木次郎とともに", "鈴木次郎"},   // jp-pii-detector:ignore
		{"田中花子［ヴァイオリン］", "田中花子"},       // jp-pii-detector:ignore
		{"高橋 健一［ピアノ］", "高橋 健一"},        // jp-pii-detector:ignore
		{"【作・演出】 伊藤 二郎", "伊藤 二郎"},      // jp-pii-detector:ignore
		{"情報学科 2年 山口太郎", "山口太郎"},       // jp-pii-detector:ignore
		{"架空株式会社：松本十郎", "松本十郎"},        // jp-pii-detector:ignore
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "person-name-role-label")
			if fs[0].Match != tt.match {
				t.Errorf("match = %q, want %q", fs[0].Match, tt.match)
			}
		})
	}
	for _, line := range []string{
		"客員教授が来日", "顧問弁護士に相談", "名誉教授の称号", "前市長と面会", "施設長谷川一郎へ",
		"会長 挨拶", "代表電話へおかけください", "北澤准教授が説明", "架空元会長が保証人に", "長岡京市長・市議会議長", "田原本町長", "設楽町町長", "神戸大学長が来訪", "【会場】 中央公民館", "情報学科 2年 必修科目",
		"株式会社：所在地", "東京交響楽団［管弦楽］", "大学院教授会の議事",
	} {
		t.Run(line, func(t *testing.T) { assertRules(t, d.ScanLine("f.txt", 1, line)) })
	}
}

// 2026-11-02 08:00 の候補 6〜10。値はすべて架空（「架空」を含む団体名・合成の日付）で、
// 実在の文書の値は使わない。
//   - 6: 団体名（庁・税関・保険・生命・新聞の語尾）、新聞社の略称、書式語（本人・連帯保証人・カナ氏名）+ 様/さん/氏
//   - 7: PDF 抽出の康熙部首（⼾ U+2F3E は NFKC だと旧字の 戶 になり、市区町村の辞書に一致しない）
//   - 8: 「さん」が語の一部（さんご、さん + カタカナ語）
//   - 9: 書式欄の括弧書き「お名前（カード名義）」
//   - 10: 入力例「例）<日付>生まれの方」
func TestOrgFormWordHonorificAndExampleFP20261102(t *testing.T) {
	for _, toml := range []string{"", "min_confidence = \"low\"\n", "min_confidence = \"low\"\n" + highRecallTOML} {
		d := newDetector(t, toml)
		for _, line := range []string{
			"架空消防庁様", "架空税関様", "架空生命保険様", "架空日報新聞様", "【知事】産経さん。", "日刊工さん、どうぞ",
			"本人様の確認書類", "連帯保証人様必要書類", "「受験番号+カナ氏名」で保存",
			"東京都江⼾川区様", "⼤同⽣命保険様",
			"地球さんご賞作品集", "「発達凸凹さんフェスタ」",
			"お名前（カード名義）の変更", "お名前(名義)",
			"例）2005年１月５日生まれの方", "例) 2005年1月5日生まれ",
		} {
			t.Run(line, func(t *testing.T) { assertRules(t, d.ScanLine("f.txt", 1, line)) })
		}
	}
	// 個人の氏名 + 敬称と単独の生年月日は従来どおり検出する。
	d := newDetector(t, "min_confidence = \"low\"\n"+highRecallTOML)
	for _, tt := range []struct{ line, rule string }{
		{"山田様からのご依頼", "person-name-high-recall"},   // jp-pii-detector:ignore
		{"田中さんフェスタに参加", "person-name-high-recall"}, // jp-pii-detector:ignore
		{"1985年1月2日生まれの方です", "jp-birthdate"},       // jp-pii-detector:ignore
	} {
		t.Run(tt.line, func(t *testing.T) { assertRules(t, d.ScanLine("f.txt", 1, tt.line), tt.rule) })
	}
}

// 2026-11-02 08:00 の候補 1。会社概要の役員一覧で、姓が辞書にない役員を全モードで取りこぼしていた。
// 姓「鍬形」は辞書にない合成の姓（実在の文書の値ではない）。名は辞書にある一般的な名。
func TestExecTitleRareSurname20261102(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ line, match string }{
		{"代表取締役　鍬形　洋", "鍬形　洋"},       // jp-pii-detector:ignore
		{"取締役　鍬形 孝憲", "鍬形 孝憲"},       // jp-pii-detector:ignore
		{"取締役 鍬形孝憲", "鍬形孝憲"},         // jp-pii-detector:ignore
		{"監査役   鍬形   一郎", "鍬形   一郎"}, // jp-pii-detector:ignore
	} {
		t.Run(tt.line, func(t *testing.T) {
			fs := d.ScanLine("f.txt", 1, tt.line)
			assertRules(t, fs, "person-name-role-label")
			if fs[0].Match != tt.match {
				t.Errorf("match = %q, want %q", fs[0].Match, tt.match)
			}
		})
	}
	// 役職の続き・一般語は氏名にしない。
	for _, line := range []string{
		"取締役 社外 一郎", "取締役会 議事録", "取締役 営業本部長", "代表取締役 就任 挨拶", "取締役 会議資料",
		"監査役 監査報告", "取締役 常務執行役員", "代表取締役 交代のお知らせ",
	} {
		t.Run(line, func(t *testing.T) { assertRules(t, d.ScanLine("f.txt", 1, line)) })
	}
}

// 2026-11-02 20:00 の候補 1・2。担当欄・委員欄の列挙で 2 人目以降（「担当者名」ラベル、スラッシュ区切り、
// 並びの後の補足の括弧、3 人目以降の委員）と、「兼」でつないだ役員の役職名の後の氏名を全ルールモードが
// 取りこぼしていた（モデルは検出）。値はすべてありふれた姓名の架空の組み合わせ（実在の文書の値ではない）。
func TestTantoListAndCompoundExecTitle20261102b(t *testing.T) {
	d := newDetector(t, "")
	matches := func(line string) []string {
		var out []string
		for _, f := range d.ScanLine("f.txt", 1, line) {
			out = append(out, f.Match)
		}
		return out
	}
	for _, tt := range []struct {
		line string
		want []string
	}{
		{"担当：田中、佐藤、鈴木（第一部）", []string{"田中", "佐藤", "鈴木"}},                       // jp-pii-detector:ignore
		{"広報担当：田中 / 鈴木", []string{"田中", "鈴木"}},                                 // jp-pii-detector:ignore
		{"担当者名：田中、佐藤、高橋", []string{"田中", "佐藤", "高橋"}},                          // jp-pii-detector:ignore
		{"編集委員：田中太郎、佐藤花子、鈴木一郎、", []string{"田中太郎", "佐藤花子", "鈴木一郎"}},             // jp-pii-detector:ignore
		{"編集委員：高橋次郎、伊藤三郎、渡辺四郎、山本五郎", []string{"高橋次郎", "伊藤三郎", "渡辺四郎", "山本五郎"}}, // jp-pii-detector:ignore
		{"代表取締役兼社長執行役員　田中 太郎", []string{"田中 太郎"}},                              // jp-pii-detector:ignore
		{"代表取締役 兼 会長 佐藤次郎", []string{"佐藤次郎"}},                                  // jp-pii-detector:ignore
	} {
		t.Run(tt.line, func(t *testing.T) {
			got := matches(tt.line)
			for _, w := range tt.want {
				found := false
				for _, g := range got {
					if g == w {
						found = true
					}
				}
				if !found {
					t.Errorf("missing %q in %q", w, got)
				}
			}
		})
	}
	// 部署名・業務名の列挙、「兼」の後の役職以外の語は氏名にしない。
	for _, line := range []string{
		"担当：総務、経理（第一部）", "広報担当：企画 / 広報", "代表取締役兼社長執行役員 営業本部長", "代表取締役 兼 務 解消",
		"編集委員：本年度、次年度、来年度、",
	} {
		t.Run(line, func(t *testing.T) { assertRules(t, d.ScanLine("f.txt", 1, line)) })
	}
}

// 2026-11-10 の公開文書 1,927 件の人手確認で実測した見逃し。職名の後の「<姓> <名>」が行末以外
// （読点・閉じ括弧・敬称）で終わる形（省庁の担当者列挙、大学の記者発表の所属職名の括弧書き、
// 大臣・理事長）を全ルールモードが取りこぼしていた。値はありふれた姓名の架空の組み合わせ。
// 氏名として報告してよいのは姓辞書 + 名辞書に一致する値だけで、職名の後の部署・研究室・業務語は報告しない。
func TestTitledNameList20261110(t *testing.T) {
	d := newDetector(t, "")
	for _, tt := range []struct{ line, want string }{
		{"企画市場局 総務課 課長補佐 田中 太郎、", "田中 太郎"},     // jp-pii-detector:ignore
		{"新技術を開発（工学研究院　教授　佐藤　花子）", "佐藤 花子"},    // jp-pii-detector:ignore
		{"防災大臣　鈴木 一郎", "鈴木 一郎"},                // jp-pii-detector:ignore
		{"法人（理事長 高橋 次郎）は、新規課題を採択した。", "高橋 次郎"}, // jp-pii-detector:ignore
	} {
		t.Run(tt.line, func(t *testing.T) {
			found := false
			for _, f := range d.ScanLine("f.txt", 1, tt.line) {
				if strings.ReplaceAll(f.Match, "　", " ") == tt.want {
					found = true
				}
			}
			if !found {
				t.Errorf("%q を検出できていない", tt.want)
			}
		})
	}
	for _, line := range []string{
		"教授 田中 研究室、", "課長補佐 総務 担当、", "大臣 官房 総務課、", "社長 就任 のお知らせ、",
		"将来様々な分野で活躍する人材を育成します。",
	} {
		t.Run(line, func(t *testing.T) { assertRules(t, d.ScanLine("f.txt", 1, line)) })
	}
}

// TestSectionHeadingNameDefault は、帳票の人物欄の見出し行（患者情報・【申込者情報】
// 等）の次行にある氏名を、高再現率モードなしの既定設定で検出することを確認する。
// 人物でない見出しや辞書を通らない値、見出しから離れた行は拾わない。
func TestSectionHeadingNameDefault(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, content string
		wantLine      int // 0 は検出なし
	}{
		{"患者情報", "処方箋\n\n患者情報\n山田 太郎\n生年月日: なし\n", 4},
		{"隅付き括弧", "【申込者情報】\n佐藤 花子\n", 2},
		{"お届け先", "お届け先情報\n\n鈴木 一郎\n電話番号: なし\n", 3},
		{"記号付き", "■本人情報\n山田 太郎\n", 2},
		{"の確認情報", "委任者の確認情報:\n佐藤 花子\n", 2},
		{"人物でない見出し", "商品情報\n山田 太郎\n", 0},
		{"辞書にない値", "患者情報\n検査結果\n", 0},
		{"組織名", "依頼人情報\n株式会社サンプル\n", 0},
		{"見出しが文中", "以下は患者情報です\n山田 太郎\n", 0},
		{"ignore マーカー", "患者情報\n山田 太郎 jp-pii-detector:ignore\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanContent("form.txt", tt.content)
			if tt.wantLine == 0 {
				assertRules(t, fs)
				return
			}
			assertRules(t, fs, "person-name")
			if fs[0].Line != tt.wantLine || fs[0].Confidence != rule.Medium {
				t.Errorf("finding = line %d %v, want line %d medium", fs[0].Line, fs[0].Confidence, tt.wantLine)
			}
		})
	}
}

// TestCompoundPersonNameLabels は、「相談者氏名」「世帯主氏名」のような人物語＋氏名の
// 複合ラベル、名義欄、「申立人姓」を氏名ラベルとして扱うことを確認する。
func TestCompoundPersonNameLabels(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"相談者氏名: 山田 太郎",
		"世帯主氏名：佐藤 花子",
		"振込先名義: 鈴木 一郎",
		"返金先名義: 山田 太郎",
		"申立人姓: 佐藤",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line), "person-name")
	}
	for _, line := range []string{
		"振込先名義: 株式会社サンプル",
		"相談者氏名: 未定",
		"会社氏名欄の説明",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line))
	}
}

// TestBirthdateProseAndSuffix は、地の文の「生年月日は〜」と、日付の後置「生」を
// 生年月日として扱い、「日生命」のような語の一部は拾わないことを確認する。
func TestBirthdateProseAndSuffix(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"申込者の生年月日は1980年1月29日、年齢は44です。",
		"申込者（昭和44年2月26日生、55歳）",
		"受講者（1990年1月2日生）",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line), "jp-birthdate")
	}
	for _, line := range []string{
		"2024年4月1日生命保険に加入した",
		"2024年4月1日生産開始",
		"生年月日は不明です",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line))
	}
}

// TestHealthInsuranceSymbolNumber は、被保険者証の英数字の記号・番号を検出し、
// 英数字 ID の末尾にある 8 桁を保険者番号として拾わないことを確認する。
func TestHealthInsuranceSymbolNumber(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"被保険者証記号・番号: AB12-345678",
		"被保険者証記号・番号は XY-1234、公費負担者番号は別紙",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line), "jp-health-insurance")
	}
	for _, line := range []string{
		"被保険者証記号・番号: AB-CD",
		"記号・番号: AB12-345678",
		"患者ID: N9U23025380 の保険者番号は別紙",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line))
	}
}

// TestBirthdateProseRangeRejected は、案内文で対象期間の端を述べる「生年月日は〜から」
// 「〜以前の方」を生年月日として拾わないことを確認する。
func TestBirthdateProseRangeRejected(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"対象者は生年月日は平成17年4月2日から平成18年4月1日までの方です。",
		"生年月日は昭和30年4月1日以前の方が対象です。",
		"平成2年4月2日生まれ以降の方",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line))
	}
}

// TestSectionHeadingNameDiff は、diff 走査でも見出し行の次行の氏名を検出し、
// 値が文脈行（変更なし）に乗るときは報告しないことを確認する。
func TestSectionHeadingNameDiff(t *testing.T) {
	d := newDetector(t, "")
	added := d.ScanDiffHunk("form.txt", []DiffLine{
		{Text: "患者情報", Added: false},
		{Text: "山田 太郎", Added: true},
	})
	assertRules(t, added, "person-name")
	context := d.ScanDiffHunk("form.txt", []DiffLine{
		{Text: "患者情報", Added: true},
		{Text: "山田 太郎", Added: false},
	})
	assertRules(t, context)
}

// TestContractPartyNames は契約書の当事者欄と前文の氏名（乙: / である / 以下「甲」 / との間）を
// 検出し、法人名・一般語・単独の姓名辞書一致は拾わないことを確認する。
func TestContractPartyNames(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"乙: 山田 太郎",
		"受託者: 佐藤 花子",
		"本契約は、雇用主である株式会社サンプル（以下「甲」という）と、従業員である鈴木 一郎（以下「乙」という）との間において",
		"本契約は、委託者である山田 太郎と株式会社サンプルは",
		"山田 太郎と有限会社サンプルとの間で、以下の通り契約する。",
		"申請者である 佐藤 花子 様の口座へ振り込みます。",
	} {
		fs := d.ScanLine("a.txt", 1, line)
		if len(fs) != 1 || fs[0].RuleID != "person-name-role-label" {
			t.Errorf("%q: findings = %v, want one person-name-role-label", line, ruleIDs(fs))
		}
	}
	for _, line := range []string{
		"甲: 株式会社サンプル",
		"乙: 別途協議",
		"甲乙協議のうえ定める。",
		"養子と養親及びその血族との間においては、",
		"受託者: 有限会社サンプル",
	} {
		assertRules(t, d.ScanLine("a.txt", 1, line))
	}
}

// TestStrongLabelSpacedOneSideDict は、強いラベルの直後で空白により 2 語に分かれた氏名を、
// 姓か名の片側が辞書にあれば medium で検出し、辞書に無い一般語の 2 語は medium にしないことを確認する。
func TestStrongLabelSpacedOneSideDict(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanLine("a.txt", 1, "お客様名: 架空 太郎")
	if len(fs) != 1 || fs[0].RuleID != "person-name" || fs[0].Confidence != rule.Medium {
		t.Fatalf("findings = %v, want one medium person-name", ruleIDs(fs))
	}
	for _, line := range []string{
		"氏名: 担当医師 確認済み",
		"氏名: 山田 様",
		"氏名: 株式会社 サンプル",
		"名前: 開発 環境",
		"担当者名: 営業 一課",
		"口座名義: 普通 預金",
		"お名前: 記入 例",
		"氏名: 本人 確認",
		"会員名: 一般 会員",
		"振込先名義: 当社 口座",
		"利用者名: 管理 者",
	} {
		for _, f := range d.ScanLine("a.txt", 1, line) {
			if f.Confidence >= rule.Medium {
				t.Errorf("%q: %s を %v で検出した", line, f.RuleID, f.Confidence)
			}
		}
	}
}

// TestSectionHeadingNameVariants は、見出しの後の項目行の読み飛ばし、当事者欄の見出し
// （甲・乙）、「〜者」だけの見出し、姓か名の片側だけが辞書にある値を確認する。
func TestSectionHeadingNameVariants(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, content string
		wantLine      int
	}{
		{"項目行を挟む", "患者情報\n患者ID: A-0001\n山田 太郎\n", 3},
		{"当事者欄の見出し", "甲\n住所: 東京都千代田区\n佐藤 花子\n", 3},
		{"〜者だけの見出し", "給付対象者\n鈴木 一郎\n", 2},
		{"名だけが辞書にある", "患者情報\n架空 太郎\n", 2},
		{"人名と同形の見出し", "直人\n山田太郎\n", 0},
		{"項目行は 2 行まで", "患者情報\n項目A: 1\n項目B: 2\n項目C: 3\n山田太郎\n", 0},
		{"一般の項目行の次の「姓 名」", "審査受付日: 令和7年1月31日\n山田 太郎\n", 2},
		{"一般の項目行の次の空白なしの値", "備考: なし\n山田太郎\n", 0},
		{"見出しの 2 行先へは伝播しない", "患者情報\n山田 太郎\n佐藤 花子\n", 2},
		{"都道府県名 + 市区町村名", "申立人情報\n山口県 光市\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := d.ScanContent("form.txt", tt.content)
			if tt.wantLine == 0 {
				assertRules(t, fs)
				return
			}
			assertRules(t, fs, "person-name")
			if fs[0].Line != tt.wantLine {
				t.Errorf("line = %d, want %d", fs[0].Line, tt.wantLine)
			}
		})
	}
}

// TestNameLabelOrgValueRejectedAtLow は、名義欄などの強いラベルに続く法人名を、low の候補
// としても報告しないことを確認する（複数行の入力で隣接行の連結走査を通っても同じ）。
func TestNameLabelOrgValueRejectedAtLow(t *testing.T) {
	d := newDetector(t, "min_confidence = \"low\"\n")
	content := "振込先名義: 架空法律事務所\n振込先名義: 架空流通サービス株式会社\n振込先名義: 架空合資会社\n"
	assertRules(t, d.ScanContent("a.txt", content))
}

// TestFormNameEvidenceVariants は、見出しや項目行などの手がかりと組み合わせた氏名の検出
// （項目行の前後・「姓 名。」の行・姓の欄と名の欄の組・同じ文書での再出現・手がかりが
// 二重にそろう場合の辞書に無い氏名）と、その陰性を確認する。値はすべて架空。
func TestFormNameEvidenceVariants(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		name, content string
		want          int // 期待する氏名の検出数
	}{
		{"項目行の直前", "山田 太郎\n生年月日: なし\n", 1},
		{"前置き付きの項目行", "相談者氏名: 架空 架瑠\n相談者連絡先メールアドレス: なし\n", 1},
		{"氏名と句点だけの行", "前文。\n\n山田 太郎。\n\n本文。\n", 1},
		{"姓の欄と名の欄の組", "申立人姓: 山田\n申立人名: 架子\n", 2},
		{"同じ行の姓と名の欄", "患者情報として、姓: 山田、名: 架子、生年月日: なし\n", 2},
		{"同じ文書での再出現", "氏名: 山田 太郎\n\nこのたび、山田 太郎さんは退職します。\n", 2},
		{"見出しと項目行がそろう辞書外の氏名", "患者情報\n架空 架瑠\n生年月日: なし\n", 1},
		{"見出しのみの辞書外の氏名", "患者情報\n架空 架瑠\n", 0},
		{"様式の語の組", "姓: 会議\n名: 資料\n", 0},
		{"様式の「姓 名」", "従業員である姓 名（以下「乙」という）\n", 0},
		{"組織名の当事者", "雇用主である架空法人 事務局（以下「甲」という）と\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := 0
			for _, f := range d.ScanContent("form.txt", tt.content) {
				if strings.HasPrefix(f.RuleID, "person-name") {
					n++
				}
			}
			if n != tt.want {
				t.Errorf("氏名の検出数 = %d, want %d", n, tt.want)
			}
		})
	}
}

// TestProseNameWithRoleOrHonorific は本文の「受講者の<姓> <名>様」「<姓> <名> 様より」
// 「従業員である<姓> <名>（以下「乙」という）」を検出することを確認する。
func TestProseNameWithRoleOrHonorific(t *testing.T) {
	d := newDetector(t, "")
	for _, line := range []string{
		"受講者の山田 太郎様は、全課程を修了しました。",
		"申告者は、佐藤 花子様であり、",
		"山田 太郎 様より提出された届出に基づき",
		"従業員である架空 架瑠（以下「乙」という）との間で",
		"架空市に居住する山田 太郎様であり、",
		"申告者は架空市に居住する 山田 健一様（会員）",
		"架空市に居住する佐藤 修平氏であり、",
	} {
		if fs := d.ScanLine("a.txt", 1, line); len(fs) != 1 {
			t.Errorf("%q: findings = %v, want 1", line, ruleIDs(fs))
		}
	}
	assertRules(t, d.ScanLine("a.txt", 1, "関係者の皆 様へのお知らせ"))
	// 空白なしの敬称は、直前の字と合わせて一般語になる形（仕様・同様・彼氏）を氏名にしない。
	for _, line := range []string{"新 現行仕様の説明", "東 同様に処理する", "林 彼氏と会う"} {
		assertRules(t, d.ScanLine("a.txt", 1, line))
	}
}

// TestNameWithIterationMark は繰り返し記号「ゞ」を含む名（すゞ子）を見出しの次の行で検出することを確認する。
func TestNameWithIterationMark(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("a.txt", "保護者情報\n山田 すゞ子\n")
	if len(fs) != 1 || fs[0].RuleID != "person-name" || fs[0].Line != 2 {
		t.Errorf("findings = %v, want person-name on line 2", fs)
	}
}

// TestSectionNameWithConnectorSurname は辞書にない「ケ」「ノ」「ツ」入りの姓（架ノ関）と辞書にある名の
// 組を見出しの次の行で検出し、名が辞書にない組（架ノ関 公園）は検出しないことを確認する。
func TestSectionNameWithConnectorSurname(t *testing.T) {
	d := newDetector(t, "")
	fs := d.ScanContent("a.txt", "申請者情報\n架ノ関 太郎\n")
	if len(fs) != 1 || fs[0].RuleID != "person-name" || fs[0].Line != 2 {
		t.Errorf("findings = %v, want person-name on line 2", fs)
	}
	if fs := d.ScanContent("a.txt", "申請者情報\n架ノ関 公園\n"); len(fs) != 0 {
		t.Errorf("non-name: findings = %v, want none", fs)
	}
}

// TestUncommonSpacedNameAfterShimeiOrHeading は、姓名辞書に無い「<姓> <名>」を、氏名ラベルの後と
// 見出しの次の行では 2 語とも一般語でなければ検出し、一般語の組（別紙 参照・同上 同上）や
// 「名前:」の後の値は検出しないことを確認する。
func TestUncommonSpacedNameAfterShimeiOrHeading(t *testing.T) {
	d := newDetector(t, "")
	for _, c := range []string{"氏名: 八ツ木 直吉\n", "申請者氏名: 八ツ木 直吉\n", "申請者情報\n八ツ木 直吉\n"} {
		fs := d.ScanContent("a.txt", c)
		if len(fs) != 1 || fs[0].RuleID != "person-name" || fs[0].Match != "八ツ木 直吉" {
			t.Errorf("%q: findings = %v, want one person-name", c, fs)
		}
	}
	for _, c := range []string{"氏名: 別紙 参照\n", "氏名: 同上 同上\n", "氏名: 本人 確認\n", "氏名: 全角 カナ\n",
		"申請者情報\n下記 参照\n", "名前: 開発 環境\n"} {
		for _, f := range d.ScanContent("a.txt", c) {
			if strings.HasPrefix(f.RuleID, "person-name") && f.Confidence >= rule.Medium {
				t.Errorf("%q: unexpected %v", c, f)
			}
		}
	}
}

// TestNameLineBeforeAccountOrIDField は氏名だけの行の次に「個人番号:」「金融機関名:」「住所:」の
// 項目行が続く形を検出し、辞書に無い 2 語の行は検出しないことを確認する。
func TestNameLineBeforeAccountOrIDField(t *testing.T) {
	d := newDetector(t, "")
	for _, next := range []string{"個人番号: 0000", "金融機関名: 架空銀行", "住所: 架空県架空市"} {
		fs := d.ScanContent("a.txt", "返金先として、以下の通り申請いたします。\n\n山田 架瑠\n"+next+"\n")
		if len(fs) != 1 || fs[0].Line != 3 || fs[0].RuleID != "person-name" {
			t.Errorf("next=%q: findings = %v, want person-name on line 3", next, fs)
		}
	}
	fs := d.ScanContent("a.txt", "以下の通り申請いたします。\n\n別紙 参照\n金融機関名: 架空銀行\n")
	for _, f := range fs {
		if strings.HasPrefix(f.RuleID, "person-name") {
			t.Errorf("non-name line detected: %v", f)
		}
	}
}
