package normalize

import (
	"testing"

	"github.com/baneido/jp-pii-detector/internal/testfixtures"
)

func TestLine(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"全角数字", "０１２３４５６７８９", "0123456789"},
		{"全角英字と記号", "ＡＢｃ＠：＝", "ABc@:="},
		{"全角スペース", testfixtures.MustGet(t, "normalize.name_fullwidth_in"), testfixtures.MustGet(t, "normalize.name_fullwidth_out")},
		{"全角ハイフン", testfixtures.MustGet(t, "normalize.fw_phone_in"), testfixtures.MustGet(t, "normalize.fw_phone_out")},
		{"ハイフン類似文字", testfixtures.MustGet(t, "normalize.hyphen_phone_in"), testfixtures.MustGet(t, "normalize.hyphen_phone_out")},
		{"長音記号が数字に隣接", testfixtures.MustGet(t, "normalize.lv_phone_in"), testfixtures.MustGet(t, "normalize.lv_phone_out")},
		{"カタカナ語の長音記号は保持", "サーバー", "サーバー"},
		{"郵便マークは保持", "〒150-0043", "〒150-0043"},
		{"ASCII はそのまま", "hello world 123", "hello world 123"},
		{"行頭の長音記号と数字", "ー123", "-123"},
		{"行末の数字と長音記号", "123ー", "123-"},
		{"数字に隣接しない長音記号は保持", "データー入力", "データー入力"},
		{"SMALL HYPHEN-MINUS", testfixtures.MustGet(t, "normalize.small_hyphen_phone_in"), testfixtures.MustGet(t, "normalize.small_hyphen_phone_out")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Line(tt.in); got != tt.want {
				t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestLineFoldsHalfwidthKatakana は半角カナ（U+FF61-FF9F）を対応する全角カナ・
// 句読点へ折り畳むことを確認する（issue #58 段階 1）。濁点・半濁点（ﾞﾟ）は
// 結合文字 U+3099/U+309A のまま返る（1 ルーン = 1 ルーンの不変条件を保つため、
// 直前の仮名と合成しない）。
func TestLineFoldsHalfwidthKatakana(t *testing.T) {
	const dakuten = "゙"
	const handakuten = "゚"
	tests := []struct{ name, in, want string }{
		{"半角カナ ア行", "ｱｲｳｴｵ", "アイウエオ"},
		{"半角カナ 拗音・促音", "ｷｬｯﾁ", "キャッチ"},
		{"半角カナ 濁点（未合成のまま）", "ｶﾞｷﾞｸﾞｹﾞｺﾞ", "カ" + dakuten + "キ" + dakuten + "ク" + dakuten + "ケ" + dakuten + "コ" + dakuten},
		{"半角カナ 半濁点（未合成のまま）", "ﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟ", "ハ" + handakuten + "ヒ" + handakuten + "フ" + handakuten + "ヘ" + handakuten + "ホ" + handakuten},
		{"半角句読点・中点", "ｱｲｳ｡ｴｵ､ｶｷ･ｸ｢ｹ｣", "アイウ。エオ、カキ・ク「ケ」"},
		{"半角プロロング記号（数字非隣接はー）", "ｻｰﾊﾞｰ", "サー" + "ハ" + dakuten + "ー"},
		{"フリガナラベル（半角カナ）", "ﾌﾘｶﾞﾅ: ﾔﾏﾀﾞ ﾀﾛｳ", "フリ" + "カ" + dakuten + "ナ: ヤマ" + "タ" + dakuten + " タロウ"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Line(tt.in); got != tt.want {
				t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestLineHalfwidthProlongedMarkDigitAdjacency は半角プロロング記号
// （U+FF70）が全角「ー」へ写像された後も、数字隣接時のみ '-' になる既存規則が
// そのまま適用されることを確認する。
func TestLineHalfwidthProlongedMarkDigitAdjacency(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"半角プロロング記号 数字直後", "123ｰ", "123-"},
		{"半角プロロング記号 数字直前", "ｰ123", "-123"},
		// 1 つめの ｰ は前後とも非数字（ー のまま）、2 つめの ｰ は直後が数字（- になる）。
		{"半角プロロング記号 混在", "ｻｰﾊﾞｰ123", "サー" + "ハ" + "゙" + "-123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Line(tt.in); got != tt.want {
				t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestLineHalfwidthKatakanaKeepsRuneCount は半角カナを含む行でも 1 ルーン = 1
// ルーンの不変条件（正規化後の位置が元テキストの位置と一致する）が保たれることを
// 確認する。フィクスチャに依存しない。
func TestLineHalfwidthKatakanaKeepsRuneCount(t *testing.T) {
	for _, in := range []string{
		"ﾌﾘｶﾞﾅ: ﾔﾏﾀﾞ ﾀﾛｳ",
		"住所: ﾄｳｷｮｳﾄ",
		"ｱｲｳｴｵｶﾞｷﾞｸﾞｹﾞｺﾞﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟ",
	} {
		got := Line(in)
		if gotLen, wantLen := len([]rune(got)), len([]rune(in)); gotLen != wantLen {
			t.Errorf("Line(%q) rune count = %d, want %d (元テキストと同じ)", in, gotLen, wantLen)
		}
	}
}

// TestLineHalfwidthKatakanaIsNotASCIIFastPath は半角カナを含む行が ASCII
// ファストパスを通らず、実際に変換されることを確認する（変換対象を含むため
// needsConversion が true を返すはず）。
func TestLineHalfwidthKatakanaIsNotASCIIFastPath(t *testing.T) {
	in := "ｻﾄｳ"
	got := Line(in)
	if got == in {
		t.Errorf("Line(%q) = %q, 半角カナが変換されていない", in, got)
	}
	if got != "サトウ" {
		t.Errorf("Line(%q) = %q, want %q", in, got, "サトウ")
	}
}

func TestLineKeepsRuneCount(t *testing.T) {
	in := testfixtures.MustGet(t, "normalize.postal_addr_in")
	if got, want := len([]rune(Line(in))), len([]rune(in)); got != want {
		t.Errorf("rune count changed: %d != %d", got, want)
	}
}

// 変換不要な行はアロケーションなしで同一文字列を返す（ファストパス）。
func TestLineASCIIFastPathReturnsSameString(t *testing.T) {
	in := "hello world " + testfixtures.MustGet(t, "normalize.fw_phone_out")
	if got := Line(in); got != in {
		t.Errorf("Line(%q) = %q, want unchanged", in, got)
	}
	if testing.AllocsPerRun(10, func() { Line(in) }) != 0 {
		t.Error("ASCII fast path should not allocate")
	}
}

// 変換対象を含まない通常の日本語行もファストパスで割り当てなしに返す
// （漢字・かな・数字非隣接の長音記号類だけの行）。フィクスチャ非依存。
func TestLineJapaneseNoConversionFastPath(t *testing.T) {
	for _, in := range []string{
		"これは普通の日本語の文章です。",
		"サーバーの設定を確認する", // 数字に隣接しない長音記号は保持
		"顧客の連絡先を控える",
		// 半角カナ語（例:「ﾃﾞｰﾀ」）は半角カナ折り畳み（issue #58）により常に
		// 変換対象となるため、ここには含めない（TestLineFoldsHalfwidthKatakana 参照）。
		"アンリ゠ベルクソン", // 片仮名人名の区切り。U+30A0 は数字非隣接のため保持
		"1〜2",       // 波ダッシュは意図的に変換対象外（長音記号類にもハイフン類にも含めない）
	} {
		if got := Line(in); got != in {
			t.Errorf("Line(%q) = %q, want unchanged", in, got)
		}
		if testing.AllocsPerRun(10, func() { Line(in) }) != 0 {
			t.Errorf("変換不要な日本語行は割り当てなしで返すべき: %q", in)
		}
	}
}

// 拡張した 1:1 変換対象（半角/片仮名系の長音記号類・追加ハイフン類・Unicode
// 空白類・不可視文字）を、フィクスチャに依存しない短い非 PII 文字列で検証する。
// 実形式の電話番号・カード番号を使う E2E は internal/detect 側で外部フィクスチャに
// 新キーを追加してから書く（このリポジトリのローカル環境には JP_PII_FIXTURES が
// 無いため、ここでは追加しない）。
func TestLineExpandedConversionTargets(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"半角カナ長音記号（数字隣接）は変換", "1ｰ2", "1-2"},
		// 半角カナ語自体は半角カナ折り畳み（issue #58）により常に全角へ変換される。
		// プロロング記号は数字非隣接のため '-' ではなく全角「ー」のまま
		// （濁点は結合文字 U+3099 のまま未合成。TestLineFoldsHalfwidthKatakana 参照）。
		{"半角カナ長音記号（半角カナ語）は全角へ折り畳まれる", "ﾃﾞｰﾀ", "テ" + "゙" + "ー" + "タ"},
		{"片仮名二重ハイフン（数字隣接）は変換", "1゠2", "1-2"},
		{"片仮名二重ハイフン（人名区切り）は保持", "アンリ゠ベルクソン", "アンリ゠ベルクソン"},
		{"HYPHEN BULLET は無条件変換", "1⁃2", "1-2"},
		{"SMALL EM DASH は無条件変換", "1﹘2", "1-2"},
		{"TWO-EM DASH は無条件変換", "1⸺2", "1-2"},
		{"SOFT HYPHEN はハイフンへ（空白ではない）", "1\u00AD2", "1-2"},
		{"NBSP はスペースへ", "1\u00A02", "1 2"},
		{"EN QUAD はスペースへ", "1\u20002", "1 2"},
		{"HAIR SPACE はスペースへ", "1\u200A2", "1 2"},
		{"NARROW NO-BREAK SPACE はスペースへ", "1\u202F2", "1 2"},
		{"MEDIUM MATHEMATICAL SPACE はスペースへ", "1\u205F2", "1 2"},
		{"ZERO WIDTH SPACE はスペースへ", "1\u200B2", "1 2"},
		{"書字方向の制御文字はスペースへ", "\u202d佐藤\u202c\u200e\u2068a\u2069", " 佐藤   a "}, // jp-pii-detector:ignore（合成ケース）
		{"WORD JOINER はスペースへ", "1\u20602", "1 2"},
		{"ZERO WIDTH NO-BREAK SPACE (BOM) はスペースへ", "1\uFEFF2", "1 2"},
		{"波ダッシュは対象外のまま", "1〜2", "1〜2"},
		// 長音記号連鎖は前方 in-place 走査により内側の要素が既に変換済みの
		// 隣接値（'-'）を見て非数字と判定されるため、両端だけが変換され内側は
		// 「ー」のまま残る。連鎖全体を変換しても数字境界ガード（dg()）を使う
		// ルールの検出結果は変わらないため、これを仕様として固定する。
		{"長音記号連鎖は両端のみ変換（仕様として固定）", "1ーーー2", "1-ー-2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Line(tt.in)
			if got != tt.want {
				t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if gotLen, wantLen := len([]rune(got)), len([]rune(tt.in)); gotLen != wantLen {
				t.Errorf("Line(%q) rune count changed: got %d runes, want %d (1:1 不変条件違反)", tt.in, gotLen, wantLen)
			}
		})
	}
}

func BenchmarkLineJapaneseNoConversion(b *testing.B) {
	line := "顧客の氏名と連絡先をサーバーで管理する設定について"
	b.ReportAllocs()
	for b.Loop() {
		Line(line)
	}
}

func BenchmarkLineASCII(b *testing.B) {
	line := `	if err := json.NewEncoder(w).Encode(resp); err != nil { return err }`
	b.ReportAllocs()
	for b.Loop() {
		Line(line)
	}
}

func BenchmarkLineJapanese(b *testing.B) {
	line := "電話番号：" + testfixtures.MustGet(b, "normalize.fw_lv_phone_bench")
	b.ReportAllocs()
	for b.Loop() {
		Line(line)
	}
}

// TestLineFoldsCJKRadicals は、Word で作成された官公庁 PDF を pdftotext で抽出した
// テキストに混入する康熙部首（U+2F00-2FD5）と CJK 部首補助（U+2E80-2EFF）の一部を
// 統合漢字へ折り畳むことを確認する。「⼤阪」「１丁⽬」のように部首文字が混ざると
// 住所・氏名ルールが一致しなくなる見逃しを実測した。1 ルーン = 1 ルーンの不変条件を保ち、
// 部品としてのみ使われる部首（⺅ 等）と通常の漢字は変換しない。値は非 PII の短い語のみ。
func TestLineFoldsCJKRadicals(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"康熙部首 大・目", "⼤阪１丁⽬", "大阪1丁目"},
		{"康熙部首 戸・青・黄・黒（NFKC の旧字ではなく日本語の字形）", "江⼾川 ⾭森 ⿈色 ⿊田", "江戸川 青森 黄色 黒田"},
		{"康熙部首 木・月・山・田", "⽊⽉⼭⽥", "木月山田"},
		{"部首補助 長・西・青", "⻑⻄⻘", "長西青"},
		{"部品専用の部首は保持", "⺅⻖", "⺅⻖"},
		{"統合漢字はそのまま", "大阪市長", "大阪市長"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Line(tt.in)
			if got != tt.want {
				t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if gotLen, wantLen := len([]rune(got)), len([]rune(tt.in)); gotLen != wantLen {
				t.Errorf("Line(%q) rune count changed: got %d runes, want %d (1:1 不変条件違反)", tt.in, gotLen, wantLen)
			}
		})
	}
	// 康熙部首 214 字はすべて 1 ルーンの統合漢字へ変換される。
	for r := rune(0x2F00); r <= 0x2FD5; r++ {
		got := []rune(Line(string(r)))
		if len(got) != 1 || got[0] == r || isRadical(got[0]) {
			t.Errorf("Line(%U) = %q: 統合漢字へ変換されていない", r, string(got))
		}
	}
}

// TestLineFoldsColonVariants は、縦書き用のコロン「︓」（U+FE13）と小字形のコロン「﹕」（U+FE55）が半角コロンに
// なり、ルーン数が変わらないことを確認する（PDF から取り出したプレスリリースの「代表取締役社長︓<氏名>」で、
// ラベルつきのパターンが外れていた。2026-12-13 に実測）。
func TestLineFoldsColonVariants(t *testing.T) {
	in := "本社︓東京都 代表﹕氏名"
	got := Line(in)
	if want := "本社:東京都 代表:氏名"; got != want {
		t.Errorf("Line(%q) = %q, want %q", in, got, want)
	}
	if len([]rune(got)) != len([]rune(in)) {
		t.Errorf("rune count changed: %d -> %d", len([]rune(in)), len([]rune(got)))
	}
}

// TestLineFoldsCompatIdeographs は、CJK 互換漢字（「塚」U+FA10、「神」U+FA19 など）が対応する統合漢字になり、
// ルーン数が変わらないことを確認する（古い文字コードから変換した Web ページの氏名で、姓名辞書に通らなかった。
// 2026-12-14 に実測）。互換ブロックにあっても統合漢字として扱われる「﨑」（U+FA11）・「髙」（統合漢字）は変えない。
func TestLineFoldsCompatIdeographs(t *testing.T) {
	in := "飯塚 神田 山﨑 髙橋"
	got := Line(in)
	if want := "飯塚 神田 山﨑 髙橋"; got != want {
		t.Errorf("Line(%q) = %q, want %q", in, got, want)
	}
	if len([]rune(got)) != len([]rune(in)) {
		t.Errorf("rune count changed: %d -> %d", len([]rune(in)), len([]rune(got)))
	}
	// 写像のある互換漢字はすべて、ブロックの外の 1 文字になる。
	for r := compatIdeographStart; r <= compatIdeographEnd; r++ {
		if !isCompatIdeograph(r) {
			continue
		}
		out := []rune(Line(string(r)))
		if len(out) != 1 || (out[0] >= compatIdeographStart && out[0] <= compatIdeographEnd) {
			t.Errorf("Line(%U) = %q: 統合漢字へ変換されていない", r, string(out))
		}
	}
}
