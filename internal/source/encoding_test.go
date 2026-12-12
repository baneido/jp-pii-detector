package source

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"

	"github.com/baneido/jp-pii-detector/internal/config"
	"github.com/baneido/jp-pii-detector/internal/detect"
	"github.com/baneido/jp-pii-detector/internal/testfixtures"
)

// encodeLegacy は s を enc でエンコードする（テスト用ヘルパー。実ファイルを
// コミットせず実行時に生成する）。
func encodeLegacy(t *testing.T, enc encoding.Encoding, s string) []byte {
	t.Helper()
	b, err := enc.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

// utf16NoBOM は s を BOM の無い UTF-16（order で指定したバイト順）へ
// エンコードする（テスト用ヘルパー）。
func utf16NoBOM(s string, order binary.ByteOrder) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, 2*len(units))
	for i, u := range units {
		order.PutUint16(buf[i*2:], u)
	}
	return buf
}

// ScanPaths がレガシーな日本語エンコーディング（Shift_JIS・EUC-JP・
// ISO-2022-JP）のファイルを透過的にデコードして検出できること
// （フル走査の end-to-end）。
func TestScanPathsDecodesLegacyJapaneseEncodings(t *testing.T) {
	phone := testfixtures.Phone(1, true)
	text := "電話番号: " + phone + "\n"

	tests := []struct {
		name string
		file string
		data []byte
	}{
		{"Shift_JIS", "sjis.txt", encodeLegacy(t, japanese.ShiftJIS, text)},
		{"EUC-JP", "eucjp.txt", encodeLegacy(t, japanese.EUCJP, text)},
		{"ISO-2022-JP", "iso2022jp.txt", encodeLegacy(t, japanese.ISO2022JP, text)},
	}

	tmp := t.TempDir()
	for _, tc := range tests {
		writeFile(t, filepath.Join(tmp, tc.file), tc.data)
	}

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if len(findings) != len(tests) {
		t.Fatalf("findings = %d 件 %+v, want %d", len(findings), findings, len(tests))
	}
	seen := map[string]bool{}
	for _, f := range findings {
		seen[filepath.Base(f.File)] = true
		if f.RuleID != "jp-phone-number" || f.Line != 1 {
			t.Errorf("finding = %+v, want jp-phone-number at line 1", f)
		}
	}
	for _, tc := range tests {
		if !seen[tc.file] {
			t.Errorf("%s (%s) からの検出が無い", tc.name, tc.file)
		}
	}
}

// UTF-8 BOM（Excel の「CSV UTF-8」等）は読み込み時に取り除かれ、引用符付き
// ヘッダの CSV でもヘッダから離れたデータ行へ列コンテキストが届くこと。
// BOM が残ると normalize が空白へ写像し、先頭フィールドの引用符認識が壊れて
// ファイル全体の列コンテキストが失われていた（回帰テスト）。
func TestScanPathsStripsUTF8BOM(t *testing.T) {
	tmp := t.TempDir()
	content := "\uFEFF\"口座番号\",\"備考\"\nx,a\ny,b\nz,c\n1234567,d\n"
	writeFile(t, filepath.Join(tmp, "excel_utf8.csv"), []byte(content))

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want jp-bank-account を 1 件", findings)
	}
	if f := findings[0]; f.RuleID != "jp-bank-account" || f.Line != 5 {
		t.Errorf("finding = %+v, want jp-bank-account at line 5", f)
	}
}

// ScanPaths が BOM 無し UTF-16（LE/BE）を検出できること（フル走査の
// end-to-end）。BOM 付き UTF-16 の TestScanPathsDecodesUTF16 と対になる。
func TestScanPathsDecodesUTF16NoBOM(t *testing.T) {
	tmp := t.TempDir()
	text := "口座番号: 1234567\n"
	writeFile(t, filepath.Join(tmp, "utf16le_nobom.txt"), utf16NoBOM(text, binary.LittleEndian))
	writeFile(t, filepath.Join(tmp, "utf16be_nobom.txt"), utf16NoBOM(text, binary.BigEndian))

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d 件 %+v, want 2", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "jp-bank-account" || f.Line != 1 {
			t.Errorf("finding = %+v, want jp-bank-account at line 1", f)
		}
	}
}

// NUL を含むランダムなバイナリは、偶数/奇数オフセットへの偏りが無ければ
// BOM 無し UTF-16 と誤認されず、従来どおりバイナリとしてスキップされること。
func TestScanPathsRandomBinaryWithNULsStillSkipped(t *testing.T) {
	tmp := t.TempDir()
	// 0x00-0x3F を並べた決定的な「ランダム風」データ。NUL は 1 バイトのみ
	// 含み、偶数/奇数オフセットへの偏りが無いため BOM 無し UTF-16 の
	// しきい値（30%）を満たさない。
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i % 64)
	}
	writeFile(t, filepath.Join(tmp, "random.bin"), data)

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if len(findings) != 0 {
		t.Fatalf("findings = %+v, want none（バイナリとしてスキップされるべき）", findings)
	}
}

// decodeLegacyJapanese の単体テスト（ISO-2022-JP らしさ判定、BOM 無し
// UTF-16 のエンディアン推定、Shift_JIS/EUC-JP の採否）。
func TestDecodeLegacyJapanese(t *testing.T) {
	phone := testfixtures.Phone(2, true)
	text := "電話番号: " + phone

	t.Run("Shift_JIS", func(t *testing.T) {
		data := encodeLegacy(t, japanese.ShiftJIS, text)
		got, ok := decodeLegacyJapanese(data)
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != text {
			t.Fatalf("got = %q, want %q", got, text)
		}
	})

	t.Run("EUC-JP", func(t *testing.T) {
		data := encodeLegacy(t, japanese.EUCJP, text)
		got, ok := decodeLegacyJapanese(data)
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != text {
			t.Fatalf("got = %q, want %q", got, text)
		}
	})

	t.Run("ISO-2022-JP", func(t *testing.T) {
		data := encodeLegacy(t, japanese.ISO2022JP, text)
		got, ok := decodeLegacyJapanese(data)
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != text {
			t.Fatalf("got = %q, want %q", got, text)
		}
	})

	// 正当な UTF-8（ASCII のみ、エスケープシーケンスも無い）は対象外。
	t.Run("正当なUTF-8はフォールバック", func(t *testing.T) {
		if _, ok := decodeLegacyJapanese([]byte("plain ascii text, no escapes")); ok {
			t.Fatal("ok = true, want false（既存の UTF-8 走査に委ねるべき）")
		}
	})

	// 不正な UTF-8 だが日本語文字を含まないゴミバイト列は、Shift_JIS/EUC-JP
	// いずれとしても誤認せずフォールバックすること。
	t.Run("日本語を含まないゴミバイト列はフォールバック", func(t *testing.T) {
		// 0xFF/0xFE は UTF-8 としても Shift_JIS の先行バイトとしても不正。
		garbage := []byte{0xFF, 0xFE, 0xFF, 0xFD, 0xFC, 0xFF, 0xFE, 0xFB, 0xFF, 0xFA}
		if _, ok := decodeLegacyJapanese(garbage); ok {
			t.Fatal("ok = true, want false（日本語文字が無いゴミバイト列を誤検出した）")
		}
	})

	// BOM 無し UTF-16（LE/BE）はエンディアンを推定してデコードできること。
	t.Run("BOM無しUTF16_LE", func(t *testing.T) {
		wide := "口座番号: 1234567"
		data := utf16NoBOM(wide, binary.LittleEndian)
		got, ok := decodeLegacyJapanese(data)
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != wide {
			t.Fatalf("got = %q, want %q", got, wide)
		}
	})

	t.Run("BOM無しUTF16_BE", func(t *testing.T) {
		wide := "口座番号: 1234567"
		data := utf16NoBOM(wide, binary.BigEndian)
		got, ok := decodeLegacyJapanese(data)
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != wide {
			t.Fatalf("got = %q, want %q", got, wide)
		}
	})
}

// jsonEscapeAll は s の非 ASCII 文字をすべて \uXXXX（BMP 外は UTF-16
// サロゲートペアの 2 個組）でエスケープする。Python の
// json.dumps(..., ensure_ascii=True) が出力するエスケープ形式をテストで
// 再現するためのヘルパー（テスト専用。本体コードでは使わない）。
func jsonEscapeAll(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		if r > 0xFFFF {
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			continue
		}
		fmt.Fprintf(&b, `\u%04x`, r)
	}
	return b.String()
}

// htmlEntityDecimal は r を HTML の 10 進数値文字参照（&#NNN;）へ変換する
// （テスト専用ヘルパー。decodeHTMLNumericEntities の復号対象を手打ちの
// 16進/10進変換なしで組み立てるため）。
func htmlEntityDecimal(r rune) string {
	return fmt.Sprintf("&#%d;", r)
}

// htmlEscapeAllDecimal は s の全文字を HTML の 10 進数値文字参照へ変換する
// （テスト専用ヘルパー。本体コードでは使わない）。
func htmlEscapeAllDecimal(s string) string {
	var b strings.Builder
	for _, r := range s {
		b.WriteString(htmlEntityDecimal(r))
	}
	return b.String()
}

// percentEscapeAll は s の UTF-8 バイト列を全バイト %XX（大文字 16 進数）で
// パーセントエンコードする（テスト専用ヘルパー）。net/url の既存関数は
// ASCII 文字をエンコードせず残す・スペースを + にする等の差異があり、
// 「対象バイトを漏れなく %XX 化する」というテスト意図に対して不透明なため、
// 意図が一目でわかる最小実装を自前で用意する。本体コードでは使わない。
func percentEscapeAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// decodeJSONUnicodeEscapes の単体テスト。復号規則を 1 つずつ確認する。
// 入力はテスト対象そのものである \uXXXX エスケープ表記（バックティック
// 文字列リテラルなので Go コンパイラによる解釈は受けず、そのままのバイト列
// が渡る）。復号先のサンプル値は検出対象にならない一般語（あ・@・絵文字等）
// のみを使い、dogfooding（jp-pii-detect scan .）に本ファイルが引っかから
// ないようにする。
func TestDecodeJSONUnicodeEscapes(t *testing.T) {
	t.Run("基本", func(t *testing.T) {
		got, ok := decodeJSONUnicodeEscapes("\\u3042")
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("バックスラッシュ偶奇", func(t *testing.T) {
		// 2 連続バックスラッシュ + u0040 は、手前のバックスラッシュと
		// ペアになるリテラルの \ の続きであり、JSON のエスケープ規則上
		// そこから \u エスケープは始まらないため復号しない。
		if got, ok := decodeJSONUnicodeEscapes(`\\u0040`); ok {
			t.Fatalf("ok = true, got = %q, want false（2連続バックスラッシュは非復号のはず）", got)
		}
		// バックスラッシュ 1 個 + u0040 は復号する（0x40 は '@'）。
		got, ok := decodeJSONUnicodeEscapes("\\u0040")
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "@" {
			t.Fatalf("got = %q, want %q", got, "@")
		}
	})

	t.Run("サロゲートペア合成", func(t *testing.T) {
		got, ok := decodeJSONUnicodeEscapes("\\uD83D\\uDE00")
		if !ok {
			t.Fatal("ok = false, want true")
		}
		want := string(rune(0x1F600)) // U+1F600（BMP 外、サロゲートペア必須）
		if got != want {
			t.Fatalf("got = %q, want %q", got, want)
		}
	})

	t.Run("孤立サロゲート非復号", func(t *testing.T) {
		// 対応する低位サロゲートが続かない孤立した上位サロゲート \uD83D は
		// 復号せずリテラルのまま残す。直後に無関係な あ を置き、
		// そちらは独立に復号されることで全体としては ok=true になることも
		// 合わせて確認する（1 箇所でも復号できれば復号後テキストを使う、
		// という規則の確認）。
		got, ok := decodeJSONUnicodeEscapes("\\uD83D\\u3042")
		if !ok {
			t.Fatal("ok = false, want true（後続の \\u3042 は復号されるはず）")
		}
		want := "\\uD83D" + "あ"
		if got != want {
			t.Fatalf("got = %q, want %q（孤立サロゲートはリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("制御文字非復号", func(t *testing.T) {
		// 復号結果が U+0020 未満の制御文字（U+000A は改行文字）になる
		// エスケープは、行構造を壊さず行番号を原文と厳密に一致させるため
		// 復号しない。直後の あ は独立に復号される。
		got, ok := decodeJSONUnicodeEscapes("\\u000A\\u3042")
		if !ok {
			t.Fatal("ok = false, want true（後続の \\u3042 は復号されるはず）")
		}
		want := "\\u000A" + "あ"
		if got != want {
			t.Fatalf("got = %q, want %q（制御文字はリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("不正hex非復号", func(t *testing.T) {
		// "g" は 16 進数として不正なため \u12g4 はエスケープとして復号しない。
		got, ok := decodeJSONUnicodeEscapes("\\u12g4\\u3042")
		if !ok {
			t.Fatal("ok = false, want true（後続の \\u3042 は復号されるはず）")
		}
		want := `\u12g4` + "あ"
		if got != want {
			t.Fatalf("got = %q, want %q（不正なエスケープはリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("uなしは早期リターンし追加確保なし", func(t *testing.T) {
		text := "plain ascii text without any escapes at all, here to give the fast path something to scan."
		if _, ok := decodeJSONUnicodeEscapes(text); ok {
			t.Fatal("ok = true, want false（バックスラッシュ u を含まないので復号対象なしのはず）")
		}
		allocs := testing.AllocsPerRun(100, func() {
			decodeJSONUnicodeEscapes(text)
		})
		if allocs != 0 {
			t.Fatalf("allocs/op = %v, want 0（早期リターンで確保が発生しないこと）", allocs)
		}
	})
}

// decodeHTMLNumericEntities の単体テスト。復号規則を 1 つずつ確認する。
// 復号先のサンプル値は検出対象にならない一般語（あ・@ 等）のみを使う
// （TestDecodeJSONUnicodeEscapes と同じ方針。本ファイル自体は
// .jp-pii.toml で allowlist 済みだが、念のため踏襲する）。
func TestDecodeHTMLNumericEntities(t *testing.T) {
	t.Run("基本_10進", func(t *testing.T) {
		got, ok := decodeHTMLNumericEntities("&#12354;") // U+3042 あ
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("16進_小文字x", func(t *testing.T) {
		got, ok := decodeHTMLNumericEntities("&#x3042;") // U+3042 あ
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("16進_大文字X", func(t *testing.T) {
		got, ok := decodeHTMLNumericEntities("&#X3042;") // U+3042 あ
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("セミコロン欠落は非復号", func(t *testing.T) {
		text := "&#12354" // セミコロン無しのまま文字列が終わる
		if got, ok := decodeHTMLNumericEntities(text); ok {
			t.Fatalf("ok = true, got = %q, want false（セミコロン終端が無いので非復号のはず）", got)
		}
	})

	t.Run("制御文字非復号", func(t *testing.T) {
		// U+000A（改行）は行構造を壊すため復号しない。直後の &#64;（@）は
		// 独立に復号されることも合わせて確認する。
		got, ok := decodeHTMLNumericEntities("&#10;&#64;")
		if !ok {
			t.Fatal("ok = false, want true（後続の &#64; は復号されるはず）")
		}
		want := "&#10;" + "@"
		if got != want {
			t.Fatalf("got = %q, want %q（制御文字はリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("サロゲート値非復号", func(t *testing.T) {
		// 55296 = 0xD800（孤立サロゲート値）は復号しない。直後の &#64; は
		// 独立に復号される。
		got, ok := decodeHTMLNumericEntities("&#55296;&#64;")
		if !ok {
			t.Fatal("ok = false, want true（後続の &#64; は復号されるはず）")
		}
		want := "&#55296;" + "@"
		if got != want {
			t.Fatalf("got = %q, want %q（サロゲート値はリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("U+10FFFF超は非復号", func(t *testing.T) {
		// 1114112 = 0x110000（Unicode の最大コードポイントの 1 つ上）。
		got, ok := decodeHTMLNumericEntities("&#1114112;&#64;")
		if !ok {
			t.Fatal("ok = false, want true（後続の &#64; は復号されるはず）")
		}
		want := "&#1114112;" + "@"
		if got != want {
			t.Fatalf("got = %q, want %q（U+10FFFF 超はリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("桁数上限超過は非復号", func(t *testing.T) {
		// 10進の上限は 7 桁。8 桁の数字列は上限超過として非対象。
		got, ok := decodeHTMLNumericEntities("&#12345678;&#64;")
		if !ok {
			t.Fatal("ok = false, want true（後続の &#64; は復号されるはず）")
		}
		want := "&#12345678;" + "@"
		if got != want {
			t.Fatalf("got = %q, want %q（上限桁数超過はリテラルのまま残るはず）", got, want)
		}
	})

	t.Run("名前実体は対象外", func(t *testing.T) {
		text := "&amp;&nbsp;"
		if got, ok := decodeHTMLNumericEntities(text); ok {
			t.Fatalf("ok = true, got = %q, want false（名前実体は対象外のはず）", got)
		}
	})

	t.Run("&#を含まないテキストは早期リターンし追加確保なし", func(t *testing.T) {
		text := "plain ascii text without any html entities at all, here to give the fast path something to scan."
		if _, ok := decodeHTMLNumericEntities(text); ok {
			t.Fatal("ok = true, want false（&# を含まないので復号対象なしのはず）")
		}
		allocs := testing.AllocsPerRun(100, func() {
			decodeHTMLNumericEntities(text)
		})
		if allocs != 0 {
			t.Fatalf("allocs/op = %v, want 0（早期リターンで確保が発生しないこと）", allocs)
		}
	})
}

// decodePercentEncoding の単体テスト。復号規則を 1 つずつ確認する。
// 復号先のサンプル値は検出対象にならない一般語（あ 等）のみを使う
// （TestDecodeJSONUnicodeEscapes と同じ方針）。
func TestDecodePercentEncoding(t *testing.T) {
	t.Run("日本語3バイト列の復号", func(t *testing.T) {
		// "あ"（U+3042）の UTF-8 バイト列は E3 81 82。
		got, ok := decodePercentEncoding("%E3%81%82")
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("単発_%20は非復号", func(t *testing.T) {
		text := "a%20b"
		if got, ok := decodePercentEncoding(text); ok {
			t.Fatalf("ok = true, got = %q, want false（単発の %%20 は非復号のはず）", got)
		}
	})

	t.Run("単発_%40は非復号", func(t *testing.T) {
		text := "user%40example"
		if got, ok := decodePercentEncoding(text); ok {
			t.Fatalf("ok = true, got = %q, want false（単発の %%40 は非復号のはず）", got)
		}
	})

	t.Run("ASCIIのみの連続列は非復号", func(t *testing.T) {
		// %41%42 は "AB"。2 個以上連続するがマルチバイト文字を含まない。
		text := "%41%42"
		if got, ok := decodePercentEncoding(text); ok {
			t.Fatalf("ok = true, got = %q, want false（マルチバイト文字を含まない連続列は非復号のはず）", got)
		}
	})

	t.Run("不正UTF8列は非復号", func(t *testing.T) {
		text := "%FF%FE"
		if got, ok := decodePercentEncoding(text); ok {
			t.Fatalf("ok = true, got = %q, want false（不正な UTF-8 列は非復号のはず）", got)
		}
	})

	t.Run("不正バイトの直後に正当な多バイト列が続いても連続列全体が非復号", func(t *testing.T) {
		// %FF は単独で常に不正な UTF-8 先頭バイト。直後の %E3%81%82（あ）は
		// 単体では正当なマルチバイト列だが、%FF と切れ目なく連続している
		// ため 1 つの連続列として扱われ、全体が不正 UTF-8 と判定されて
		// 非復号になる。連続列の内側の %E3 から再走査して "あ" だけを
		// 部分的に復号してしまわないことの回帰確認（decodePercentRun の
		// doc コメント参照）。
		text := "%FF%E3%81%82"
		if got, ok := decodePercentEncoding(text); ok {
			t.Fatalf("ok = true, got = %q, want false（連続列全体が非復号のはず。部分復号は不可）", got)
		}
	})

	t.Run("大文字小文字hex", func(t *testing.T) {
		lower, ok := decodePercentEncoding("%e3%81%82")
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if lower != "あ" {
			t.Fatalf("got = %q, want %q", lower, "あ")
		}
		upper, ok := decodePercentEncoding("%E3%81%82")
		if !ok || upper != lower {
			t.Fatalf("大文字 hex の結果 = (%q, %v), want (%q, true)", upper, ok, lower)
		}
	})

	t.Run("制御文字を含む列は非復号", func(t *testing.T) {
		// %0A（U+000A 改行）+ "あ" の UTF-8 列。連続列全体が非復号になる
		// こと（部分復号はしないこと）を確認する。
		text := "%0A%E3%81%82"
		if got, ok := decodePercentEncoding(text); ok {
			t.Fatalf("ok = true, got = %q, want false（制御文字を含む連続列は全体が非復号のはず）", got)
		}
	})

	t.Run("%を含まないテキストは早期リターンし追加確保なし", func(t *testing.T) {
		text := "plain ascii text without any percent encoding at all, here to give the fast path something to scan."
		if _, ok := decodePercentEncoding(text); ok {
			t.Fatal("ok = true, want false（% を含まないので復号対象なしのはず）")
		}
		allocs := testing.AllocsPerRun(100, func() {
			decodePercentEncoding(text)
		})
		if allocs != 0 {
			t.Fatalf("allocs/op = %v, want 0（早期リターンで確保が発生しないこと）", allocs)
		}
	})
}

// TestDecodeEscapedView は DecodeEscapedView が decodeEscapedViews（JSON
// \uXXXX エスケープ → HTML 数値文字参照 → URL パーセントエンコードの直列
// デコードチェーン）への薄いラッパとして委譲していることだけを確認する
// （scan --stdin 経路（cmd/jp-pii-detect/main.go）からの利用を想定した
// 公開関数）。復号規則そのものの網羅的なケースは TestDecodeJSONUnicodeEscapes・
// TestDecodeHTMLNumericEntities・TestDecodePercentEncoding を、3 段の連鎖
// そのものは TestDecodeEscapedViewsChain を参照。
func TestDecodeEscapedView(t *testing.T) {
	t.Run("委譲: 復号成立(JSON)", func(t *testing.T) {
		got, ok := DecodeEscapedView("\\u3042")
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("委譲: 復号成立(HTML数値文字参照・パーセントエンコードも含む)", func(t *testing.T) {
		// JSON だけの薄いラッパだった頃からの回帰確認: DecodeEscapedView が
		// decodeJSONUnicodeEscapes だけでなく decodeEscapedViews のチェイン
		// 全体に委譲していることを、HTML・パーセントそれぞれ単体でも確認する。
		got, ok := DecodeEscapedView(htmlEntityDecimal('あ'))
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}

		got, ok = DecodeEscapedView(percentEscapeAll("あ"))
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("委譲: \\u を含まない入力は復号なし（元テキストは変更されない）", func(t *testing.T) {
		text := "plain text without escapes"
		got, ok := DecodeEscapedView(text)
		if ok {
			t.Fatalf("ok = true, got = %q, want false", got)
		}
		if got != "" {
			t.Fatalf("ok=false 時の戻り値 = %q, want \"\"（decodeJSONUnicodeEscapes と同じ契約）", got)
		}
	})
}

// TestDecodeEscapedViewsChain は decodeEscapedViews が JSON \uXXXX エスケープ
// → HTML 数値文字参照 → URL パーセントエンコードの順に直列適用すること、
// および前段が展開した結果を後段が発見できる（適用順に意味がある）ことを
// 確認する。各段それぞれの復号規則の網羅的なケースは
// TestDecodeJSONUnicodeEscapes・TestDecodeHTMLNumericEntities・
// TestDecodePercentEncoding を参照。
func TestDecodeEscapedViewsChain(t *testing.T) {
	t.Run("独立した3種が混在", func(t *testing.T) {
		// \uXXXX・HTML 数値文字参照・パーセントエンコードをそれぞれ独立した
		// 箇所に 1 つずつ含むテキストで、3 段すべてが適用されることを確認
		// する。
		text := jsonEscapeAll("あ") + " " + htmlEntityDecimal('い') + " " + percentEscapeAll("う")
		got, ok := decodeEscapedViews(text)
		if !ok {
			t.Fatal("ok = false, want true")
		}
		want := "あ い う"
		if got != want {
			t.Fatalf("got = %q, want %q", got, want)
		}
	})

	t.Run("JSONエスケープがパーセントエンコードを明かす", func(t *testing.T) {
		// % は '%' の JSON エスケープ。JSON 段を展開すると
		// percentEscapeAll("あ") と同じ "%E3%81%82" が新たに現れ、後段の
		// パーセント段がそれを発見して復号できることを確認する（\uXXXX が
		// パーセントより先に展開される設計になっている証拠）。
		percentEscaped := percentEscapeAll("あ") // "%E3%81%82"
		var nested strings.Builder
		for i := 0; i < len(percentEscaped); i++ {
			if percentEscaped[i] == '%' {
				fmt.Fprintf(&nested, `\u%04x`, '%')
				continue
			}
			nested.WriteByte(percentEscaped[i])
		}

		got, ok := decodeEscapedViews(nested.String())
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("HTML数値文字参照がパーセントエンコードを明かす", func(t *testing.T) {
		// &#37; は '%' の HTML 10進数値文字参照。HTML 段を展開すると
		// percentEscapeAll("あ") と同じ "%E3%81%82" が新たに現れ、後段の
		// パーセント段がそれを発見して復号できることを確認する（HTML 数値
		// 文字参照がパーセントより先に展開される設計になっている証拠）。
		percentEscaped := percentEscapeAll("あ") // "%E3%81%82"
		var nested strings.Builder
		for i := 0; i < len(percentEscaped); i++ {
			if percentEscaped[i] == '%' {
				nested.WriteString(htmlEntityDecimal('%'))
				continue
			}
			nested.WriteByte(percentEscaped[i])
		}

		got, ok := decodeEscapedViews(nested.String())
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if got != "あ" {
			t.Fatalf("got = %q, want %q", got, "あ")
		}
	})

	t.Run("いずれも含まなければ非復号", func(t *testing.T) {
		text := "plain text without any escapes"
		got, ok := decodeEscapedViews(text)
		if ok {
			t.Fatalf("ok = true, got = %q, want false", got)
		}
		if got != "" {
			t.Fatalf("ok=false 時の戻り値 = %q, want \"\"", got)
		}
	})
}

// ScanPaths が JSON の \uXXXX エスケープ（json.dumps(ensure_ascii=True) 等の
// 出力・.ipynb・各種ログに頻出）に隠れた日本語 PII を復号して検出できること
// （フル走査の end-to-end）。氏名（person-name）・住所（jp-address）の
// 双方が検出され、行番号が原文（1 行の JSON）と一致することを確認する。
func TestScanPathsDecodesJSONUnicodeEscapes(t *testing.T) {
	name := testfixtures.MustGet(t, "detect.name_sato_hanako")
	addr := testfixtures.MustGet(t, "detect.address_shibuya")
	// json.dumps({"customer_name": name, "addr": addr}, ensure_ascii=True) 相当
	// （インデント無しの 1 行出力）を手組みする。
	content := `{"customer_name": "` + jsonEscapeAll(name) + `", "addr": "` + jsonEscapeAll(addr) + `"}` + "\n"

	tmp := t.TempDir()
	writeFile(t, filepath.Join(tmp, "escaped.json"), []byte(content))

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}

	var hasName, hasAddress bool
	for _, f := range findings {
		if f.Line != 1 {
			t.Errorf("finding = %+v, want line 1（原文どおり 1 行の JSON のため）", f)
		}
		switch f.RuleID {
		case "person-name":
			hasName = true
		case "jp-address":
			hasAddress = true
		}
	}
	if !hasName {
		t.Errorf("findings = %+v, want person-name の検出を含む", findings)
	}
	if !hasAddress {
		t.Errorf("findings = %+v, want jp-address の検出を含む", findings)
	}
}

// ScanPaths が HTML の数値文字参照（&#23665; / &#x5c71; 等、HTML/XML を経由
// したデータに頻出）に隠れた日本語 PII を復号して検出できること（フル走査の
// end-to-end）。氏名（person-name）・住所（jp-address）の双方が検出され、
// 行番号が原文と一致することを確認する。TestScanPathsDecodesJSONUnicodeEscapes
// と対になる。
func TestScanPathsDecodesHTMLNumericEntities(t *testing.T) {
	name := testfixtures.MustGet(t, "detect.name_sato_hanako")
	addr := testfixtures.MustGet(t, "detect.address_shibuya")
	content := "氏名: " + htmlEscapeAllDecimal(name) + "\n" +
		"住所: " + htmlEscapeAllDecimal(addr) + "\n"

	tmp := t.TempDir()
	writeFile(t, filepath.Join(tmp, "escaped.html"), []byte(content))

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}

	var hasName, hasAddress bool
	for _, f := range findings {
		switch f.RuleID {
		case "person-name":
			hasName = true
			if f.Line != 1 {
				t.Errorf("finding = %+v, want line 1（氏名行）", f)
			}
		case "jp-address":
			hasAddress = true
			if f.Line != 2 {
				t.Errorf("finding = %+v, want line 2（住所行）", f)
			}
		}
	}
	if !hasName {
		t.Errorf("findings = %+v, want person-name の検出を含む", findings)
	}
	if !hasAddress {
		t.Errorf("findings = %+v, want jp-address の検出を含む", findings)
	}
}

// ScanPaths が URL パーセントエンコード（%E5%B1%B1 等、URL クエリパラメータや
// アクセスログに頻出）に隠れた日本語 PII を復号して検出できること（フル走査の
// end-to-end）。氏名（person-name）・住所（jp-address）の双方が検出され、
// 行番号が原文と一致することを確認する。TestScanPathsDecodesJSONUnicodeEscapes
// と対になる。
func TestScanPathsDecodesPercentEncoding(t *testing.T) {
	name := testfixtures.MustGet(t, "detect.name_suzuki_hanako")
	addr := testfixtures.MustGet(t, "detect.address_umeda")
	content := "氏名: " + percentEscapeAll(name) + "\n" +
		"住所: " + percentEscapeAll(addr) + "\n"

	tmp := t.TempDir()
	writeFile(t, filepath.Join(tmp, "escaped.url"), []byte(content))

	cfg := config.Default()
	d, err := detect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, warnings, err := ScanPaths(d, cfg, []string{tmp})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}

	var hasName, hasAddress bool
	for _, f := range findings {
		switch f.RuleID {
		case "person-name":
			hasName = true
			if f.Line != 1 {
				t.Errorf("finding = %+v, want line 1（氏名行）", f)
			}
		case "jp-address":
			hasAddress = true
			if f.Line != 2 {
				t.Errorf("finding = %+v, want line 2（住所行）", f)
			}
		}
	}
	if !hasName {
		t.Errorf("findings = %+v, want person-name の検出を含む", findings)
	}
	if !hasAddress {
		t.Errorf("findings = %+v, want jp-address の検出を含む", findings)
	}
}

// TestDecodeLegacyJapaneseShiftJISWithGaiji は、外字（Windows のユーザー定義文字）をわずかに含む Shift_JIS の
// テキストを復号することを確認する。2026-12-12 に公開文書 1,812 件の確認で実測: 団体の名簿のオープンデータ CSV に
// 人名の外字が 1 文字だけあり、ファイル全体が復号されず、住所の列と氏名を全モードで見逃していた。
// 値はすべて架空（合成）で、収集した文書の内容は使わない。
func TestDecodeLegacyJapaneseShiftJISWithGaiji(t *testing.T) {
	row := "架空協会,会長　架空　太郎,架空町,架空１２３４,,窓口のご案内はこちらの一覧をご覧ください\r\n"
	head := "名称１,名称２,市町村名,住所１,住所２,備考\r\n"
	body := head + strings.Repeat(row, 8)
	data := encodeLegacy(t, japanese.ShiftJIS, body)
	gaiji := []byte{0xf1, 0x64} // ユーザー定義文字の領域（Unicode に対応が無い）
	withGaiji := append(append(append([]byte{}, data...), gaiji...), encodeLegacy(t, japanese.ShiftJIS, "田　次郎\r\n")...)

	got, ok := decodeLegacyJapanese(withGaiji)
	if !ok {
		t.Fatal("外字 1 文字を含む Shift_JIS が復号されない")
	}
	if want := body + "〓田　次郎\r\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// 外字が多い（置換文字が全体の 1/200 を超える）入力は、従来どおり復号しない。
	many := append([]byte{}, encodeLegacy(t, japanese.ShiftJIS, "架空の一覧\r\n")...)
	for i := 0; i < 4; i++ {
		many = append(many, gaiji...)
	}
	if _, ok := decodeLegacyJapanese(many); ok {
		t.Error("外字だらけの入力を復号した")
	}
	// 日本語の文字がほとんど無いバイト列（バイナリ）は復号しない。
	bin := append([]byte(strings.Repeat("AB\n", 400)), gaiji...)
	if _, ok := decodeLegacyJapanese(bin); ok {
		t.Error("日本語の無いバイト列を復号した")
	}
}
