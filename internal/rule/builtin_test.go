package rule

import (
	"fmt"
	"strings"
	"testing"

	"github.com/baneido/jp-pii-detector/internal/testfixtures"
)

// このファイルは internal/rule のヘルパー関数（validPhone / validEmail /
// stripSeparators / containsASCIIAlnum / notOrgName / notRoleWord /
// honorificPersonNameValid）の「現状の振る舞い」を固定する安全網テスト。
// 値は internal/detect/detect_test.go と internal/eval/dataset.go の既存
// ケースから採っており、新しい仕様は発明していない。ルール本体をいじる前の
// リグレッション検知を目的とする。

// validPhone はマッチ文字列を受け取り、区切り文字（- / 半角スペース）や先頭の "+" を除去した上で、
// 桁数・先頭桁・国番号（+81）規則を満たす電話番号だけを有効とする。
func TestValidPhone(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		// ---- 有効（実在形式の値はフィクスチャから取得）----
		{"携帯 区切りあり", testfixtures.MustGet(t, "rule.phone_mobile_sep"), true},
		{"携帯 区切りなし", testfixtures.MustGet(t, "rule.phone_mobile_nosep"), true},
		{"固定 10 桁", testfixtures.MustGet(t, "rule.phone_landline_sep"), true},
		{"固定 10 桁・5 桁市外局番（区切りあり）", "04992-2-1234", true},
		// 新規 fixture キーを増やさず、既存の区切りあり固定電話から同じ番号の
		// 区切りなし表記を作って市外局番辞書による validPhone 拡張を検証する。
		{"固定 10 桁 区切りなし", stripSeparators(testfixtures.MustGet(t, "detect.phone_fixed_tokyo")), true},
		{"IP 電話", testfixtures.MustGet(t, "rule.phone_ip_sep"), true},
		{"国際表記 携帯", testfixtures.MustGet(t, "rule.phone_mobile_intl"), true},
		{"国際表記 固定 9 桁", testfixtures.MustGet(t, "rule.phone_landline_intl"), true},
		// ---- 無効（意図的に不正な値・実在 PII ではないため inline）----
		{"桁数不正（9 桁）", "0123-456-78", false},
		{"第 2 桁が 0", "00-1234-5678", false},
		{"11 桁の固定様式は実在しない", "0123-456-7890", false},
		{"国際表記 +81 + 10 桁で携帯以外は不正", "+81-12-3456-7890", false},
		{"全桁同一はダミー値として棄却", "00000000000", false},
		// 0123 は完全版辞書では実在局番（恵庭・千歳）で桁数・形状も固定電話と
		// して妥当なため、この値は連番棄却（IsZeroPaddedSequential）のみで
		// 落ちる（＝連番棄却の単一原因テスト。国内表記は先頭 0 必須のため、
		// 降順連番はそもそも形状チェックで落ちてしまいここでは検証しない）。
		{"昇順連番のみはダミー値として棄却", "0123456789", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validPhone(tt.in); got != tt.want {
				t.Errorf("validPhone(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// P10（#56）: 固定電話・区切りなし 10 桁は市外局番辞書（dict.ValidAreaCode）で
// 先頭一致の実在性を検証する。一方、区切りあり固定電話には辞書照合を課さない
// （区切りあり表記は形状自体の情報量が高く、市外局番の新設・統合など辞書の
// 鮮度リスクで FN を出さないため）。
func TestValidPhoneAreaCodeDictionaryOnlyAppliesToNoSep(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"区切りなし・辞書に存在しないプレフィックス", "0212345678", false},
		{"区切りあり・辞書に存在しないプレフィックスでも辞書照合を課さない", "0219-12-3456", true},
		{"区切りなし・完全版辞書の 4 桁市外局番（藤沢）", "0466221111", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validPhone(tt.in); got != tt.want {
				t.Errorf("validPhone(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// TestValidPhoneSeparatorVariants は issue #46 で stripSeparators に追加した
// ドット・丸括弧の除去が validPhone に反映されることを検証する
// （フィクスチャ非依存・意図的な形式値のみのため inline）。区切りあり表記は
// 市外局番辞書ゲートを経ないため、辞書の収録状況に依存しない。
func TestValidPhoneSeparatorVariants(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"ドット区切り携帯", "090.1234.5678", true},
		{"括弧市内局番", "03(1234)5678", true},
		{"括弧市外局番全体（空白・ハイフン混在）", "(03) 1234-5678", true},
		{"フリーダイヤル（末尾3桁）", "0120-234-567", true},
		{"括弧を除去しても桁数が不足する場合は無効", "0(1234)56", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validPhone(tt.in); got != tt.want {
				t.Errorf("validPhone(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validEmail は予約済みドメイン（RFC 2606/6761）・未登録 TLD・ローカル部の
// 不正なドット配置などのダミー値を除外する。
func TestValidEmail(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		// ---- 有効 ----
		{"通常", "taro.yamada@mail.home.arpa", true},
		{"ドット・プラス・サブドメイン", "user.name+tag@sub-domain.corp.home.arpa", true},
		{"IANA 登録済み TLD（arpa）", "user@service.home.arpa", true},
		// ---- 無効: 予約済みドメイン/TLD ----
		{"example ラベルは除外", "user@example.com", false},
		{"サブドメインの example も除外", "user@sub.example.co.jp", false},
		{"予約 TLD test", "user@foo.test", false},
		{"予約 TLD invalid", "user@foo.invalid", false},
		{"予約 TLD localhost", "user@foo.localhost", false},
		{"予約 TLD local", "user@host.local", false},
		{"未登録 TLD", "user@service.notatld", false},
		// ---- 無効: ローカル部 ----
		{"連続ドット", "taro..yamada@mail.home.arpa", false},
		{"先頭ドット", ".taro@mail.home.arpa", false},
		{"末尾ドット", "taro.@mail.home.arpa", false},
		{"英数字を含まないローカル部", "_@mail.home.arpa", false},
		// ---- 無効: ドメインのラベル境界 ----
		{"ラベル先頭のハイフン", "user@-foo.com", false},
		{"ラベル末尾のハイフン", "user@foo-.com", false},
		// ---- 無効: 構造不正（防御的ガード）----
		{"@ が先頭", "@mail.home.arpa", false},
		{"@ が末尾", "user@", false},
		// ---- 無効: ローカル部/ドメイン第 1 ラベルのダミー値語（部分一致）----
		{"ローカル部が hoge", "hoge@fuga.home.arpa", false},
		{"ドメイン第1ラベルが sample", "test1@sample.home.arpa", false},
		{"ローカル部が dummy を含む", "dummyuser@home.arpa", false},
		{"ドメイン第1ラベルが foo", "user@foo.home.arpa", false},
		{"ローカル部が hogehoge", "hogehoge@home.arpa", false},
		// ---- 無効: 短いダミー語（foo/bar）はトークン一致で棄却する ----
		{"ローカル部のトークンが bar", "foo.bar@home.arpa", false},
		{"ローカル部が連番付き foo", "foo01@home.arpa", false},
		// ---- 有効: 短いダミー語を部分文字列として含むだけの実在アドレス ----
		// 以前は strings.Contains の部分一致だったためこれらを巻き添えで棄却していた。
		{"bar を含む実在の人名ローカル部", "barry@home.arpa", true},
		{"bar を含む実在の人名ローカル部2", "barbara@home.arpa", true},
		{"bar を含む語のドメイン", "info@barclays.home.arpa", true},
		{"foo を含む語のドメイン", "info@foodservice.home.arpa", true},
		// ---- 無効: 長さ上限（RFC 5321 4.5.3.1 / RFC 1035 2.3.4）----
		{"ローカル部が65文字", strings.Repeat("a", 65) + "@home.arpa", false},
		{"ローカル部が64文字（上限ちょうど）", strings.Repeat("a", 64) + "@home.arpa", true},
		{"ドメインラベルが64文字", "user@" + strings.Repeat("a", 64) + ".jp", false},
		{"アドレス全体が255文字", strings.Repeat("a", 64) + "@" + strings.Repeat("b", 63) +
			"." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 60) + ".com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validEmail(tt.in); got != tt.want {
				t.Errorf("validEmail(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestInternationalEmailValidators(t *testing.T) {
	t.Run("Punycode", func(t *testing.T) {
		tests := map[string]string{
			"例え":  "xn--r8jz45g",
			"みんな": "xn--q9jyb4c",
			"日本":  "xn--wgv71a",
			"コム":  "xn--tckwe",
		}
		for in, want := range tests {
			got, ok := punycodeDomainLabel(in)
			if !ok || got != want {
				t.Errorf("punycodeDomainLabel(%q) = %q, %t; want %q, true", in, got, ok, want)
			}
		}
	})

	t.Run("EAI", func(t *testing.T) {
		tests := []struct {
			name, in string
			want     bool
		}{
			{"日本語ローカル部", "山田太郎@home.arpa", true},
			{"日本語ドメイン", "user@例え.jp", true},
			{"Unicode TLD", "担当@例え.みんな", true},
			{"連続ドット", "山田..太郎@home.arpa", false},
			{"未登録 TLD", "山田@例え.未登録", false},
			{"予約ドメイン", "山田@example.co.jp", false},
			{"日本語なし", "δοκιμή@παράδειγμα.com", false},
			{"ドメインラベル先頭ハイフン", "山田@-kaisha.jp", false},
		}
		for _, tt := range tests {
			if got := validEAIEmail(tt.in); got != tt.want {
				t.Errorf("%s: validEAIEmail(%q) = %t, want %t", tt.name, tt.in, got, tt.want)
			}
		}
	})

	t.Run("confusable", func(t *testing.T) {
		tests := []struct {
			name, in string
			want     bool
		}{
			{"キリル е 一文字", "usеr@home.arpa", true},
			{"ギリシャ α を TLD に混入", "user@home.αrpa", true},
			{"confusable なし", "user@home.arpa", false},
			{"三文字超", "раураl@home.arpa", false},
			{"通常のキリル EAI", "почта@пример.com", false},
			{"スケルトンが予約ドメイン", "usеr@example.com", false},
		}
		for _, tt := range tests {
			if got := validConfusableEmail(tt.in); got != tt.want {
				t.Errorf("%s: validConfusableEmail(%q) = %t, want %t", tt.name, tt.in, got, tt.want)
			}
		}
	})
}

// 加入者番号部の並びだけでは実在番号と安全に区別できないため、末尾 4 桁が
// 全桁同一または連番でも、電話番号全体の形式が妥当なら許容する。
func TestValidPhoneAllowsSubscriberPatterns(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"携帯 加入者番号部が全桁同一", "090-1234-2222", true},
		{"携帯 加入者番号部が連番", "090-1234-5678", true},
		{"固定 加入者番号部が全桁同一", "03-1234-0000", true},
		{"国際表記 携帯 加入者番号部が全桁同一", "+81-90-1234-2222", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validPhone(tt.in); got != tt.want {
				t.Errorf("validPhone(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// genMyNumber は先頭 11 桁から検査用数字を計算して 12 桁を生成する
// （internal/checksum/checksum_test.go の同名ヘルパーと同じロジックを
// このパッケージのテスト用に書き下したもの）。
func genMyNumber(first11 string) string {
	sum := 0
	for n := 1; n <= 11; n++ {
		p := int(first11[11-n] - '0')
		q := n + 1
		if n >= 7 {
			q = n - 5
		}
		sum += p * q
	}
	r := sum % 11
	check := 0
	if r > 1 {
		check = 11 - r
	}
	return first11 + fmt.Sprint(check)
}

// validMyNumber は検査用数字に加え、先頭ゼロ埋め連番を棄却する。マイナンバーは
// 日付を符号化しないため、先頭 8 桁が実在する暦日（YYYYMMDD）に見えるだけでは
// 棄却しない。
func TestValidMyNumber(t *testing.T) {
	tests := []struct {
		name    string
		first11 string
		want    bool
	}{
		{"検査用数字一致・連番でも日付でもない", "12345678901", true}, // = 123456789018
		{"先頭ゼロ埋め＋末尾昇順連番は棄却", "00000023456", false},  // = 000000234567
		{"先頭8桁が実在する暦日（2025-06-30）でも許容", "20250630123", true},
		{"先頭8桁が実在する暦日（1990-01-23）でも許容", "19900123000", true}, // = 199001230000
		{"先頭8桁が暦日として不正（月56日78）は許容", "12345678901", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := genMyNumber(tt.first11)
			if got := validMyNumber(v); got != tt.want {
				t.Errorf("validMyNumber(%q) = %v, want %v", v, got, tt.want)
			}
		})
	}
	if validMyNumber("123456789012") {
		t.Error("validMyNumber(検査用数字不一致) = true, want false")
	}
	if !validMyNumber("199001230000") {
		t.Error("validMyNumber(199001230000) = false, want true")
	}
}

// validDriversLicense は全桁同一・先頭 0（公安委員会コード未満）のダミー値を
// 棄却する。検査用数字アルゴリズムは非公開のため使わない。
func TestValidDriversLicense(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"実在しうる値（公安委員会コード想定の先頭2桁）", "305012345678", true},
		{"全桁同一は棄却", "111111111111", false},
		{"先頭が0は棄却（公安委員会コード未満）", "012345678901", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validDriversLicense(tt.in); got != tt.want {
				t.Errorf("validDriversLicense(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validBankAccount は全桁同一だけを棄却し、validHealthInsurance は 6 桁に限り
// 厚生省通知に基づく M10W21 の検証番号も確認する。
func TestValidBankAccount(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"昇順連番も実在しうる", "1234567", true},
		{"全桁同一は棄却", "0000000", false},
		{"先頭ゼロ埋め＋末尾昇順連番も許容", "0000001", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validBankAccount(tt.in); got != tt.want {
				t.Errorf("validBankAccount(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestRejectYuchoAccountSuffix(t *testing.T) {
	tests := []struct {
		line       string
		start      int
		wantAccept bool
	}{
		{"1234567", 0, true},
		{"口座: 1234567", len("口座: "), true},
		{"12370-7654321", 6, false},
		{"22340-7654321", 6, true},
		{"abcde-7654321", 6, true},
		// 再発行区分 1 桁が挟まる形（記号-1桁-番号）の番号部分も棄却する。
		{"12340-2-7654321", 8, false},
		// 再発行区分が 2 桁ならゆうちょ形状ではないため棄却しない。
		{"12340-25-7654321", 9, true},
		// スペース区切り形は、記号の完全な形状（先頭1・末尾0）と番号末尾1を
		// 満たす場合だけ棄却する。
		{"12340 7654321", 6, false},
		{"12345 7654321", 6, true}, // 記号末尾が0でない
		{"12340 7654327", 6, true}, // 番号末尾が1でない
	}
	for _, tt := range tests {
		if got := rejectYuchoAccountSuffix(tt.line, tt.start, len(tt.line)); got != tt.wantAccept {
			t.Errorf("rejectYuchoAccountSuffix(%q) = %v, want %v", tt.line, got, tt.wantAccept)
		}
	}
}

func TestValidHealthInsurance(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"昇順連番も実在しうる", "12345678", true},
		{"全桁同一は棄却", "00000000", false},
		{"先頭ゼロ埋め＋末尾昇順連番も許容", "00000123", true},
		{"6桁の昇順本体と正しい検証番号", "123455", true},
		{"6桁の検証番号不一致", "123456", false},
		{"6桁の全桁同一は棄却", "111111", false},
		{"6桁の先頭ゼロ埋めも許容", "000190", true},
		{"6文字の記号・番号には検証番号を適用しない", "AB-123", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validHealthInsurance(tt.in); got != tt.want {
				t.Errorf("validHealthInsurance(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidHealthInsuranceSymbolNumber(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"AB-1234", true},
		{"AB-0000", false},
		{"12 9999", false},
		{"7Q-48213-00", true}, // 枝番の「00」は判定に使わない
		{"4521 番号: 37", true},
		{"ABC12、番号 3481", true},
		{"AB-1", true},
		{"AB", false},
	}
	for _, tt := range tests {
		if got := validHealthInsuranceSymbolNumber(tt.in); got != tt.want {
			t.Errorf("validHealthInsuranceSymbolNumber(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// validPensionNumber / validEmploymentInsurance / validKaigoInsurance は
// jp-bank-account の validBankAccount と同じ方針で全桁同一のダミー値だけを
// 棄却する（検査用数字を持たず、連番も実在しうるため）。年金・雇用保険は
// ハイフン・半角スペース区切りを含みうるため、区切り文字を除いてから判定する。
func TestValidPensionNumber(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"実在しうる値（ハイフン区切り）", "1234-567890", true},
		{"実在しうる値（半角スペース区切り）", "1234 567890", true},
		{"区切りなしも許容", "1234567890", true},
		{"全桁同一（ハイフン区切り）は棄却", "0000-000000", false},
		{"全桁同一（区切りなし）は棄却", "0000000000", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validPensionNumber(tt.in); got != tt.want {
				t.Errorf("validPensionNumber(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidEmploymentInsurance(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"実在しうる値（ハイフン区切り）", "1234-567890-1", true},
		{"実在しうる値（区切りなし11桁）", "12345678901", true},
		{"全桁同一（ハイフン区切り）は棄却", "0000-000000-0", false},
		{"全桁同一（区切りなし）は棄却", "00000000000", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validEmploymentInsurance(tt.in); got != tt.want {
				t.Errorf("validEmploymentInsurance(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidKaigoInsurance(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"実在しうる値", "1234567890", true},
		{"全桁同一は棄却", "0000000000", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validKaigoInsurance(tt.in); got != tt.want {
				t.Errorf("validKaigoInsurance(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validPassport は末尾 7 桁が全桁同一の明らかなダミー値（0000000 等）のみを
// 棄却する。旅券冊子記号の先頭文字制限（[T,M] 等）は一次情報の裏取りが
// できるまで導入しない（NH1234567 のような値は現状も検出対象のまま）。
func TestValidPassport(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"実在しうる値", "TK1234567", true},
		{"数字7桁が全桁同一は棄却", "TK0000000", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validPassport(tt.in); got != tt.want {
				t.Errorf("validPassport(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validResidenceCard は数字 8 桁が全桁同一のダミー値だけを棄却する。最新の
// 出入国在留管理庁仕様にない I/O 除外や検査式は推測して適用しない。
func TestValidResidenceCard(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"実在しうる値", "AB12345678CD", true},
		{"I も公開仕様上は英字として許容", "IB12345678CD", true},
		{"O も公開仕様上は英字として許容", "AB12345678CO", true},
		{"数字8桁が全桁同一は棄却", "AB00000000CD", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validResidenceCard(tt.in); got != tt.want {
				t.Errorf("validResidenceCard(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validBirthdate は形式が成立する生年月日のうち、実在する暦日だけを有効とする。
// 西暦・和暦の双方で、無効な月日（暦上ありえない値）と和暦の元号年範囲外を棄却する。
func TestValidBirthdate(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		// ---- 有効: 西暦 ----
		{"西暦 ハイフン", "2023-03-15", true},
		{"西暦 年月日", "2000年1月1日", true},
		{"西暦 スラッシュ", "1995/12/31", true},
		{"閏年の2月29日", "2000-02-29", true},
		// ---- 無効: 西暦の暦日 ----
		{"月が99", "2023-99-99", false},
		{"非閏年の2月29日", "2023-02-29", false},
		{"100で割れる非閏年(1900)の2月29日", "1900-02-29", false},
		{"13月", "2023-13-01", false},
		{"0月", "2023-00-10", false},
		{"4月31日", "2023-04-31", false},
		{"0日", "2023-05-00", false},
		// ---- 有効: 和暦 ----
		{"平成 元号年", "平成5年4月1日", true},
		{"令和", "令和3年12月31日", true},
		{"昭和の最終年(64)", "昭和64年1月1日", true},
		// ---- 無効: 和暦の元号年範囲外 ----
		{"昭和65年は存在しない", "昭和65年1月1日", false},
		{"平成32年は存在しない", "平成32年1月1日", false},
		{"大正16年は存在しない", "大正16年1月1日", false},
		// ---- 和暦の元号有効期間（年の上限だけでは弾けない改元境界）----
		// 昭和は1989年1月7日まで。昭和64年は1月1〜7日しか存在しない。
		{"昭和64年の最終日", "昭和64年1月7日", true},
		{"昭和64年3月1日は改元後で存在しない", "昭和64年3月1日", false},
		{"昭和64年1月8日は改元後で存在しない", "昭和64年1月8日", false},
		// 平成は1989年1月8日〜2019年4月30日。
		{"平成31年の最終日", "平成31年4月30日", true},
		{"平成31年5月1日は改元後で存在しない", "平成31年5月1日", false},
		{"平成元年1月7日は改元前で存在しない", "平成元年1月7日", false},
		// 令和は2019年5月1日以降。
		{"令和元年4月30日は改元前で存在しない", "令和元年4月30日", false},
		// 大正は1912年7月30日〜1926年12月25日（改元日は前元号の最終日と同日）。
		{"大正元年の初日", "大正元年7月30日", true},
		{"大正元年7月29日は改元前で存在しない", "大正元年7月29日", false},
		{"大正15年の最終日", "大正15年12月25日", true},
		{"大正15年12月26日は改元後で存在しない", "大正15年12月26日", false},
		{"明治45年7月31日は改元後で存在しない", "明治45年7月31日", false},
		// 単字略記でも同じ境界検証がかかる。
		{"単字略記 昭和64年3月1日は存在しない", "S64.3.1", false},
		// ---- 有効: 元号の単字略記は小文字表記も許容する ----
		{"小文字 単字略記", "s60.1.2", true},
		{"小文字 単字略記 + 元年", "r元.5.1", true},
		{"小文字 単字略記も範囲外は棄却", "s65.1.1", false},
		// ---- 無効: 和暦でも暦日が不正 ----
		{"和暦で2月30日", "令和2年2月30日", false},
		// ---- 有効: 元号の単字アルファベット略記（免許証・保険証転記で一般的）----
		{"昭和 単字略記 ドット区切り", "S60.1.2", true},
		{"平成 単字略記 スラッシュ区切り", "H5/4/1", true},
		{"明治 単字略記の最終年", "M45.7.30", true},
		// ---- 有効: 元年（改元年）表記 ----
		{"令和元年", "令和元年5月1日", true},
		{"平成元年", "平成元年1月8日", true},
		{"単字略記 + 元年", "R元.5.1", true},
		// ---- 無効: 元号の単字アルファベット略記だが範囲外・非対応 ----
		{"単字略記 昭和65年は存在しない", "S65.1.1", false},
		{"未対応の単字略記", "X60.1.1", false},
		// ---- 有効: 区切りなし8桁（YYYYMMDD）----
		{"区切りなし8桁", "19850102", true},
		{"区切りなし8桁 西暦2000年代", "20230315", true},
		// ---- 無効: 区切りなし8桁だが暦日が不正 ----
		{"区切りなし8桁 存在しない2月30日", "20230230", false},
		{"区切りなし8桁 月が13", "20231301", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validBirthdate(tt.in); got != tt.want {
				t.Errorf("validBirthdate(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validYuchoAccount はゆうちょ銀行の記号（5 桁・先頭 1・末尾 0）・番号
// （7〜8 桁・末尾 1）と、記号 4 桁目の公式検査数字を検証する。
func TestValidYuchoAccount(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"有効な記号番号（番号7桁）", "12390-1234561", true},
		{"有効な記号番号（番号8桁）", "10010-12345671", true},
		{"再発行区分1桁を挟む表記", "12390-2-1234561", true},
		{"再発行区分1桁を挟み検査数字が不一致", "12340-2-7654321", false},
		{"再発行区分が2桁", "12390-25-1234561", false},
		{"検査数字が不一致", "10020-12345671", false},
		{"記号の先頭が1以外", "22345-1234567", false},
		// 記号5桁目が0以外は本実装が未対応の記号体系（甲種団体貯金等）。形状検証で
		// 落とすため、検査式の成否によらず検出しない。
		{"記号の末尾が0以外・検査数字不成立", "12395-1234561", false},
		{"記号の末尾が0以外・検査式のみ成立（未対応の記号体系）", "18848-1357911", false},
		{"記号が5桁でない", "1234-1234567", false},
		{"番号が6桁", "12345-123451", false},
		{"番号が8桁超", "12345-123456789", false},
		{"番号末尾が1以外", "12345-1234567", false},
		{"記号が全桁同一", "11111-1234561", false},
		{"番号が全桁同一", "12345-1111111", false},
		{"ハイフンなし", "123451234567", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validYuchoAccount(tt.in); got != tt.want {
				t.Errorf("validYuchoAccount(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// TestYuchoValueChecksumStatus は、internal/corpusv2 が非公開評価コーパスの
// Want帰属移行に使う唯一の情報源（YuchoValueChecksumStatus）の契約を固定する。
// ハイフン形・ラベル形どちらの表記も対象になり、桁数・先頭/末尾が想定と異なる
// 表記は「判定不能」（Unparseable）を返すことで、検査数字が不成立の場合
// （Invalid）と区別できることを確認する。記号5桁目が0以外は、本実装が未対応の
// 記号体系（甲種団体貯金等。実在はする）であり、検査式が偶然成立するかどうかに
// よらず Unparseable（判定不能）に落ちる——Invalid（客観的に無効）ではない——
// ことも固定する。corpusv2 がこの形の陽性ケースを陰性へ読み替えないための契約。
func TestYuchoValueChecksumStatus(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want YuchoChecksumStatus
	}{
		{"ハイフン形・検査数字成立（番号7桁）", "12390-1234561", YuchoChecksumValid},
		{"ハイフン形・検査数字成立（番号8桁）", "10010-12345671", YuchoChecksumValid},
		{"ハイフン形・再発行区分1桁・検査数字成立", "12390-2-1234561", YuchoChecksumValid},
		{"ハイフン形・再発行区分1桁・検査数字が不一致", "10020-3-12345671", YuchoChecksumInvalid},
		{"パース不能・再発行区分が2桁", "12390-25-1234561", YuchoChecksumUnparseable},
		{"ハイフン形・検査数字が不一致", "10020-12345671", YuchoChecksumInvalid},
		{"ハイフン形・番号が全桁同一のダミー値", "12340-1111111", YuchoChecksumInvalid},
		// 記号5桁目が0以外は未対応の記号体系（実在はする）。形状検証で落ちるため
		// 判定不能であり、検査式が偶然成立しても Invalid にはしない。
		{"パース不能・5桁目0以外・検査数字不成立", "18858-1357911", YuchoChecksumUnparseable},
		{"パース不能・5桁目0以外・検査式のみ成立（未対応の記号体系）", "18848-1357911", YuchoChecksumUnparseable},
		{"パース不能・ラベル形・5桁目0以外", "18858 番号 1357911", YuchoChecksumUnparseable},
		{"スペース区切り形（ラベル形パーサで判定・検査数字成立）", "12390 1234561", YuchoChecksumValid},
		{"ラベル形・検査数字成立（スペース区切り）", "14030 番号 12345671", YuchoChecksumValid},
		{"ラベル形・検査数字成立（ラベル直結）", "14030番号12345671", YuchoChecksumValid},
		{"ラベル形・検査数字が不一致", "10020 番号 12345671", YuchoChecksumInvalid},
		{"パース不能・記号の先頭が1以外", "22345-1234567", YuchoChecksumUnparseable},
		{"パース不能・記号が5桁でない", "1234-1234567", YuchoChecksumUnparseable},
		{"パース不能・ハイフンもラベルもない数字列", "123451234567", YuchoChecksumUnparseable},
		{"パース不能・数字を含まない表記", "記号番号は台帳参照", YuchoChecksumUnparseable},
		{"パース不能・空文字列", "", YuchoChecksumUnparseable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := YuchoValueChecksumStatus(tt.in); got != tt.want {
				t.Errorf("YuchoValueChecksumStatus(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// stripSeparators はハイフン・半角スペース・ドット・丸括弧を除去し、
// その他の文字（'+' を含む）は保持する。ドット・丸括弧は issue #46 で
// 括弧市外局番（03(1234)5678）・ドット区切り携帯（090.1234.5678）向けに
// 追加した。
func TestStripSeparators(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"000-0000-0000", "00000000000"},
		{"1234 5678 9018", "123456789018"},
		{"+81-90-0000-0000", "+819000000000"},
		{"AB12345678CD", "AB12345678CD"},
		{"", ""},
		{"- -", ""},
		{"090.1234.5678", "09012345678"},
		{"03(1234)5678", "0312345678"},
		{"(03) 1234-5678", "0312345678"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := stripSeparators(tt.in); got != tt.want {
				t.Errorf("stripSeparators(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// validPersonNameFullSplit / validPersonNameSurnameOnly は担当ラベル
// （person-name-high-recall）の Medium/Low パターンをそれぞれ限定する検証器
// （issue #59 段階1）。同一正規表現に対する 2 Pattern 分割で、単独の姓一致
// （渋谷・大和・本田のような地名・企業名と同形の姓）が Medium に一律昇格しない
// ことを固定する回帰テスト。
func TestValidPersonNameFullSplitAndSurnameOnly(t *testing.T) {
	tests := []struct {
		in              string
		wantFullSplit   bool
		wantSurnameOnly bool
	}{
		{"山田太郎", true, false},
		{"山田 太郎", true, false},
		{"渋谷", false, true},
		{"大和", false, true},
		{"本田", false, true},
		{"花子", false, false}, // 単独の名一致（GivenOnly）はどちらのパターンにも含めない
		{"関心", false, false}, // 分割不成立の一般名詞
		{"東大", false, false},
		{"森永", false, true},   // 分割（森+永）は不成立だが、辞書に直接収録された実在の姓（単独一致）
		{"山田錦", false, false}, // denylist（非人名同形語）
		{"営業部", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := validPersonNameFullSplit(tt.in); got != tt.wantFullSplit {
				t.Errorf("validPersonNameFullSplit(%q) = %v, want %v", tt.in, got, tt.wantFullSplit)
			}
			if got := validPersonNameSurnameOnly(tt.in); got != tt.wantSurnameOnly {
				t.Errorf("validPersonNameSurnameOnly(%q) = %v, want %v", tt.in, got, tt.wantSurnameOnly)
			}
		})
	}
}

// validStrictFullName は person-name-structured（クロスライン）と裸の name
// ラベルで使う、姓名辞書検証のうち最も厳しい検証（姓+名の分割かつ名成分 2 文字
// 以上を必須にする。issue #59 段階1）。
func TestValidStrictFullName(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"山田太郎", true},
		{"山田 太郎", true},
		{"越智凪沙", true},
		{"山田", false},  // 単独の姓一致
		{"太郎", false},  // 単独の名一致
		{"渋谷", false},  // 地名・企業名と同形の姓（単独一致）
		{"林 学", false}, // 分割は成立するが名成分が 1 文字
		{"関心", false},  // 分割不成立の一般名詞
		{"山田錦", false}, // denylist（非人名同形語）
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := validStrictFullName(tt.in); got != tt.want {
				t.Errorf("validStrictFullName(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// notOrgName は氏名候補が組織・団体名の語尾（personNameOrgSuffixes）で
// 終わらないことを検証する。値は特定個人を識別しない一般的な組織名・
// 頻出姓のためリテラルで安全。
func TestNotOrgName(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"田中商事", false},
		{"山田工業株式会社", false},
		{"田中", true},
		{"土屋", true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := notOrgName(tt.in); got != tt.want {
				t.Errorf("notOrgName(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// notRoleWord は氏名候補が職業・役割・部署の語尾（personNameRoleSuffixes）で
// 終わらないことを検証する。実測 FP（本屋・運転手・取引先・関係者・保護者・
// 経理部・総務課・御中）と、衝突しない一般的な姓の双方を確認する。
func TestNotRoleWord(t *testing.T) {
	tests := []struct {
		name, in string
		want     bool
	}{
		{"本屋", "本屋", false},
		{"運転手", "運転手", false},
		{"取引先", "取引先", false},
		{"関係者", "関係者", false},
		{"保護者", "保護者", false},
		{"経理部", "経理部", false},
		{"総務課", "総務課", false},
		{"御中", "御中", false},
		{"係長", "係長", false},
		{"研修室", "研修室", false},
		{"桐谷太郎", "桐谷太郎", true},
		// 注: 田中・土屋 等の単漢字語尾姓は notRoleWord 単体では denylist に
		// 該当し false になる（田中は "中"、土屋は "屋" と衝突する）。この衝突は
		// honorificPersonNameValid が dict.IsPersonName を先に評価することで
		// 救済する（TestHonorificPersonNameValid 参照）。notRoleWord 単体の
		// 責務は denylist 照合のみであり、辞書一致による救済は行わない。
		{"単漢字語尾姓は denylist 単体では該当（辞書救済は上位で行う）", "田中", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := notRoleWord(tt.in); got != tt.want {
				t.Errorf("notRoleWord(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// honorificPersonNameValid は敬称付き氏名候補の検証器。組織語尾は常に棄却し、
// 姓名辞書一致（dict.IsPersonName）を職業・役割・部署 denylist（notRoleWord）
// より優先して評価するため、単漢字語尾と衝突する実在姓（阿部・服部・土屋・
// 北条 等）は denylist の巻き添えにならない。値はいずれも実在頻出姓・一般的な
// 組織/役割語で、単独では特定個人を識別しないためリテラルで安全。
func TestHonorificPersonNameValid(t *testing.T) {
	tests := []struct {
		name, in string
		want     bool
	}{
		{"辞書収録の衝突姓（屋）", "土屋", true},
		{"辞書収録の衝突姓（部）", "阿部", true},
		{"辞書収録の衝突姓（部）その2", "服部", true},
		{"辞書収録の衝突姓（条+氏族語尾ではない）", "北条", true},
		{"辞書外の実在人名は denylist 非該当なら許可", "桐谷太郎", true},
		{"組織名は常に棄却", "田中商事", false},
		{"株式会社は常に棄却", "山田工業株式会社", false},
		{"辞書外かつ職業語尾は棄却", "本屋", false},
		{"辞書外かつ役割語尾は棄却", "取引先", false},
		{"辞書外かつ部署語尾は棄却", "経理部", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := honorificPersonNameValid(tt.in); got != tt.want {
				t.Errorf("honorificPersonNameValid(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// containsASCIIAlnum はローカル部に ASCII 英数字が 1 文字以上あるかを返す。
func TestContainsASCIIAlnum(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"taro", true},
		{"user.name+tag", true},
		{"123", true},
		{"", false},
		{"___", false},
		{".+%-", false},
		{"あいう", false}, // マルチバイト非 ASCII は英数字とみなさない
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := containsASCIIAlnum(tt.in); got != tt.want {
				t.Errorf("containsASCIIAlnum(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// validRomajiFullName は person-name-romaji の値検証。2 語（語順不問）で、
// 一方がローマ字姓辞書、もう一方がローマ字名辞書に収録されている場合のみ true。
// 大文字小文字は問わない。
func TestValidRomajiFullName(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"Yamada Tarou", true},
		{"Tarou Yamada", true},        // 語順不問
		{"yamada tarou", true},        // 小文字
		{"YAMADA TAROU", true},        // 大文字
		{"Hello World", false},        // 辞書外の英単語
		{"Yamada Yamada", false},      // 姓のみ 2 語（名が無い）
		{"Yamada", false},             // 1 語のみ
		{"Yamada Tarou Extra", false}, // 3 語
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := validRomajiFullName(tt.in); got != tt.want {
				t.Errorf("validRomajiFullName(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// NegativeContextMode のゼロ値が NegativeContextAll であることを固定する
// 安全網テスト。Pattern に NegativeContextMode を指定しなければ従来どおり
// Rule.NegativeContext の全クラスが適用される後方互換を保証する。
func TestNegativeContextModeZeroValueIsAll(t *testing.T) {
	var m NegativeContextMode
	if m != NegativeContextAll {
		t.Errorf("NegativeContextMode のゼロ値 = %v, want NegativeContextAll", m)
	}
}

// TestPhoneNumberPatternsUseAdjacentLabelOnlyMode は jp-phone-number の
// 区切りあり携帯・区切りなし携帯・区切りあり固定電話・+81 国際表記の 4
// パターン（旧 IgnoreNegativeContext: true）が NegativeContextAdjacentLabelOnly
// へ移行し、それ以外のパターンは既定（ゼロ値 NegativeContextAll）のままで
// あることを固定する安全網テスト。挙動の詳細（採番ラベル明示語彙の直接隣接
// だけ抑制し、「お客様番号」のような正当なラベルは誤って抑制しない）は
// internal/detect/detect_test.go 側で確認する。
func TestPhoneNumberPatternsUseAdjacentLabelOnlyMode(t *testing.T) {
	// キーは実際にパターン生成に使うのと同じ境界ガードヘルパー呼び出しの
	// 結果（Re.String()）そのもの。builtin.go 側でヘルパーが変われば
	// このテストも検出漏れ（下の「想定パターンが見つからない」失敗）で
	// 追随を促される。
	wantAdjacentLabelOnly := map[string]bool{
		dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0-\d{4}-\d{4}`).String():                      true,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0[ .]\d{4}[ .]\d{4}`).String():                false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0/\d{4}/\d{4}`).String():                      false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0[5-9]0\d{8}`).String():                             true,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}-\d{1,4}-\d{3,4}`).String():                 true,
		phoneGluedLabelRe.String():                                                             true,
		phoneGluedRepeatFirstRe.String():                                                       true,
		phoneGluedRepeatSecondRe.String():                                                      true,
		phoneSpacedLabeled20261223Re.String():                                                  true,
		phoneTollFree42Of20261223Re.String():                                                   true,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}\.\d{1,4}\.\d{3,4}`).String():               false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}\.\d{1,4}-\d{3,4}`).String():                false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}-\d{1,4}\.\d{3,4}`).String():                false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{1,4}\(\d{1,4}\)\d{4}`).String():                 false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`\(0\d{1,4}\)(?:\s|-)?\d{1,4}-?\d{4}`).String():      false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`0\d{9}`).String():                                   false,
		dgNoDigitBeforeNoAlnumHyphenAfter(`\+81[- ]?\d{1,4}[- ]?\d{1,4}[- ]?\d{3,4}`).String(): true,
	}
	found := map[string]bool{}
	for _, r := range Builtin() {
		if r.ID != "jp-phone-number" {
			continue
		}
		for _, p := range r.Patterns {
			src := p.Re.String()
			wantALO, ok := wantAdjacentLabelOnly[src]
			if !ok {
				t.Fatalf("正規表現 %q が想定リストにありません（新規パターン追加時はこのテストも更新すること）", src)
			}
			found[src] = true
			want := NegativeContextAll
			if wantALO {
				want = NegativeContextAdjacentLabelOnly
			}
			if p.NegativeContextMode != want {
				t.Errorf("パターン %q の NegativeContextMode = %v, want %v", src, p.NegativeContextMode, want)
			}
		}
	}
	for src := range wantAdjacentLabelOnly {
		if !found[src] {
			t.Errorf("想定していたパターン %q が jp-phone-number に見つかりません", src)
		}
	}
}

// TestMatchesLabeledNoPrefectureAddress は、internal/corpusv2 が非公開評価
// コーパスのWant帰属移行に使う唯一の情報源（MatchesLabeledNoPrefectureAddress）の
// 契約を固定する。入力は呼び出し側が normalize.Line 済みであることを前提とする
// ため、正規化前の値（全角コロン等）を渡した場合の挙動もここで明示しておく。
func TestMatchesLabeledNoPrefectureAddress(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"ラベル付き・マーカーなしダッシュ番地", "住所: 渋谷区神南1-2-3", true},
		{"ラベル付き・マーカー付き番地", "住所: 渋谷区神南1丁目2番3号", true},
		{"ラベルなしは対象外", "渋谷区神南1-2-3", false},
		{"第3エントリの語彙にないラベル(勤務地)は対象外", "勤務地: 渋谷区神南1-2-3", false},
		{"都道府県つきは対象外（既存2エントリの担当領域）", "住所: 東京都渋谷区神南1-2-3", false},
		{"実在しない市区町村は辞書ゲートで対象外", "住所: 通学区1-2-3", false},
		{"正規化前の全角コロンはそのままでは対象外（呼び出し側でnormalize.Line必須）", "住所：渋谷区神南1-2-3", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchesLabeledNoPrefectureAddress(tt.in); got != tt.want {
				t.Errorf("MatchesLabeledNoPrefectureAddress(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}
