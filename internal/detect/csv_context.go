package detect

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// CSV/TSV は「郵便番号,口座番号」のようなヘッダの下に値だけが並ぶ列指向の
// データで、隣接 ±1 行の source context（source_context.go）では 2 行目の
// データ行しか救えず、3 行目以降は文脈を失って軒並み検出漏れになる
// （FN プローブで実証済み）。ここではヘッダ行（1 行目）をパースして
// 各列のラベル語を求め、以降の全データ行の該当フィールドへ
// statementContext を付与する。フル走査（sourceLineContexts）限定で、
// diff 走査では使わない（hunk はヘッダ行を含まないことが多く、列の
// ずれた誤帰属を避けるため）。

// csvDelimiterForPath は拡張子から CSV/TSV の区切り文字を返す
// （sourceKindForPath が .csv/.tsv だけを sourceKindCSV に分類するため、
// それ以外の拡張子では呼ばれない前提）。
func csvDelimiterForPath(path string) byte {
	if strings.EqualFold(filepath.Ext(path), ".tsv") {
		return '\t'
	}
	return ','
}

// IsCSVOrTSVPath は path の拡張子が .csv/.tsv（大文字小文字を区別しない）かを
// 返す。internal/source/gitdiff.go が diff hunk 用の post-image ヘッダ行を
// `git show` で取得するかどうかの判定に使う（ヘッダ取得は CSV/TSV だけに
// 意味があり、それ以外の拡張子で無駄な git 呼び出しをしないため）。
// sourceKindForPath と判定基準がずれないよう、拡張子リストを再定義せず
// sourceKindForPath に委譲する。
func IsCSVOrTSVPath(path string) bool {
	return sourceKindForPath(path) == sourceKindCSV
}

// csvField は 1 フィールドの本文（囲み引用符を除く）のバイト範囲。
// line（正規化済み）に対する半開区間で、statementContext.Start/End と
// 同じ基準（正規化済み行の byte offset）を使う。
type csvField struct {
	start, end int
}

// splitCSVLine は正規化済みの 1 行を RFC 4180 準拠の引用符処理（"" は
// リテラルな引用符 1 個にエスケープ）でフィールドに分割する。実務でよくある
// 区切り文字直後・行頭の半角空白を挟んだ引用フィールドも認識する（行頭は
// UTF-8 BOM が normalize で空白へ写像された残滓のケースを含む）。ただし、
// 引用符が続かない空白は従来どおりフィールド本文に含める。フィールド内改行で
// 引用符が行末までに閉じないレコードや、閉じ引用符の後に区切り文字以外が続くなど
// 引用符の構文が不正なレコードは terminated=false を返す。
// この関数は 1 行だけを見るため、そのようなレコード（複数物理行にまたがる
// 1 論理行）を正しく再構成することはできない。呼び出し側は terminated=false
// を検出したら、csvUnterminatedRecordEnd でレコードが占める物理行を
// 特定してその範囲には列コンテキストを付与せず、レコードが閉じた次の
// 物理行から付与を再開する（列がずれた誤帰属を避けつつ、1 レコードだけの
// ためにファイル全体の文脈を失わないようにする）。
func splitCSVLine(line string, delim byte) (fields []csvField, terminated bool) {
	i, n := 0, len(line)
	for {
		var f csvField
		quoteStart := i
		for quoteStart < n && line[quoteStart] == ' ' {
			quoteStart++
		}
		if quoteStart < n && line[quoteStart] == '"' {
			i = quoteStart
			i++ // 開き引用符
			f.start = i
			for i < n {
				if line[i] == '"' {
					if i+1 < n && line[i+1] == '"' {
						i += 2 // エスケープされた引用符（フィールド本文に含む）
						continue
					}
					break
				}
				i++
			}
			if i >= n {
				// 行末までに閉じ引用符が見つからない: フィールド内改行の可能性。
				return fields, false
			}
			f.end = i
			i++ // 閉じ引用符
			// 実務上よくある閉じ引用符後の半角空白は許容するが、それ以外の
			// 文字は RFC 4180 の引用フィールドとして不正。誤った列文脈を
			// 付与しないようレコード全体を不成立にする。
			for i < n && line[i] == ' ' {
				i++
			}
			if i < n && line[i] != delim {
				return fields, false
			}
		} else {
			f.start = i
			for i < n && line[i] != delim {
				// 非引用フィールド内の引用符も RFC 4180 では不正。引用符内の
				// 区切り文字を見誤って列がずれる可能性があるため拒否する。
				if line[i] == '"' {
					return fields, false
				}
				i++
			}
			f.end = i
		}
		fields = append(fields, f)
		if i >= n {
			break
		}
		i++ // 区切り文字を読み飛ばす
	}
	return fields, true
}

// csvUnterminatedRecordEnd は、splitCSVLine が terminated=false を返した
// データ行（lines[start]）から始まるレコードが、フィールド内改行を挟んで
// 何物理行にまたがるかを RFC 4180 の引用符トグル（"" はエスケープされた
// 引用符 1 個）だけで追跡する。splitCSVLine のようなフィールド構文の妥当性
// 検証（閉じ引用符後は区切り文字のみ等）は行わず、「引用符の中か外か」だけを
// 見るため、閉じ引用符の後に不正な文字が続く（構文エラーの）行でも、その物理行
// 内で引用符が偶数個であれば 1 行だけのレコードとして扱える。
// closed=true のとき、そのレコードは lines[start:next] の物理行を占め
// （呼び出し側はこの範囲に列コンテキストを付与しない）、next からは列の
// ずれがないことが保証されるため付与を再開できる。EOF まで引用符が閉じない
// 場合は closed=false（next==len(lines)）を返し、呼び出し側は従来どおり
// それ以降の付与を打ち切る。
func csvUnterminatedRecordEnd(lines []string, start int) (next int, closed bool) {
	inQuotes := false
	for i := start; i < len(lines); i++ {
		line := normalize.Line(lines[i])
		j, n := 0, len(line)
		for j < n {
			if line[j] == '"' {
				if inQuotes && j+1 < n && line[j+1] == '"' {
					j += 2 // エスケープされた引用符（トグルしない）
					continue
				}
				inQuotes = !inQuotes
				j++
				continue
			}
			j++
		}
		if !inQuotes {
			return i + 1, true
		}
	}
	return len(lines), false
}

// looksLikeCSVHeader は 1 行目がヘッダ行らしいかのヒューリスティック。
// フィールド数が 2 以上で、数値主体のフィールドが無く、空のフィールドが無いか少ないこと。
// 成立しない場合は「ヘッダ無し CSV」とみなし、列コンテキストを一切付与しない
// （安全側 = 現状維持）。
//
// 空のフィールドは、空でないフィールドが csvHeaderMinNamedWithBlanks 個以上あり、空の数がその半分以下のときだけ
// 許す。2026-12-11 に県の指定事業所の一覧（オープンデータ CSV）で実測した見逃し: 見出しが
// 「指定番号,,介護事業所コード,…,郵便番号,住所,電話番号,…」のように空のセルを 1〜2 個含むと、見出し行が
// データ行とみなされ、ファイル全体（4,300 行）で「郵便番号」の列の文脈が働いていなかった。
func looksLikeCSVHeader(line string, fields []csvField) bool {
	if len(fields) < 2 {
		return false
	}
	// 行末に並ぶ空のセルは数えない。2026-12-17 に県の指定医療機関の一覧（オープンデータ CSV）で実測した見逃し:
	// 表計算ソフトの書き出しで見出しの行末に空のセルが 20 個以上続き（「…,郵便番号,住所,電話番号,開設者名,…,,,,,,,,」）、
	// 見出し行がデータ行とみなされて、ファイル全体（880 行）で「郵便番号」の列の文脈が働いていなかった。
	for len(fields) > 2 && strings.Trim(line[fields[len(fields)-1].start:fields[len(fields)-1].end], " \t\r\"") == "" {
		fields = fields[:len(fields)-1]
	}
	blank, named := 0, 0
	for _, f := range fields {
		text := strings.TrimSpace(line[f.start:f.end])
		if text == "" {
			blank++
			continue
		}
		if isNumericMajorityText(stripOrdinalPrefix(text)) {
			return false
		}
		named++
	}
	return blank == 0 || (named >= csvHeaderMinNamedWithBlanks && blank*2 <= named)
}

// csvHeaderMinNamedWithBlanks は、空のセルを含む 1 行目を見出しとみなすのに必要な、空でないセルの数。
const csvHeaderMinNamedWithBlanks = 4

// stripOrdinalPrefix は「01会計」「02款」「08予算額」のように、列見出しの先頭に付いた 1〜2 桁の通し番号を
// 外す（2026-11-25 に市の予算書のオープンデータ CSV で実測。「02款」は数字が半数以上なので、見出し行が
// データ行とみなされ、列の文脈が使われていなかった）。番号の直後が漢字・かなのときだけ外す。
func stripOrdinalPrefix(s string) string {
	n := 0
	for n < len(s) && n < 2 && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	if n == 0 || n >= len(s) {
		return s
	}
	r, _ := utf8.DecodeRuneInString(s[n:])
	if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana) {
		return s[n:]
	}
	return s
}

// isNumericMajorityText は空白を除いた文字の半数以上が ASCII 数字かを返す
// （データ行の先頭行を誤ってヘッダ扱いしないための判定に使う）。
func isNumericMajorityText(s string) bool {
	var digits, total int
	for _, r := range s {
		if unicode.IsSpace(r) {
			continue
		}
		total++
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return total > 0 && digits*2 >= total
}

// csvNegativeContextWordsJP は列名に含まれると値が金額・件数・連番 ID など
// 非 PII の数字とみなせる日本語語彙。ルール個別の NegativeContext
// （internal/rule/builtin.go の digitRuleNegativeContext 等）とは別に、
// 列名（部分一致）だけで判定するルール非依存の総称リスト。
var csvNegativeContextWordsJP = []string{
	"金額", "合計", "小計", "件数", "数量", "個数", "単価", "価格",
	"注文番号", "伝票番号", "受注番号", "管理番号", "通し番号", "連番", "行番号",
	// 「介護保険事業所番号」の列は事業所の識別子で、個人の被保険者番号ではない（2026-11-17 に市の
	// オープンデータ CSV で、列見出しの「介護保険」を文脈に jp-kaigo-insurance が 92 件誤検出されたのを実測）。
	"事業所番号", "事業者番号", "指定番号",
	// 「指定介護事業所コード」の列も事業所の識別子（2026-12-11 に県の指定事業所の一覧のオープンデータ CSV で、
	// 同じ行の事業所の名前「<地名>介護保険事務所」を文脈に jp-kaigo-insurance が誤検出されたのを実測）。
	"事業所コード", "事業者コード",
	// 統計表の CSV の「時間軸コード」「地域コード」（年度・地域を表す 10 桁・5 桁のコード）と「数値」の列は
	// 統計の値で、個人の番号ではない（2026-11-23 に府のオープンデータ CSV で、同じ行の項目名「要介護認定者数」
	// 「被保険者保険給付総額」「公的年金」を文脈に jp-kaigo-insurance・jp-health-insurance・jp-pension-number が
	// 3 ファイルで 220 件誤検出されたのを実測）。
	"時間軸コード", "地域コード", "統計コード", "数値", "人数", "総数", "総額",
	// 予算書・決算書の CSV の「予算額」「支出額(円)」の列は金額で、個人の番号ではない（2026-11-25 に市と国の
	// オープンデータ CSV で、同じ行の科目名「一般被保険者療養給付費」を文脈に jp-health-insurance が、検査用数字が
	// 偶然合った 12 桁の合計額に jp-my-number が誤検出されたのを実測）。
	"予算額", "決算額", "支出額", "収入額", "歳出額", "歳入額", "対象者数",
}

// csvSerialNumberHeaders は行の通し番号の列の見出し（小文字にして末尾の「.」を除いた形）。
var csvSerialNumberHeaders = map[string]bool{"no": true, "№": true}

// csvColumnSignal はヘッダの 1 フィールド本文からその列の PositiveText /
// NegativeText を求める。ASCII ラベル（bank_account 等）は
// sourceLabelTokens で識別子トークン化し（sourceContextSkipTokens で
// var/const 等の一般語を除く）、日本語ヘッダ（郵便番号 等）はトークン化
// できないため（tokenizeIdentifiers は ASCII 前提）本文そのものを
// PositiveText に使う。ok=false は「文脈を持たない列（ラベル無し）」を表す。
func csvColumnSignal(headerText string) (positive, negative string, ok bool) {
	text := strings.TrimSpace(headerText)
	if text == "" {
		return "", "", false
	}
	tokens := sourceLabelTokens(text)
	positiveParts := tokens
	if !asciiOnly(text) {
		// 日本語などの非 ASCII ヘッダは identifiers としてトークン化できない
		// ため、本文全体をそのまま追加する。matchingContexts は非 ASCII
		// キーワードを部分一致（strings.Contains）で判定するため、
		// トークン化なしでも正しく照合できる。
		positiveParts = append(append([]string{}, tokens...), text)
	}
	if len(positiveParts) == 0 {
		return "", "", false
	}
	neg := sourceNegativeText(tokens)
	// 見出しが「NO」「No.」だけの列は行の通し番号（連番）。2026-12-07 にオープンデータのカタログ CSV の
	// 「NO」列の 10 桁の番号を、同じ行のデータ名称の「介護保険」で jp-kaigo-insurance と読んでいた偽陽性を
	// 実測した。「no」をトークンの負の語にすると phone_no のようなキー名まで抑えるので、見出し全体の一致に限る。
	if csvSerialNumberHeaders[strings.TrimSuffix(strings.ToLower(text), ".")] {
		neg = joinContextText(neg, "連番")
	}
	for _, w := range csvNegativeContextWordsJP {
		if strings.Contains(text, w) {
			if neg == "" {
				neg = w
			} else {
				neg += " " + w
			}
		}
	}
	return strings.Join(positiveParts, " "), neg, true
}

// csvHeader はパース済みの CSV ヘッダ（フィールド単位のテキストと文脈）。
type csvHeader struct {
	text     []string
	positive []string
	negative []string
}

// csvHeaderMaxPhysicalRows は、セルの中に改行のある見出しレコードを読むときの物理行数の上限。
const csvHeaderMaxPhysicalRows = 5

// csvHeaderRecord は CSV/TSV の見出しレコードを返す。ふつうは 1 行目で、dataStart は 1。
// 見出しのセルに改行がある（「"指定年月日\n（開始）"」）ときは、引用符が閉じる物理行までを空白でつないで
// 1 行の見出しとして読み、dataStart はその次の物理行になる。
//
// 2026-12-10 に指定医療機関の一覧のオープンデータ CSV で実測: 最後の 2 列の見出しにだけ改行があるために
// 1 行目の引用符が閉じず、ファイル全体で列の文脈が使われていなかった（「郵便番号」の列の郵便番号 1,100 件余りと
// 「開設者名」の列の個人の氏名を全モードで見逃していた）。住所の列（csvAddressHeaderRow）は 2026-12-09 に
// 同じ読み方にしてあり、ここで列の文脈全体・氏名の列・事業者名の列に広げる。
func csvHeaderRecord(lines []string, delim byte) (norm string, fields []csvField, dataStart int, ok bool) {
	if len(lines) == 0 {
		return "", nil, 0, false
	}
	norm = normalize.Line(lines[0])
	fields, terminated := splitCSVLine(norm, delim)
	if terminated {
		return norm, fields, 1, looksLikeCSVHeader(norm, fields)
	}
	next, closed := csvUnterminatedRecordEnd(lines, 0)
	if !closed || next > csvHeaderMaxPhysicalRows {
		return "", nil, 0, false
	}
	norm = normalize.Line(strings.Join(lines[:next], " "))
	fields, terminated = splitCSVLine(norm, delim)
	if !terminated || !looksLikeCSVHeader(norm, fields) {
		return "", nil, 0, false
	}
	return norm, fields, next, true
}

// parseCSVHeader は見出しレコード（ふつうは 1 行目）をヘッダとしてパースする。ヘッダ行らしくない
// （looksLikeCSVHeader が false）場合や、引用符が閉じない場合は ok=false。dataStart はデータ行の先頭。
func parseCSVHeader(lines []string, delim byte) (h csvHeader, dataStart int, ok bool) {
	norm, fields, dataStart, ok := csvHeaderRecord(lines, delim)
	if !ok {
		return csvHeader{}, 0, false
	}
	return columnHeaderFromFields(norm, fields), dataStart, true
}

// columnHeaderFromFields は分割済みのヘッダフィールドから列ごとの
// PositiveText / NegativeText を組み立てる。CSV/TSV（parseCSVHeader）と
// Markdown テーブル（markdown_table.go の parseMarkdownHeader）が、
// フィールド分割の方式だけを変えて共有する（csvColumnSignal の適用箇所を
// 1 つに保ち、列文脈の意味づけが分割方式ごとにずれないようにする）。
func columnHeaderFromFields(norm string, fields []csvField) csvHeader {
	h := csvHeader{
		text:     make([]string, len(fields)),
		positive: make([]string, len(fields)),
		negative: make([]string, len(fields)),
	}
	for i, f := range fields {
		text := strings.TrimSpace(norm[f.start:f.end])
		h.text[i] = text
		positive, negative, ok := csvColumnSignal(text)
		if !ok {
			continue
		}
		h.positive[i] = positive
		h.negative[i] = negative
	}
	return h
}

// csvLineContexts は CSV/TSV ファイルのヘッダ列名から、以降の全データ行の
// 該当フィールドへ statementContext を付与する（sourceLineContexts からのみ
// 呼ばれる。フル走査限定。1 行目は自ファイルのヘッダなのでデータ行の
// 割り当ては 2 行目 (index 1) から始める）。
func csvLineContexts(file string, lines []string) []lineContext {
	out := make([]lineContext, len(lines))
	delim := csvDelimiterForPath(file)
	header, dataStart, ok := parseCSVHeader(lines, delim)
	if !ok {
		return out
	}
	csvAssignColumnContexts(out, lines, delim, header, dataStart)
	return out
}

// csvDiffLineContexts は csvLineContexts の diff hunk 版。ヘッダは hunk 自身の
// 1 行目（lines[0]）ではなく、呼び出し側（internal/source/gitdiff.go）が
// post-image から `git show` で個別取得した 1 行（header）を使う。hunk は
// 通常ヘッダ行を含まない（変更箇所がファイル先頭付近でない限り）ため、
// csvLineContexts のようにヘッダをスキップせず lines[0] からデータ行として
// 割り当てる（万一ヘッダ自身が hunk の 1 行目に含まれていても、ラベル文字列
// 自体が数字系 PII パターンにマッチすることは実質なく、実害はない）。
//
// header が空文字、または looksLikeCSVHeader を満たさない場合は列コンテキスト
// なし（out はゼロ値のまま）を返す — 呼び出し側のヘッダ取得失敗（新規ファイル
// がまだ対象リビジョンに存在しない等）・空・ヘッダ行らしくない、のいずれでも
// 従来どおり列コンテキストなしの安全側にフォールバックする。
func csvDiffLineContexts(file, header string, lines []string) []lineContext {
	out := make([]lineContext, len(lines))
	delim := csvDelimiterForPath(file)
	h, _, ok := parseCSVHeader([]string{header}, delim)
	if !ok {
		return out
	}
	csvAssignColumnContexts(out, lines, delim, h, 0)
	return out
}

// csvAssignColumnContexts は header 済みの列文脈を lines[from:] の各データ行へ
// 割り当てる（csvLineContexts と csvDiffLineContexts の共通本体。前者は
// lines[0] が自ファイルのヘッダのため from=1、後者は lines 自体がヘッダを
// 含まない前提のため from=0 で呼ぶ）。
//
// 制限: フィールド内改行で引用符が物理行末までに閉じないレコードに遭遇したら
// csvUnterminatedRecordEnd でレコードの終端を lines の範囲内で探し、レコードが
// 占める物理行には列コンテキストを付与しない（列がずれた誤帰属を避ける）。
// diff hunk 版では lines が hunk 内の行に限られるため、hunk 内でレコードが
// 閉じなければ（closed=false）EOF まで閉じない場合と同じ扱いで以降の割り当てを
// 打ち切る。hunk の直前（hunk に含まれない先行部分）で引用符が開いたまま
// hunk へ突入しているケース（hunk 冒頭が引用符未閉レコードの途中）は診断
// できないが、その場合 lines[from] 自体の splitCSVLine が構文エラーとして
// terminated=false を返す可能性が高く、同じ「閉じるまで打ち切る」経路で
// 安全側に倒れる（詳細は docs/development.md）。
func csvAssignColumnContexts(out []lineContext, lines []string, delim byte, header csvHeader, from int) {
	for i := from; i < len(lines); i++ {
		norm := normalize.Line(lines[i])
		fields, terminated := splitCSVLine(norm, delim)
		if !terminated {
			// フィールド内改行（またはレコード内の構文エラー）でこの行の列は
			// 信頼できないため、レコードが占める物理行には列コンテキストを
			// 付与しない。ただしレコードが閉じ次第、次の物理行からは列の
			// ずれがないため付与を再開する（範囲内で閉じない場合のみ、
			// 従来どおり残り全体を打ち切る）。
			//
			// 例外として、レコードの 1 行目のうち、閉じない引用フィールドより前の
			// フィールド（splitCSVLine が返す完成したフィールド）は、レコードの先頭から
			// 数えた位置が確定しているので列文脈を付ける。2026-11-27 に自治体の
			// オープンデータ CSV で、後ろの列に改行を含む備考がある行だけ「ID」列の
			// 12 桁の施設 ID（検査数字が偶然合う）が jp-my-number に誤検出されたのを実測した。
			out[i].Statements = csvFieldStatements(fields, header)
			next, closed := csvUnterminatedRecordEnd(lines, i)
			if !closed {
				return
			}
			i = next - 1
			continue
		}
		out[i].Statements = csvFieldStatements(fields, header)
	}
}

// csvFieldStatements は 1 物理行のフィールドに、ヘッダの同じ位置の列の文脈を付ける。
func csvFieldStatements(fields []csvField, header csvHeader) []statementContext {
	var stmts []statementContext
	for fi, f := range fields {
		if fi >= len(header.text) || header.text[fi] == "" || f.start >= f.end {
			continue
		}
		if header.positive[fi] == "" && header.negative[fi] == "" {
			continue
		}
		stmts = append(stmts, statementContext{
			Start:        f.start,
			End:          f.end,
			PositiveText: header.positive[fi],
			NegativeText: header.negative[fi],
		})
	}
	return stmts
}

// csvReadingHeaderRe は読みだけを表す列見出し（ふりがな・フリガナ・よみ・カナ）。
var csvReadingHeaderRe = regexp.MustCompile(`^(?:ふりがな|フリガナ|よみがな|ヨミガナ|よみ|ヨミ|かな|カナ)$`)

// scanCSVNameColumns は CSV/TSV のヘッダが氏名系の強いラベル
// （personNameLabelJP / personNameLabelASCIIStrong と列全体が完全一致）と
// なる列について、各データ行のフィールド値が氏名として妥当か（辞書照合込み）
// を検証し person-name-structured として報告する。person-name-structured は
// 高再現率限定のルールのため、crossLineName が有効なときだけ呼ばれる。
// フリガナ（カタカナ）列はラベル語彙としては一致しうるが、埋め込み姓名辞書が
// 漢字ベースのため ValidCrossLineName が値を通さず、対象外になる。
func (d *Detector) scanCSVNameColumns(file string, lines []string) []Finding {
	if rule.Medium < d.scanMinConf {
		return nil
	}
	if d.crossLineName == nil {
		return nil
	}
	delim := csvDelimiterForPath(file)
	headerNorm, headerFields, dataStart, ok := csvHeaderRecord(lines, delim)
	if !ok {
		return nil
	}
	nameCols := map[int]bool{}
	for i, f := range headerFields {
		text := strings.TrimSpace(headerNorm[f.start:f.end])
		if text != "" && rule.CSVNameHeaderRe.MatchString(text) {
			nameCols[i] = true
		}
	}
	// 「観光地名,ふりがな」「施設名,フリガナ」のように、読みの列の直前が人の氏名でない「〜名」「名称」の列なら、
	// 読みはその施設・場所の名前の読みで、氏名の読みではない（2026-11-25 に県のオープンデータ CSV（観光地の
	// 一覧）で、地名の読みが person-name-structured として誤検出されたのを実測）。
	for i := range nameCols {
		if i == 0 || nameCols[i-1] {
			continue
		}
		text := strings.TrimSpace(headerNorm[headerFields[i].start:headerFields[i].end])
		prev := strings.TrimSpace(headerNorm[headerFields[i-1].start:headerFields[i-1].end])
		if csvReadingHeaderRe.MatchString(text) && (strings.HasSuffix(prev, "名") || strings.HasSuffix(prev, "名称")) {
			delete(nameCols, i)
		}
	}
	if len(nameCols) == 0 {
		return nil
	}
	var out []Finding
	for li := dataStart; li < len(lines); li++ {
		norm := normalize.Line(lines[li])
		fields, terminated := splitCSVLine(norm, delim)
		if !terminated {
			// csvLineContexts と同じレコード境界の追跡でスキップし、
			// 閉じた次の物理行から氏名列の検査を再開する。
			next, closed := csvUnterminatedRecordEnd(lines, li)
			if !closed {
				break
			}
			li = next - 1
			continue
		}
		for fi, f := range fields {
			if !nameCols[fi] {
				continue
			}
			if finding, ok := d.columnNameFinding(file, li+1, lines[li], norm, f); ok {
				out = append(out, finding)
			}
		}
	}
	return out
}

// columnNameFinding は、ヘッダが氏名系の強いラベルだった列の 1 フィールドに
// ついて、値が氏名として妥当なら person-name-structured の Finding を組み立てる
// （妥当でなければ ok=false）。CSV/TSV 版（scanCSVNameColumns）と Markdown
// テーブル版（markdown_table.go の scanMarkdownTableNameColumns）で共有し、
// 値の検証・スパン算出・信頼度の付け方が経路ごとにずれないようにする。
//
// norm は正規化済みの行、origLine は元行、f は norm に対するフィールドの
// byte offset。正規化は 1:1（ルーン数保存）のため、norm 上のルーン位置は
// 元行と一致する（scanCrossLineNames と同じ前提）。
func (d *Detector) columnNameFinding(file string, lineNo int, origLine, norm string, f csvField) (Finding, bool) {
	return d.columnValueFinding(d.crossLineName, rule.ValidCrossLineName, file, lineNo, origLine, norm, f)
}

// columnValueFinding は columnNameFinding の本体で、報告するルール r と値の検証 valid を引数に取る
// （既定モードの事業者名の列 csv_operator_name.go と共有する）。
func (d *Detector) columnValueFinding(r *rule.Rule, valid func(string) bool, file string, lineNo int, origLine, norm string, f csvField) (Finding, bool) {
	if f.start >= f.end {
		return Finding{}, false
	}
	// 列コンテキスト経由の氏名検出は、他の経路と違って行全体をアンカーする
	// 正規表現を通らないため、ignore マーカーが自然には効かない（マーカーは
	// 最終列の本文の一部として読み飛ばされるだけ）。値が乗る行に対して明示的に
	// 判定する（scanLineWithContext と同じ「値が乗る行基準」）。
	if d.lineIgnored(origLine) {
		return Finding{}, false
	}
	field := norm[f.start:f.end]
	m := rule.CSVNameValueRe.FindStringSubmatchIndex(field)
	if m == nil || m[2] < 0 {
		return Finding{}, false
	}
	entity := field[m[2]:m[3]]
	if !valid(entity) || d.allowlisted(entity) {
		return Finding{}, false
	}
	rs := len([]rune(norm[:f.start+m[2]]))
	re := rs + len([]rune(entity))
	origRunes := []rune(origLine)
	if re > len(origRunes) {
		return Finding{}, false
	}
	finding := Finding{
		RuleID:      r.ID,
		Description: r.Description,
		File:        file,
		Line:        lineNo,
		Column:      rs + 1,
		Match:       string(origRunes[rs:re]),
		Confidence:  rule.Medium,
		Reason: DetectReason{
			BaseConfidence:  rule.Medium.String(),
			FinalConfidence: rule.Medium.String(),
			Validated:       true,
		},
		start:         rs,
		end:           re,
		scoreEvidence: confidenceScoreEvidence{structuredPair: true},
	}
	finalizeFindingScore(&finding)
	return finding, true
}
