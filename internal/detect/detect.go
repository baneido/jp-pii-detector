// Package detect は行単位の PII 検出エンジンを提供する。
package detect

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/config"
	"github.com/baneido/jp-pii-detector/internal/normalize"
	"github.com/baneido/jp-pii-detector/internal/rule"
)

// IgnoreMarker を含む行は検出対象から除外される（意図的なダミー値向け）。
const IgnoreMarker = "jp-pii-detector:ignore"

// AllowMarker は後方互換のために残している旧除外マーカー。
const AllowMarker = "pii-allow"

// maxAdjacentLineGap は隣接行相関（ScanContent の 2 行ウィンドウ・ScanDiffHunk の
// 文脈行相関・scanCrossLineNames・hasCrossLineNegativeContext）で許容する論理隣接の
// 最大行差。空白のみの行を最大 2 行まで挟んでも「論理的に隣接」とみなす
// （j-i<=3。j-i=1 は空行なしの物理隣接、2〜3 は空行 1〜2 行を挟むケース）。
const maxAdjacentLineGap = 3

// crossLinePromotionWindow は隣接行相関で非 RequireContext ルールを昇格させる際に
// 使う、値のマッチ位置からのルーン窓。digitRuleRequireContextWindow
// （internal/rule/builtin.go）と同じ 40 を採用し、遠く離れたラベルによる
// 誤昇格を抑える。
const crossLinePromotionWindow = 40

// defaultPromotionContextWindow は RequireContextWindow 未設定のルールで
// Base 信頼度を High へ昇格させる際に使う既定のコンテキスト探索半径（ルーン数）。
// 昇格判定はこの半径に制限し、長い行の遠方にある無関係な 1 語だけで行全体の
// マッチが昇格するのを防ぐ（issue #68 段階1(b)）。RequireContext 判定
// （検出可否そのもの）はここでは変えず、ウィンドウ未設定なら従来通り行全体を
// 見る（後方互換）。単一行走査での既定値であり、隣接行相関の昇格には
// crossLinePromotionWindow を使う（scanLineNoIgnore の promotionWindow 引数）。
const defaultPromotionContextWindow = 40

// nextNonBlankIndex は lines[i] より後ろで最初の非空白行（strings.TrimSpace が
// 空でない行）のインデックスを返す。i からの行差が maxGap を超える前に見つから
// なければ -1（間の行がすべて空白のときだけ論理的に隣接とみなすため、非空白行が
// 見つかった時点で探索を打ち切る＝それより先の行との「隣接」は別途その行を
// 起点に評価される）。
func nextNonBlankIndex(lines []string, i, maxGap int) int {
	for j := i + 1; j < len(lines) && j-i <= maxGap; j++ {
		if strings.TrimSpace(lines[j]) != "" {
			return j
		}
	}
	return -1
}

// prevNonBlankIndex は nextNonBlankIndex の逆方向版（lines[i] より前で最初の
// 非空白行）。
func prevNonBlankIndex(lines []string, i, maxGap int) int {
	for j := i - 1; j >= 0 && i-j <= maxGap; j-- {
		if strings.TrimSpace(lines[j]) != "" {
			return j
		}
	}
	return -1
}

// Finding は 1 件の検出結果。
//
// 注意: この型は出力スキーマではない。機械可読な出力（json/sarif 等）は
// internal/report の jsonFinding を経由し、値は既定でマスクされる。Finding を
// 直接 json.Marshal する経路は存在しないが、誤って marshal しても生の PII を
// 漏らさないよう、生値を保持する Match は json:"-" でシリアライズ対象から外す。
type Finding struct {
	RuleID      string          `json:"rule_id"`
	Description string          `json:"description"`
	File        string          `json:"file"`
	Line        int             `json:"line"`   // 1 始まり
	Column      int             `json:"column"` // 1 始まり（ルーン単位）
	Match       string          `json:"-"`      // 元テキスト（生値。マスクは出力層で行う。直接 marshal では出さない）
	Confidence  rule.Confidence `json:"-"`
	// Kind は検出の種別。jp-pii-detect 自身の PII 検出では空（= pii）。
	// 組み込み側（pkg/jppii 経由）が secret 等の別種の検出を合流させるときに設定する。
	Kind string `json:"-"`
	// ConfidenceScore は検証・文脈距離・構造証拠を加算した内部スコア（0-100）。
	// JSON/SARIF 等の公開契約は既存の 3 値 Confidence を維持し、score は出力しない。
	ConfidenceScore int `json:"-"`
	// Reason は検出の根拠（調査・チューニング用。既定の出力には含めない）。
	Reason DetectReason `json:"reason,omitempty"`
	// Offset/EndOffset は走査対象テキスト全体の先頭からのルーン単位の半開区間
	// [Offset, EndOffset)。ComputeOffsets を呼んだときのみ設定され、その場合
	// HasOffset が true になる。行・列ベースの位置を文字オフセットへ変換したい
	// 利用側（例: Microsoft Presidio の RecognizerResult）向けの情報で、
	// 単一テキスト走査でのみ意味を持つ（ファイル/差分走査では付与されない）。
	HasOffset bool `json:"-"`
	Offset    int  `json:"-"`
	EndOffset int  `json:"-"`
	// span（ルーン単位、重複解決用）
	start, end int
	// matchStart/matchEnd はパターン全体（境界ガード込み、キャプチャグループ
	// より広いことがある）のルーン単位の半開区間。start/end（キャプチャ
	// グループ＝報告対象）とは別に持ち、scanAdjacentLines /
	// scanAdjacentLinesDiff で person-name のパターン全体が結合用の改行を
	// 越えたかを判定する際に使う。person-name は専用の scanCrossLineNames が
	// 同じ値を person-name-structured として検出するため、この越境候補だけを
	// 対象外にする。jp-birthdate のようにラベル埋め込み正規表現でクロスライン
	// 検出するルールには、この越境情報を理由とした一律抑制を適用しない。
	matchStart, matchEnd int
	// negativeContextMode はマッチしたパターンの rule.NegativeContextMode
	// （このパターンに Rule.NegativeContext をどこまで適用するか）を表す。
	// 隣接行の負文脈フィルタ（hasCrossLineNegativeContext）にも引き継ぐ。
	negativeContextMode rule.NegativeContextMode
	// scoreEvidence は ConfidenceScore の計算にだけ使う非公開の構造証拠。
	scoreEvidence confidenceScoreEvidence
	// failOnly は report 用 min_confidence 未満だが、CLI の --fail-on 判定用に
	// scanMinConf まで追加収集した finding。通常の報告候補や共起昇格候補より
	// 優先されないよう、重複解決の内部タイブレークにも使う。
	failOnly bool
	// cooccurrenceRetained は report 用 min_confidence 未満でも、従来どおり
	// cooccurrence_boost の保持条件と件数上限を通過した候補であることを表す。
	cooccurrenceRetained bool
}

// Format は fmt の全verbで生の Match と文脈詳細を出さない。テスト失敗時の
// `%+v` やログ出力を、json:"-" では防げないための安全境界。
func (f Finding) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "{RuleID:%q File:%q Line:%d Column:%d Confidence:%s Match:<redacted>}",
		f.RuleID, f.File, f.Line, f.Column, f.Confidence)
}

// DetectReason は検出の根拠を表す。生の PII は含めない。
type DetectReason struct {
	BaseConfidence  string   `json:"base_confidence,omitempty"`
	FinalConfidence string   `json:"final_confidence,omitempty"`
	ContextKeywords []string `json:"context_keywords,omitempty"`
	ContextPromoted bool     `json:"context_promoted,omitempty"`
	RequireContext  bool     `json:"require_context,omitempty"`
	ContextWindow   int      `json:"context_window,omitempty"`
	Validated       bool     `json:"validated,omitempty"`
	// CooccurrenceBoosted は、[rules] cooccurrence_boost 有効時に近傍の別カテゴリ
	// 高信頼 PII との共起で信頼度が 1 段昇格したことを示す（調査・チューニング用）。
	CooccurrenceBoosted bool `json:"cooccurrence_boosted,omitempty"`
	// PathDemoted はテスト経路（testdata/ 等）の信頼度降格が適用されたかを表す
	// （internal/detect/path_profile.go）。true の場合、Confidence は既に
	// 降格後の値（Low）になっている。
	PathDemoted bool `json:"path_demoted,omitempty"`
	// Kind はルール固有の下位種別（Rule.Kind が設定されている場合のみ設定される。
	// internal/rule/rule.go 参照）。現状は jp-phone-number の PhoneKind が返す
	// service/ip/mobile/fixed/international のいずれか。設定ファイルの
	// [rules] exclude_kinds（internal/config）でこの値ごとに検出を除外できる。
	Kind string `json:"kind,omitempty"`
	// External は組み込みルールではなく、[external_recognizer] で設定した外部コマンド
	// 由来の検出であることを示す（--explain 表示用。internal/detect/external.go の
	// MergeExternalFindings が設定する）。外部候補はチェックサム等の内部検証を
	// 一切行わないため、Validated は常に false のままになる。
	External bool `json:"external,omitempty"`
	// Model はローカル推論モデル（--model-dir、internal/model）由来の検出である
	// ことを示す（internal/detect/model.go が設定する）。
	Model bool `json:"model,omitempty"`
}

// Detector は設定を適用済みの検出エンジン。
type Detector struct {
	rules []rule.Rule
	cfg   *config.Config
	// skipIgnoreMarkers が true なら、行内の ignore マーカー（IgnoreMarker と
	// 旧 AllowMarker）があっても検出する。既定（false）は従来どおりマーカー行を
	// 除外する。CLI は設定しない（pkg/jppii の Options.DisableIgnoreMarkers 専用）。
	skipIgnoreMarkers bool
	// patternGates は rules と同じ添字で並ぶ、パターンごとの正規表現スキップ
	// ゲート（構文木から導出したマッチ成立の必要条件。pattern_gate.go 参照）。
	// New で 1 回だけ構築し、走査中は読み取り専用。
	patternGates [][]patternGate
	// runeGates は rules と同じ添字で並ぶ、行に含まれる文字からパターンを絞り込む索引
	// （pattern_rune_gate.go。パターンの少ないルールは nil）。
	runeGates []*runeGate
	// minConf は報告結果を決める設定本来の閾値。scanMinConf は CLI の
	// --fail-on 判定用に返す finding の下限で、既定では minConf と同じ。
	// 両者を分けることで、終了コード用の閾値を下げても共起昇格や報告結果を
	// 変化させない。
	minConf     rule.Confidence
	scanMinConf rule.Confidence
	// normStopwords は正規化済みの stopword（マッチ文字列は常に正規化済みのため）。
	normStopwords []string
	// ctxTokens は ASCII コンテキスト語をあらかじめ識別子トークン列に分割した
	// キャッシュ（キーワードは静的なので行ごとに再分割しないため）。
	ctxTokens map[string][]string
	// prefilterFold は rules と同じ添字で並ぶ「リテラルプレフィルタの照合に
	// 行の小文字化が必要か」のフラグ。リテラル集合は静的なので New で 1 回だけ
	// 判定し、行ごとの再判定を避ける（literalsNeedCaseFold 参照）。
	prefilterFold []bool
	// crossLineName は person-name-structured ルール（有効時のみ非 nil）。構造化・
	// 複数行の氏名検出を ScanContent で行うかの判定と、検出結果の ID・説明の
	// 単一の出所として使う。高再現率モードでのみ有効になる。
	crossLineName *rule.Rule
	// sectionName は person-name ルール（有効時のみ非 nil）。帳票の見出し行
	// （rule.CrossLineNameSectionRe）の次行にある氏名を既定で検出する
	// scanSectionHeadingNames の ID・説明の出所として使う。
	sectionName *rule.Rule
	// addressRule は jp-address ルール（有効時のみ非 nil）。CSV の住所の列（csv_address_column.go）で使う。
	addressRule *rule.Rule
	// nameRoster は person-name-roster ルール（有効時のみ非 nil）。ラベルの無い
	// 氏名の羅列をファイル単位で判定する走査（name_roster.go）を ScanContent で
	// 行うかの判定と、検出結果の ID・説明の単一の出所として使う。専用の
	// opt-in（[rules] name_roster）でのみ有効になる。
	nameRoster *rule.Rule
	// cooccurrenceBoost は [rules] cooccurrence_boost の opt-in フラグ。
	// ScanContent のみで使う（ScanLine/ScanDiffHunk の既定挙動は変えない）。
	cooccurrenceBoost bool
	// collectDropped 以下は棄却候補記録（DroppedCandidate、--explain-dropped
	// 用）の opt-in 状態。既定 false で、無効時は各記録箇所の bool 分岐 1 個
	// 以外のコストがない（詳細は dropped.go）。droppedMu は internal/source の
	// 並列フルスキャンで同一 Detector の ScanContent が複数ゴルーチンから
	// 呼ばれても dropped への追記が安全になるよう保護する（collectDropped が
	// false の間は一切使わない）。
	collectDropped   bool
	droppedMu        sync.Mutex
	dropped          []DroppedCandidate
	droppedTruncated bool
	// model はモデル起点の認識器（SetModel で設定したときだけ非 nil）。modelErr は
	// 走査中に起きた最初の推論エラー（model.go）。
	model    Model
	modelMu  sync.Mutex
	modelErr error
}

// New は設定に基づいて Detector を構築する。
func New(cfg *config.Config) (*Detector, error) {
	minConf, err := rule.ParseConfidence(cfg.MinConfidence)
	if err != nil {
		return nil, err
	}
	disabled := map[string]bool{}
	for _, id := range cfg.Rules.Disabled {
		disabled[id] = true
	}
	var rules []rule.Rule
	var crossLineName *rule.Rule
	var nameRoster *rule.Rule
	var sectionName *rule.Rule
	var addressRule *rule.Rule
	for _, r := range rule.Builtin() {
		if !disabled[r.ID] {
			rules = append(rules, r)
			switch r.ID {
			case "person-name-structured":
				cr := r
				crossLineName = &cr
			case "person-name-roster":
				nr := r
				nameRoster = &nr
			case "person-name":
				pr := r
				sectionName = &pr
			case "jp-address":
				if addressRule == nil {
					ar := r
					addressRule = &ar
				}
			}
		}
	}
	for _, r := range cfg.CustomRules() {
		if !disabled[r.ID] {
			rules = append(rules, r)
		}
	}
	normStopwords := make([]string, len(cfg.Allowlist.Stopwords))
	for i, sw := range cfg.Allowlist.Stopwords {
		normStopwords[i] = normalize.Line(sw)
	}
	// ASCII コンテキスト語のトークン分割はキーワードが静的なため一度だけ行う。
	ctxTokens := map[string][]string{}
	for _, r := range rules {
		for _, kw := range r.Context {
			if asciiOnly(kw) {
				if _, ok := ctxTokens[kw]; !ok {
					ctxTokens[kw] = tokenizeIdentifiers(kw)
				}
			}
		}
		for _, kw := range r.NegativeContext {
			if asciiOnly(kw) {
				if _, ok := ctxTokens[kw]; !ok {
					ctxTokens[kw] = tokenizeIdentifiers(kw)
				}
			}
		}
	}
	patternGates := make([][]patternGate, len(rules))
	prefilterFold := make([]bool, len(rules))
	for i, r := range rules {
		gates := make([]patternGate, len(r.Patterns))
		for j, p := range r.Patterns {
			gates[j] = gateForPattern(p.Re.String())
		}
		patternGates[i] = gates
		prefilterFold[i] = literalsNeedCaseFold(r.PrefilterLiterals)
	}
	runeGates := make([]*runeGate, len(rules))
	for i, r := range rules {
		srcs := make([]string, len(r.Patterns))
		for j, p := range r.Patterns {
			srcs[j] = p.Re.String()
		}
		runeGates[i] = newRuneGate(srcs)
	}
	return &Detector{
		rules:             rules,
		cfg:               cfg,
		patternGates:      patternGates,
		runeGates:         runeGates,
		minConf:           minConf,
		scanMinConf:       minConf,
		normStopwords:     normStopwords,
		ctxTokens:         ctxTokens,
		prefilterFold:     prefilterFold,
		crossLineName:     crossLineName,
		nameRoster:        nameRoster,
		sectionName:       sectionName,
		addressRule:       addressRule,
		cooccurrenceBoost: cfg.Rules.CooccurrenceBoost,
	}, nil
}

// SetScanMinConfidence は、報告用 min_confidence を変えずに ScanContent 等が
// 返す finding の下限だけを引き下げる。CLI の --fail-on が報告閾値より低い
// 場合の終了判定・baseline 登録に使う。走査開始前に 1 回だけ呼ぶこと。
func (d *Detector) SetScanMinConfidence(minConf rule.Confidence) {
	if minConf != 0 && minConf < d.minConf {
		d.scanMinConf = minConf
	}
}

// Rules は有効なルール一覧を返す。
func (d *Detector) Rules() []rule.Rule { return d.rules }

// lineScanState は 1 行分の走査前計算（正規化結果と行の特徴量）のキャッシュ。
// ScanContent / ScanDiffHunkOpts が行ごとに 1 回だけ計算し、単一行走査と
// 隣接行ペア走査で再利用する（従来は各行が単一行走査＋前後 2 つのペア走査で
// 最大 3 回正規化・特徴量計算されていた）。
type lineScanState struct {
	norm  string
	feats lineFeatures
	// unchanged は正規化が元行を変えなかった（norm が元行と値として等しい）
	// ことを表す。隣接行ペアの結合文字列の再利用可否判定に使う。
	unchanged bool
}

func newLineScanState(line string) lineScanState {
	norm := normalize.Line(line)
	return lineScanState{norm: norm, feats: classifyLine(norm), unchanged: norm == line}
}

// combineLineStates は論理隣接する 2 行の状態を、結合文字列
// （first+"\n"+second）に対する状態へ合成する。正規化はルーン単位の 1:1
// 変換で '\n' を跨ぐ相互作用を持たない（長音記号の数字隣接判定も間に '\n' が
// 挟まると成立しない）ため、normalize.Line(a+"\n"+b) ==
// normalize.Line(a)+"\n"+normalize.Line(b) が常に成り立つ。特徴量も同様に、
// 数字の連続桁数は '\n' を跨いで伸びないため、総数は和・最長桁数は最大値で
// 正確に合成できる。
func combineLineStates(combined string, first, second *lineScanState) lineScanState {
	// 双方の行が正規化で変化していない場合、first.norm+"\n"+second.norm は
	// 呼び出し側が既に構築した combined と値として等しい。連結をもう 1 本
	// 割り当てず combined を再利用する（フルスキャンの割り当ての最大要因）。
	norm := combined
	if !first.unchanged || !second.unchanged {
		norm = first.norm + "\n" + second.norm
	}
	return lineScanState{
		norm: norm,
		feats: lineFeatures{
			hasDigit:    first.feats.hasDigit || second.feats.hasDigit,
			hasAt:       first.feats.hasAt || second.feats.hasAt,
			hasCJK:      first.feats.hasCJK || second.feats.hasCJK,
			digits:      first.feats.digits + second.feats.digits,
			maxDigitRun: max(first.feats.maxDigitRun, second.feats.maxDigitRun),
		},
	}
}

// ScanContent はファイル内容全体を行に分割して走査する。
func (d *Detector) ScanContent(file, content string) []Finding {
	// 行数は既知のため 1 回で確保する（append の段階的な再確保と
	// 旧バッファのコピーを避ける）。
	lines := make([]string, 0, strings.Count(content, "\n")+1)
	for line := range strings.SplitSeq(content, "\n") {
		lines = append(lines, strings.TrimSuffix(line, "\r"))
	}
	lineContexts := sourceLineContexts(file, lines)
	states := make([]lineScanState, len(lines))
	for i, line := range lines {
		states[i] = newLineScanState(line)
	}

	// cooccurrence_boost が有効なときだけ、minConf 未満でも昇格候補となりうる
	// Low 候補（Validated またはコンテキスト有りの cooccurrenceBoostRuleIDs）を
	// 保持する。retainBudget は本呼び出し（1 ファイル分の ScanContent）専用の
	// ローカル変数で、ゴルーチン間共有はしない（internal/source の並列走査は
	// ファイル単位でこの関数を呼ぶだけなので新たな共有可変状態にはならない）。
	var retainBudget *int
	if d.cooccurrenceBoost {
		budget := maxCooccurrenceRetainedCandidates
		retainBudget = &budget
	}

	var candidates []Finding
	for i, line := range lines {
		candidates = append(candidates, d.scanLineWithContext(file, i+1, line, &states[i], lineContexts[i], retainBudget)...)
	}
	// 論理的に隣接する（間が空白のみの行に限り最大 maxAdjacentLineGap 行差までの）
	// 行ペアを走査する。
	for i := range lines {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		j := nextNonBlankIndex(lines, i, maxAdjacentLineGap)
		if j < 0 {
			continue
		}
		candidates = append(candidates, d.scanAdjacentLines(file, i+1, lines[i], j+1, lines[j], &states[i], &states[j], lineContexts[i], lineContexts[j])...)
	}
	candidates = append(candidates, d.scanTabSeparatedNames(file, lines, lineContexts, candidates)...)
	candidates = append(candidates, d.scanRomajiNameLines(file, lines, candidates)...)
	candidates = append(candidates, d.scanTabRowTitledNames(file, lines, candidates)...)
	// 謝辞の結び「<氏名>、<氏名>に、心から感謝」の直前に並ぶ氏名（autoimprove_20261215.go）。
	candidates = append(candidates, d.scanThanksListNames(file, lines, candidates)...)
	// 役割のラベルの後ろに区切りで並ぶ氏名（「選考委員：<氏名>・<氏名>」。autoimprove_20261221.go）。
	candidates = append(candidates, d.scanColonListNames(file, lines, candidates)...)
	candidates = append(candidates, d.scanCrossLineYuchoPairs(file, lines)...)
	// 名簿ファイル判定は crossLineName（高再現率）とは独立した opt-in のため、
	// nil ガードの外側で呼ぶ。
	candidates = append(candidates, d.scanNameRosterFile(file, lines)...)
	candidates = append(candidates, d.scanSectionHeadingNames(file, lines)...)
	candidates = append(candidates, d.scanFieldAdjacentNames(file, lines)...)
	if sourceKindForPath(file) == sourceKindCSV {
		// 既定モードの「法人名」「営業者氏名」列の個人事業者の氏名（csv_operator_name.go）。
		candidates = append(candidates, d.scanCSVOperatorNameColumns(file, lines, candidates)...)
		// 既定モードの、見出しが氏名のラベルでない列（「備考」・見出しなし）に並ぶ個人の氏名（autoimprove_20261214.go）。
		candidates = append(candidates, d.scanCSVNameMajorityColumns(file, lines, candidates)...)
		// 既定モードの「住所」「所在地」列の都道府県なし・番地が数字だけの住所（csv_address_column.go）。
		candidates = append(candidates, d.scanCSVAddressColumns(file, lines)...)
	}
	if d.crossLineName != nil {
		candidates = append(candidates, d.scanCrossLineNames(file, lines)...)
		candidates = append(candidates, d.scanCrossLineSurnameGivenPairs(file, lines)...)
		// SQL 版は sql_context.go の scanSQLNameColumns（csv_context.go の
		// scanCSVNameColumns と同じ、列名がラベル・値がタプル内という構造を
		// 使う専用経路。person-name 自体のラベル直接隣接パターンでは
		// INSERT 文の列名と値の位置関係を拾えないため必要になる）。
		switch sourceKindForPath(file) {
		case sourceKindCSV:
			candidates = append(candidates, d.scanCSVNameColumns(file, lines)...)
		case sourceKindSQL:
			candidates = append(candidates, d.scanSQLNameColumns(file, lines)...)
		case sourceKindMarkdown:
			// Markdown 版は markdown_table.go。CSV と同じ「ヘッダセルが
			// ラベル・同じ列の全データ行が値」という構造を使う。
			candidates = append(candidates, d.scanMarkdownTableNameColumns(file, lines)...)
		}
	}
	// 隣の行が職名・氏名のラベル・ローマ字の氏名・読みがなだけの行である、氏名だけの行（autoimprove_20261222.go）。
	// 高再現率モードのラベル行の経路（person-name-structured）がすでに拾った範囲は足さないよう、その後ろで呼ぶ。
	candidates = append(candidates, d.scanAdjacentCueNames(file, lines, candidates)...)
	// ラベルの無い、区切りで並ぶ氏名の列（autoimprove_20261225.go）。
	candidates = append(candidates, d.scanDelimitedNameLists(file, lines, candidates)...)
	// 「<氏名>　　<所属>」の行が続く名簿と、「出演：<氏名>　<氏名>」の列（autoimprove_20261226.go）。
	candidates = append(candidates, d.scanAffilRosterLines(file, lines, candidates)...)
	candidates = append(candidates, d.scanLabeledNameLists(file, lines, candidates)...)
	// 文の中に読点で並ぶ氏名の列（autoimprove_20261227.go）。
	candidates = append(candidates, d.scanProseNameLists(file, lines, candidates)...)
	// 判決書の 2 人目以降の代理人と、空白で並ぶ出演者の列（同上）。
	candidates = append(candidates, d.scanCounselContinuation(file, lines, candidates)...)
	candidates = append(candidates, d.scanSpacedNameRows(file, lines, candidates)...)
	// 「<背番号> <氏名>」の行が続く選手一覧（autoimprove_20261228.go）。
	candidates = append(candidates, d.scanNumberedLineups(file, lines, candidates)...)
	// 選手の一覧の表、空白で並ぶ氏名の長い列、手がかりの無い、辞書で厳密に確かめられる氏名（autoimprove_20261229.go）。
	candidates = append(candidates, d.scanSquadTables(file, lines, candidates)...)
	candidates = append(candidates, d.scanTabNameColumns(file, lines, candidates)...)
	candidates = append(candidates, d.scanParenRosters(file, lines, candidates)...)
	candidates = append(candidates, d.scanDenseNameRows(file, lines, candidates)...)
	candidates = append(candidates, d.scanUncuedStrictNames(file, lines, candidates)...)
	// 読みがなの列が続く選手の一覧、対談の話し手の括弧（autoimprove_20261230.go）。
	candidates = append(candidates, d.scanReadingColumns(file, lines, candidates)...)
	candidates = append(candidates, d.scanSpeakerParens(file, lines, candidates)...)
	candidates = append(candidates, d.scanSpacedNameLines(file, lines, candidates)...)
	candidates = append(candidates, d.scanCuedNames(file, lines, candidates)...)
	candidates = append(candidates, d.scanHonorificNames(file, lines, candidates)...)
	// ローマ字が隣にある氏名、配役の括弧、短い行・記号の間の氏名（autoimprove_20261231.go）。
	candidates = append(candidates, d.scanMarkedPositionNames(file, lines, candidates)...)
	// 区切りの記号で並ぶ氏名、表のセル、順位・人数・件数の括弧の前の氏名（autoimprove_20270101.go）。
	candidates = append(candidates, d.scanSeparatedNames(file, lines, candidates)...)
	// 肩書き・敬称の直前と、ラベル・職業の直後の氏名（autoimprove_20270102.go）。
	candidates = append(candidates, d.scanTitleNames(file, lines, candidates)...)
	candidates = append(candidates, d.repeatedNameMentions(file, lines, candidates)...)
	// 手がかりつきで拾えた氏名の、同じ文書のほかの出現（空白の有無の違いも含む。autoimprove_20261230.go）。
	candidates = append(candidates, d.scanRepeatedNames(file, lines, candidates)...)

	// 隣接行の負コンテキスト（金額・数量・連番 ID 等）で抑制される候補は、
	// cooccurrence_boost のアンカーにも昇格対象にも使わない。
	// 生没年・逝去の行から亡くなった人と分かる氏名（autoimprove_20261215.go）。同じファイルの同じ氏名は報告しない。
	deceasedNames := d.deceasedProfileNames(candidates, lines)
	deceasedNames = deathNoticeNames(candidates, lines, deceasedNames)
	// 連番・許可番号の一覧の 12 桁（autoimprove_20261221.go）。マイナンバーとして報告しない。
	serialPrefixes := serialMyNumberPrefixes(candidates, lines)
	filtered := candidates[:0]
	for _, f := range candidates {
		if d.hasCrossLineNegativeContext(f, lines, lineContexts, f.Line-1) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonCrossLineNegativeContext, f.Confidence)
			continue
		}
		if d.deceasedNoticeName(f, lines) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		// 「<氏名>さん（仮名）」の仮名と「<氏名>さんを偲んで」の故人は報告しない（rule.PseudonymMarked・rule.MournedAfter）。
		if d.pseudonymName(f, lines) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		if serialMyNumber(f, serialPrefixes) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		// 「生年月日 / <年月日> / 没年月日 / <年月日>」の、亡くなった人の生年月日は報告しない（autoimprove_20261217.go）。
		if birthdateBesideDeathLabel(f, lines) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		if deceasedNames != nil && strings.HasPrefix(f.RuleID, "person-name") && deceasedNames[nameKey(f.Match)] {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		// 馬の紹介（「生年月日／<日付>／性別／セン馬／毛色」）と、亡くなった日が並ぶ行（「<年月日>生まれ、<年月日>逝去」）の
		// 生年月日は、生存する個人の情報ではない（rule.HorseProfileNear・rule.BirthDeathLine）。
		if f.RuleID == "jp-birthdate" && f.Line >= 1 && f.Line <= len(lines) &&
			(rule.HorseProfileNear(lines, f.Line-1) || rule.BirthDeathLine(normalize.Line(lines[f.Line-1]))) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		// 広く知られた故人・登場人物の氏名と、対象者の条件の日付（autoimprove_20270101.go）。
		if nonLivingOrEligibility(f, lines) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		// 動物の紹介（「<名前> （メス）／誕生日／<日付>」）の誕生日は個人情報ではない（rule.AnimalProfileNear）。
		if f.RuleID == "jp-birthdate" && rule.AnimalProfileNear(lines, f.Line-1) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		filtered = append(filtered, f)
	}
	candidates = filtered
	// scanMinConf まで追加収集した候補は、従来の minConf 走査でも共起昇格用に
	// 保持された候補だけを昇格対象にする。それ以外は終了判定専用であり、
	// --fail-on の指定によって報告結果が変わらないようにする。
	for i := range candidates {
		if candidates[i].Confidence < d.minConf && !candidates[i].cooccurrenceRetained {
			candidates[i].failOnly = true
		}
	}

	if d.cooccurrenceBoost {
		candidates = d.applyCooccurrenceBoost(candidates, lineContexts)
	}

	// Confidence < scanMinConf のふるい落としをここでも行う。共起昇格後も
	// minConf 未満の候補は report には出さないが、--fail-on 判定用に
	// scanMinConf 以上なら返す。
	filtered = candidates[:0]
	for _, f := range candidates {
		if f.Confidence < d.scanMinConf {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonBelowMinConfidence, f.Confidence)
			continue
		}
		if f.Confidence < d.minConf {
			f.failOnly = true
		}
		filtered = append(filtered, f)
	}
	// モデル起点の候補（--model-dir 指定時のみ）。パス降格と重複解決は組み込み
	// ルールの検出と同じ規則で受ける。
	filtered = append(filtered, d.modelFindings(file, content, lines, nil)...)

	// テスト経路（testdata/ 等）の Medium 系検出は Finding 確定後・重複解決前に
	// 降格する（path_profile.go）。降格であって除外ではないため、allowlist /
	// jp-pii-detector:ignore とは独立に働く。重複解決 (resolveOverlapsPerLine)
	// より先に適用し、降格後の信頼度で重複解決の勝敗判定が行われるようにする
	// （降格された finding が誤って他の重複候補より優先されないようにするため）。
	demoted := d.applyPathDemotion(filtered)

	// 単行・隣接行ペア・クロスライン氏名の各パスは独立に候補を出すため、
	// パスをまたいで同一箇所に重なる finding（例: 12 桁の数字が
	// jp-my-number と jp-drivers-license の両方の候補になるケース）が
	// 残ることがある。File+Line でグループ化した上で resolveOverlaps を
	// 再適用し、パスをまたいだ重複を統合する。共起昇格とパス降格の適用後の
	// 信頼度を重複解決のタイブレークに反映させる。
	resolved := resolveOverlapsPerLine(demoted)
	d.recordOverlapLosses(demoted, resolved)
	return dedupAndSortFindings(resolved)
}

// maxCooccurrenceRetainedCandidates は cooccurrence_boost 有効時に、minConf 未満でも
// 昇格候補として保持する Low 候補の上限（1 ファイルあたり）。氏名系ルールの
// PrefilterLiterals は既に大半の行を除外するが、「name:」等のラベル語が大量に並ぶ
// 病的なファイルでもメモリ・処理時間が線形を超えて悪化しないための安全弁。
const maxCooccurrenceRetainedCandidates = 2000

// cooccurrenceWindowLines は共起昇格を判定する際の前後行数（ウィンドウ半径）。
// 増幅リスク（真の PII が近傍のボーダー FP を道連れに昇格させる）を抑えるため、
// 意図的に狭く取る。
const cooccurrenceWindowLines = 5

// cooccurrenceBoostRuleIDs は共起昇格の対象となる氏名系ルール。
// Low / Medium 候補を 1 段だけ昇格する（P23 のスコープ）。
// person-name-structured はクロスライン検出専用で常に Medium 固定のため対象外。
var cooccurrenceBoostRuleIDs = map[string]bool{
	"person-name":             true,
	"person-name-high-recall": true,
	// person-name-role-label は person-name-high-recall から担当ラベル部分を
	// 切り出した既定ルール。分割前と同じく共起昇格の対象に含める
	// （分割はルール ID の帰属を変えるだけで、値の性質は変わらないため）。
	"person-name-role-label": true,
}

// cooccurrenceAnchorRuleIDs は昇格の根拠として使う、他カテゴリの PII ルール。
// 昇格対象（氏名系）とは必ず別カテゴリになるよう cooccurrenceBoostRuleIDs とは
// 重複させない。住所（jp-address / jp-address-high-recall）・銀行口座番号・
// 健康保険番号・生年月日は、根拠に足るチェックサム検証も RequireContext による
// ラベル必須化も無い（住所）か Base が Medium 止まり（口座・保険・生年月日）で、
// 試合スコアや日付を住所と誤検出するような境界事例を道連れに昇格させるリスクが
// 相対的に高いため、現時点では対象に含めない（住所誤検出対策が先行してから
// 再検討する）。
var cooccurrenceAnchorRuleIDs = map[string]bool{
	"jp-my-number":       true,
	"jp-phone-number":    true,
	"jp-postal-code":     true,
	"email-address":      true,
	"credit-card":        true,
	"jp-drivers-license": true,
	"jp-passport":        true,
	"jp-pension-number":  true,
	"jp-residence-card":  true,
}

// applyCooccurrenceBoost は、cooccurrenceBoostRuleIDs の候補（Validated または
// ContextKeywords 有り）を、cooccurrenceAnchorRuleIDs の高信頼（High かつ
// Validated または RequireContext）候補と「共起」しているときだけ 1 段昇格
// （Low→Medium、Medium→High）させる。
//
// 共起の判定は、候補行・アンカー行の双方が object_scope.go の RecordID
// （JSON/YAML のオブジェクト（マッピング）スコープ。0 = レコード情報なし）を
// 持つ場合は「同一 RecordID かどうか」を唯一の根拠にする（距離を問わない —
// レコードは ±cooccurrenceWindowLines 行より長く続くことがあるため）。これに
// より、たまたま近接する別オブジェクトの高信頼 PII が無関係な弱い候補を
// 道連れに昇格させる事故を防ぐ一方、同一オブジェクト内なら離れた行同士でも
// 正しく昇格できる。どちらか一方でも RecordID を持たない場合（JSON/YAML
// 以外のファイル、またはレコード構造の外側の行）は、その組み合わせについてのみ
// 従来どおり同一ファイル内 ±cooccurrenceWindowLines 行の窓判定へフォールバック
// する。cooccurrence_boost 自体が opt-in（既定オフ）のため、この拡張は
// JSON/YAML のレコード構造を持つファイルにだけ作用し、それ以外の（RecordID が
// 常に 0 の）ファイルでは窓判定のみになり既存挙動を完全に維持する。
func (d *Detector) applyCooccurrenceBoost(candidates []Finding, lineContexts []lineContext) []Finding {
	var anchorLinesAll []int
	// anchorLinesNoRecord は RecordID を持たないアンカーの行番号（候補側が
	// RecordID を持つ場合の窓フォールバック専用）。anchorRecordIDs は RecordID を
	// 持つアンカーが属するレコード集合（距離を問わない同一レコード判定用）。
	var anchorLinesNoRecord []int
	anchorRecordIDs := map[int]bool{}
	for _, f := range candidates {
		if !isCooccurrenceAnchor(f) {
			continue
		}
		anchorLinesAll = append(anchorLinesAll, f.Line)
		if rid := recordIDForLine(lineContexts, f.Line); rid != 0 {
			anchorRecordIDs[rid] = true
		} else {
			anchorLinesNoRecord = append(anchorLinesNoRecord, f.Line)
		}
	}
	if len(anchorLinesAll) == 0 {
		return candidates
	}
	sort.Ints(anchorLinesAll)
	sort.Ints(anchorLinesNoRecord)

	for i := range candidates {
		f := &candidates[i]
		if f.failOnly || !cooccurrenceBoostRuleIDs[f.RuleID] || f.Confidence >= rule.High {
			continue
		}
		if !(f.Reason.Validated || len(f.Reason.ContextKeywords) > 0) {
			continue
		}
		var boosted, sameRecord bool
		if rid := recordIDForLine(lineContexts, f.Line); rid != 0 {
			// 候補行がレコードに属する: 同一 RecordID のアンカーは距離を問わず
			// 昇格根拠にできる。RecordID を持たないアンカーとの組だけ、
			// 従来どおり行窓へフォールバックする。
			sameRecord = anchorRecordIDs[rid]
			boosted = sameRecord || hasNearbyAnchorLine(anchorLinesNoRecord, f.Line, cooccurrenceWindowLines)
		} else {
			// 候補行がどのレコードにも属さない: アンカー側の RecordID の有無を
			// 問わず、従来どおり全アンカーを対象に行窓で判定する（既存挙動を
			// 完全に維持する）。
			boosted = hasNearbyAnchorLine(anchorLinesAll, f.Line, cooccurrenceWindowLines)
		}
		if !boosted {
			continue
		}
		f.Confidence++
		f.Reason.CooccurrenceBoosted = true
		f.Reason.FinalConfidence = f.Confidence.String()
		f.scoreEvidence.sameRecordBoost = sameRecord
		finalizeFindingScore(f)
	}
	return candidates
}

func isCooccurrenceAnchor(f Finding) bool {
	return cooccurrenceAnchorRuleIDs[f.RuleID] && f.Confidence >= rule.High &&
		(f.Reason.Validated || f.Reason.RequireContext)
}

// hasNearbyAnchorLine は sorted な anchorLines に、line から window 行以内の
// 要素があるかを二分探索で判定する（O(log n)。全候補×全アンカーの O(n^2) を避ける）。
func hasNearbyAnchorLine(anchorLines []int, line, window int) bool {
	lo, hi := line-window, line+window
	idx := sort.SearchInts(anchorLines, lo)
	return idx < len(anchorLines) && anchorLines[idx] <= hi
}

// recordIDForLine は lineContexts[line-1].RecordID を範囲外アクセスを防いで
// 返す（0 = レコード情報なし）。lineContexts は ScanDiffHunk 経路では常に
// ゼロ値（RecordID=0）だが、applyCooccurrenceBoost 自体が ScanContent 専用の
// ため実際には ScanContent が構築した lineContexts しか渡されない。
func recordIDForLine(lineContexts []lineContext, line int) int {
	idx := line - 1
	if idx < 0 || idx >= len(lineContexts) {
		return 0
	}
	return lineContexts[idx].RecordID
}

// ComputeOffsets は ScanContent に渡したのと同一の content を使い、各 finding に
// テキスト全体の先頭からのルーン単位オフセット（半開区間 [Offset, EndOffset)）を
// 付与して返す。行・列ベースの検出位置を文字オフセットベースへ変換したい利用側
// （例: Microsoft Presidio の RecognizerResult は文字オフセットを要求する）向けの
// ヘルパー。
//
// content は ScanContent と同じく "\n" 区切りで行に分割されるため、ここで求める
// 行頭のルーン位置は ScanContent が見た行と一致する。正規化は 1 ルーン = 1 ルーンの
// 1:1 変換なので、列はそのまま行頭からのルーン数として使える。
func ComputeOffsets(content string, findings []Finding) []Finding {
	starts := lineStartRuneOffsets(content)
	for i := range findings {
		f := &findings[i]
		idx := f.Line - 1
		// 行・列の境界を対称に防御する（Column は通常 1 始まりだが、Column<1 だと
		// Offset が負になり [Offset,EndOffset) 不変条件を破るため弾く）。
		if idx < 0 || idx >= len(starts) || f.Column < 1 {
			continue
		}
		f.Offset = starts[idx] + (f.Column - 1)
		f.EndOffset = f.Offset + utf8.RuneCountInString(f.Match)
		f.HasOffset = true
	}
	return findings
}

// lineStartRuneOffsets は content の各行（"\n" 区切り、1 始まり）の先頭が、
// テキスト全体の先頭から何ルーン目に当たるかを返す。戻り値の index i は (i+1) 行目の
// 行頭オフセット。CRLF の場合も \r は行内のルーンとして数えられるため、行内の列は
// そのまま行頭オフセットに加算できる（\r は行末側にあり、検出値より後ろにある）。
func lineStartRuneOffsets(content string) []int {
	starts := []int{0}
	runes := 0
	for _, r := range content {
		runes++
		if r == '\n' {
			starts = append(starts, runes)
		}
	}
	return starts
}

// dedupAndSortFindings は候補から重複を除き、ファイル・行・列・終端で安定ソートする。
// 同一キー（ルール・ファイル・行・span）の候補が複数ある場合は信頼度の高い方を残す。
// findingKey は信頼度を含まないため、先勝ちのままだと隣接行相関による昇格結果
// （High）が、先に追加された未昇格の同一 finding（Medium/Low、標準の単一行走査由来）に
// 負けて捨てられてしまう（min_confidence=medium 運用で顕在化する）。
func dedupAndSortFindings(candidates []Finding) []Finding {
	index := map[string]int{}
	var findings []Finding
	for _, f := range candidates {
		key := findingKey(f)
		if i, ok := index[key]; ok {
			if better(f, findings[i]) {
				findings[i] = f
			}
			continue
		}
		index[key] = len(findings)
		findings = append(findings, f)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Column != findings[j].Column {
			return findings[i].Column < findings[j].Column
		}
		return findings[i].end < findings[j].end
	})
	return findings
}

// DiffLine は差分 hunk の 1 行（新ファイル側）。Added が true なら追加行、
// false なら文脈行（未変更行）。
type DiffLine struct {
	Text  string
	Added bool
}

// DiffScanOptions は ScanDiffHunkOpts への追加オプション（すべて省略可能で、
// ゼロ値なら ScanDiffHunk と完全に同じ挙動になる）。
type DiffScanOptions struct {
	// CSVHeader は .csv/.tsv の post-image ヘッダ行（1 行目のテキスト）。
	// ScanDiffHunkWithCSVHeader の csvHeader 引数と同じ意味・同じフォールバック
	// 規則（空文字列 = 列コンテキストなし）。
	CSVHeader string
	// PostImage は .json/.yaml/.yml の post-image 全文（"\n" 区切り、hunk の
	// 断片ではなくファイル全体）。呼び出し側（internal/source/gitdiff.go）が
	// `git show` で取得する（サイズ上限・取得失敗・バイナリはすべて呼び出し側の
	// 責任で空文字列にフォールバックする）。空文字列は「取得できなかった／
	// 対象外」を表し、オブジェクトスコープの親キー文脈なしにフォールバックする
	// （object_scope.go の applyObjectScopeContextForDiff 参照）。
	PostImage string
	// HunkStartLine は hunk の新ファイル側開始行（unified diff の
	// `@@ -a,b +c,d @@` の c、1 始まり）。PostImage 中の対応行を lines[i]
	// （0 始まり）↔ PostImage の行 HunkStartLine+i-1（0 始まり）で対応付けるために
	// 使う。PostImage が空文字列の場合は参照されない。
	HunkStartLine int
}

// ScanDiffHunk は差分 hunk（文脈行＋追加行）を走査し、検出値が追加行に乗る
// finding だけを返す（行番号はウィンドウ内 1 始まり）。CSV/TSV の列コンテキスト・
// JSON/YAML のオブジェクトスコープ親キー文脈のいずれも使わない後方互換の
// エントリポイントで、ScanDiffHunkOpts(file, lines, DiffScanOptions{}) に委譲する
// （既存呼び出し — internal/source/gitdiff.go の CSV/JSON/YAML 以外の経路、
// internal/eval 等 — のシグネチャ・挙動を一切変えないため）。
func (d *Detector) ScanDiffHunk(file string, lines []DiffLine) []Finding {
	return d.ScanDiffHunkOpts(file, lines, DiffScanOptions{})
}

// ScanDiffHunkWithCSVHeader は ScanDiffHunk に、走査対象が .csv/.tsv の場合の
// post-image ヘッダ行（1 行目のテキスト）を追加で渡せる版。hunk 自体は
// 変更箇所がファイル先頭付近でない限りヘッダ行を含まないため、呼び出し側
// （internal/source/gitdiff.go）が `git show` で post-image のヘッダ行だけを
// 個別取得して渡す。csvHeader を空文字にすると ScanDiffHunk と完全に同じ
// 挙動になる（ヘッダ未取得・取得失敗・非 CSV ファイルはすべてこの経路）。
// ScanDiffHunkOpts(file, lines, DiffScanOptions{CSVHeader: csvHeader}) に委譲する
// 後方互換のエントリポイント（既存呼び出しのシグネチャ・挙動を一切変えない）。
func (d *Detector) ScanDiffHunkWithCSVHeader(file string, lines []DiffLine, csvHeader string) []Finding {
	return d.ScanDiffHunkOpts(file, lines, DiffScanOptions{CSVHeader: csvHeader})
}

// ScanDiffHunkOpts は ScanDiffHunk/ScanDiffHunkWithCSVHeader の一般化版
// （issue #134）。opts がゼロ値なら ScanDiffHunk と完全に同じ挙動になる。
//
// API 拡張の形について: ScanDiffHunkWithCSVHeader 追加時と同じく、既存
// シグネチャ・既存呼び出し（本パッケージ外では internal/source・internal/eval）を
// 一切変更せず、新規の関数を追加する形を選んだ。ただし今回は CSV ヘッダに加えて
// JSON/YAML の post-image 全文・hunk 開始行という、渡せるオプションが今後も
// 増えうる性質を踏まえ、専用関数を増やす代わりに汎用の DiffScanOptions 構造体を
// 導入した。ScanDiffHunk・ScanDiffHunkWithCSVHeader 側はそれぞれ薄い委譲に
// とどめている。
//
// 設計意図（ScanDiffHunk と共通）: 文脈行（未変更行）は正のコンテキスト
// （ラベル等）の補完にのみ使い、抑制（ignore マーカー・負コンテキスト）の
// 駆動には使わない。これにより、追加した値の隣の既存行に「円」等の負コンテキストや
// 古い jp-pii-detector:ignore があっても、追加行の新規 PII を取りこぼさない
// （セキュリティ検出器として偽陰性を避ける）。同一行の抑制（値そのものの行）は
// 通常どおり適用される。一方、追加行同士が隣接する場合（両方 Added）は、
// フルスキャン（ScanContent）と同じく隣接行の負コンテキストを適用する。
// そうしないと、同じ 2 行の追加が CI のフルスキャンでは抑制され pre-commit
// --staged では報告されるという非対称が生まれるため。CSV 列コンテキストの
// PositiveText/NegativeText も、この「文脈行は正の補完のみ・抑制は値の行のみ」
// という原則に従う（csvHeader 自体は外部から渡された固定情報であり、hunk 内の
// 文脈行/追加行の区別とは独立に、行ごとの列の割り当てにのみ使う）。オブジェクト
// スコープの親キー文脈（PostImage 由来）も同じ原則に従う: postImage 自体は
// 外部から渡された固定情報で、hunk 内の文脈行/追加行の区別とは独立に働くが、
// 親キー由来の finding が実際に報告されるかどうかは通常どおり「値が追加行に
// 乗っているか」で決まる。
//
// この「抑制は検出値が乗る行に対してのみ適用し、隣接行のマーカーを巻き添えに
// しない」という原則は diff 経路専用ではなく、ScanContent 側の隣接行走査
// （scanAdjacentLines）にも同様に適用される。
func (d *Detector) ScanDiffHunkOpts(file string, lines []DiffLine, opts DiffScanOptions) []Finding {
	texts := make([]string, len(lines))
	added := make([]bool, len(lines))
	for i, l := range lines {
		texts[i] = l.Text
		added[i] = l.Added
	}
	lineContexts := sourceLineContextsForDiff(file, texts, added, opts.CSVHeader)
	// JSON/YAML のオブジェクトスコープ親キー文脈は、hunk 断片単体からは復元
	// できない深さ情報を opts.PostImage（呼び出し側が git show で取得した
	// post-image 全文）から補う。opts.PostImage が空文字列（未取得・対象外
	// 拡張子・サイズ超過・バイナリ等）なら何もしない安全側
	// （applyObjectScopeContextForDiff 参照）。
	applyObjectScopeContextForDiff(lineContexts, file, texts, opts.PostImage, opts.HunkStartLine)

	states := make([]lineScanState, len(texts))
	for i, line := range texts {
		states[i] = newLineScanState(line)
	}

	var candidates []Finding
	// 追加行は単独走査（同一行コンテキスト・同一行抑制が正しく適用される）。
	// cooccurrence_boost は ScanContent（フルスキャン）専用のため retainBudget は
	// 常に nil を渡す（diff hunk は文脈行を昇格の根拠にしない設計を維持する）。
	for i, line := range texts {
		if added[i] {
			candidates = append(candidates, d.scanLineWithContext(file, i+1, line, &states[i], lineContexts[i], nil)...)
		}
	}
	// 論理的に隣接する行ペアを文脈行ラベルで昇格させる（間は空白のみ・最大
	// maxAdjacentLineGap 行差まで）。抑制は値の行（追加行）基準。
	for i := range texts {
		if strings.TrimSpace(texts[i]) == "" {
			continue
		}
		j := nextNonBlankIndex(texts, i, maxAdjacentLineGap)
		if j < 0 {
			continue
		}
		candidates = append(candidates,
			d.scanAdjacentLinesDiff(file, i+1, texts[i], j+1, texts[j], added[i], added[j], &states[i], &states[j], lineContexts[i], lineContexts[j])...)
	}
	// ゆうちょ別行ペア（yucho_pair.go の scanCrossLineYuchoPairs）の diff 版。
	// 記号・番号ラベルの構造的な組を hunk 全体（文脈行＋追加行）に対して
	// 探索し、検出値が追加行に乗る finding だけを残す（他の diff 走査経路と
	// 同じ「文脈行上で完結する検出は新規追加ではない」原則。ScanContent と
	// 同様 crossLineName の nil ガードの外で呼ぶ＝高再現率モードに依存しない。
	// 詳細は scanCrossLineYuchoPairsDiff のコメント）。
	candidates = append(candidates, d.scanCrossLineYuchoPairsDiff(file, texts, added)...)
	// 帳票の人物欄見出し（scanSectionHeadingNames）の diff 版。見出しが文脈行でも
	// 値が追加行なら報告し、値が文脈行に乗る finding は捨てる（ゆうちょ別行ペアと同じ）。
	for _, f := range append(d.scanSectionHeadingNames(file, texts), d.scanFieldAdjacentNames(file, texts)...) {
		if idx := f.Line - 1; idx >= 0 && idx < len(added) && added[idx] {
			candidates = append(candidates, f)
		}
	}

	// 文脈行由来の cross-line 負コンテキストは適用しない（上記の設計意図）。
	// 非追加行を空文字にマスクした行スライスを使うことで、
	// hasCrossLineNegativeContext の ±1 行参照が文脈行の負コンテキストを
	// 拾わないようにしつつ、追加行同士の負コンテキストは通常どおり適用する。
	maskedTexts := make([]string, len(texts))
	for i, t := range texts {
		if added[i] {
			maskedTexts[i] = t
		}
	}
	filtered := candidates[:0]
	for _, f := range candidates {
		if d.hasCrossLineNegativeContext(f, maskedTexts, lineContexts, f.Line-1) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonCrossLineNegativeContext, f.Confidence)
			continue
		}
		filtered = append(filtered, f)
	}
	// モデル起点の候補は hunk 全体（文脈行＋追加行）を読ませ、検出値が追加行に
	// 乗るものだけを残す。モデルは抑制の概念を持たないので、文脈行が抑制を
	// 駆動しないという上記の原則はそのまま保たれる。
	filtered = append(filtered, d.modelFindings(file, strings.Join(texts, "\n"), texts,
		func(line int) bool { return added[line-1] })...)
	// テスト経路の Medium 系検出降格は ScanContent と同様、重複解決より先に
	// 適用する（降格後の信頼度で重複解決の勝敗判定が行われるようにするため）。
	demoted := d.applyPathDemotion(filtered)

	// ScanContent と同様、単行パスと隣接行ペアパスをまたいだ重複を統合する
	// （cross-line names は diff 走査では実行されないため対象はゆうちょ別行
	// ペアを含む 3 系統）。
	resolved := resolveOverlapsPerLine(demoted)
	d.recordOverlapLosses(demoted, resolved)
	return dedupAndSortFindings(resolved)
}

func findingKey(f Finding) string {
	return f.RuleID + "\x00" + f.File + "\x00" + itoa(f.Line) + "\x00" + itoa(f.start) + "\x00" + itoa(f.end)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// scanAdjacentLines は論理的に隣接する 2 行（firstLineNo・secondLineNo。間に
// 空白のみの行を最大 maxAdjacentLineGap 行差まで挟んでもよい）を結合して走査する。
// RequireContext ルールはラベル・値がどちらの行にあってもコンテキストが成立し、
// 非 RequireContext ルールも値の位置から crossLinePromotionWindow ルーン以内に
// ラベルがあれば High へ昇格する（遠距離ラベルによる誤昇格は窓で抑える）。
//
// ignore マーカーは結合文字列ではなく値が乗る行ごとに判定する（scanLineNoIgnore を
// 使い ScanLine の全体判定を経由しない）ため、ラベル側だけの marker が値側の
// 検出を消さない（scanAdjacentLinesDiff と対称）。
func (d *Detector) scanAdjacentLines(file string, firstLineNo int, first string, secondLineNo int, second string, firstSt, secondSt *lineScanState, firstCtx, secondCtx lineContext) []Finding {
	combined := first + "\n" + second
	combinedSt := combineLineStates(combined, firstSt, secondSt)
	sep := utf8.RuneCountInString(first)
	// ルーン列は finding が実際に出た行についてだけ遅延構築する（大半の行ペアは
	// マッチしないため、毎回 2 本の []rune を確保するとフルスキャンの
	// アロケーションが支配的になる）。
	var firstRunes, secondRunes []rune

	var out []Finding
	for _, f := range d.scanLineNoIgnoreWithContext(file, firstLineNo, combined, &combinedSt, lineContext{}, crossLinePromotionWindow, nil) {
		switch {
		case f.end <= sep: // 値は 1 行目
			// person-name は専用の scanCrossLineNames と重複する越境候補だけを
			// 対象外にする。他ルールのラベル埋め込み cross-line match は維持する。
			if f.RuleID == "person-name" && f.matchEnd > sep+1 {
				continue
			}
			if d.lineIgnored(first) {
				continue
			}
			if firstRunes == nil {
				firstRunes = []rune(first)
			}
			f.Line = firstLineNo
			f.Column = f.start + 1
			f.Match = string(firstRunes[f.start:f.end])
			if d.hasSourceNegativeForFinding(f, first, firstCtx) {
				continue
			}
		case f.start > sep: // 値は 2 行目
			if f.RuleID == "person-name" && f.matchStart < sep {
				continue
			}
			if d.lineIgnored(second) {
				continue
			}
			if secondRunes == nil {
				secondRunes = []rune(second)
			}
			start := f.start - sep - 1
			end := f.end - sep - 1
			if start < 0 || end > len(secondRunes) {
				continue
			}
			if d.lineIgnored(second) {
				continue
			}
			f.Line = secondLineNo
			f.Column = start + 1
			f.Match = string(secondRunes[start:end])
			f.start, f.end = start, end
			if d.hasSourceNegativeForFinding(f, second, secondCtx) {
				continue
			}
		default:
			continue
		}
		out = append(out, f)
	}
	return out
}

// scanCrossLineNames はフォーム・設定ファイルで氏名のラベルと値が別の行に
// 分かれて現れるケース（例: `氏名:` の次行に `山田太郎`）を検出する。同一行
// 前提の person-name ルールでは取りこぼすため、ScanContent から隣接行ごとに
// 呼ぶ。person-name-structured（高再現率）が有効なときだけ実行され、eval が使う
// ScanLine 経路は通らないため評価指標には影響しない。
//
// 値は CrossLineNameValueRe で取り出し、ValidCrossLineName（姓名辞書照合・
// プレースホルダ/組織名棄却）で検証する。同一行の強いラベルより厳しく辞書照合を
// 必須にするのは、クロスラインの「次行＝値」前提が同一行ほど強くないため。
//
// ラベル行は 2 系統を受け付ける:
//   - CrossLineNameLabelRe: 区切り（:/=）を伴う形（`氏名:`）
//   - CrossLineNameHeaderRe: 区切りを伴わない見出し形（`氏名` のみの行）
//
// 後者は手がかりが弱いが、値側の辞書照合を通らなければ何も報告しないため、
// 「氏名」とだけ書かれた本文行が単独で誤検出を生むことはない。
func (d *Detector) scanCrossLineNames(file string, lines []string) []Finding {
	if rule.Medium < d.scanMinConf {
		return nil
	}
	var out []Finding
	for i := range lines {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		// ラベル行・値行はそれぞれ「ラベルと区切りだけ」「氏名だけ」をアンカー付きで
		// 要求するため、行末コメント（jp-pii-detector:ignore を含む）が付くと正規表現が
		// マッチせず自然に抑制される。明示的な ignore マーカー判定は不要。
		normLabel := normalize.Line(lines[i])
		if !rule.CrossLineNameLabelRe.MatchString(normLabel) &&
			!rule.CrossLineNameHeaderRe.MatchString(normLabel) {
			continue
		}
		j := nextNonBlankIndex(lines, i, maxAdjacentLineGap)
		if j < 0 {
			continue
		}
		out = append(out, d.crossLineNameValues(d.crossLineName, rule.ValidCrossLineName, file, lines, j)...)
	}
	return out
}

// scanSectionHeadingNames は、帳票の人物欄の見出し行（`患者情報` `【申込者情報】`
// 等、rule.CrossLineNameSectionRe）の次の非空行から始まる氏名行を、既定で有効な
// person-name として検出する。見出しは氏名ラベルより弱い手がかりのため、値側は
// scanCrossLineNames と同じく行全体が氏名の形で、かつ姓名辞書照合
// （ValidCrossLineName）を通ることを必須にする。高再現率モードに依存させない
// のは、辞書照合を必須にした値行の判定だけで誤検出を抑えられるため。
func (d *Detector) scanSectionHeadingNames(file string, lines []string) []Finding {
	if d.sectionName == nil || rule.Medium < d.scanMinConf {
		return nil
	}
	var out []Finding
	for i := range lines {
		heading, label := d.nameHeadingLine(lines[i])
		if !heading {
			continue
		}
		// 高再現率モードでは、氏名ラベル行の次行を scanCrossLineNames も person-name-structured
		// として報告する。同じ ID・同じ範囲にそろえ、重複の除去で 1 件にまとめる。
		r := d.sectionName
		if label && d.crossLineName != nil {
			r = d.crossLineName
		}
		j := nextNonBlankIndex(lines, i, maxAdjacentLineGap)
		// 人物欄では見出しと氏名の間に「患者ID: …」「顧客ID: …」のような項目行が挟まることが
		// あるため、氏名の形でない「ラベル: 値」の行を 2 行まで読み飛ばす。
		for skipped := 0; j >= 0 && skipped < 2 && isFieldLine(lines[j]); skipped++ {
			j = nextNonBlankIndex(lines, j, maxAdjacentLineGap)
		}
		if j < 0 {
			continue
		}
		// 見出しの直後の 1 行だけを見る（lines[:j+1]）。氏名の形の行が続く限り伝播させると、
		// 町名の一覧のように全行が氏名の形をしたファイルで遠く離れた行まで報告してしまう。
		// 名簿の複数行への伝播は高再現率モードの scanCrossLineNames が担う。
		valid := rule.ValidSectionName
		if !label && !d.isPersonSectionHeading(lines[i]) && !rule.PersonIDFieldRe.MatchString(normalize.Line(lines[i])) {
			// 一般の項目行（`審査受付日: …`）の次行は手がかりが弱いため、空白で 2 語に分かれた値に限る。
			valid = func(v string) bool { return strings.Contains(strings.TrimSpace(v), " ") && rule.ValidSectionName(v) }
		}
		found := d.crossLineNameValues(r, valid, file, lines[:j+1], j)
		// 辞書に無い氏名も、次の行が人物の項目行（`生年月日: …` 等）なら、見出しと項目行の
		// 2 つの手がかりがそろうため形だけで採る。
		// 人物欄の見出しの直後で、さらに次の行が項目行（`生年月日: …` 等）か見出し（`【住所】`）なら、
		// 2 つの手がかりがそろうため辞書に無い氏名も形だけで採る。項目行を見出しとみなした場合
		// （PersonIDFieldRe 等）は手がかりが 1 つなので形だけでは採らない。
		if len(found) == 0 && !label && d.isPersonSectionHeading(lines[i]) {
			if k := nextNonBlankIndex(lines, j, maxAdjacentLineGap); k >= 0 {
				nk := normalize.Line(lines[k])
				if rule.FieldLineRe.MatchString(nk) || bracketHeadingRe.MatchString(nk) {
					found = d.crossLineNameValues(r, rule.ValidSectionNameShape, file, lines[:j+1], j)
				}
			}
		}
		out = append(out, trimNameHonorificSuffix(found)...)
	}
	return out
}

// trimNameHonorificSuffix は、見出しの次の行から採った氏名の値が「<姓> <名>氏」「<姓> <名>様」のように
// 敬称で終わるとき、敬称を値から外す（2026-11-25 に催しの案内「講師：<所属>」の次の行で実測。敬称まで
// 報告の範囲に入っていた）。
func trimNameHonorificSuffix(fs []Finding) []Finding {
	for i := range fs {
		rs := []rune(fs[i].Match)
		if len(rs) < 4 {
			continue
		}
		if last := rs[len(rs)-1]; last == '氏' || last == '様' || last == '殿' {
			fs[i].Match = strings.TrimRight(string(rs[:len(rs)-1]), " 　")
			fs[i].end -= len(rs) - len([]rune(fs[i].Match))
		}
	}
	return fs
}

// isFieldLine は line が「ラベル: 値」の項目行（ラベルは 12 ルーン以内）かを返す。
func isFieldLine(line string) bool {
	norm := normalize.Line(line)
	i := strings.Index(norm, ":")
	return i > 0 && utf8.RuneCountInString(norm[:i]) <= 12 && strings.TrimSpace(norm[i+1:]) != ""
}

// nameHeadingLine は line が次の行に氏名を置く見出し行か（heading）と、それが `氏名:`
// `お客様名` のような値を伴わない氏名ラベル行か（label）を返す。見出しには人物欄の見出し
// （rule.CrossLineNameSectionRe 等）と氏名ラベル行の両方を含む。
func (d *Detector) nameHeadingLine(line string) (heading, label bool) {
	if utf8.RuneCountInString(line) > 40 {
		return false, false
	}
	norm := normalize.Line(line)
	if rule.CrossLineNameLabelRe.MatchString(norm) || rule.CrossLineNameHeaderRe.MatchString(norm) {
		return true, true
	}
	if rule.CrossLineNameSectionRe.MatchString(norm) || rule.CrossLineNamePartyHeadingRe.MatchString(norm) {
		return true, false
	}
	if m := rule.CrossLineNameRoleHeadingRe.FindStringSubmatch(norm); m != nil && rule.IsRoleHeadingWord(m[1]) {
		return true, false
	}
	return rule.FieldLineRe.MatchString(norm), false
}

// bracketHeadingRe は「【住所】」「■申込内容」のような区切りの見出し行。
var bracketHeadingRe = regexp.MustCompile(`^\s*(?:【[^】]{1,12}】|[■□◆◇●○][^:：]{1,12})\s*$`)

// isPersonSectionHeading は line が人物欄の見出し（項目行や氏名ラベル行ではない）かを返す。
func (d *Detector) isPersonSectionHeading(line string) bool {
	norm := normalize.Line(line)
	if rule.CrossLineNameSectionRe.MatchString(norm) || rule.CrossLineNamePartyHeadingRe.MatchString(norm) {
		return true
	}
	m := rule.CrossLineNameRoleHeadingRe.FindStringSubmatch(norm)
	return m != nil && rule.IsRoleHeadingWord(m[1])
}

// scanFieldAdjacentNames は、見出しの無い帳票で氏名だけの行が人物の属性の項目行の直前に
// ある形（`<姓> <名>` の次行に `生年月日: …`）と、「<姓> <名>。」だけの行を person-name として
// 検出する。値は scanSectionHeadingNames と同じ rule.ValidSectionName で検証する。
func (d *Detector) scanFieldAdjacentNames(file string, lines []string) []Finding {
	if d.sectionName == nil || rule.Medium < d.scanMinConf {
		return nil
	}
	var out []Finding
	for j := range lines {
		if utf8.RuneCountInString(lines[j]) > 80 || strings.TrimSpace(lines[j]) == "" {
			continue
		}
		norm := normalize.Line(lines[j])
		out = append(out, d.surnameGivenFieldNames(file, lines, j, norm)...)
		if utf8.RuneCountInString(lines[j]) > 40 {
			continue
		}
		if m := rule.StandaloneNameSentenceRe.FindStringSubmatchIndex(norm); m != nil {
			entity := norm[m[2]:m[3]]
			if rule.ValidSectionName(entity) && !rule.IsRegionPlacePair(entity) && !d.allowlisted(entity) {
				rs := utf8.RuneCountInString(norm[:m[2]])
				out = append(out, d.sectionNameFinding(file, lines, j, rs, rs+utf8.RuneCountInString(entity)))
			}
			continue
		}
		k := nextNonBlankIndex(lines, j, 1)
		if k < 0 || !rule.PersonAttrFieldRe.MatchString(normalize.Line(lines[k])) {
			continue
		}
		// 「氏名: <姓> <名>」の次行が人物の項目行なら、ラベルと項目行の 2 つの手がかりがそろうため、
		// 辞書に無い氏名も形で採る（辞書に一致する値は同一行の person-name が既に拾う）。
		if m := rule.StrongLabelSpacedValueLineRe.FindStringSubmatchIndex(norm); m != nil {
			entity := norm[m[2]:m[3]]
			if rule.ValidSectionNameShape(entity) && !d.allowlisted(entity) {
				rs := utf8.RuneCountInString(norm[:m[2]])
				out = append(out, d.sectionNameFinding(file, lines, j, rs, rs+utf8.RuneCountInString(entity)))
			}
			continue
		}
		out = append(out, d.crossLineNameValues(d.sectionName, rule.ValidSectionName, file, lines[:j+1], j)...)
	}
	return out
}

// surnameGivenFieldNames は、姓の欄と名の欄の組（「申立人姓: X」の次行が「申立人名: Y」、
// または同じ行の「姓: X、名: Y」）の値を、それぞれ person-name として検出する。
func (d *Detector) surnameGivenFieldNames(file string, lines []string, j int, norm string) []Finding {
	var out []Finding
	add := func(line int, lineNorm string, start, end int) {
		entity := lineNorm[start:end]
		if d.allowlisted(entity) {
			return
		}
		rs := utf8.RuneCountInString(lineNorm[:start])
		out = append(out, d.sectionNameFinding(file, lines, line, rs, rs+utf8.RuneCountInString(entity)))
	}
	if m := rule.SurnameGivenSameLineRe.FindStringSubmatchIndex(norm); m != nil {
		if rule.ValidSurnameGivenFieldPair(norm[m[2]:m[3]], norm[m[4]:m[5]]) {
			add(j, norm, m[2], m[3])
			add(j, norm, m[4], m[5])
		}
		return out
	}
	ms := rule.SurnameFieldLineRe.FindStringSubmatchIndex(norm)
	if ms == nil || j+1 >= len(lines) {
		return nil
	}
	next := normalize.Line(lines[j+1])
	mg := rule.GivenFieldLineRe.FindStringSubmatchIndex(next)
	if mg == nil || norm[ms[2]:ms[3]] != next[mg[2]:mg[3]] ||
		!rule.ValidSurnameGivenFieldPair(norm[ms[4]:ms[5]], next[mg[4]:mg[5]]) {
		return nil
	}
	add(j, norm, ms[4], ms[5])
	add(j+1, next, mg[4], mg[5])
	return out
}

// deceasedNoticeName は、氏名のラベル・見出し・再出現から拾った氏名（person-name）のうち、同じ行の
// 前後 16 字に享年・逝去・訃報などの語があるものを返す（rule.DeceasedNoticeNear）。訃報の氏名は
// 生存する個人の情報ではないので報告しない。
func (d *Detector) deceasedNoticeName(f Finding, lines []string) bool {
	if f.RuleID != "person-name" || f.Line < 1 || f.Line > len(lines) {
		return false
	}
	rs := []rune(normalize.Line(lines[f.Line-1]))
	if f.start < 0 || f.end > len(rs) || f.start > f.end {
		return false
	}
	return rule.DeceasedNoticeNear(string(rs), len(string(rs[:f.start])), len(string(rs[:f.end])))
}

// pseudonymName は、氏名のルール（person-name*）の検出のうち、値の直後に「（仮名）」の印があるもの
// （rule.PseudonymMarked）と、「を偲んで」「追悼」が続くもの（rule.MournedAfter）を返す。仮名と亡くなった人の
// 氏名は、特定の生存する個人を識別する情報ではないので報告しない。
func (d *Detector) pseudonymName(f Finding, lines []string) bool {
	if !strings.HasPrefix(f.RuleID, "person-name") || f.Line < 1 || f.Line > len(lines) {
		return false
	}
	rs := []rune(normalize.Line(lines[f.Line-1]))
	if f.start < 0 || f.end > len(rs) || f.start > f.end {
		return false
	}
	ln, start, end := string(rs), len(string(rs[:f.start])), len(string(rs[:f.end]))
	return rule.PseudonymMarked(ln, start, end) || rule.MournedAfter(ln, start, end) || rule.DeceasedPrefixed(ln, start, end) || rule.LifespanAfter(ln, start, end)
}

// repeatedNameMentions は、同じファイルで medium 以上の氏名として検出した「<姓> <名>」（空白を
// 含む 4 ルーン以上の値）が他の行に現れる箇所を person-name として検出する。帳票の欄で拾えた
// 氏名が、本文で「<姓> <名>さんは」のように手がかりなしで繰り返される形を拾うため。新たな
// 誤検出は元の検出が誤りの場合にしか生じない。
func (d *Detector) repeatedNameMentions(file string, lines []string, candidates []Finding) []Finding {
	if d.sectionName == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, f := range candidates {
		if f.Confidence < rule.Medium || !strings.HasPrefix(f.RuleID, "person-name") ||
			!strings.Contains(f.Match, " ") || utf8.RuneCountInString(f.Match) < 4 || seen[f.Match] {
			continue
		}
		seen[f.Match] = true
		names = append(names, f.Match)
	}
	if len(names) == 0 {
		return nil
	}
	// 既にある検出（どのルールでも）と重なる位置は報告しない（元の検出の ID を残す）。
	covered := map[int][][2]int{}
	for _, f := range candidates {
		covered[f.Line-1] = append(covered[f.Line-1], [2]int{f.start, f.end})
	}
	overlaps := func(j, rs, re int) bool {
		for _, c := range covered[j] {
			if rs < c[1] && c[0] < re {
				return true
			}
		}
		return false
	}
	var out []Finding
	for j, line := range lines {
		if d.lineIgnored(line) {
			continue
		}
		for _, name := range names {
			for off := 0; ; {
				i := strings.Index(line[off:], name)
				if i < 0 {
					break
				}
				start := off + i
				rs := utf8.RuneCountInString(line[:start])
				re := rs + utf8.RuneCountInString(name)
				if !overlaps(j, rs, re) {
					out = append(out, d.sectionNameFinding(file, lines, j, rs, re))
				}
				off = start + len(name)
			}
		}
	}
	return out
}

// sectionNameFinding は lines[j] の [rs, re)（ルーン位置）を person-name の Finding にする。
func (d *Detector) sectionNameFinding(file string, lines []string, j, rs, re int) Finding {
	f := Finding{
		RuleID:      d.sectionName.ID,
		Description: d.sectionName.Description,
		File:        file,
		Line:        j + 1,
		Column:      rs + 1,
		Match:       string([]rune(lines[j])[rs:re]),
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
	finalizeFindingScore(&f)
	return f
}

// crossLineNameValues は、ラベル行に続く値行の並びから氏名の Finding を集める。
// ラベルの直下 1 行だけを見ていた従来の実装では
//
//	氏名:
//	山田太郎
//	佐藤花子
//	鈴木一郎
//
// のような名簿で先頭の 1 件しか拾えなかった（列という構造を持つ CSV だけが
// csv_context.go の列コンテキストで全行を拾えていた）。ここでは値の「形」
// （CrossLineNameValueRe = 行全体が氏名の文字種）が続く限り同じラベルを効かせ、
// 形が崩れた行で打ち切る。
//
// 形は満たすが姓名辞書を通らない行（`住所` `電話番号` のような他のラベル語や
// 一般語）は、その行だけを飛ばして走査を続ける。辞書未収録の氏名が 1 件挟まった
// だけで名簿の残り全部を落とすのを避けるため。打ち切りは「氏名の形をしていない
// 行」（空行・記号や英数字を含む行・長すぎる行）でのみ行う。
//
// from はラベル行の論理隣接（nextNonBlankIndex）で求めた最初の値行。以降は
// 物理的に連続する行だけを見る（空行はここで必ず形の判定に落ちて打ち切りになる）。
func (d *Detector) crossLineNameValues(r *rule.Rule, valid func(string) bool, file string, lines []string, from int) []Finding {
	var out []Finding
	for j := from; j < len(lines); j++ {
		normValue := normalize.Line(lines[j])
		m := rule.CrossLineNameValueRe.FindStringSubmatchIndex(normValue)
		if m == nil || m[2] < 0 {
			break
		}
		entity := normValue[m[2]:m[3]]
		if !valid(entity) || d.allowlisted(entity) {
			continue
		}
		// 正規化は 1:1（ルーン数保存）のため、norm 上のルーン位置は元行と一致する。
		rs := len([]rune(normValue[:m[2]]))
		re := rs + len([]rune(entity))
		origRunes := []rune(lines[j])
		finding := Finding{
			RuleID:      r.ID,
			Description: r.Description,
			File:        file,
			Line:        j + 1,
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
		out = append(out, finding)
	}
	return out
}

// scanAdjacentLinesDiff は scanAdjacentLines の差分版。検出値が追加行に乗る
// finding だけを残す（RequireContext・非 RequireContext のいずれも対象。
// 非 RequireContext ルールは crossLinePromotionWindow ルーン以内のラベルでのみ
// 昇格する）。文脈行の ignore マーカーでは抑制せず（scanLineNoIgnore を使う）、
// 抑制判定は値が乗る行（必ず追加行）に対してのみ行う。
func (d *Detector) scanAdjacentLinesDiff(file string, firstLineNo int, first string, secondLineNo int, second string, firstAdded, secondAdded bool, firstSt, secondSt *lineScanState, firstCtx, secondCtx lineContext) []Finding {
	if !firstAdded && !secondAdded {
		return nil
	}
	combined := first + "\n" + second
	combinedSt := combineLineStates(combined, firstSt, secondSt)
	sep := utf8.RuneCountInString(first)
	// scanAdjacentLines と同じく、ルーン列は finding が出た行についてだけ
	// 遅延構築する。
	var firstRunes, secondRunes []rune

	var out []Finding
	for _, f := range d.scanLineNoIgnoreWithContext(file, firstLineNo, combined, &combinedSt, lineContext{}, crossLinePromotionWindow, nil) {
		switch {
		case f.end <= sep: // 値は 1 行目
			// scanAdjacentLines と同じく person-name の越境候補だけを抑制する。
			if f.RuleID == "person-name" && f.matchEnd > sep+1 {
				continue
			}
			if !firstAdded || d.lineIgnored(first) {
				continue
			}
			if firstRunes == nil {
				firstRunes = []rune(first)
			}
			f.Line = firstLineNo
			f.Column = f.start + 1
			f.Match = string(firstRunes[f.start:f.end])
			if d.hasSourceNegativeForFinding(f, first, firstCtx) {
				continue
			}
		case f.start > sep: // 値は 2 行目
			if f.RuleID == "person-name" && f.matchStart < sep {
				continue
			}
			if !secondAdded || d.lineIgnored(second) {
				continue
			}
			if secondRunes == nil {
				secondRunes = []rune(second)
			}
			start := f.start - sep - 1
			end := f.end - sep - 1
			if start < 0 || end > len(secondRunes) {
				continue
			}
			f.Line = secondLineNo
			f.Column = start + 1
			f.Match = string(secondRunes[start:end])
			f.start, f.end = start, end
			if d.hasSourceNegativeForFinding(f, second, secondCtx) {
				continue
			}
		default:
			continue
		}
		out = append(out, f)
	}
	return out
}

func (d *Detector) hasSourceNegativeForFinding(f Finding, line string, lineCtx lineContext) bool {
	// モードの契約: NegativeContextAdjacentLabelOnly で抑制に使えるのは採番
	// ラベル明示語彙（numberingLabelPrefixes）の隣接一致だけで、それ以外の
	// 抑制経路は旧 IgnoreNegativeContext: true と同一（＝無効）。この構造化
	// source context の NegativeText（phone_id / phoneID のようなキー名の
	// id・version 等のトークン）は明示語彙の隣接判定ではないため、
	// NegativeContextAll のときだけ適用する。AdjacentLabelOnly にも適用すると
	// `phone_id: "090-..."`（.yaml）や `phoneID := "090-..."`（.go）のような
	// 正当な電話番号キーの検出が旧挙動から回帰する（統合前検証で実測）。
	if f.negativeContextMode != rule.NegativeContextAll || len(lineCtx.Statements) == 0 || !d.ruleHasNegativeContext(f.RuleID) {
		return false
	}
	norm := normalize.Line(line)
	start, ok := runeOffsetToByteOffset(norm, f.start)
	if !ok {
		return false
	}
	end, ok := runeOffsetToByteOffset(norm, f.end)
	if !ok {
		return false
	}
	st := lineCtx.statementFor(start, end)
	return st != nil && st.NegativeText != ""
}

func (d *Detector) ruleHasNegativeContext(ruleID string) bool {
	for _, r := range d.rules {
		if r.ID == ruleID {
			return len(r.NegativeContext) > 0
		}
	}
	return false
}

func runeOffsetToByteOffset(s string, target int) (int, bool) {
	if target < 0 {
		return 0, false
	}
	idx := 0
	for pos := range s {
		if idx == target {
			return pos, true
		}
		idx++
	}
	if idx == target {
		return len(s), true
	}
	return 0, false
}

// ScanLine は 1 行を走査する。lineNo は 1 始まり。
func (d *Detector) ScanLine(file string, lineNo int, line string) []Finding {
	if line == "" || d.lineIgnored(line) {
		return nil
	}
	fs := d.scanLineNoIgnore(file, lineNo, line, 0)
	// 訃報の氏名（person-name）は ScanContent と同じく報告しない（deceasedNoticeName）。
	out := fs[:0]
	for _, f := range fs {
		if f.RuleID == "person-name" && d.deceasedNoticeName(Finding{RuleID: f.RuleID, Line: 1, start: f.start, end: f.end}, []string{line}) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		if d.pseudonymName(Finding{RuleID: f.RuleID, Line: 1, start: f.start, end: f.end}, []string{line}) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		// 動物の紹介の誕生日（同じ行に性別の印がある形）も ScanContent と同じく報告しない。
		if f.RuleID == "jp-birthdate" && rule.AnimalProfileNear([]string{line}, 0) {
			d.recordDropped(f.RuleID, f.File, f.Line, f.Column, DropReasonValidateLineFailed, f.Confidence)
			continue
		}
		out = append(out, f)
	}
	return out
}

// scanLineWithContext は ScanContent の行単位走査の本体。retainBudget が非 nil
// なら cooccurrence_boost 用に、minConf 未満でも昇格候補（Validated または
// コンテキスト有りの cooccurrenceBoostRuleIDs）を一時的に保持する
// （ScanContent 専用の保持モード。ScanLine/ScanDiffHunk の経路は常に nil を渡し
// 既存挙動を変えない）。
func (d *Detector) scanLineWithContext(file string, lineNo int, line string, st *lineScanState, lineCtx lineContext, retainBudget *int) []Finding {
	if line == "" || d.lineIgnored(line) {
		return nil
	}
	return d.scanLineNoIgnoreWithContext(file, lineNo, line, st, lineCtx, 0, retainBudget)
}

// scanLineNoIgnore は ScanLine の本体（ignore マーカー判定を除く）。差分・
// ScanContent の隣接行走査では、文脈行に残った ignore マーカーで隣接行の値を
// 抑制しないよう、この経路を使って結合文字列を走査する。promotionWindow は
// 非 RequireContext ルールを文脈語で昇格させる際に使うルーン窓（0 なら
// defaultPromotionContextWindow、隣接行相関では crossLinePromotionWindow）。
// cooccurrence_boost 用の候補保持は行わない。
func (d *Detector) scanLineNoIgnore(file string, lineNo int, line string, promotionWindow int) []Finding {
	return d.scanLineNoIgnoreWithContext(file, lineNo, line, nil, lineContext{}, promotionWindow, nil)
}

// scanLineNoIgnoreWithContext が本体。retainBudget が非 nil かつ残数 > 0 の場合のみ、
// minConf 未満の cooccurrenceBoostRuleIDs 候補（Validated またはコンテキスト有り）を
// 保持する（呼び出し元でその後 applyCooccurrenceBoost → 最終 minConf フィルタを適用する
// 前提。ScanLine/ScanDiffHunk からの呼び出しは retainBudget=nil のため従来どおり
// minConf 未満は即座に破棄する）。promotionWindow は非 RequireContext ルールの
// 昇格窓で、0 以下なら defaultPromotionContextWindow に解決する。
// st は行の走査前計算のキャッシュ（nil なら本関数内で計算する。ScanContent /
// ScanDiffHunkOpts の経路は行ごとに 1 回だけ計算した状態を渡して再計算を避ける）。
func (d *Detector) scanLineNoIgnoreWithContext(file string, lineNo int, line string, st *lineScanState, lineCtx lineContext, promotionWindow int, retainBudget *int) []Finding {
	if line == "" {
		return nil
	}
	var state lineScanState
	if st != nil {
		state = *st
	} else {
		state = newLineScanState(line)
	}
	norm := state.norm
	feats := state.feats

	// コンテキスト判定・元行のルーン展開はコストが高いため、
	// 必要になるまで遅延させる（大半の行はどのパターンにもマッチしない）。
	var normRunes []rune
	var origRunes []rune
	// リテラルプレフィルタの小文字化コピーは、必要とするルールが複数あっても
	// 行あたり 1 回に抑える（ルールごとに確保していた分の削減）。
	var normLower lowerCache

	// runeCandBuf は runeGate の候補ビット集合の置き場（512 パターンまではスタック上で足りる）。
	var runeCandBuf [8]uint64

	var found []Finding
	for ri := range d.rules {
		r := &d.rules[ri]
		// 必須文字種を含まない行はパターンマッチ自体をスキップする。
		// 大半のルールは数字必須のため、数字のないコード行がほぼ無コストになる。
		switch r.Prefilter {
		case rule.PrefilterDigit:
			if !feats.hasDigit {
				continue
			}
		case rule.PrefilterAt:
			if !feats.hasAt && (r.PrefilterAtAlt == nil || !r.PrefilterAtAlt(norm)) {
				continue
			}
		case rule.PrefilterCJK:
			if !feats.hasCJK {
				continue
			}
		}
		// リテラルプレフィルタ: ラベル語を 1 つも含まない行は、このルールの
		// 正規表現走査をまるごとスキップする（氏名ルールのホットパス最適化）。
		if len(r.PrefilterLiterals) > 0 &&
			!containsAnyLiteralFold(norm, r.PrefilterLiterals, d.prefilterFold[ri], &normLower) {
			continue
		}
		// ctxForMatch は window>0 のときだけマッチ前後 window ルーンに限定して
		// コンテキスト語を探し、window<=0 なら行全体を見る。呼び出し側が窓を
		// 使い分ける: RequireContext 判定（検出可否そのもの）には
		// r.RequireContextWindow を渡し、未設定（0）なら後方互換のため行全体を
		// 見る。Base 信頼度の昇格判定には promotionWindow を渡すが、これは常に
		// 呼び出し側で 0 以下なら defaultPromotionContextWindow に解決してから
		// 渡す（issue #68 段階1(b)。無制限昇格による FP 増幅を防ぐ）ため、ここでは
		// 単純に window>0 かどうかだけを見ればよい。ContextPatterns（銀行名辞書等の
		// アンカー正規表現＋辞書検証経路）も同じ探索対象文字列 hay に対して評価する。
		ctxForMatch := func(start, end int, window int) ([]string, bool) {
			var hay string
			if window > 0 {
				hay = contextWindow(norm, start, end, window, &normRunes)
			} else {
				hay = norm
			}
			kws := d.matchingContexts(hay, r.Context)
			if len(r.ContextPatterns) > 0 {
				kws = append(kws, matchContextPatterns(hay, r.ContextPatterns)...)
			}
			structured := false
			if st := lineCtx.statementFor(start, end); st != nil && st.PositiveText != "" {
				structuredKws := d.matchingContexts(st.PositiveText, r.Context)
				if len(r.ContextPatterns) > 0 {
					structuredKws = append(structuredKws, matchContextPatterns(st.PositiveText, r.ContextPatterns)...)
				}
				structured = len(structuredKws) > 0
				kws = append(kws, structuredKws...)
			}
			return kws, structured
		}
		// hasNegativeNear は mode（呼び出し元のパターンの NegativeContextMode）が
		// NegativeContextIgnore なら呼び出し側で既に呼ばれない前提（下の
		// パターンループ参照）。ここに来る mode は NegativeContextAll /
		// NegativeContextAdjacentLabelOnly のいずれかで、語彙クラスの分岐は
		// hasNegativeContextNear 内で行う。
		hasNegativeNear := func(start, end int, mode rule.NegativeContextMode) bool {
			if len(r.NegativeContext) == 0 {
				return false
			}
			st := lineCtx.statementFor(start, end)
			// 列見出しが「郵便番号」の列の値は郵便番号で、ほかの番号ではない（2026-11-25 に市のオープンデータ
			// CSV（施設の一覧）で、同じ行の交通案内の欄「<銀行名>向かい」を文脈に、郵便番号の列の 7 桁が
			// jp-bank-account として誤検出されたのを実測）。
			if st != nil && r.ID != "jp-postal-code" && strings.Contains(st.PositiveText, "郵便番号") {
				return true
			}
			// 欄の中に改行がある CSV では列の文脈が付かないので、「実在の郵便番号 + 次の欄が住所」の行の形でも
			// 判定する（rule.PostalCodeBeforeAddressField）。列見出しが口座の列（口座番号・預金）なら口座番号として残す。
			if r.ID == "jp-bank-account" && (st == nil || !(strings.Contains(st.PositiveText, "口座") || strings.Contains(st.PositiveText, "預金") || strings.Contains(strings.ToLower(st.PositiveText), "account"))) &&
				rule.PostalCodeBeforeAddressField(norm, start, end) {
				return true
			}
			// モードの契約: NegativeContextAdjacentLabelOnly で抑制に使える
			// のは採番ラベル明示語彙の隣接一致だけで、それ以外の抑制経路は
			// 旧 IgnoreNegativeContext: true と同一（＝無効）。構造化 source
			// context の NegativeText（phone_id / phoneID のようなキー名の
			// id 等のトークン）は明示語彙の隣接判定ではないため、
			// NegativeContextAll のときだけ見る（適用すると正当な電話番号
			// キーの検出が旧挙動から回帰する。hasSourceNegativeForFinding の
			// コメントも参照）。statementHasCleanPositiveLabel（正ラベル優先）
			// は抑制ではなく保護（検出維持方向にしか働かない）のため、
			// 両モード共通に適用してよい。
			if mode == rule.NegativeContextAll && st != nil && st.NegativeText != "" {
				return true
			}
			if d.statementHasCleanPositiveLabel(st, r.Context) {
				// 同一文に（負文脈語を伴わない）このルール自身の正ラベルが
				// 明示されている場合は、離れた場所の一般的な負文脈語（金額単位・
				// 件数等）で誤って棄却しない（正ラベル優先。issue #68 段階1(a)）。
				return false
			}
			return d.hasNegativeContextNear(norm, start, end, negativeContextWindowRunes, &normRunes, r.NegativeContext, r.Context, mode)
		}
		// パターンの多いルールは、行に含まれる文字から「絶対にマッチしないパターン」を先に外す
		// （pattern_rune_gate.go。外れるのは必須文字が行に 1 つも無いパターンだけ）。
		var runeCand []uint64
		if rg := d.runeGates[ri]; rg != nil {
			runeCand = rg.candidates(norm, runeCandBuf[:0])
		}
		for pi := range r.Patterns {
			if runeCand != nil && (runeCand[pi/64]&(1<<(pi%64)) == 0 || d.runeGates[ri].literalSkips(pi, norm)) {
				continue
			}
			p := &r.Patterns[pi]
			// 正規表現のマッチに最低限必要な数字の総数・連続桁数・CJK 文字が
			// 行に足りない場合、正規表現評価をまるごとスキップする（ゲートは
			// 構文木から導出した保証下限のため、スキップされるのは絶対に
			// マッチしない行だけ。pattern_gate.go 参照）。
			if d.patternGates[ri][pi].skips(feats) {
				continue
			}
			requireContextWindow := r.RequireContextWindow
			if p.RequireContextWindow > 0 {
				requireContextWindow = p.RequireContextWindow
			}
			// FindAll はマッチ全体（末尾の境界ガード文字を含む）の直後から
			// 次を探すため、`090-…-2222,090-…-4444` のように区切りが 1 文字
			// だけの隣接エンティティを取りこぼす。キャプチャ終端から再検索
			// することで、境界文字を次のマッチの先頭ガードとして再利用する。
			// 再検索スライスは常にエンティティ直後の境界文字（非数字等）から
			// 始まるため、`^` がエンティティ途中で誤マッチすることはない。
			for pos := 0; pos < len(norm); {
				m := p.Re.FindStringSubmatchIndex(norm[pos:])
				if m == nil {
					break
				}
				fullStart, fullEnd := m[0]+pos, m[1]+pos
				start, end := fullStart, fullEnd
				if len(m) >= 4 && m[2] >= 0 {
					start, end = m[2]+pos, m[3]+pos
				}
				next := end
				if next <= pos {
					next = pos + 1 // 空マッチ対策（通常は到達しない）
				}
				pos = next
				entity := norm[start:end]
				if insideUUIDToken(norm, start, end) {
					if d.collectDropped {
						d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonUUIDToken, p.Base)
					}
					continue
				}
				if insideServiceAccountEmail(norm, start, end) {
					if d.collectDropped {
						d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonServiceAccountEmail, p.Base)
					}
					continue
				}
				reason := DetectReason{
					BaseConfidence: p.Base.String(),
					RequireContext: p.RequireContext,
					ContextWindow:  requireContextWindow,
				}
				scoreEvidence := confidenceScoreEvidence{}
				// キャプチャ外に 2 ルーン以上の固定部分を持つパターンは、単なる
				// 1 文字境界ガードではなくラベル直結等の構造証拠を含む。
				scoreEvidence.patternBoundContext = utf8.RuneCountInString(norm[fullStart:start])+
					utf8.RuneCountInString(norm[end:fullEnd]) > 1
				if p.RequireContext {
					kws, structured := ctxForMatch(start, end, requireContextWindow)
					if len(kws) == 0 {
						if d.collectDropped {
							d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonRequireContextMissing, p.Base)
						}
						continue
					}
					reason.ContextKeywords = kws
					contextEvidence := contextScoreEvidenceForMatch(norm, start, end, kws, structured)
					contextEvidence.patternBoundContext = scoreEvidence.patternBoundContext
					scoreEvidence = contextEvidence
				}
				if p.NegativeContextMode != rule.NegativeContextIgnore && hasNegativeNear(start, end, p.NegativeContextMode) {
					if d.collectDropped {
						d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonNegativeContext, p.Base)
					}
					continue
				}
				if r.Validate != nil {
					if !r.Validate(entity) {
						if d.collectDropped {
							d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonValidateFailed, p.Base)
						}
						continue
					}
					reason.Validated = true
				}
				if p.Validate != nil {
					if !p.Validate(entity) {
						if d.collectDropped {
							d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonValidateFailed, p.Base)
						}
						continue
					}
					reason.Validated = true
				}
				if p.ValidateLine != nil {
					if !p.ValidateLine(norm, start, end) {
						if d.collectDropped {
							d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonValidateLineFailed, p.Base)
						}
						continue
					}
					reason.Validated = true
				}
				if d.allowlisted(entity) {
					if d.collectDropped {
						d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonAllowlisted, p.Base)
					}
					continue
				}
				// r.Kind は Validate 群通過後に確定した検出値へ適用する下位種別
				// 分類（例: jp-phone-number の PhoneKind）。Reason.Kind への記録は
				// 常に行うが、その種別が設定ファイルの [rules] exclude_kinds に
				// 含まれる場合は、信頼度や minConf の判定を待たずにここで
				// finding を破棄する。既定の exclude_kinds は空のため、
				// これまでの検出結果は変わらない。
				if r.Kind != nil {
					reason.Kind = r.Kind(entity)
					if slices.Contains(d.cfg.Rules.ExcludeKinds, reason.Kind) {
						if d.collectDropped {
							d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonKindExcluded, p.Base)
						}
						continue
					}
				}
				// RequireContext のパターンはキーワードの存在が検出の前提
				// であり昇格の根拠にならないため、Base の信頼度のまま報告する
				// （口座番号などの△ルールが常に high になるのを防ぐ）。
				conf := p.Base
				if !p.RequireContext && conf < rule.High {
					// promotionWindow<=0（通常の単一行走査）なら
					// defaultPromotionContextWindow に解決する。隣接行相関から
					// 渡される crossLinePromotionWindow はそのまま使う。
					window := promotionWindow
					if window <= 0 {
						window = defaultPromotionContextWindow
					}
					kws, structured := ctxForMatch(start, end, window)
					if len(kws) > 0 {
						reason.ContextKeywords = kws
						reason.ContextPromoted = true
						reason.ContextWindow = window
						conf = rule.High
						contextEvidence := contextScoreEvidenceForMatch(norm, start, end, kws, structured)
						contextEvidence.patternBoundContext = scoreEvidence.patternBoundContext
						scoreEvidence = contextEvidence
					}
				}
				retainedForCooccurrence := false
				if conf < d.minConf {
					retainedForCooccurrence = retainForCooccurrenceBoost(retainBudget, r.ID, reason)
				}
				if conf < d.scanMinConf && !retainedForCooccurrence {
					if d.collectDropped {
						d.recordDroppedMatch(r.ID, file, lineNo, norm, start, DropReasonBelowMinConfidence, conf)
					}
					continue
				}
				reason.FinalConfidence = conf.String()
				// バイトオフセット → ルーン位置（正規化は 1:1 なので元行と一致）
				rs := len([]rune(norm[:start]))
				re := rs + len([]rune(entity))
				// パターン全体（境界ガード込み）のルーン位置も併せて記録する
				// （scanAdjacentLines 等の越境判定用。詳細は Finding.matchStart
				// のコメントを参照）。
				mrs := len([]rune(norm[:fullStart]))
				mre := len([]rune(norm[:fullEnd]))
				if origRunes == nil {
					origRunes = []rune(line)
				}
				finding := Finding{
					RuleID:               r.ID,
					Description:          r.Description,
					File:                 file,
					Line:                 lineNo,
					Column:               rs + 1,
					Match:                string(origRunes[rs:re]),
					Confidence:           conf,
					Reason:               reason,
					start:                rs,
					end:                  re,
					matchStart:           mrs,
					matchEnd:             mre,
					negativeContextMode:  p.NegativeContextMode,
					scoreEvidence:        scoreEvidence,
					failOnly:             conf < d.minConf && !retainedForCooccurrence,
					cooccurrenceRetained: retainedForCooccurrence,
				}
				finalizeFindingScore(&finding)
				found = append(found, finding)
			}
		}
	}
	resolved := resolveOverlaps(found)
	d.recordOverlapLosses(found, resolved)
	return resolved
}

// retainForCooccurrenceBoost は minConf 未満の候補を、cooccurrence_boost の
// 昇格判定用に一時保持してよいかを返す。対象は cooccurrenceBoostRuleIDs に
// 限定し、かつ Validated またはコンテキスト有りの候補のみ（プレースホルダ等を
// 除いた notPlaceholderName 通過済みの氏名候補が主だが、無条件の Low 氏名候補を
// すべて保持するとメモリ・性能に影響するため、シグナルのない候補は従来どおり
// 破棄する）。保持するたびに retainBudget を消費し、上限（maxCooccurrenceRetainedCandidates）
// に達したら以降は従来どおり破棄する。
func retainForCooccurrenceBoost(retainBudget *int, ruleID string, reason DetectReason) bool {
	if retainBudget == nil || *retainBudget <= 0 {
		return false
	}
	if !cooccurrenceBoostRuleIDs[ruleID] {
		return false
	}
	if !reason.Validated && len(reason.ContextKeywords) == 0 {
		return false
	}
	*retainBudget--
	return true
}

// SetIgnoreMarkersEnabled は行内の ignore マーカーで検出を除外するかを設定する。
// 既定は true（除外する）。false にすると、マーカーのある行も通常の行と同じく
// 走査する（検出の結果を返すだけで、入力は変更しない）。
func (d *Detector) SetIgnoreMarkersEnabled(enabled bool) { d.skipIgnoreMarkers = !enabled }

// lineIgnored は ignore マーカーを有効にしている場合に限り ignoredLine を適用する。
func (d *Detector) lineIgnored(line string) bool {
	return !d.skipIgnoreMarkers && ignoredLine(line)
}

func ignoredLine(line string) bool {
	return containsMarkerToken(line, IgnoreMarker) || containsMarkerToken(line, AllowMarker)
}

// containsMarkerToken は line 内に marker がトークン境界付き（`\b`相当）で
// 出現するかを返す。単純な strings.Contains による部分文字列一致だと、旧
// マーカー pii-allow が pii-allowlist のような無関係な識別子・ファイル名にも
// 一致し、行全体が意図せず不可視化されてしまう。マーカーの直前・直後の文字が
// マーカートークンの継続文字（英数字・ハイフン・アンダースコア）でない場合の
// みマッチとみなすことで、独立した「単語」としてのみ照合する。
func containsMarkerToken(line, marker string) bool {
	for idx := 0; ; {
		pos := strings.Index(line[idx:], marker)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(marker)
		before := true
		if start > 0 {
			r, _ := utf8.DecodeLastRuneInString(line[:start])
			before = !isMarkerTokenChar(r)
		}
		after := true
		if end < len(line) {
			r, _ := utf8.DecodeRuneInString(line[end:])
			after = !isMarkerTokenChar(r)
		}
		if before && after {
			return true
		}
		// 境界に失敗した候補の次の文字から再探索する（marker 自体を
		// スキップしすぎて後続の正しい出現を見逃さないよう 1 文字だけ進める）。
		idx = start + 1
	}
}

// isMarkerTokenChar はマーカートークンの継続文字（英数字・ハイフン・
// アンダースコア）かどうかを返す。
func isMarkerTokenChar(r rune) bool {
	return r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// containsAnyLiteral は haystack に literals のいずれかが含まれるかを返す
// （リテラルプレフィルタ用。OR 条件）。ASCII 大文字小文字は無視する。氏名ルールの
// ASCII 強ラベル・裸の name ラベルが `(?i:...)` 化された（#48）ため、プレフィルタ側
// も大文字小文字を無視しないと FULL_NAME: 等の行が正規表現に到達する前にスキップ
// されてしまう。大半の行（正規化済みでも ASCII 大文字を含まない行）では最初の
// ループで決着し、小文字化コピーを確保しない。
//
// リテラル集合が静的な経路（ルールの PrefilterLiterals）では、小文字化が結果を
// 変え得るかを New で 1 回だけ判定した上で containsAnyLiteralFold を直接呼ぶこと。
func containsAnyLiteral(haystack string, literals []string) bool {
	return containsAnyLiteralFold(haystack, literals, literalsNeedCaseFold(literals), nil)
}

// containsAnyLiteralFold は containsAnyLiteral の本体。fold が false なら
// 小文字化再照合を行わない（literalsNeedCaseFold が false のリテラル集合では
// 小文字化しても照合結果が変わらないため、コピーの確保が完全に無駄になる）。
// lower が非 nil なら小文字化コピーを行単位で共有する（同じ行に対して複数の
// ルールが fold を必要とする場合でも strings.ToLower は 1 回で済む）。
func containsAnyLiteralFold(haystack string, literals []string, fold bool, lower *lowerCache) bool {
	for _, lit := range literals {
		if strings.Contains(haystack, lit) {
			return true
		}
	}
	if !fold || !hasASCIIUpper(haystack) {
		return false
	}
	var lowered string
	if lower != nil {
		lowered = lower.get(haystack)
	} else {
		lowered = strings.ToLower(haystack)
	}
	for _, lit := range literals {
		if strings.Contains(lowered, lit) {
			return true
		}
	}
	return false
}

// literalsNeedCaseFold は、リテラル集合の照合に haystack の小文字化が必要か
// （小文字化すると照合結果が変わり得るか）を返す。strings.ToLower は大文字を
// 小文字に置き換えるだけなので、小文字を 1 つも含まないリテラル（電話番号ルールの
// "0-" / "(0" / "+81" や、住所ルールの "都" "県" のような数字・記号・かな漢字だけの
// リテラル）は、小文字化後の文字列にも小文字化前と同じようにしか現れない。
// そのようなルールでは小文字化コピーの確保が純粋な無駄になるため、
// 事前にフラグ化して省略する。
func literalsNeedCaseFold(literals []string) bool {
	for _, lit := range literals {
		for _, r := range lit {
			if unicode.IsLower(r) {
				return true
			}
		}
	}
	return false
}

// lowerCache は 1 行の走査中に小文字化コピーを 1 回だけ生成して使い回すキャッシュ。
// 小文字化を必要とするルールが複数あっても、確保は行あたり 1 回に収まる。
// 走査 1 回分のローカル変数として使うため、ゴルーチン間で共有してはならない。
type lowerCache struct {
	src    string
	lower  string
	cached bool
}

// get は s の小文字化コピーを返す。同じ s に対する 2 回目以降はキャッシュを返す。
func (c *lowerCache) get(s string) string {
	if !c.cached || c.src != s {
		c.src = s
		c.lower = strings.ToLower(s)
		c.cached = true
	}
	return c.lower
}

// hasASCIIUpper は s に ASCII 大文字が 1 つでも含まれるかを返す。マルチバイト
// UTF-8 の継続バイトは常に 0x80 以上のため、バイト単位の走査でも安全に判定できる。
func hasASCIIUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

// cjkRuneMin は「CJK 文字」とみなす最小コードポイント。CJK 記号・かな・漢字は
// すべて U+3000 以上（classifyLine の hasCJK と patternGate.needsCJK の両側で
// 同じ閾値を使い、判定がずれないようにする）。
const cjkRuneMin = 0x3000

// lineFeatures は classifyLine が 1 パスで数える行の特徴量。Prefilter 判定
// （文字種の有無）に加え、patternGate による正規表現スキップ判定に使う
// 数字の総数・最長連続桁数を持つ。
type lineFeatures struct {
	hasDigit, hasAt, hasCJK bool
	// digits は行内の ASCII 数字の総数、maxDigitRun は最長の連続数字列長。
	digits, maxDigitRun int
}

// classifyLine は Prefilter・patternGate 判定に使う行の特徴量を 1 パスで数える。
// ASCII バイト（< 0x80）とそれ以外を分けて扱うハイブリッド走査:
//
//   - 数字・'@' の判定対象は ASCII だけであり、UTF-8 の多バイト文字は先頭・
//     継続バイトとも常に 0x80 以上で ASCII と衝突しないため、ASCII 部分は
//     バイトのまま数えられる（純 ASCII 行はこの分岐だけを通る速い経路）。
//   - CJK 判定（ルーン U+3000 以上）だけは、0x80 以上のバイトに出会った時点で
//     utf8.DecodeRuneInString でルーンを取り出して行う。不正な UTF-8 シーケンス
//     に対して DecodeRuneInString は U+FFFD を返し、U+FFFD >= cjkRuneMin のため
//     CJK 扱いになる。これはルーン走査（for range）していた旧実装と同じ挙動で、
//     かつ保守側（走査をスキップしない方向）に倒れる。
//
// CJK を 1 つ見つけた後はデコードを打ち切り、多バイト部分を 1 バイトずつ
// 読み飛ばす（多バイト文字の内部に ASCII の数字・'@' は現れないため安全）。
func classifyLine(s string) lineFeatures {
	var f lineFeatures
	run := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= '0' && c <= '9' {
				f.hasDigit = true
				f.digits++
				run++
				if run > f.maxDigitRun {
					f.maxDigitRun = run
				}
			} else {
				run = 0
				if c == '@' {
					f.hasAt = true
				}
			}
			i++
			continue
		}
		// 多バイト文字（または不正バイト）。数字の連なりはここで途切れる。
		run = 0
		if f.hasCJK {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r >= cjkRuneMin {
			f.hasCJK = true
		}
		i += size
	}
	return f
}

// insideUUIDToken は検出候補 [start,end) が UUID トークンの内部に
// 完全に含まれるかを返す。UUID は PII ではないため、内部の数字列や
// 英数字列を郵便番号・口座番号などとして部分一致させない。
func insideUUIDToken(s string, start, end int) bool {
	if start < 0 || end < start || end > len(s) {
		return false
	}
	left, right := start, end
	for left > 0 && isUUIDTokenByte(s[left-1]) {
		left--
	}
	for right < len(s) && isUUIDTokenByte(s[right]) {
		right++
	}
	token := s[left:right]
	return isHyphenatedUUID(token) || isCompactUUID(token)
}

func isHyphenatedUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHexByte(s[i]) {
				return false
			}
		}
	}
	return isUUIDVersionVariant(s[14], s[19]) || isNilOrMaxUUID(s)
}

func isCompactUUID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return isUUIDVersionVariant(s[12], s[16]) || isNilOrMaxUUID(s)
}

func isUUIDTokenByte(c byte) bool {
	return c == '-' || isHexByte(c)
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'f') ||
		(c >= 'A' && c <= 'F')
}

// isUUIDVersionVariant はバージョン桁とバリアント桁の組が RFC 9562 の
// 定義に沿うかを返す。s は呼び出し前に形状（長さ・ハイフン位置・hex 桁）
// を検証済みであることを前提とする。
//
// バージョンは 1〜8 を許容する。v1（時刻）/v4（乱数）だけでなく、DB の
// 主キーとして普及した v7（Unix 時刻ベース・ソート可能）や v8（カスタム）も
// UUID なので抑制対象にする。0 と f は Nil/Max UUID 専用の値なので
// ここでは扱わず isNilOrMaxUUID に任せ、それ以外（9〜e）は RFC 9562 が
// 定義していないため UUID とみなさない。
//
// バリアント桁は RFC 9562 変種（上位 2 ビットが 10）を表す 8/9/a/b に
// 限定したままにする。ここを 16 通り全部に緩めると形状チェックの
// 選択性が落ち、「UUID に似ただけの hex 列」の内部に埋まった本物の PII を
// 取りこぼすため、バージョン許容範囲だけを広げる。
func isUUIDVersionVariant(version, variant byte) bool {
	return version >= '1' && version <= '8' && isUUIDVariantByte(variant)
}

// isNilOrMaxUUID は RFC 9562 が特別扱いする Nil UUID（全桁 0）と
// Max UUID（全桁 f）を判定する。どちらもバージョン桁・バリアント桁が
// 定義外の値になるため isUUIDVersionVariant では拾えない。
// s は形状検証済み（ハイフン以外は hex 桁）であることを前提とする。
func isNilOrMaxUUID(s string) bool {
	allZero, allF := true, true
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '-':
		case c == '0':
			allF = false
		case c == 'f' || c == 'F':
			allZero = false
		default:
			return false
		}
	}
	return allZero || allF
}

func isUUIDVariantByte(c byte) bool {
	return c == '8' || c == '9' || c == 'a' || c == 'A' || c == 'b' || c == 'B'
}

// allowlisted は entity（正規化済みのマッチ文字列）が除外対象かを返す。
func (d *Detector) allowlisted(entity string) bool {
	for i, sw := range d.cfg.Allowlist.Stopwords {
		if entity == sw || entity == d.normStopwords[i] {
			return true
		}
	}
	for _, re := range d.cfg.AllowRegexes() {
		if re.MatchString(entity) {
			return true
		}
	}
	return false
}
