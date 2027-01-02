package rule

import (
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2027-01-02 の公開文書の確認で見逃していた、スタッフ欄のラベル・職業の直後の氏名。「撮影 <氏名> 照明 <氏名>」の空白区切り、
// 「出演 <氏名>、<氏名>」の 2 人目以降、「デザイナー<氏名>独自の」のように後ろに漢字が続く形と、姓が辞書に無い・姓がかな・名がカタカナの氏名が主。

// creditLabels20270102 は、氏名が後ろに続くスタッフ欄・講座のラベル。区切り（「:」「/」「】」か空白）が要る。
var creditLabels20270102 = []string{"執筆", "執筆者", "脚本", "監督", "助監督", "撮影監督", "撮影", "照明", "録音", "美術", "編集", "編集長", "音楽", "衣装", "制作担当", "プロデューサー", "ディレクター", "声", "CV", "歌", "作詞", "作曲", "編曲",
	"著者", "撮影者", "聞き手", "デザイン", "講師", "ゲスト", "司会", "出演", "出演者", "演出", "振付", "文", "写真", "絵", "イラスト", "作画", "原作", "翻訳", "訳", "構成", "ナレーション", "ナレーター", "主宰", "指揮", "伴奏", "ピアノ", "取材", "監修", "主演", "ヘアメイク", "スタイリング", "登壇者",
	"笛", "小鼓", "大鼓", "太鼓", "ヴァイオリン", "チェロ", "フルート", "ソプラノ", "テノール", "バリトン", "尺八", "箏", "三味線", "ギター", "ベース", "ドラム", "ボーカル", "Vo", "Gt", "Ba", "Dr", "Key"}

// castLabels20270102 は、後ろに氏名が空白だけで区切られて並ぶことがあるラベル。
var castLabels20270102 = map[string]bool{"出演": true, "出演者": true, "ゲスト": true, "司会": true, "登壇者": true}

// officerTitles20270102 は、「<役職> <氏名>」の役職の末尾。前に組織名が付く（「<団体>副会長」）ので、語の途中からでもよい。
var officerTitles20270102 = []string{"会長", "社長", "理事長", "院長", "園長", "校長", "館長", "所長", "局長", "部長", "課長", "室長", "学長", "議長", "委員長", "支店長", "店長", "座長", "塾長", "執事長", "施設長", "センター長", "市長", "町長", "村長", "区長", "署長", "団長",
	"係長", "次長", "参事", "理事", "取締役", "執行役員", "監事", "幹事", "代表", "教授", "講師", "助教", "医師", "顧問", "GM", "CEO", "COO", "CFO", "CTO", "主将", "監督", "宮司", "住職"}

// affilHeads20270102 は、「<所属> <氏名>」で行が終わる形の、所属の末尾。
var affilHeads20270102 = []string{"センター", "支局", "総局", "新聞社", "本社", "支社"}

// roleHeads20270102 は、氏名が（「・」「の」「は」をはさむか、そのまま）後ろに続く職業・立場の語。
var roleHeads20270102 = []string{"俳優", "女優", "歌手", "作家", "漫画家", "デザイナー", "アーティスト", "写真家", "ライター", "詩人", "声優", "モデル", "タレント", "アイドル", "脚本家", "作曲家", "映画監督", "評論家", "研究家", "GK", "DF", "MF", "FW", "主演", "ピアニスト", "落語家", "芸人", "アナウンサー", "キャスター", "アンバサダー", "奏者"}

// nameParticles20270102 は、氏名の直後に続いてよいかな。
var nameParticles20270102 = []string{"は", "が", "を", "に", "と", "の", "で", "も", "や", "さん", "ら", "だ", "など", "から", "へ", "による"}

// PrefixedNames は、ラベル・職業の直後の氏名の範囲（normalize 済みの行のバイト位置）を返す。
func PrefixedNames(norm string) [][2]int {
	var out [][2]int
	add := func(s, e int) {
		v := norm[s:e]
		if hasAnySuffix(v, affilTails20270102) || municipalTail20270102(v) || !rejectRoleplayContext(norm, s, e) || notLivingBeforeRe.MatchString(norm[:s]) {
			return
		}
		out = append(out, [2]int{s, e})
	}
	for _, label := range creditLabels20270102 {
		eachWord20270102(norm, label, func(at, end int) {
			if before, _ := utf8.DecodeLastRuneInString(norm[:at]); before != utf8.RuneError && isNameRune20270102(before) {
				return
			}
			s, sep := skipCreditSeparator(norm, end)
			if !sep {
				return
			}
			if s == end+1 && norm[end] == ' ' && !staffRollBefore20270102(norm, at) {
				return
			}
			// 読点・斜線・中黒で続く 2 人目以降も、同じラベルの氏名とみなす。
			for n := 0; n < 30; n++ {
				e, ok := nameEndAt20270102(norm, s, false)
				if ok {
					add(s, e)
				} else if e = itemEnd20270102(norm, s); e == s || n == 0 && e-s > 60 {
					return
				}
				next, size := utf8.DecodeRuneInString(norm[e:])
				if ok && next == ' ' && castLabels20270102[label] {
					next, size = '、', 1
				}
				if size == 0 || !strings.ContainsRune("、,/・", next) {
					return
				}
				s = e + size
				for s < len(norm) && norm[s] == ' ' {
					s++
				}
			}
		})
	}
	for _, title := range officerTitles20270102 {
		eachWord20270102(norm, title, func(_, end int) {
			s, sep := skipCreditSeparator(norm, end)
			if !sep {
				return
			}
			if e, ok := titledNameEnd20270102(norm, s); ok {
				add(s, e)
			}
		})
	}
	for _, unit := range affilHeads20270102 {
		eachWord20270102(norm, unit, func(_, end int) {
			if end >= len(norm) || norm[end] != ' ' {
				return
			}
			s, _ := skipCreditSeparator(norm, end)
			if e, ok := titledNameEnd20270102(norm, s); ok && (e == len(norm) || norm[e] == '(') && utf8.RuneCountInString(norm[s:e]) >= 4 && strings.TrimSpace(norm[:end]) != unit {
				add(s, e)
			}
		})
	}
	for _, role := range roleHeads20270102 {
		eachWord20270102(norm, role, func(at, end int) {
			for _, sep := range []string{"・", "の", "は", "、", ""} {
				if !strings.HasPrefix(norm[end:], sep) {
					continue
				}
				if s := end + len(sep); s < len(norm) {
					if e, ok := nameEndAt20270102(norm, s, true); ok {
						add(s, e)
					}
				}
				return
			}
		})
	}
	return out
}

// eachWord20270102 は norm の中の word のそれぞれの位置で f を呼ぶ。
func eachWord20270102(norm, word string, f func(at, end int)) {
	for off := 0; ; {
		i := strings.Index(norm[off:], word)
		if i < 0 {
			return
		}
		at := off + i
		off = at + len(word)
		f(at, off)
	}
}

func isNameRune20270102(r rune) bool {
	return isKanjiRune20261226(r) || r >= 0x3041 && r <= 0x3096 || isKatakanaRune20261231(r)
}

// skipCreditSeparator は、ラベルの後ろの区切り（「:」「/」「】」「]」、空白）を飛ばした位置を返す。
func skipCreditSeparator(norm string, s int) (int, bool) {
	start := s
	for s < len(norm) && norm[s] == ' ' && s-start < 3 {
		s++
	}
	r, size := utf8.DecodeRuneInString(norm[s:])
	if strings.ContainsRune(":/】]=", r) && size > 0 {
		s += size
		for s < len(norm) && norm[s] == ' ' {
			s++
		}
	}
	return s, s > start && s < len(norm)
}

// staffRollBefore20270102 は、空白だけで区切るラベルが行の先頭か空白の直後にあるかを返す（「<文章>撮影 <氏名>」の途中を採らない）。
func staffRollBefore20270102(norm string, at int) bool {
	return strings.TrimSpace(norm[:at]) == "" || norm[at-1] == ' ' || norm[at-1] == '\t'
}

// itemEnd20270102 は、列の 1 項目の終わりを返す。
func itemEnd20270102(norm string, s int) int {
	if i := strings.IndexAny(norm[s:], "、,/・()「」『』【】。\t"); i >= 0 {
		return s + i
	}
	return len(norm)
}

// nameEndAt20270102 は、s から始まる氏名の終わりを返す。glued のときは、辞書で厳密に確かめられる 4 字の氏名の後ろに漢字の語が続く形も採る。
func nameEndAt20270102(norm string, s int, glued bool) (int, bool) {
	run := func(from, max int, in func(rune) bool) int {
		e := from
		for n := 0; n < max && e < len(norm); n++ {
			r, size := utf8.DecodeRuneInString(norm[e:])
			if !in(r) {
				break
			}
			e += size
		}
		return e
	}
	isHira := func(r rune) bool { return r >= 0x3041 && r <= 0x3096 }
	ends := func(e int) bool {
		if r, _ := utf8.DecodeRuneInString(norm[e:]); e == len(norm) || !isNameRune20270102(r) {
			return true
		}
		for _, p := range nameParticles20270102 {
			if strings.HasPrefix(norm[e:], p) {
				return true
			}
		}
		return false
	}
	k := run(s, 12, isKanjiRune20261226)
	if k == s {
		// 「<かなの姓><漢字の名>」。
		h := run(s, 5, isHira)
		if e := run(h, 4, isKanjiRune20261226); h > s && e > h && ends(e) && validKanaSurname20270102(norm[s:h], norm[h:e]) {
			return e, true
		}
		return 0, false
	}
	n := utf8.RuneCountInString(norm[s:k])
	if n <= 3 && k < len(norm) && norm[k] == ' ' {
		e := run(k+1, 4, isKanjiRune20261226)
		if e == k+1 {
			e = run(k+1, 6, isHira)
		}
		if e > k+1 && ends(e) && utf8.RuneCountInString(norm[k+1:e]) <= 4 && titledPerson20270101(norm[s:e]) {
			return e, true
		}
	}
	if n <= 3 {
		if e := run(k, 6, isKatakanaRune20261231); e > k && ends(e) {
			return e, titledPerson20270101(norm[s:e]) || validKatakanaGiven20270102(norm[s:k], norm[k:e])
		}
		// 名がひらがなだと助詞と続けて読めるので、名の辞書にある切り方を先に試す。
		for _, known := range []bool{true, false} {
			for e := run(k, 5, isHira); e > k; {
				if ends(e) && (!known || knownKanaGiven20270102(norm[k:e])) && titledPerson20270101(norm[s:e]) {
					return e, true
				}
				_, size := utf8.DecodeLastRuneInString(norm[:e])
				e -= size
			}
		}
	}
	if v := norm[s:k]; n <= 6 && ends(k) && !hasAnySuffix(v, affilTails20270102) && (titledPerson20270101(v) || n >= 4 && n <= 5 && (officerPerson20270101(v) || nameLikeGiven20270102(v))) {
		return k, true
	}
	if glued && n >= 6 {
		rs := []rune(norm[s:k])
		v := string(rs[:4])
		if rest := string(rs[4:6]); strictCoreName(v) && (rest == "独自" || dict.IsCommonWord(rest)) {
			return s + len(v), true
		}
	}
	return 0, false
}

// validKatakanaGiven20270102 は「<漢字の姓><カタカナの名>」を、名が辞書に無くても採ってよいかを確かめる。店・会社の名前は採らない。
func validKatakanaGiven20270102(sur, given string) bool {
	n := utf8.RuneCountInString(given)
	return n >= 2 && n <= 5 && utf8.RuneCountInString(sur) >= 2 && dict.IsCoreSurname(sur) && !dict.IsCommonWord(sur) && !dict.IsMunicipalityOrPrefecture(sur) &&
		!dict.IsMunicipalityOrPrefecture(sur+"市") && !prefectureStem(sur) && !hasAnySuffix(given, katakanaGivenStops20270102) && !notRealPerson20261231(sur+given)
}

// titledNameEnd20270102 は、役職の後ろの s から始まる氏名の終わりを返す。氏名の後ろは、行の終わりか記号であること。
func titledNameEnd20270102(norm string, s int) (int, bool) {
	e := s
	spaces := 0
	for e < len(norm) {
		r, size := utf8.DecodeRuneInString(norm[e:])
		if r == ' ' {
			next, _ := utf8.DecodeRuneInString(norm[e+size:])
			if spaces++; spaces > 3 || !isNameRune20270102(next) {
				break
			}
		} else if !isNameRune20270102(r) {
			break
		}
		e += size
	}
	v := strings.TrimRight(norm[s:e], " ")
	e = s + len(v)
	if r, _ := utf8.DecodeRuneInString(norm[e:]); e < len(norm) && r != ' ' && !strings.ContainsRune("、。,()「」『』/・|\t", r) {
		return 0, false
	}
	return e, ValidTitledName(v)
}

// ValidTitledName は、役職の隣に置かれた「<姓> <名>」「<姓名>」を確かめる。役職と位置が強い手がかりなので、空白で区切られた値は、
// 姓・名のどちらかが辞書にあればよい。
func ValidTitledName(v string) bool {
	f := strings.Fields(v)
	key := strings.Join(f, "")
	n := utf8.RuneCountInString(key)
	if n < 2 || n > 7 || hasAnySuffix(key, titledNameStop) || hasAnySuffix(key, titleTails20261231) || strings.HasSuffix(key, "室") || n >= 5 && strings.HasSuffix(key, "長") || hasAnySuffix(key, affilTails20270102) || notRealPerson20261231(key) || sampleFormNames[key] || !notOrgName(key) || !notPlaceholderName(key) || dict.IsCommonWord(key) {
		return false
	}
	switch len(f) {
	case 1:
		return titledPerson20270101(key) || n == 2 && validTwoRuneName(key) || n >= 4 && n <= 5 && isKanjiName20270101(key) && (officerPerson20270101(key) || nameLikeGiven20270102(key))
	case 2:
		sur, given := f[0], f[1]
		if n > 2 && titledPerson20270101(v) {
			return true
		}
		if n == 2 || utf8.RuneCountInString(sur) > 3 || utf8.RuneCountInString(given) > 4 || dict.IsCommonWord(sur) || dict.IsMunicipalityOrPrefecture(sur) || dict.IsCommonWord(given) && !dict.IsGivenName(given) || spacedGivenStopwords[given] {
			return false
		}
		if s, _ := splitLeading(sur, isKanjiRune20261226); s != sur {
			return false
		}
		return dict.IsSurname(sur) || dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))
	default:
		// 「高 橋 健 太」のように 1 字ずつ空けた氏名。
		for _, x := range f {
			if utf8.RuneCountInString(x) != 1 {
				return false
			}
		}
		return n == 4 && (titledPerson20270101(key) || officerPerson20270101(key))
	}
}

// officerLine20270102 は、行の全体が役職（組織名つきでもよい）かを返す。氏名だけの行の前後に置かれた役職の行を手がかりにする。
func officerLine20270102(norm string) bool {
	line := strings.TrimSpace(norm)
	if n := utf8.RuneCountInString(line); n < 2 || n > 40 || strings.ContainsAny(line, "。、!?！？「」:") {
		return false
	}
	for _, t := range officerTitles20270102 {
		if strings.HasSuffix(line, t) {
			return true
		}
	}
	return false
}

// companyOfficerLine20270102 は、行が会社・団体の役員・教授の肩書きかを返す。
func companyOfficerLine20270102(line string) bool {
	if utf8.RuneCountInString(line) > 40 || strings.ContainsAny(line, "。、!?「」") {
		return false
	}
	return strings.Contains(line, "取締役") || strings.Contains(line, "執行役員") || officerLine20270102(line) && (strings.Contains(line, "理事") || strings.Contains(line, "教授"))
}

// NameLineByTitle は、前か後ろの行が役職だけの行のとき、氏名だけの行 norm の氏名の範囲を返す。後ろの行の役職は、会社・団体の代表・役員に限る
// （「<題名>」の次の行が「編集部長」のような、氏名と関係の無い並びを採らない）。
func NameLineByTitle(prev, norm, next string) (start, end int, ok bool) {
	v := strings.TrimSpace(norm)
	if n := utf8.RuneCountInString(v); n < 3 || n > 9 || !(officerLine20270102(prev) || companyOfficerLine20270102(next)) {
		return 0, 0, false
	}
	for _, r := range v {
		if r != ' ' && !isNameRune20270102(r) {
			return 0, 0, false
		}
	}
	s := strings.Index(norm, v)
	return s, s + len(v), ValidTitledName(v)
}
