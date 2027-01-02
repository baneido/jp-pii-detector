package rule

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/baneido/jp-pii-detector/internal/dict"
)

// 2027-01-02 の公開文書の確認で見逃していた、肩書き・敬称の直前の氏名。「<氏名>代表の」「<氏名>九段」のように肩書きの語が足りない形と、
// 2 字の氏名（姓 1 字 + 名 1 字）、姓がかなの氏名、名がカタカナの氏名、姓が辞書に無い氏名が主。
// 正規表現を足すと走査が遅くなるので、肩書きの語を探してから、その直前の文字を見る。

// nameSuffix20270102 は氏名の直後に来る語。person は、個人にしか付かず、短い氏名・辞書に無い姓でも手がかりになる語。
type nameSuffix20270102 struct {
	word   string
	person bool
	// open は、後ろに漢字・カタカナが続いてもよい語（「1st写真集」）。head は、氏名が行の先頭か括弧の直後にあるときだけ手がかりになる語。
	open, head bool
}

var nameSuffixes20270102 = []nameSuffix20270102{
	{word: "さん", person: true}, {word: "氏", person: true}, {word: "女史", person: true}, {word: "先生", person: true}, {word: "教授", person: true}, {word: "准教授", person: true}, {word: "助教", person: true}, {word: "監督", person: true}, {word: "助監督", person: true}, {word: "選手", person: true},
	{word: "投手", person: true}, {word: "捕手", person: true}, {word: "内野手", person: true}, {word: "外野手", person: true}, {word: "騎手", person: true}, {word: "棋士", person: true}, {word: "名人", person: true}, {word: "記者", person: true}, {word: "アナウンサー", person: true}, {word: "アナ", person: true},
	{word: "議員", person: true}, {word: "衆院議員", person: true}, {word: "参院議員", person: true}, {word: "衆議院議員", person: true}, {word: "参議院議員", person: true}, {word: "市議会議員", person: true}, {word: "県議会議員", person: true}, {word: "府議会議員", person: true}, {word: "都議会議員", person: true}, {word: "道議会議員", person: true},
	{word: "町議会議員", person: true}, {word: "村議会議員", person: true}, {word: "区議会議員", person: true}, {word: "市議", person: true}, {word: "県議", person: true}, {word: "調教師", person: true}, {word: "代議士", person: true}, {word: "前市議", person: true}, {word: "前県議", person: true}, {word: "衆院議員候補", person: true}, {word: "町議", person: true}, {word: "区議", person: true}, {word: "都議", person: true},
	{word: "初段", person: true}, {word: "二段", person: true}, {word: "三段", person: true}, {word: "四段", person: true}, {word: "五段", person: true}, {word: "六段", person: true}, {word: "七段", person: true}, {word: "八段", person: true}, {word: "九段", person: true},
	{word: "容疑者", person: true}, {word: "被告", person: true}, {word: "神父", person: true}, {word: "牧師", person: true}, {word: "住職", person: true}, {word: "宮司", person: true}, {word: "医師", person: true}, {word: "弁護士", person: true}, {word: "税理士", person: true}, {word: "シェフ", person: true}, {word: "コーチ", person: true}, {word: "キャスター", person: true},
	{word: "代表", person: false}, {word: "政府代表", person: false}, {word: "代表取締役", person: false}, {word: "代表理事", person: false}, {word: "社長", person: false}, {word: "会長", person: false}, {word: "理事長", person: false}, {word: "院長", person: false}, {word: "校長", person: false}, {word: "園長", person: false}, {word: "館長", person: false}, {word: "学長", person: false},
	{word: "市長", person: false}, {word: "町長", person: false}, {word: "村長", person: false}, {word: "区長", person: false}, {word: "知事", person: false}, {word: "議長", person: false}, {word: "主将", person: false},
	{word: "1st", person: true, open: true}, {word: "2nd", person: true, open: true}, {word: "3rd", person: true, open: true}, {word: "写真集", person: true}, {word: "の『", person: true, open: true, head: true},
	{word: "出演", person: true}, {word: "の名言", person: true, open: true, head: true}, {word: "(1年)", person: true, open: true}, {word: "(2年)", person: true, open: true}, {word: "(3年)", person: true, open: true}, {word: "(4年)", person: true, open: true},
}

// katakanaGivenStops20270102 は、「<姓><カタカナ>」が店・会社の名前だと分かる末尾。
var katakanaGivenStops20270102 = []string{"ホーム", "ハウス", "サービス", "グループ", "クリニック", "ストア", "センター", "ショップ", "スポーツ", "サッカー", "テレビ", "ガス", "フーズ", "ファーム", "コーチ", "リーダー", "マネ", "チーフ", "パパ", "ママ", "バス", "ビル", "ジム", "カメラ", "デンキ", "モータース",
	"メガネ", "ミシン", "ピアノ", "ゼミ", "クラブ", "チーム", "ファン", "ベーカリー", "カフェ", "オーナー", "ゴルフ", "パン", "スタジオ", "タクシー", "サンタ", "ジャパン", "ブランド"}

// SuffixedNames は、肩書き・敬称の直前の氏名の範囲（normalize 済みの行のバイト位置）を返す。
func SuffixedNames(norm string) [][2]int {
	var out [][2]int
	for _, suf := range nameSuffixes20270102 {
		for off := 0; off < len(norm); {
			i := strings.Index(norm[off:], suf.word)
			if i < 0 {
				break
			}
			at := off + i
			off = at + len(suf.word)
			if suf.word[0] == '(' && hasAnySuffix(norm[:at], schoolTails20270102) || !suf.open && !suffixEnds20270102(norm[off:], suf.word) {
				continue
			}
			s, ok := nameStartBefore20270102(norm, at, suf.person)
			if !ok || suf.head && !nameAtHead20270102(norm, s) || hasAnySuffix(norm[s:at], affilTails20270102) || municipalTail20270102(norm[s:at]) || !rejectRoleplayContext(norm, s, at) || notLivingBeforeRe.MatchString(norm[:s]) {
				continue
			}
			// 「<氏名>さん」「<氏名>氏」だけの行は、これまでどおり高再現率モードに任せる。
			if (suf.word == "さん" || suf.word == "氏") && !shortTextAround(norm, s, at) {
				continue
			}
			out = append(out, [2]int{s, at})
		}
	}
	return append(out, parenSuffixedNames(norm)...)
}

// parenOwnerTails20270102 は、氏名の後ろの括弧の中が、所属・立場だと分かる末尾。
var parenOwnerTails20270102 = []string{"会", "部", "大", "高", "中", "クラブ", "所属", "社", "役", "担当", "班", "者", "長", "士", "師", "員", "家", "医", "教授"}

// parenSuffixedNames は「<氏名>(<所属・立場>)」と「<氏名>(<かなの読み>)」の氏名を返す。
func parenSuffixedNames(norm string) [][2]int {
	var out [][2]int
	eachWord20270102(norm, "(", func(at, open int) {
		n := strings.IndexByte(norm[open:], ')')
		if n < len("かなや") || n > 60 || at == 0 {
			return
		}
		in := norm[open : open+n]
		reading := kanaReadingRe20270102.MatchString(in)
		if !reading && !hasAnySuffix(in, parenOwnerTails20270102) {
			return
		}
		s, ok := nameStartBefore20270102(norm, at, true)
		if !ok || reading && (utf8.RuneCountInString(norm[s:at]) < 3 || hasAnySuffix(norm[s:at], readingWordTails20270102)) || !reading && utf8.RuneCountInString(norm[s:at]) < 4 || hasAnySuffix(norm[s:at], affilTails20270102) || hasAnySuffix(norm[s:at], schoolTails20270102) || municipalTail20270102(norm[s:at]) || !rejectRoleplayContext(norm, s, at) {
			return
		}
		if before, _ := utf8.DecodeLastRuneInString(norm[:s]); isKatakanaRune20261231(before) {
			return
		}
		out = append(out, [2]int{s, at})
	})
	return out
}

// readingWordTails20270102 は、読みの括弧が付くが氏名でない語（神・文化・王朝・暮らしの言葉の名前）の末尾。
var readingWordTails20270102 = []string{"尊", "命", "神", "聖人", "上人", "舎", "路", "黎明", "一人", "庵", "剣", "宮", "冬季", "夏季", "文化", "朝", "日和", "時代", "遺跡", "古墳", "祭", "寺", "山", "川"}

// kanaReadingRe20270102 は括弧の中の、かなだけの読み。
var kanaReadingRe20270102 = regexp.MustCompile(`^[` + hiragana + `ー ]{3,12}$`)

// schoolTails20270102 は、「<学校>(4年)」の学校の略称の末尾。
var schoolTails20270102 = []string{"大", "高", "中", "小", "院", "専", "学園", "学部", "工", "商"}

// nameAtHead20270102 は、s が行の先頭か「】」「]」の直後かを返す。
func nameAtHead20270102(norm string, s int) bool {
	head := strings.TrimRight(norm[:s], " ")
	return head == "" || strings.HasSuffix(head, "】") || strings.HasSuffix(head, "]")
}

// affilTails20270102 は、肩書きの前に付く所属の語。氏名に取り込まない（「<氏名>衆院」議員）。より長い肩書き（「衆院議員」）の側で拾う。
var affilTails20270102 = []string{"衆院", "参院", "衆議院", "参議院", "政府", "議会", "日本", "学校", "大学", "同", "元", "前", "新", "現", "副", "総", "党", "部", "課", "支部", "支店", "首席", "主任", "担当", "専属", "特別", "名誉", "筆頭", "常務", "専務", "代表", "教", "外国人", "館", "屋", "堂", "亭", "荘", "園", "組",
	"公明", "維新", "国民", "立憲", "共産", "自民", "社民", "参政", "保守", "新選組", "施設", "自治", "保育", "各", "展", "共演", "上人", "聖人", "両", "博士", "優秀"}

// municipalTail20270102 は、値の全体か後ろ 2〜3 字が市区町村の名前（「西東京」「<姓>碧南」市議）かを返す。
func municipalTail20270102(v string) bool {
	rs := []rune(strings.ReplaceAll(v, " ", ""))
	for _, n := range []int{len(rs), 3, 2} {
		if n > len(rs) || n == 2 && len(rs) < 4 {
			continue
		}
		tail := string(rs[len(rs)-n:])
		if dict.IsGivenName(tail) {
			continue
		}
		for _, unit := range []string{"", "市", "町", "村", "区"} {
			if dict.IsMunicipalityOrPrefecture(tail + unit) {
				return true
			}
		}
	}
	return false
}

// suffixEnds20270102 は、肩書きの語がそこで終わっているか（「代表作」「氏名」「アナログ」の途中でないか）を返す。
func suffixEnds20270102(rest, word string) bool {
	next, _ := utf8.DecodeRuneInString(rest)
	if isKanjiRune20261226(next) {
		return false
	}
	return word == "さん" || !isKatakanaRune20261231(next)
}

// nameStartBefore20270102 は、at の直前にある氏名の始まりを返す。
func nameStartBefore20270102(norm string, at int, person bool) (int, bool) {
	back := func(end int, max int, in func(rune) bool) int {
		s := end
		for n := 0; n < max && s > 0; n++ {
			r, size := utf8.DecodeLastRuneInString(norm[:s])
			if !in(r) {
				break
			}
			s -= size
		}
		return s
	}
	isHira := func(r rune) bool { return r >= 0x3041 && r <= 0x3096 }
	prev := func(s int) rune { r, _ := utf8.DecodeLastRuneInString(norm[:s]); return r }

	s := back(at, 7, isKanjiRune20261226)
	if s > 0 && s < at && norm[s-1] >= '0' && norm[s-1] <= '9' && strings.ContainsRune("年月日人位回", []rune(norm[s:at])[0]) {
		return 0, false // 「2026年最優秀選手」「1日保育園長」
	}
	if s < at {
		v := norm[s:at]
		n := utf8.RuneCountInString(v)
		if n > 6 {
			return 0, false
		}
		// 「<かなの姓><漢字の名>」。
		if h := back(s, 5, isHira); person && h < s && n <= 3 && validKanaSurname20270102(norm[h:s], v) {
			return h, true
		}
		if strings.ContainsRune("ノヶケ", prev(s)) {
			return 0, false
		}
		if prev(s) == ' ' {
			// 「<姓> <名>」。空白の前が氏名の続きに読めるときは、空白の後ろだけを氏名としない。
			if b := back(s-1, 4, isKanjiRune20261226); b < s-1 && s-1-b <= 9 {
				if full := norm[b:at]; n <= 3 && titledPerson20270101(full) {
					return b, true
				}
			}
		}
		if titledPerson20270101(v) {
			return s, true
		}
		if before := prev(s); n == 2 && (s == 0 || strings.ContainsRune(" ・/:(「】", before)) && validTwoRuneName(v) {
			return s, true
		}
		// 「<カタカナの姓><漢字の名>」。
		if k := back(s, 6, isKatakanaRune20261231); person && n >= 2 && k < s && validKatakanaSurname20270102(norm[k:s], v) {
			return k, true
		}
		return s, person && (n == 2 && validTwoRuneName(v) || n >= 4 && n <= 5 && (officerPerson20270101(v) || nameLikeGiven20270102(v)))
	}
	// 「<かなの姓><かなの名>」。
	if h := back(at, 10, isHira); person && h < at {
		if full := norm[h:at]; validAllKanaName20270102(full) {
			return h, true
		}
	}
	// 「<漢字の姓><かな・カタカナの名>」。
	for _, in := range []func(rune) bool{isHira, isKatakanaRune20261231} {
		g := back(at, 6, in)
		given := norm[g:at]
		if n := utf8.RuneCountInString(given); n < 2 || n > 5 {
			continue
		}
		s := back(g, 4, isKanjiRune20261226)
		sur := norm[s:g]
		if n := utf8.RuneCountInString(sur); n < 1 || n > 3 {
			continue
		}
		// 「<氏名>が2nd写真集」のように助詞まで名に見えるときは採らない。
		if last, size := utf8.DecodeLastRuneInString(given); strings.ContainsRune("がのをにはも", last) && utf8.RuneCountInString(given) > 2 && !knownKanaGiven20270102(given) && knownKanaGiven20270102(given[:len(given)-size]) {
			return 0, false
		}
		if isKatakanaRune20261231([]rune(given)[0]) && hasAnySuffix(given, katakanaGivenStops20270102) {
			return 0, false
		}
		if titledPerson20270101(norm[s:at]) {
			return s, true
		}
		if person && isKatakanaRune20261231([]rune(given)[0]) && validKatakanaGiven20270102(sur, given) {
			return s, true
		}
	}
	return 0, false
}

// validTwoRuneName は「<姓 1 字><名 1 字>」を確かめる。姓・名のどちらか一方だけでも読める語（「京子」「原田」）、一般語・地名は採らない。
func validTwoRuneName(v string) bool {
	rs := []rune(v)
	sur, given := string(rs[0]), string(rs[1])
	return dict.IsCoreSurname(sur) && dict.IsGivenName(given) && !strings.Contains(modifierSurnames, sur) && !strings.ContainsRune(shortGivenStops, rs[1]) &&
		!dict.IsSurname(v) && !dict.IsGivenName(v) && !dict.IsCommonWord(v) && !townOnly(v) && !dict.IsMunicipalityOrPrefecture(v+"市") &&
		!dict.IsMunicipalityOrPrefecture(v+"町") && !dict.IsMunicipalityOrPrefecture(v+"村") && !notRealPerson20261231(v)
}

// validKanaSurname20270102 は「<かなの姓><漢字の名>」を確かめる。姓は読みが姓の辞書にあり、名は名の辞書にあって一般語でないこと。
func validKanaSurname20270102(sur, given string) bool {
	n := utf8.RuneCountInString(sur)
	return n >= 2 && n <= 4 && !kanaSurnameStops20270102[sur] && (commonKanaSurnames20270102[sur] || dict.IsSurname(hiraganaToKatakana(sur)) && !dict.IsCommonWord(sur)) &&
		utf8.RuneCountInString(given) >= 2 && dict.IsGivenName(given) && !dict.IsCommonWord(given) && !dict.IsSurname(given)
}

// commonKanaSurnames20270102 は、かなで書く人の多い姓のうち、かなが一般語と同じ綴りのもの（「さとう」「はら」）。
var commonKanaSurnames20270102 = map[string]bool{"さとう": true, "すずき": true, "たなか": true, "いとう": true, "かとう": true, "やまだ": true, "はやし": true, "はら": true, "むらた": true, "おがわ": true, "かわい": true, "さかい": true}

// kanaSurnameStops20270102 は、読みは姓にあるが、文の中では助詞・接続の語であるもの。
var kanaSurnameStops20270102 = map[string]bool{"また": true, "まず": true, "さて": true, "かつ": true, "ほか": true, "しか": true, "いま": true, "もと": true, "には": true, "との": true, "から": true, "まで": true, "にし": true, "もり": true, "など": true, "した": true, "する": true}

// nameLikeGiven20270102 は、辞書に無い名（新しい名付け）の 4〜5 字の氏名を、肩書き・ラベルの隣で確かめる。newGivenName と違い、
// 姓が市の名前と同じ（「小林」「平川」）でもよい。名のどの字も、名に使われる字であること。
func nameLikeGiven20270102(v string) bool {
	rs := []rune(v)
	if len(rs) < 4 || len(rs) > 5 {
		return false
	}
	sur, given := string(rs[:2]), string(rs[2:])
	// 「<姓><名 1 字>共演」「<姓>施設長」のような、後ろの 2 字が別の語のもの。
	if len(rs) == 5 && (dict.IsCommonWord(string(rs[3:])) || rs[4] == '長') {
		return false
	}
	if !dict.IsCoreSurname(sur) || dict.IsCommonWord(sur) || dict.IsCommonWord(given) || dict.IsSurname(given) || dict.IsCommonWord(v) || townOnly(v) || townOnly(string(rs[:3])) ||
		!notOrgName(v) || !notPlaceholderName(v) || sampleFormNames[v] || notRealPerson20261231(v) || hasAnySuffix(v, titledNameStop) || hasAnySuffix(v, titleTails20261231) || hasAnySuffix(v, nameStop20261228) || hasAnySuffix(v, uncuedStopTails) || notStageWord(v) {
		return false
	}
	for _, r := range rs[2:] {
		if strings.ContainsRune(newGivenStops, r) || strings.ContainsRune(markedNameStopTails, r) || dict.GivenNameRuneCount(r) < nameLikeGivenMinCount {
			return false
		}
	}
	return true
}

// nameLikeGivenMinCount は、名らしい字とみなすのに要る、その字を含む名の数（肩書き・ラベルの隣）。
const nameLikeGivenMinCount = 5

// virtualPersons20270102 は、広く知られた配信者・作品の架空の人物（演じる人の氏名ではない）。姓・名の辞書を補充したことで、氏名と同じ形に
// 読めるようになったもの。
var virtualPersons20270102 = map[string]bool{
	"風真いろは": true, "大神ミオ": true, "加賀美ハヤト": true, "白銀ノエル": true, "宝鐘マリン": true, "兎田ぺこら": true, "戌神ころね": true, "猫又おかゆ": true, "湊あくあ": true, "紫咲シオン": true,
	"百鬼あやめ": true, "夜空メル": true, "夏色まつり": true, "赤井はあと": true, "角巻わため": true, "天音かなた": true, "常闇トワ": true, "姫森ルーナ": true, "雪花ラミィ": true, "桃鈴ねね": true,
	"獅白ぼたん": true, "尾丸ポルカ": true, "鷹嶺ルイ": true, "博衣こより": true, "沙花叉クロヱ": true, "星街すいせい": true, "大空スバル": true, "癒月ちょこ": true, "不知火フレア": true, "月ノ美兎": true,
	"樋口楓": true, "剣持刀也": true, "黒江雫": true, "喜多川海夢": true, "五条新菜": true, "斉木楠雄": true, "青柳雅春": true,
}

// deceasedPersons20270102 は、2027-01-02 に公開文書で実測した、広く知られた故人。
var deceasedPersons20270102 = map[string]bool{"久米正雄": true, "久米明": true, "松村達雄": true, "柳宗悦": true, "山川惣治": true, "岸田今日子": true, "岸田衿子": true, "寺山修司": true, "坂口安吾": true, "三好達治": true, "幸田露伴": true, "佐藤惣之助": true, "志村喬": true, "小林桂樹": true, "上野リチ": true, "向井去来": true}

// validKatakanaSurname20270102 は「<カタカナの姓><漢字の名>」を確かめる。名が辞書にあること。立場の語（「エース<名>」）は採らない。
func validKatakanaSurname20270102(sur, given string) bool {
	n := utf8.RuneCountInString(sur)
	return n >= 2 && n <= 5 && !dict.IsCommonWord(sur) && !katakanaSurnameStops20270102[sur] && !hasAnySuffix(sur, katakanaGivenStops20270102) && dict.IsGivenName(given) && !dict.IsCommonWord(given) && !dict.IsSurname(given)
}

// validAllKanaName20270102 は「<かなの姓><かなの名>」を確かめる。姓は読みが姓の辞書に、名は名の辞書にあり、どちらも 2 字以上で、
// 全体が 5 字以上であること。
func validAllKanaName20270102(v string) bool {
	rs := []rune(v)
	if len(rs) < 5 || len(rs) > 9 || dict.IsCommonWord(v) {
		return false
	}
	for i := 2; i <= 5 && i <= len(rs)-2; i++ {
		sur, given := string(rs[:i]), string(rs[i:])
		if kanaSurnameStops20270102[sur] || kanaGivenStop20261226[given] || dict.IsCommonWord(given) && len(rs)-i < 3 {
			continue
		}
		if (commonKanaSurnames20270102[sur] || i >= 3 && dict.IsSurname(hiraganaToKatakana(sur)) && !dict.IsCommonWord(sur)) && (dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))) {
			return true
		}
	}
	return false
}

// katakanaSurnameStops20270102 は、名の前に来るが姓でないカタカナの語（球団・組・立場の名前）。
var katakanaSurnameStops20270102 = map[string]bool{"ヤクルト": true, "ロッテ": true, "オリックス": true, "エース": true, "ベテラン": true, "ルーキー": true, "キャプテン": true, "メンバー": true, "リーダー": true, "ミキ": true, "ホスト": true, "パパ": true, "ママ": true}

// UniversityYear は、「<地名>大(4年)」の大学の略称かを返す（2027-01-02 に駅伝の結果の記事で実測した偽陽性）。
func UniversityYear(v, after string) bool {
	stem, ok := strings.CutSuffix(v, "大")
	return ok && (prefectureStem(stem) || stem == "筑波") && schoolYearAfterRe20270102.MatchString(after)
}

var schoolYearAfterRe20270102 = regexp.MustCompile(`^[ ]?\([1-6]年`)

// knownKanaGiven20270102 は、かなの名が名の辞書（読みを含む）にあるかを返す。
func knownKanaGiven20270102(given string) bool {
	return dict.IsGivenName(given) || dict.IsGivenName(hiraganaToKatakana(given))
}

// placeNames20270102 は、姓と名の並びに読める観光地の名前。
var placeNames20270102 = map[string]bool{"伊勢志摩": true}
