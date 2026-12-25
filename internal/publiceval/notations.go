package publiceval

import (
	"fmt"
	"strings"

	"github.com/baneido/jp-pii-detector/internal/checksum"
	"github.com/baneido/jp-pii-detector/internal/evalcase"
)

// 公開文書の走査（自動改善サイクル）で見つけ、検出ロジックを直した表記を、
// 合成値だけで作り直した公開評価ケース。ゴールデンが新しい表記を含まないと、
// 修正の効果（と将来の後退）が public-eval の数値に現れないため加える。
//
// 収集した文書の本文・氏名・番号は一切使わない。氏名は架空の定番名（山田 太郎 等）を
// 姓・名の部品から実行時に組み立て（syntheticFullName と同じく、このソース自体が
// 自己走査で氏名として検出されないようにするため）、電話・内線は 0 だけの番号にする。
// 陽性はそのルールが検出すべき氏名・住所を含む行、陰性は同じ語彙を含むが個人を
// 指さない行（法人名・会議体・一般語・姓だけ・項目名）で、検出器の出力から
// ラベルを逆算しない。

// notationName は合成ケース用の架空の氏名と読み。
type notationName struct{ sur, given, surYomi, givenYomi string }

var notationNames = []notationName{
	{"山" + "田", "太" + "郎", "やま" + "だ", "たろう"},
	{"佐" + "藤", "花" + "子", "さと" + "う", "はなこ"},
	{"鈴" + "木", "一" + "郎", "すず" + "き", "いちろう"},
	{"高" + "橋", "健" + "太", "たか" + "はし", "けんた"},
	{"田" + "中", "美" + "咲", "たな" + "か", "みさき"},
	{"伊" + "藤", "直" + "樹", "いと" + "う", "なおき"},
}

// notationCategories は表記の分類（ケースの tag notation:<分類> と ID に使う）。
var notationCategories = []string{
	"officer-title",                           // 役員の肩書き（代表取締役・取締役・監査役・代表者氏名 等）
	"professional-party",                      // 士業・裁判官・当事者・事業者のラベル、業務禁止命令の名宛人
	"yago-kojin",                              // 屋号こと氏名、氏名（個人／個人事業主）
	"contact-tel",                             // 問合せ先の「役職 + 姓 + Tel」
	"contact-extension",                       // 問合せ先の内線
	"contact-reading",                         // 問合せ先の読み括弧
	"gov-title",                               // 〜官（調整官・専門官・推進官 等）の問合せ先
	"name-spacing",                            // 姓と名の間の複数空白（PDF レイアウト抽出）
	"cjk-radical",                             // 康熙部首・部首補助の混入
	"variant-kanji",                           // 異体字（﨑・髙・𠮷）
	"form-word",                               // 項目名・様式名の誤検出型（陰性のみ）
	"name-reading",                            // 空白区切りの姓名 + 空白区切りの読み括弧、担当 + 姓（よみ）
	"title-line-end",                          // 職名 + 空白区切りの姓名で終わる行
	"honorific-compound",                      // 敬称と同じ字を含む一般語（多様・編さん・両殿下・夫婦別氏・〜氏遺跡・自治体名 + 様・社殿・さんぽ・故人）
	"tanto-dept-slash",                        // 担当欄の「部署／姓」
	"tanto-list",                              // 担当欄に並べた複数の姓（担当：<姓>・<姓>）
	"org-head-colon",                          // 法人紹介の「理事長：<姓><名>」
	"lecturer-label",                          // 講師・審査員等のラベル + 氏名
	"shi-affiliation",                         // 人物紹介の「<姓><名>氏（<所属>）」
	"koseki-todoke",                           // 広報紙の戸籍の届出欄（出生届・死亡届・婚姻届）
	"title-honorific-wide",                    // 宛名欄の均等割付「<村>長 <姓>      <名>   様」
	"committee-list",                          // 会議録の出席者欄「<姓><名>会長、<姓><名>委員、」
	"speaker-label",                           // 会議録の発言者ラベル「【<姓>会長】」「<姓>構成員：」（姓のみ・high-recall）
	"lecturer-space",                          // 空白区切りの「講師 <姓> <名>さん」
	"tanto-space",                             // 様式の「担当者 (<職>) <姓> <名>」
	"grade-prefix",                            // 学年の直後の氏名「6年生<姓><名>さん」
	"tanto-wide",                              // 担当欄の均等割付「担当：<姓>       <名>」
	"exec-title-wide",                         // 代表者欄の均等割付「代表取締役     <姓>      <名>」
	"title-prefix",                            // 職名に地続きの氏名「<町>町長<姓><名>様」
	"org-head-ceo",                            // 法人紹介「代表取締役社長 CEO：<姓> <名>）」
	"seat-roster",                             // 会議録の議席番号「1番     <姓>    <名>」
	"reading-after-no",                        // 助詞「の」に続く「<姓> <名>（<せい> <めい>）」
	"tanshin-header",                          // 決算短信の表紙「(役職名) <役職> (氏名) <姓> <名>」と「代表取締役社長 ＣＯＯ <姓> <名>」
	"health-ins-symbol",                       // 被保険者証の記号・番号「被保険者証記号・番号: <記号>-<番号>」（ラベル直結のみ）
	"permit-number",                           // 許可・登録番号「第<12 桁>号」・介護保険の事業所番号（陰性）と、囲まれていない個人番号（陽性）
	"lecturer-space-paren",                    // 敬称のない講座案内「・講師 <姓> <名>（<所属><職名>）」
	"director-credit",                         // 出演作品一覧「「<作品名>」監督：<姓><名>」
	"sensei-line",                             // 講師一覧の行「<姓> <名> 先生」
	"shrine-deity",                            // 社殿名「<祖霊・宝物・参集>殿」・神仏の尊称「<天神・聖天>様」・「杜氏」（陰性）と、同じ形の氏名（陽性）
	"lecturer-guest-san",                      // 均等割付・スラッシュ区切りの「講 師／<姓> <名>さん（<肩書>）」と「ゲスト <姓> <名>さん(<職業>)」
	"birth-range",                             // 入園・受験資格の「<日付>～<日付>生まれ」・記入例（陰性）と、単独の「<日付>生まれ」（陽性）
	"talk-event",                              // 催し案内の「<姓><名>さん×<姓><名>さん」「登壇：」「聞き手：」「進行役：」（陽性）と、院号・施設名 + 敬称（陰性）
	"reading-romaji",                          // カタカナ読み・ローマ字併記の姓名「<姓> <名>(<セイ> <メイ>)」「<姓><名>（<SEI> <Mei>）」と「<姓><名>選手」（陽性）、氏子・大さん橋・英語の施設名（陰性）
	"member-colon",                            // 年報の学外活動一覧「<学会名> 委員会委員：<姓><名>」「代議員：<姓><名>、<姓><名>」（陽性）、空欄・人数・殿堂・人数 + 名様・一般語 + 敬称（陰性）
	"donor-roster",                            // 寄付者一覧の「<姓>　<名>　様」・役員名簿の「<姓>　<名>(理事長)」だけの行（陽性）と、建物名の「殿」・通りの名前・物語の呼び名 + 敬称（陰性）
	"officer-shi",                             // IR 資料の「取締役 <姓><名>氏」「常勤監査役 <姓><名>氏」（陽性）と、立場・神の尊称 + 敬称、連続した西暦年（陰性）
	"gcp-service-account",                     // Google Cloud のサービスアカウントのアドレス（陰性）と、個人のアドレス・似たドメイン・混在行（陽性）
	"applicant-label",                         // 書類の「申請者 <姓> <名>」「届出人：」「お客様氏名：」と 1 文字の姓（陽性）、申請者 + 一般語・市町村名・字間を空けた項目名（陰性）
	"id-label-guard",                          // 「基礎年金番号」等の直後の値と同じ行の「注文」「伝票」、空白区切りの免許証番号（陽性）と、英字で始まるコードの一部・西暦の並び（陰性）
	"particle-honorific",                      // ひらがなに地続きの「…のある<姓><名>氏より」「…の<姓><名>さんが」（陽性）と、文様・檀信徒・水神 + 様、掲示板の呼び名 + さん、氏名欄の記入の指示（陰性）
	"roster-spaced",                           // 役員名簿の字間を空けた氏名、所属括弧が続く委員名簿の氏名、読み括弧付きの担当欄の姓（陽性）と、続柄・職名・神の使い + 様/さん、鎌倉殿、一般語 + 殿下、記入の指示（陰性）
	"head-lecturer-kana",                      // 首長・組合長・局長 + コロンの氏名、講師 + 職業名 + 氏名、申請者 + ひらがなの氏名（陽性）と、神仏・寺院の呼び名・取引先 + 様/さん、氏名欄の次の欄名（陰性）
	"title-credit-form",                       // 氏名の直後・直前の肩書き、出演者の［楽器］・【役割】、名簿行・社名：氏名、和文が直後に続くメール（陽性）と、肩書きだけ・長谷川の「長」、書式欄の括弧書き、神仏・役名 + 敬称（陰性）
	"org-honorific-rare-officer",              // 役員の役職名の後の辞書にない姓 + 名、姓 + 様/さん（陽性）と、団体名・報道機関の略称・書式語 + 様/さん、康熙部首入りの団体名 + 様、さんご・さん + カタカナ語、カード名義、例）の生年月日（陰性）
	"tanto-list-multi",                        // 担当欄・委員欄の 2 人目以降と「兼」でつないだ役職名の後の氏名（陽性）、部署名・業務名・年度語の列挙・役職以外の語（陰性）
	"kun-minutes",                             // 会議録の「<氏名>君」（発言者ラベル・登壇・指名・提出者・名簿）（陽性）と、諸君・光る君へ・姓だけ + 君（陰性）
	"address-phone-run",                       // 協賛店一覧の「<番地> <電話番号>」がカード・口座番号に見える並び、伏せ字のメール、「～超多様～」（陰性）と、正しい区切りのカード・口座番号（陽性）
	"titled-name-list",                        // 職名の後の姓名が読点・閉じ括弧・敬称で終わる表記（課長補佐 氏名、/（研究院 教授 氏名）/ 大臣 氏名 / 講師：氏名 氏）（陽性）、職名 + 部署・研究室・業務語、「様々」（陰性）
	"title-context",                           // 本文で職名・敬称・就任が氏名に直結する表記（<氏名>・<学部>教授、<氏名> <所属> <職名>、<氏名>（<担当>大臣）、<氏名>が社長に就任、<氏名>氏、/<氏名>さんが、<氏名>総長、で<氏名>選手、<氏名>（Taro Yamada））（陽性）と、<姓>大臣・組織の英語名・部署名・一般語 + 敬称・故人（陰性）
	"minutes-context",                         // 会議録の指名・当選・発言者ラベル・名乗り、<氏名>先生に、<職名>の<氏名>が、<職名> <氏名>／、<氏名> 教授ら、<姓> <名> 議員、<氏名>さんなど（陽性）と、姓だけ・一般語 + 先生・職名 + の + 一般語・字間を空けた見出し語・文の断片・@ に直結する数字列・喪主様（陰性）
	"spaced-honorific",                        // 空白区切りの姓名 + 敬称・職名・所属（<姓> <名>さん、<姓>　<名>　君、<姓> <名>委員、<姓> <名>（<大学>））、欄がつながった決算短信の表紙、構成員名簿の行、撮影：<氏名>、さん来社・出演、選手/、衆議院議員、和文に直結したメールアドレス（陽性）と、部署 + 職名・欄名・国名・氏名/様式/選手権の一部・URL の次の行の拠点名・ページ送りの数字・例示のアドレス（陰性）
	"prefix-context",                          // 活用語尾・接続の語・カタカナ語に直結する氏名（出席する<氏名>会長、<氏名>講師および<氏名>講師、同<氏名>准教授、<カタカナ><氏名>さん/選手/監督）、氏名 + 空白 + 職名、職名 + 空白 + 氏名 + 助詞、ひらがなの名 + さん、委員長<氏名>君。、窓口の名前に直結したメールアドレス（陽性）と、姓 + 栄誉教授/厚生大臣/主任研究員、選手権・選手団・監督官、職名 + 一般語、みなさん、日銀さん、「菊文様」、入力例のアドレス（陰性）
	"call-context",                            // 会議録の指名（次に、<氏名>君。／許します。<氏名>君。／<氏名>君が委員長に御当選）、括弧の中の氏名 + 職名（（<姓> <名>社長）、（<氏名>名誉会員））、活用語尾 + <氏名>町長/校長、<氏名>氏より、姓が辞書にない議員の発言者ラベル・名簿（陽性）と、諸君。・姓だけ + 君・職名 + 君・組織 + 職名、文科省さん・荷主さん・医療機関様・さんりく・<氏族>氏城館跡、明治生まれの生年月日・生まれの場合・URL の中の年月日時分（陰性）
	"post-context",                            // 職名に直結した<氏名>君。、<職名>の<氏名>です。、<氏名>・党代表、<氏名>前首相、行の途中の<氏名>（<所属><職名>）、<職名><氏名>さん、名がひらがな・1 字の議員（陽性）と、姓だけ・一般語・自治体名を姓にした記入例・介護保険の事業所番号・連番の ID・当選番号の一覧・保育園様/農園さん（陰性）
	"reading-context",                         // <氏名>（<姓の読み> <名の読み>）、<氏名>（<読み>）さん、職名 + 字間を空けた氏名、教員一覧の行、<氏名> <学部>教授、<役割>の<氏名>氏、<氏名>代表が、『<姓>　<名>』さん、<氏名>さん主演、<職名> <姓><ひらがなの名>氏、問合せ先責任者 <部署> <姓> <名>（陽性）と、用語 + 読みがな・均等割付の見出し・<県>代表・<姓> + 政党の略称 + 代表・数値の並び・農協さん/取引所様/花子さん（陰性）
	"rank-context",                            // 氏名に直結する職名（<氏名>栄誉教授／技師／課長インタビュー／診療講師ら）、空白区切りの氏名 + 職名、職名 + 氏名 + 括弧、社長・<氏名>）、CEO <氏名> の行末、<所属>の<氏名>教授が（陽性）と、部署名 + 職名・<姓>第一部長・姓だけ + 栄誉教授・所属の + 職名だけ・URL の中の 10 桁・並んだ電話番号にまたがる 4 桁 + 4 桁・発生年月日・学会様/総研さん/十五夜さん/大字<地名>氏（陰性）
	"list-context",                            // 括弧の役職の見出し + 読点区切りの氏名、理事 <氏名>（<本務>）、<氏名><県名>知事／<氏名><市名>市長、理事長に<氏名>が就任、<職名> <姓> <名>...、<催し> <氏名>氏の行末（陽性）と、地名・会議体の並び・氏名のない知事/市長/就任・下線でつながったデータセットの ID・古物営業許可の第<12 桁>号・丸干さんま/諸氏/八百屋さん・伏せ字のメールアドレス（陰性）
	"honorific-context",                       // 前に語・記号がある行末の<氏名>さん/氏、括弧・カタカナ・ですに続く<氏名>さん、<職名> <氏名>が/様、<職名>・<氏名>の、<職業><氏名>さん、<姓> <名>特別任用教授 最終講義、<姓> <名> 教授 (<読み>)（陽性）と、会議録の発言者の印の後の本文・職名 + 一般語・亡くなった人・<社名>自動織機様/特約店様/消防局様/法定代理人様・ドメインが@<ドメイン>（陰性）
	"affil-context",                           // （<氏名><学科名>教授）、委員<氏名>君辞任につき、補欠として<氏名>君及び<氏名>君が、<姓> <名>( <所属> 教授 )、<職名> <氏名>）、当社 <姓> <名>が、社長の<氏名>の、<氏名>常務理事、理事（理事長） <姓> <名>（重任）、対談<氏名>様、◎<姓> <名> （元 <機関名>所長）（陽性）と、<県名>大学<学部>教授・<県名>大学名誉教授・職名 + の + 一般語・当社 + 職名・訃報の氏名・内容記述 + 論文 ID の 12 桁・貸主様/施設様/看護婦さん・<氏族名>氏の支配下（陰性）
	"selforg-context",                         // 本学 <氏名>教授、（役職名）…（氏名）<姓> <名>、<氏名>氏×<氏名> 対談、<氏名>医師、パンくずリストの末尾の氏名、委員長 <姓> <名>、看護師長 <氏名>、監修<姓> <名>、<氏名> <部署>部長、ファクス番号：(<市外局番>)…（陽性）と、分野名 + 教授・一般語の組・担当医師・役職 + 一般語・動物の誕生日・新郎様・右四氏・喘息様の症状・渡来氏族・<氏族名>氏の歴史（陰性）
	"appoint-context",                         // <氏名>が社長就任、<氏名>社長就任、に就任した<氏名>です、<氏名>招へい教授、新院長：<氏名> 先生、報告：<氏名>氏、写真の説明の左：<氏名> 代表取締役、当社 <氏名>代表取締役社長、学校長 <姓> <名>、<学部>の<氏名>特命教授ら（陽性）と、氏名のない同じ形・未就園児さん/大工さん/寮長寮母さん/幹事様/詩人さん・<旧国名>源氏・介護保険指定番号・小数部の 8 桁・<n>日前（陰性）
	"kun-inline-context",                      // 会議録の本文の「…クラブの<氏名>君、」「<氏名>君外<n>名提出」「理事に<氏名>君及び」「<氏名>君、時間が」、判決書の「裁判官<氏名>の少数意見」「裁判官<氏名>同<氏名>の」（陽性）と、裁判官全員一致・君が代/諸君・姓だけの<姓>君・同社の<姓>君（陰性）
	"postal-address-context",                  // 「〒<郵便番号> 千葉県…」の郵便番号（千を金額の単位とみなさない）、「〒<郵便番号> <市><町名><番地>」の都道府県なしの住所、「〒<郵便番号> <県><市><町名><数字>」の数字だけの番地（陽性）と、金額の千円・〒 + 役所名 + 年・市町村の合計（陰性）
	"obfuscated-roster-context",               // 「<ローカル部>*<ドメイン>（*を@に置き換えてください）」、名簿の行の「<姓><ひらがなの名>君」、「副社長<氏名>君に」、「研究代表者 <氏名>（」、「広報部 <姓> <名> TEL」、「CEO <氏名>メッセージ」、「<町名>1の12の1」（陽性）と、指示の無い「*」・伏せ字、職名 + 一般語 + 君、代表者氏名（ふりがな）、部署名 + 一般語の組、券面の見本の番号 花子、町丁別人口の CSV の町丁名、<市名>市立さんない保育園（陰性）
	"bracket-at-kana-kun-context",             // 「<ローカル部>[at]<ドメイン>」「（アットマーク）」、「●を＠に」「「@」を「＊」に置換」の指示のある記号のアドレス、改ページ文字で始まる署名、会議録の「<姓><カタカナの名>君」（陽性）と、指示の無い記号・指示と違う記号・伏せ字・英文の [at]、カタカナだけの語・敬称の書き換え、字間の空いた「行 った。」、車掌さん（陰性）
	"signature-context",                       // 判決書の末尾の署名「裁判官 <1 字ずつ離した姓名>」、旧字体の名「○議長（<姓><旧字体の名>君）」、登壇の注記「〔<姓><辞書に無い名>君登壇〕」、高再現率の「多分/大体/現在/政治家<姓>さん」（陽性）と、本文の裁判官全員一致・1 字ずつ離した一般語・伏せた署名・議事の注記・旧字体の一般語の組・現在さんぽ中/本日様々な（陰性）
	"event-context",                           // <氏名>先生サイン会、<委員会名>委員長 <姓> <名>、<姓> <名> 医師、・<氏名> 先生の並び、<氏名> 委員（<所属><職名>）、<研究所名><氏名>社長（当時）、院長：<姓> <名>、<氏名>講師です、<氏名>（<大学名>）、<姓> <名>医師の、理事長 <氏名> （<補足>）、<姓> <名> 総監督（陽性）と、氏名のない同じ形・仮名・偲んで/追悼・名前：<町名>・<屋号> <地名>店・代理店様/新婚さん・㈱<社名>さん・さんぱい・<社名>殿グループ・<氏族名>氏屋敷・<地名><氏族名>氏（陰性）
	"chair-judge-context",                     // 会議録の「<委員会名>委員長<姓><名>さん。」、判決書の「裁判官<氏名>は，転補のため署名押印することができない」、「<氏名>会頭・」、「<ローカル部>（ここに@を入れてください）<ドメイン>」「★(@に変換)」、「住所：<県><市><町名><数字>」、「<町名> 1丁目」（陽性）と、名の無い委員長・裁判官、会議所会頭、指示だけの行、実在しない市、助詞の後の丁目、「第 <12 桁>」で終わる行、<地名>市営住宅<棟>-<号室>（陰性）
	"minutes-initial-banchi",                  // 衆議院の会議録の発言者ラベル「○<姓>（<名の頭の字>）委員」、名簿の「<姓><ひらがな>子君」、姓の途中の小書きの「ッ」（「三ッ矢<名>君」）、「<県><市><町名> <番地>」（町名と番地の間の空白）（陽性）と、姓でない語の括弧書き・行頭の○が無い本文・ひらがな 1 字の「<姓>ね子君」・架空の町名や得点の「<区>大会 3-1」・「<学部> <職名>」の見出しの次の行（陰性）
	"judge-list-glued-contact",                // 最高裁判所の判決書の末尾の裁判官の並び「(裁 判 長 裁 判 官 <氏名> 裁判官 <氏名> …」と折り返した行、「<氏名>政調会長」「<氏名>幹事長」「<氏名>代表代行」、辞書に足した姓（島尻・水波）、区切りなしで FAX のラベル語・アドレスが続く電話番号（陽性）と、裁判官のいない「長官 <氏名>」・氏名でない語の並び・役職名だけ・英数字のトークンの途中の番号（陰性）
	"kun-petition-official",                   // 国会の会議録の請願「（<氏名>君紹介）」、「これにて<氏名>君の質疑」、官職名に地続きの「審議官<氏名>君、」「局長<氏名>君外<n>名」、「<姓><ひらがなの名>君外<n>名提出」、姓の辞書に移した姓（重徳・行貞・武正）、判決書のひらがなの名の署名、教員一覧の「<氏名> <学院> <系> <職名>」、「〒<3 桁> - <4 桁>」、町名・番地の間の空白（陽性）と、姓だけ・諸君・氏名でない語・職名で終わらない行・〒の無い範囲・人数の数字（陰性）
	"judge-split-diplomat",                    // 判決書の裁判官の並びで名の途中に空白の入った「裁判官   <姓><名の前半> <名の後半>」、「裁判官・<氏名>」、質疑者の割当て「<氏名>君（<会派>）　<n>分以内」、「<氏名>公使」「<氏名>総領事」、「学長 <姓> <名>    〒…」、〒の後のひらがなを含む市町村名と数字だけの番地（陽性）と、氏名に分けられない語の並び・職名だけ・姓だけ・官職名だけ・〒の無い人数・高再現率の「<市>第<n>－<n>号公共緑地」（陰性）
	"speaker-short-birth-space",               // 参議院の会議録の「○<氏名>君（続）」、漢字 2 字の氏名の発言者ラベル「○<2 字>君」「○議長（<2 字>君）」、姓の辞書に足した姓（可部・白須賀）、「生年月日   <西暦> 年 <月> 月 <日> 日」、「<県><郡> <町><町名><番地>」、「(<市外局番>)-<n>-<n>」（陽性）と、姓だけ・名だけ・職名で終わる 2 字・○の無い本文・発生年月日・実在しない月・〒やラベルの無い郡の文・桁の足りない番号・高再現率の「御本殿」（陰性）
	"official-seat-hanji",                     // 衆議院の会議録の「○<姓>（<字>）政府委員」「…説明員」「…小委員」「…議員」「…国務大臣」、議事の注記「〔委員長退席、理事<氏名>君着席〕」「〔理事<氏名>君退席、委員長着席〕」「〔<氏名>君委員長席に着く〕」、昭和の判決書の「（裁判長判事 <氏名> 判事 <氏名> 判事 <氏名>）」（陽性）と、注記の字・姓でない語・○の無い本文・姓だけの注記・「裁判長判事」の無い行・書式の見本のアドレス「例：abc@…」・事業所の一覧の「事業所番所<10 桁>」（陰性）、CSV の「法人名」「営業者氏名」列の個人事業者の氏名（陽性）と法人名・見出しの違う列（陰性）
	"titled-speaker-csv-address",              // 国会の会議録の職名つきの発言者ラベル「○国務大臣（<一般語の姓><名>君）」「○説明員（<姓><一般語の 1 字の名>君）」、「委員長代理<氏名>君より」、CSV の「実施施設住所」列の都道府県なしの住所・「所在地_連結表記」列の数字だけの番地、「発表者：<氏名>、<氏名>、」の 2 人目以降、「連絡先担当者」列の氏名（陽性）と、組織名・一般語・職名の括弧、職名の無いラベル、姓だけ、実在しない市、「NO」列の 10 桁の通し番号、学会名の並び、団体名の担当者列、高再現率の「<市>で一番」（陰性）
	"csv-town-roster-row",                     // 町名にかなの 1 字を含む住所の空白入りの番地、CSV の住所の列（市区町村が別の列・見出し行が 2 行目以降・改行入りのレコード）、「（会長：<氏名>・<所属>）」「ただいま<氏名>君より」、名簿の行「委員 <姓> <名> <職名>」、「代表取締役社長 <姓><辞書に無い 1 字の名>）」、「<氏名>氏及び<氏名>氏」、高再現率の丁目止まりの施設名・町丁の並び、時刻表の列車番号（陰性）
	"kokkai-kun-csv-building",                 // 会議録の辞書に無い姓・名の「○<氏名>君」「○委員以外の議員（<氏名>君）」、本文の「理事<氏名>君から」「議員<氏名>君から」「〔<氏名>君…〕」「許します。<氏名>君。」、判決書の字間の広い氏名、CSV の住所の列の番地に続くビル名・セル内改行の見出し・「設置場所」の列（陽性）と、職名・一般語・姓だけの「君」、辞書で分けられない字の並び、実在しない市、住所でない列、高再現率の報告書名（陰性）
	"csv-multiline-header-temple",             // 見出しのセルに改行がある CSV の「郵便番号」の列・「開設者名」の列、代表者の列の「<役職>　<姓>　<名>」、会議録の「<大学>教授<氏名>君、」、寺社の「住職：<氏名>」「宮司：<姓> <名>」（陽性）と、郵便番号の列でない同じ形の値、役職の後ろの一般語、代表者の列でない列、「教授諸君」、「住職：不在」、「介護保険課 第<10 桁>号」（陰性）
	"tab-title-blank-header-kana",             // タブ区切りの表の行「<職名>⇥<姓> <名>」、見出しに空のセルがある CSV の「郵便番号」の列、「著者･編者」の列、「○<かなの姓><漢字の名>君」「衆議院議員 <漢字の姓><かなの名>」、「<氏名>先生インタビュー」（陽性）と、職名の後ろの一般語、空のセルが多い見出し、出版社の値、姓・名の読みでないかな、予算書の科目コード（被保険者・口座照会手数料）、事業所コードの列、競走馬の生年月日、表の見出し「増減額 増減率」（陰性）
	"title-text-coop-tenure-kana",             // 「<職名> <氏名> <本文>」、「代表理事組合長 <姓> <名>」、「代表 <姓> <名>（<よみ>）」、歴代の一覧の「<姓> <名>（<年月日>〜」、会議録の「○<辞書に無い 1 字の姓><かな入りの名>君」、行全体が「<姓> <名>YAMADA Taro」（陽性）と、職名の後ろの一般語、「代表 電話」、地名・一般語に続く期間の括弧、「○諸君」、直前に「故」が付く氏名（陰性）
	"minister-credit-lab-split-address",       // 「<氏名><省>大臣」、「代表幹事<氏名>（」「役員<氏名>。」、「代表役員 <氏名>就任」、「著：<氏名>」「<氏名>･著(」、「<漢字の姓><かなの名>・<大学>…教授」、「<氏名> 研究室」、縦書き用のコロンのラベル、ラベルの後ろが空白の「住所  <県><市><団地名> <数字>」、「本社：<所在地>」、町字・番地以下の列に分かれた CSV の住所（陽性）と、姓だけの「<姓>外務大臣」「<姓>厚生労働大臣」「<姓>元総務大臣」、「役員報酬等。」、「注文：」、「構成：<姓> 事務所」、分野名の研究室、「<団地名> <数>社」、実在しない町字の行、「口座番号：<英字で始まる接頭辞>-<7 桁>」、「<氏名>先生の急逝」「亡くなった<氏名>環境大臣」（陰性）
	"roster-paren-event-tab-headerless",       // 委員名簿の「委員  <姓> <名>（<所属の略称>）」、表の「実行委員長   <氏名>   <年月>」、沿革の「<氏名>、代表取締役社長に就任」「<姓> <名>が代表取締役に就任」、「<学部>3年 <姓><かなの名>さん」、出席者の行「<氏名>（<機関名>局長）」、CJK 互換漢字を含む氏名、タブ区切りの表の「<姓> <名>⇥<会社名>⇥代表取締役」、「備考」の列に氏名が並ぶ CSV、「【生年月日】<日付>」（陽性）と、一般語・組織名の並び、姓だけ、括弧の無い委員の行、職名のセルの無い行、氏名が 6 割に届かない列、事業概要の「第１号被保険者」と同じ行の事業コード、「<氏名>氏（<生年>～<没年>）」（陰性）
	"sentence-thanks-deceased-horse",          // 「<大学名> <氏名>博士」、「<氏名>先生をお迎えして」、「<氏名>・元参議院議員」、会議録の「<氏名>議員会長は」、謝辞の「助手<氏名>と」「<氏名>、<氏名>に、心から感謝」、「作曲は<氏名>氏」、行全体が「園長 <姓><辞書に無い名>」、「〒<郵便番号> <市><漢字>の<漢字><数字>」、会議録の「以上で<氏名>君の質疑」「<氏名>君辞任、<氏名>君補欠」、「執行役員 <姓> <名>」、「広報窓口:<姓> <名>（」、「E-Mail...<アドレス>」（陽性）と、氏名の無い同じ形、組織名・一般語、姓だけ、生没年の括弧・逝去の行から亡くなった人と分かる氏名と生年月日、馬の紹介の生年月日（陰性）
	"author-staff-appoint-kyonen",             // 書誌の「（<氏名>著）」、スタッフ欄の「撮影監督：<氏名>」、「気象予報士の<氏名>への」、沿革の「三代校長 <姓> <名> 就任」「第4代会長に、<氏名>が就任」、「、<氏名>（地域住民代表）」、役員の異動の表の「<職名>   （再任）   <姓>    <名>」、「評議員<姓> <名>」と、「>　<町名>　[一覧]」「<大学名>大学助教授」・「故・<氏名>先生」「故 人 <姓> <名>」・享年つきの生年月日の誤検出（2026-12-16 に公開文書 3,372 件の確認で実測）
	"bracket-slash-board-glued-label",         // 見出しの「【<医院名>・<氏名>先生】」、「<大学名>名誉教授／<姓> <名>」、名簿の「<姓>　<名>（<大学名>教授・<役職>、…）」、PDF の役員名簿の「理事   <姓> <名>   <法人名>」、「Mail：<アドレス>TEL：…」、「東京事務所：<区><町名><番地>」、2 つの列に分かれた CSV の住所、見出しの行末に空のセルが続く CSV の郵便番号、「<建物名>　立柱式。」、「<氏名>氏が亡くなる」、没年月日の項目が続く生年月日
	"taidan-zaiju-paren-spaced-addr-code",     // 対談の題名の「代表・<姓><かなの名>さん×<英字の団体名><氏名>さん」、「<役職>のご紹介 <姓> <名> 教授」、「<県>在住の<氏名>氏」、「（<大学名>学長）<氏名> の任期満了」、表のセルの「⇥<氏名>（<団体名>会長）」、書字方向の制御文字で包まれた PDF の表の氏名、「<県> <市> <町名><番地>」（陽性）と、一般語・組織名・姓だけ、「<数字>年<姓>教諭」の「年<姓>」、URL のクエリ・data 属性の 0000 で始まる 12 桁、カレンダーの日付の並び、文書の分類コード「<2 桁><英字><11 桁>」（陰性）
	"reading-faculty-run-permit-at",           // 「校長   <氏名>（<読みがな>）です」、行頭の「<姓> <名>（<学部名>准教授）」、「<氏名> 選手プロフィール」、「作家、<氏名>。」、「<氏名>などが所属していた」、「ゲスト：<氏名>（監督）、<氏名>」の 2 人目、「卒業生の<氏名> さん」、「代表取締役の<氏名>氏は」、PDF の表の「<課名>課長      <氏名>」、「舞台監督：<氏名>」、読点で区切った氏名の列、「<姓>    <名> 准教授」、番地の直後に「代表電話」「TEL」が続く所在地、「<ローカル部>_AT_<ドメイン>（_AT_→@）」（陽性）と、一般語・組織名・地名の列、職名の読みがな、「<町名>町教育長」、括弧書きから亡くなったと分かる人、「公安委員会許可<12 桁>号」、「登録第<7 桁>号」、置き換えの指示の無い「_AT_」・識別子（陰性）
	"glued-title-credit-performer-author",     // 「<氏名>教授【…】」「<氏名>社長）は」「<氏名>記者の」「<氏名>プロが」「<氏名>先生より」、「出演：<氏名>」「演出：<氏名>＠…」「MC：<氏名> 氏」、「著者　<氏名>」「責任者 <氏名>」「（研究代表者<氏名>）」、「コーディネーター<氏名> 氏」、「初代会長　<氏名>（…）」、「<氏名>（フルート）」「<氏名>（准教授）」、「<氏名> プロフィール」、「<氏名>著」、「<氏名>さんお話会」（陽性）と、「<姓>准教授」「<姓>元監督」「<姓>大蔵大臣」、市の名前 + 市長、大学の略称 + 学長、「追悼・<氏名>」、演じた役の名前、ラベル + 一般語、亡くなった人の生年月日（陰性）
	"colon-label-list-affil-phone-serial",     // 「準備委員長：<氏名>」「旅行業務取扱管理者：<氏名>」「代表者略歴 ： <氏名>」、「監査役（非常勤）　<氏名>」、「チーフアドバイザー　<姓> <名>」、「校 長    <姓>   <名>」、「代表理事 – <姓> <名>」、「<姓> <名>（<省庁名> <課名>）」「<姓> <名>（<地名>支部）」、「選考委員：<氏名>・<氏名>」「（ゲスト：<芸名>、<氏名>）」、同じ番号が 2 回つながった電話番号（陽性）と、ラベル + 一般語・職名・施設名・団体名、違う番号のつながり、年月日時分の版番号・先頭が同じ許可番号の一覧の 12 桁（陰性）
	"adjacent-cue-credit-kyoto-address",       // 隣の行が職名・氏名のラベル・ローマ字の氏名・読みがなだけの行である氏名だけの行（「教授」の次の行の「<姓> <名>」）、「音楽監督 <氏名>×<…>」「司会　<氏名>」、「担当：<資格名>　<姓>　<名>」、町名の読みがなの括弧をはさんだ住所、京都市の通り名の住所（陽性）と、手がかりの無い氏名だけの行、字間を空けた一般語・地名、ラベル + 一般語、文の中の通り名（陰性）
	"party-copyright-byline-phone-space",      // 「<会派>の<氏名>です」、「©<氏名>・」「Photos by <氏名>」、「「<氏名>」さん」、「ヘアメイク：<氏名>」、「<氏名> オフィシャルサイト」、「映画監督の<氏名>。」、姓だけ字間の空いた氏名、区切りに空白・中黒の入った電話番号、「0120-<4 桁>-<2 桁>」、「（アット）」のアドレス、「<日付>生/」「<日付>、<地名>生まれ」（陽性）と、同じ手がかりの後ろの一般語・団体名、「<地名>教区長」、書誌 URL の 14 桁、発信元の説明がついた 10 桁の電話番号（陰性）
	"delimited-list-wide-cue-attr-phone-addr", // ラベルの無い区切りの列「<姓> <名>＊１・<姓> <名>＊２・…」「<氏名>（<所属>）、…」、隣の行が職業・入社年・英語の肩書き・所属・紹介の見出しの氏名だけの行、「<氏名>（男 47歳）」「<氏名>（学部3年）」「<姓> <名>（高99回）」「<氏名> (株式会社<…>)」、「監督/<氏名>」「責任著者：<氏名>」「<姓> <名> 弁護士」「<…>大学 <姓> <名>」「9代 <姓> <名> 平成…」、「<氏名> Taro Yamada」、直後に電話番号が続く都道府県の無い住所（陽性）と、地名・用語・歴史上の人物・登場人物の列、「<社名>(株)」、亡くなった人・お知らせの日付・入園の範囲（陰性）
	"paren-role-credit-tag-table-postal",      // 「<氏名>（Pf）」「<姓> <名> (クラリネット奏者)」「<氏名>（<大学の略称>大）」「<氏名>（映画監督）」、「CV:<氏名>」「音楽プロデューサー：<氏名>」「報告 : <姓> <名>」、「社民の<氏名>です」「<会派>の会、<氏名>です」、「<氏名>プロデュース」「<氏名>による新作」「対談　<氏名>×<氏名>」「<氏名> Official Website」、「理学療法士の<氏名>です。」「<氏名>と申します」、「#<氏名>」「【<氏名>】」、「<学科> 教授 <姓> <名> <時刻>」、表の「<科><タブ><姓> <名>」、「代表<氏名> <アドレス>」、実在一覧に無い郵便番号と実在の地名、〒 の後ろのひらがなで始まる町名、「(a)」のアドレス（陽性）と、同じ手がかりの地名・一般語・大学の略称、お別れの会、市外局番の無い電話番号 2 つの並び、介護保険の事業所番号、繁殖牝馬の生年月日（陰性）
}

type notationCase struct {
	category string
	line     string
	want     string // 空なら陰性
	// file・content はファイル単位のケース（CSV の列の見出しを使う形など）。file が空なら line の 1 行ケース。
	file    string
	content string
}

func notationSpecs() []notationCase {
	n := func(i int) notationName { return notationNames[i%len(notationNames)] }
	full := func(i int, sep string) string { return n(i).sur + sep + n(i).given }
	var out []notationCase
	pos := func(cat, rule, line string) { out = append(out, notationCase{category: cat, line: line, want: rule}) }
	neg := func(cat, line string) { out = append(out, notationCase{category: cat, line: line}) }
	posFile := func(cat, rule, file, content string) {
		out = append(out, notationCase{category: cat, want: rule, file: file, content: content})
	}
	negFile := func(cat, file, content string) {
		out = append(out, notationCase{category: cat, file: file, content: content})
	}
	const role = "person-name-role-label"

	// 役員の肩書き
	pos("officer-title", role, "代表者：代表取締役 "+full(0, " "))
	pos("officer-title", role, "（３）代 表 者：代表取締役 "+full(1, " "))
	pos("officer-title", role, "また、同社の代表取締役である"+full(2, "")+"は、法第16条違反により刑が確定した。")
	pos("officer-title", role, "（3）代表取締役（"+full(3, "")+"）に対する指示")
	pos("officer-title", role, "株式会社サンプル 代表取締役 "+full(4, " "))
	pos("officer-title", role, "株式会社テスト 取締役 "+full(5, " "))
	pos("officer-title", role, "監査役 "+full(0, "　"))
	pos("officer-title", role, "取締役社長（"+full(1, "")+"）")
	pos("officer-title", role, "株式会社サンプル 代 表 取 締 役   "+full(2, "   "))
	pos("officer-title", role, "同社の代表取締役であった"+full(3, "")+"及び従業員")
	pos("officer-title", role, "代表者氏名                  "+full(4, " "))
	pos("officer-title", role, "代表者の氏名   "+full(5, "   "))
	pos("officer-title", role, "代表者名："+full(0, "　"))
	neg("officer-title", "代表取締役 就任のお知らせ")
	neg("officer-title", "代表取締役（代表権を有する者）")
	neg("officer-title", "取締役会 決議事項")
	neg("officer-title", "監査役 監査報告")
	neg("officer-title", "取締役   "+n(1).sur)
	neg("officer-title", "代表者氏名 変更届")
	neg("officer-title", "代表者名 記載例")
	neg("officer-title", "代 表 取 締 役 選任の件")
	neg("officer-title", "代表者：株式会社サンプル")

	// 士業・裁判官・当事者・事業者のラベル、業務禁止命令
	pos("professional-party", role, "同訴訟代理人弁護士　"+full(1, "　"))
	pos("professional-party", role, "訴訟代理人弁理士　"+full(2, ""))
	pos("professional-party", role, "裁判長裁判官　"+full(3, ""))
	pos("professional-party", role, "申請代理人 司法書士 "+full(4, ""))
	pos("professional-party", role, "審査申立人　（総代）"+full(5, "　"))
	pos("professional-party", role, "原告 "+full(0, " "))
	pos("professional-party", role, "審査請求人　"+full(1, ""))
	pos("professional-party", role, "事業者："+full(2, " ")+"（65 歳）")
	pos("professional-party", role, "事  業  者："+full(3, " ")+"（65 歳）")
	pos("professional-party", role, "「"+full(4, "")+"」（以下「事業者」という。）に対し")
	pos("professional-party", role, full(5, "")+"に対する業務禁止命令")
	neg("professional-party", "弁護士法人サンプル")
	neg("professional-party", "弁護士会 会長")
	neg("professional-party", "弁護士 費用の負担")
	neg("professional-party", "裁判官 全員一致の意見")
	neg("professional-party", "弁護士 "+n(2).sur)
	neg("professional-party", "原告 主張の要旨")
	neg("professional-party", "被告 株式会社サンプル")
	neg("professional-party", "（総代）未定")
	neg("professional-party", "事業者：株式会社サンプル")
	neg("professional-party", "株式会社サンプルに対する業務禁止命令")
	neg("professional-party", "「株式会社サンプル」（以下「事業者」という。）")

	// 屋号こと氏名、氏名（個人）
	pos("yago-kojin", role, "事業者名：サンプル設備こと"+full(0, ""))
	pos("yago-kojin", role, "事業者であるテストアシスタンスこと"+full(1, "")+"（個人事業主）に対し、業務停止命令の処分を行いました。")
	pos("yago-kojin", role, "架空リユースセンターこと"+full(2, "　"))
	pos("yago-kojin", role, "Sample工房こと"+full(3, "")+"に対し指示を行った。")
	pos("yago-kojin", role, "また、県は、"+full(4, "")+"（個人）に対し、業務禁止命令の処分を行いました。")
	pos("yago-kojin", role, full(5, " ")+"（個人事業主）")
	neg("yago-kojin", "契約を締結することを停止するよう命じました。")
	neg("yago-kojin", "事業者（個人）に対する指示")
	neg("yago-kojin", "架空市民（個人）の意見")
	neg("yago-kojin", "サンプル設備こと未定")
	neg("yago-kojin", "テスト工房こと"+n(3).sur)

	// 問合せ先の「役職 + 姓 + Tel」
	pos("contact-tel", role, " 人事課長   "+n(0).sur+"   Tel 000-000-0000")
	pos("contact-tel", role, "学校連携・こども担当課長　　"+n(1).sur+"　　TEL 000-000-0000")
	pos("contact-tel", role, "総務課長 "+full(2, " ")+" 電話 000-000-0000")
	pos("contact-tel", role, "                            消費経済課長           "+n(3).sur+"      Tel 000-000-0000")
	neg("contact-tel", "課長 代理 Tel 000-000-0000")
	neg("contact-tel", "総務課長 不在 電話 000-000-0000")
	neg("contact-tel", "人事課長 Tel 000-000-0000")
	neg("contact-tel", "所長 室内 電話あり")

	// 問合せ先の内線
	pos("contact-extension", role, "総務部 人事課長            "+full(4, "    ")+"         （内線0000）")
	pos("contact-extension", role, "品質確保室長 "+n(5).sur+" （内線０００）")
	pos("contact-extension", role, "広報課長 "+full(0, " ")+"（内線 0000）")
	neg("contact-extension", "人事課長 会議 （内線0000）")
	neg("contact-extension", "品質確保室長 不在 （内線０００）")

	// 問合せ先の読み括弧
	pos("contact-reading", role, "建設産業第一課 課長補佐   "+n(1).sur+"（"+n(1).surYomi+"） （内線００００）")
	pos("contact-reading", role, "専門調査官 "+full(2, " ")+"（"+n(2).surYomi+" "+n(2).givenYomi+"） （内線0000）")
	pos("contact-reading", role, "代表者名："+full(3, "　")+"（"+n(3).surYomi+"　"+n(3).givenYomi+"）")
	neg("contact-reading", "課長補佐   会議（かいぎ） （内線0000）")
	neg("contact-reading", "課長補佐 "+n(4).sur+"（"+n(4).surYomi+"）が出席した")

	// 〜官の問合せ先
	pos("gov-title", role, "上下水道調整官 "+full(5, " ")+"（内線0000）")
	pos("gov-title", role, "総務部契約管理官      "+full(0, " ")+"  （内線 ０００）")
	pos("gov-title", role, "建設専門官 "+full(1, "  ")+" （内線0000）")
	pos("gov-title", role, "不動産業適正化推進官 "+n(2).sur+" （内線００００）")
	neg("gov-title", "上下水道調整官 会議 （内線0000）")
	neg("gov-title", "不動産業適正化推進官 会議 （内線0000）")
	neg("gov-title", "建設専門官 研修 （内線0000）")

	// 姓と名の間の複数空白
	pos("name-spacing", role, "    有限会社サンプル観光   取締役   "+full(3, "   ")+"   ※同社代理人弁護士同席")
	pos("name-spacing", role, "有限会社テスト観光   代表取締役   "+full(4, "   "))
	pos("name-spacing", role, "訴訟代理人弁護士   "+full(5, "   "))
	pos("name-spacing", role, "審査申立人   "+full(0, "  "))
	neg("name-spacing", "代表取締役      選任      決議")
	neg("name-spacing", "取締役 会長 退任")

	// 康熙部首・部首補助の混入（pdftotext の抽出で入る ⼤ ⽬ ⻑ ⼭ ⽥ 等）
	pos("cjk-radical", "jp-address", "所在地：⼤阪府"+"架空市本町１丁⽬２番３号") // jp-pii-detector:ignore
	pos("cjk-radical", "jp-address", "住所：東京都"+"架空区⻄町１丁⽬２番３号")  // jp-pii-detector:ignore
	pos("cjk-radical", role, "代表者：⼭"+"⽥ "+n(0).given)
	pos("cjk-radical", role, "人事課⻑ "+n(1).sur+" Tel 000-000-0000")
	neg("cjk-radical", "⻑期計画の策定")
	neg("cjk-radical", "⼤規模⼯事の⽇程")

	// 異体字（NFKC でも新字体に統合されない 﨑・髙・𠮷）
	pos("variant-kanji", role, "名 称 サンプル塗装こと山"+"﨑"+n(1).given+"（個人事業者）")
	pos("variant-kanji", role, "代表者名：髙"+"橋　"+n(2).given)
	pos("variant-kanji", role, "代表取締役 髙"+"橋 "+n(4).given)
	pos("variant-kanji", role, "審査請求人 𠮷"+"田 "+n(5).given)
	neg("variant-kanji", "髙品質の製品")
	neg("variant-kanji", "﨑の字の異体字表")

	// 項目名・様式名の誤検出型（高再現率の敬称アンカーが拾っていた）
	neg("form-word", "生徒氏名、学年、報告内容")
	neg("form-word", "職員氏名の一覧")
	neg("form-word", "申請書様式を使用する")
	neg("form-word", "共通様式により報告")
	neg("form-word", "別添様式２のとおり")
	neg("form-word", "印鑑届書様式")

	// 問合せ先の「役職 + 姓」の直後に電話番号が続く形（Tel・電話の前置きなし）
	pos("contact-tel", role, "共生社会推進課長 "+n(2).sur+" ０００－０００－００００")
	neg("contact-tel", "共生社会推進課長 会議 ０００－０００－００００")
	pos("contact-tel", role, "課長補佐兼係長 "+n(3).sur+" 電話 000-000-0000")
	pos("contact-tel", role, "雇用推進課        課長 "+n(4).sur+" 電話 000-000-0000")

	// 空白区切りの姓名 + 空白区切りの読み括弧（委員名簿・講演者紹介・あいさつ文）
	pos("name-reading", role, full(0, "　")+"（"+n(0).surYomi+"　"+n(0).givenYomi+"）")
	pos("name-reading", role, "委員長 "+full(1, " ")+"（"+n(1).surYomi+" "+n(1).givenYomi+"） 架空大学教授")
	pos("name-reading", role, "管理第一課長 "+full(2, " ")+"（"+n(2).surYomi+" "+n(2).givenYomi+"） （内線0000）")
	pos("name-reading", role, "担当　"+n(3).sur+"("+n(3).surYomi+")、"+n(4).sur+"("+n(4).surYomi+")")
	neg("name-reading", "東京　都庁（とうきょう　とちょう）")
	neg("name-reading", "会議 資料（かいぎ しりょう）")
	neg("name-reading", "担当　窓口(まどぐち)")
	neg("name-reading", full(5, "")+"（"+n(5).surYomi+n(5).givenYomi+"）の表記例") // 読みが 1 語なら対象外

	// 職名 + 空白区切りの姓名で終わる行（担当者一覧・発信者欄）
	pos("title-line-end", role, "河川技術部門担当 課長補佐 "+full(4, " "))
	pos("title-line-end", role, "架空庁長官    "+full(5, " "))
	pos("title-line-end", role, "副館長　"+full(0, "　"))
	neg("title-line-end", "課長 会議 室長")
	neg("title-line-end", "課長補佐 "+n(1).sur+" 担当")
	neg("title-line-end", "所長 "+full(2, " ")+" が出席した")
	pos("title-line-end", role, "理事長　"+full(3, "　"))
	pos("title-line-end", role, "架空県知事　"+full(4, "　"))
	pos("title-line-end", role, "                    契約責任者 "+full(5, " "))
	neg("title-line-end", "会長 挨拶 全文")
	neg("title-line-end", "理事長 "+full(0, " ")+" が出席した")
	pos("title-line-end", role, "架空機構 施設長             "+full(1, "    ")+"氏")
	pos("title-line-end", role, "架空法人       代表社員     "+full(2, "    ")+" 氏")
	pos("title-line-end", role, "架空大学    教授    "+full(3, "    ")+" 氏")
	neg("title-line-end", "教授 "+full(4, " ")+" が講演した")

	// 担当欄の「部署／姓」（調査公表資料の調査主体・委託先欄）
	pos("tanto-dept-slash", role, "【調査主体】架空機構（担当：調査部／"+n(1).sur+")")
	pos("tanto-dept-slash", role, "株式会社サンプル（担当：社会情報部／"+n(2).sur+"、"+n(3).sur+")")
	neg("tanto-dept-slash", "（担当：調査部／窓口)")

	// 担当欄に複数の姓を中黒・読点で並べた表記（2 人目以降）
	pos("tanto-list", role, "報 道 発 表 資 料      担当："+n(0).sur+"・"+n(1).sur+"・"+n(2).sur)
	pos("tanto-list", role, "架空機構 広報課（担当者："+n(3).sur+"、"+n(4).sur+"）")
	pos("tanto-list", role, "道路交通課 担当："+n(5).sur+"・"+n(0).sur+" TEL：000-000-0000")
	neg("tanto-list", "担当：総務・企画")

	// 報道発表の冒頭の法人紹介（法人の長 + コロン + 氏名）
	pos("org-head-colon", role, "架空研究機構（架空県架空市、理事長："+full(1, "")+"、以下「機構」）は")
	pos("org-head-colon", role, "架空機構（理事長："+full(2, "")+"    本部：架空県）")
	neg("org-head-colon", "（理事長：未定、以下「機構」）")

	// 講座・催しの案内の講師・審査員ラベル + 氏名（敬称なし・先生・氏・さん、2 人目を含む）
	pos("lecturer-label", role, "講師："+full(0, "")+"先生・"+full(1, "")+"先生")
	pos("lecturer-label", role, "◆講師："+full(2, ""))
	pos("lecturer-label", role, "講師："+full(3, "　")+"氏（株式会社架空）")
	pos("lecturer-label", role, "講師／"+full(4, "")+"氏〔架空大学教授〕")
	pos("lecturer-label", role, "審査員："+full(5, "")+"さん")
	neg("lecturer-label", "講師：教育委員会主事（学芸員）")
	neg("lecturer-label", "講師：架空警察署 生活安全課")
	neg("lecturer-label", "講師：架空クラブ")

	// 人物紹介の「<姓><名>氏（<所属>）」
	pos("shi-affiliation", role, "会長に"+full(0, "")+"氏（架空協会）が就任しました")
	pos("shi-affiliation", role, full(1, " ")+" 氏 〔架空大学〕")
	neg("shi-affiliation", "足利尊氏（室町幕府の初代将軍）")

	// 広報紙の戸籍の届出欄（出生・死亡・婚姻）
	pos("koseki-todoke", role, "死亡届（"+n(2).sur+"　ハナさん）")
	pos("koseki-todoke", role, "出生届（"+n(3).sur+"　ゆいちゃん）")
	pos("koseki-todoke", role, "婚姻届（"+full(4, "　")+"さん・"+full(5, "　")+"さん）")
	neg("koseki-todoke", "出生届（記入例）")

	// 宛名欄の均等割付（<村>長 <姓>      <名>   様）
	pos("title-honorific-wide", role, "架空村長 "+full(0, "      ")+"   様")
	pos("title-honorific-wide", role, "架空町長 "+full(1, "           ")+"   殿")
	neg("title-honorific-wide", "架空村長 会議      資料")

	// 会議録の出席者欄（<姓><名>会長、<姓><名>委員、）
	pos("committee-list", role, "出席委員 "+full(0, "")+"会長、"+full(1, "")+"委員、")
	pos("committee-list", role, "＜委員＞ "+full(2, "")+"副会長、"+full(3, "")+"委員")
	neg("committee-list", "人権擁護委員、民生委員、主任児童委員、社会教育委員、")
	neg("committee-list", full(4, "")+"委員会の開催について")

	// 会議録の発言者ラベル（姓だけ + 会議内の役職。姓辞書一致・山括弧／コロン必須の high-recall）
	pos("speaker-label", "person-name-high-recall", "【"+n(0).sur+"会長】 ありがとうございます。")
	pos("speaker-label", "person-name-high-recall", "【"+n(1).sur+"部会長】 それでは次に進みます。")
	pos("speaker-label", "person-name-high-recall", n(2).sur+"構成員： 資料について質問があります。")
	pos("speaker-label", "person-name-high-recall", "　"+n(3).sur+"委員： 御意見を申し上げます。")
	neg("speaker-label", "【専門委員】 ありがとうございます。")
	neg("speaker-label", "【事務局長】 説明いたします。")
	neg("speaker-label", "選挙管理委員会の開催について")
	neg("speaker-label", "教育委員： 担当課の配置について")

	// 空白区切りの講師欄（敬称必須）
	pos("lecturer-space", role, "（１）講師 "+full(4, " ")+"さん")
	pos("lecturer-space", role, "講師   "+full(5, "　")+"氏")
	neg("lecturer-space", "講師 派遣事業のご案内")

	// 様式の担当者欄（コロンなし・空白区切り）
	pos("tanto-space", role, "担当者 教頭 "+full(0, " ")+"           電話番号")
	pos("tanto-space", role, "担当者 "+full(1, " "))
	neg("tanto-space", "担当者 総務 企画")

	// 学年の直後の氏名（学年を範囲に含めない）
	pos("grade-prefix", "person-name-high-recall", "架空小学校6年生"+full(2, "")+"さんが訪れました")
	pos("grade-prefix", "person-name-high-recall", "2年"+full(3, "")+"さんの作品")
	neg("grade-prefix", "5年間様子を見た中で")

	// 担当欄の均等割付（姓と名の間が 2〜10 空白）
	pos("tanto-wide", role, "担当："+full(0, "       "))
	pos("tanto-wide", role, "○担当者名："+full(1, "         ")+"   電話 000-000-0000")
	neg("tanto-wide", "担当：総務       企画")

	// 代表者欄の均等割付（役職名 + 姓 + 4〜8 空白 + 名 + 行末）と所属括弧付きの広い空白
	pos("exec-title-wide", role, "架空建設株式会社 代表取締役     "+full(3, "      "))
	pos("exec-title-wide", role, "代表理事    "+n(4).sur+"   虹斗     氏（架空協会）")
	neg("exec-title-wide", "代表取締役     就任      挨拶")

	// 職名に地続きの氏名（職名を範囲に含めない）
	pos("title-prefix", "person-name-high-recall", "架空町長"+full(5, "")+"様")
	pos("title-prefix", "person-name-high-recall", "（委員長"+full(0, "")+"氏）")
	// 職名の直後の宛名「<職名>　<姓><名>殿」は、姓が旧字体などで辞書に無くても残す
	// （2026-10-31 20:00 の全体比較で実測。建物名 + 殿の除外が宛名まで消していた）
	pos("title-prefix", "person-name-high-recall", "代表取締役　德架正和殿")
	pos("title-prefix", "person-name-high-recall", "理事長 德架正和殿")
	neg("title-prefix", "中央殿・右脇殿・左脇殿の3棟")
	neg("title-prefix", "市町村さんの方から意見がありました")
	neg("title-prefix", "寄付ありがとうございます（株式会社長浜架空電機様）")

	// 法人紹介で職名とコロンの間に「CEO」「グループ」「兼社長」や空白が入る表記と「<姓><名> 以下」
	pos("org-head-ceo", role, "架空製薬株式会社（本社：東京、代表取締役社長 CEO："+full(0, " ")+"）は、")
	pos("org-head-ceo", role, "架空ホールディングス（代表取締役会長兼社長CEO："+full(1, " ")+"、以下「当社」）")
	pos("org-head-ceo", role, "架空ライフグループ（代表取締役社長 グループ CEO："+full(2, " ")+"、以下「当社」）")
	pos("org-head-ceo", role, "架空機構(理事長 : "+full(3, " ")+"、以下「架空機構」)")
	pos("org-head-ceo", role, "架空通信株式会社（代表取締役社長："+full(4, "")+" 以下、架空通信）")
	neg("org-head-ceo", "代表取締役社長 CEO：就任挨拶のお知らせ")

	// 会議録の出席者表の議席番号 + 空白区切りの姓名
	pos("seat-roster", role, "出席   委    員     1番     "+full(5, "    "))
	pos("seat-roster", role, "会長        ５番   "+full(0, "   "))
	neg("seat-roster", "３番   議案   説明")
	neg("seat-roster", "日程第１番   報告   事項")

	// 助詞「の」に続く読み括弧付きの姓名
	pos("reading-after-no", role, "当日は、架空大学の"+n(1).sur+" 大（"+n(1).surYomi+" まさる）教授による講演")
	neg("reading-after-no", "架空市の中央 公園（ちゅうおう こうえん）の整備")

	// 決算短信・適時開示の表紙の括弧書きラベルと、役職名と氏名の間の CEO・COO
	pos("tanshin-header", role, "代   表   者 (役職名) 代表取締役社長  (氏名) "+full(0, " "))
	pos("tanshin-header", role, "問合せ先責任者 (役職名) 常務取締役管理本部長  (氏名) "+full(1, " ")+"   (TEL) 00-0000-0000")
	pos("tanshin-header", role, "代表者 （役職名）代表取締役社長 （氏名）"+full(2, ""))
	pos("tanshin-header", role, "架空製作所 代表取締役社長 ＣＯＯ "+full(3, " "))
	pos("tanshin-header", role, "代表者     （役職名） 代表取締役社長       （氏名）"+full(4, "                 "))
	pos("tanshin-header", role, "問合せ先責任者 (役職名) 総務部長 (氏名) "+full(5, " ")+" TEL 00-0000-0000")
	neg("tanshin-header", "代表者 (役職名) 代表取締役社長  (氏名) 未定")
	neg("tanshin-header", "(役職名)及び(氏名)を記入してください")
	neg("tanshin-header", "代表取締役社長 ＣＯＯ 就任のお知らせ")

	// 許可・登録番号「第<12 桁>号」（検査用数字を満たす 12 桁でもマイナンバーではない）
	neg("permit-number", "古物商許可番号 架空県公安委員会 第123456789018号")
	neg("permit-number", "許可番号：第 123456789018 号")
	// 介護保険の事業所番号・指定番号は施設の識別子（2026-10-30 20:00 実測の偽陽性）
	neg("permit-number", "（架空県指定介護保険事業所番号：9876543210）")
	neg("permit-number", "介護保険指定番号 9876543210")
	// 自リポジトリ走査（CI の dogfooding）で検出されないよう、ダミー番号は分割して書く。
	pos("permit-number", "jp-my-number", "個人番号 "+"1234567890"+"18")

	// 敬称のない講座案内の講師欄（所属・職名の括弧が続く）
	pos("lecturer-space-paren", role, "・講師 "+full(0, " ")+"（架空センター副主幹）")
	pos("lecturer-space-paren", role, "・講師 "+full(1, " ")+"（架空調査事務所文化財主任）             ・申込 不要")
	pos("lecturer-space-paren", role, "講演者 "+full(2, "　")+"（架空大学教授）")
	neg("lecturer-space-paren", "講師 派遣事業（予定）")
	neg("lecturer-space-paren", "講師 架空 協会（予定）")

	// 出演作品一覧の監督クレジット（作品名の閉じかぎ括弧の後）
	pos("director-credit", role, "’22年　「架空の物語」 監督："+full(3, ""))
	pos("director-credit", role, "「架空の夜」監督　"+full(4, " "))
	pos("director-credit", role, "’24年　「架空」監督　"+full(5, "")+"　※声の出演のみ")
	pos("director-credit", role, "’25年  「架空忍者」監督:"+full(0, ""))
	neg("director-credit", "「架空法」監督官庁への届出")
	neg("director-credit", "「架空展」監督 指導のもと")
	neg("director-credit", "監督：未定")

	// 講師一覧の 1 行「<姓> <名> 先生」
	pos("sensei-line", role, full(1, " ")+" 先生")
	pos("sensei-line", role, full(2, " ")+" 先生・")
	neg("sensei-line", "校長 先生")
	neg("sensei-line", "担任の 先生")
	neg("sensei-line", "担当 未定 先生")

	// 記入方法の説明が氏名ラベルに続く形（辞書不一致の値を拾う Low の強ラベル）
	neg("form-word", "お名前（フルネーム、フリガナ）、生年月日を入力")
	neg("form-word", "ご住所・お名前(ﾌﾘｶﾞﾅ)を明記の上")
	neg("form-word", "■ 氏名（ペンネーム可）")
	neg("form-word", "お名前(必須)")
	neg("form-word", "お名前（ニックネーム可）(必須):")
	neg("form-word", "住所、氏名（旧氏、可）、電話番号をお知らせください。")
	neg("form-word", "連絡先   氏名：                    続柄（        ） 携帯番号")
	neg("form-word", "学校・氏名：架空市立架空小学校　３年")
	neg("form-word", "氏名（自署）")
	neg("form-word", "氏名（ふりがな）")
	neg("form-word", "氏名：団体名・職・氏名")
	neg("form-word", "氏名（法人にあっては名称及び代表者の氏名）")
	neg("form-word", "氏名：      電話番号：")
	neg("form-word", "入札者の住所（所在地）、氏名（法人")
	neg("form-word", "氏名（複数名の場合は代表者）")
	neg("form-word", "氏名：カタカナで記入")
	neg("form-word", "氏名（社名）")
	neg("form-word", "お名前（かな）")
	neg("form-word", "氏名（敬称略）")
	neg("form-word", "氏名(名称及び代表者職氏名)")

	// 敬称と同じ字を含む一般語（高再現率の敬称アンカーが拾っていた）
	pos("honorific-compound", "person-name-high-recall", "本多"+"様より御連絡がありました")
	pos("honorific-compound", "person-name-high-recall", "喜多"+"さんに確認した")
	pos("honorific-compound", "person-name-high-recall", full(0, "")+"殿")
	neg("honorific-compound", "生物多様性の保全")
	neg("honorific-compound", "総合企画部多様性社会推進課")
	neg("honorific-compound", "県史編さんだより")
	neg("honorific-compound", "野外炊さん体験")
	neg("honorific-compound", "女王殿下の御来県")
	neg("honorific-compound", "皇族各殿下の御健勝")
	pos("honorific-compound", "person-name-high-recall", "架空宮妃"+n(1).given+"殿下の御来県")
	neg("honorific-compound", "選択的夫婦別氏制度")
	neg("honorific-compound", "架空朝倉氏遺跡の保存")
	neg("honorific-compound", "西山氏庭園の公開")
	neg("honorific-compound", "北九州市様にご導入いただきました")
	neg("honorific-compound", "兵庫県様との協定")
	neg("honorific-compound", "横須賀市さんとの連携")
	neg("honorific-compound", "荒川さんぽ")
	neg("honorific-compound", "架空東照宮社殿特別公開")
	neg("honorific-compound", "川越城本丸御殿")
	neg("honorific-compound", "静岡県御殿場市")
	neg("honorific-compound", "同町殿ヶ谷の調査")
	neg("honorific-compound", "浄水場沈殿池清掃")
	neg("honorific-compound", "故・"+full(4, "")+"氏")
	pos("honorific-compound", "person-name-high-recall", "交通事故 "+full(5, "")+"様")
	pos("honorific-compound", "person-name-high-recall", n(0).sur+"殿")
	neg("honorific-compound", "株主様向けイベントのご案内")
	neg("honorific-compound", "個人投資家様向けオンライン会社説明会")
	neg("honorific-compound", "里親さんを知る日")
	neg("honorific-compound", "株式会社架空建設様から寄附をいただきました")
	neg("honorific-compound", "広報さんむ 10月号")
	neg("honorific-compound", "子供さんの健康相談")
	neg("honorific-compound", "サンタさんがやってくる")
	neg("honorific-compound", "出荷農家さん募集中")
	neg("honorific-compound", "妊婦さんや産婦さんの健康")
	neg("honorific-compound", "架空神社宮司さんによる解説")
	neg("honorific-compound", "架空市災害協力会様に感謝状を贈呈しました")
	neg("honorific-compound", "旧"+n(0).sur+"印刷さんのところを整備しました")
	neg("honorific-compound", "5年間様子を見た中で")
	neg("honorific-compound", "法人・事業主様の不動産のご相談")
	neg("honorific-compound", "対象株主様へのご案内")
	neg("honorific-compound", "新TVCM「義姉さんの家」篇")
	neg("honorific-compound", "架空紡績(株) 架空川工場様　隣接地")
	neg("honorific-compound", "販売店様向けサービス")
	neg("honorific-compound", "売主様にお手間もご負担も掛けません")
	neg("honorific-compound", "ページをご覧ください（架空製紙連合会様HPより）")
	neg("honorific-compound", "企業様・団体様の販促イベント")
	neg("honorific-compound", "放送局様などの公開録画イベント")
	neg("honorific-compound", "神父様、ありがとうございました")
	neg("honorific-compound", "声優さんによる読み聞かせ")
	neg("honorific-compound", "代理人様の場合は代理人確認書類")
	neg("honorific-compound", "将軍様の包囲網")
	neg("honorific-compound", "〔講演会〕白描源氏絵の美")

	// 神社・寺院のサイトの社殿名・神仏の尊称・「杜氏」（2026-10-30 18:00 実測の高再現率の偽陽性）
	neg("shrine-deity", "祖霊殿内には納骨壇を設けています")
	neg("shrine-deity", "架空神社 祖霊殿（納骨堂）")
	neg("shrine-deity", "参集殿にお集まりください")
	neg("shrine-deity", "宝物殿")
	neg("shrine-deity", "架空院霊明殿に安置")
	neg("shrine-deity", "架空杜氏の受け継がれた技術")
	neg("shrine-deity", "聖天様や不動明王様が祀られる")
	neg("shrine-deity", "菅公様（天神様）の合祀記念祭")
	neg("shrine-deity", "架空天皇様が都をお造りになりました")
	neg("shrine-deity", "檀家さんはもちろんのこと")
	neg("shrine-deity", "氏神様にお参りします")
	pos("shrine-deity", "person-name-high-recall", full(1, "")+"殿へ")
	// 「<姓><名>さんが」は 2026-11-12 から既定の person-name-role-label（personNameStrictHonorificRe）が
	// 拾うため、高再現率の敬称ルールの陽性は助詞の続かない「さん来場」にする（「さんが」の形は
	// title-context の陽性）。
	pos("shrine-deity", "person-name-high-recall", full(2, "")+"さん来場")
	pos("shrine-deity", "person-name-high-recall", full(3, "")+"様のご来店")
	pos("honorific-compound", "person-name-high-recall", n(0).sur+"源氏の新しい作品集")

	// 催し案内の講師・ゲスト欄（均等割付・スラッシュ区切り・敬称の後の肩書の括弧）（2026-10-30 20:00 実測の見逃し）
	pos("lecturer-guest-san", role, " 定 員 20名 講 師 "+full(1, " ")+"さん(弁理士)")
	pos("lecturer-guest-san", role, "講 師／"+full(2, " ")+"さん（架空研究家）")
	pos("lecturer-guest-san", role, "ゲスト "+full(3, " ")+"さん(架空デザイナー)              定 員 220名")
	pos("lecturer-guest-san", role, "講 師 "+full(4, " ")+" さん(架空大学)")
	neg("lecturer-guest-san", "ゲスト 架空 協会（予定）")
	neg("lecturer-guest-san", "講 師 派遣事業（予定）")

	// 取引先・続柄の一般語 + 敬称、時代劇の通称 + 様、「<市>立殿<地名>小学校」（2026-10-30 20:00 実測の高再現率の偽陽性）
	neg("honorific-compound", "加盟店さんこんにちは！")
	neg("honorific-compound", "息子さんが通い")
	neg("honorific-compound", "黄門様も会員のカード")
	neg("honorific-compound", "架空市立殿田小学校の児童が施設見学に訪れました。")

	// 神仏・聖職の尊称、職業・取引先・施設・神社の名称、幼稚園のクラス名 + 敬称（2026-10-30 22:00 実測の高再現率の偽陽性）
	neg("honorific-compound", "観音様のお年夜")
	neg("honorific-compound", "教皇様にもお会いできる")
	neg("honorific-compound", "職人さんの謡曲教室")
	neg("honorific-compound", "飲食店様からのお問い合わせ")
	neg("honorific-compound", "別途作家様への申請をご案内します")
	neg("honorific-compound", "架空刑務所さんとの官学連携事業")
	neg("honorific-compound", "大丈夫桃組さんの分も掘ってきてあげる")
	neg("shrine-deity", "大黒様のお歳夜")
	neg("shrine-deity", "架空川上神社下社様 例祭")

	// 入園・入学・受験資格の対象期間の端と記入例（2026-10-30 22:00 実測の偽陽性）。日付は架空。
	neg("birth-range", "令和7年4月2日～令和8年4月1日生まれ")
	neg("birth-range", "新年長児 ： 2021年4月2日～2022年4月1日生まれのお子さま")
	neg("birth-range", "2004年4月2日生まれ～2008年4月1日生まれの方")
	neg("birth-range", "（平成16年4月2日生まれ～平成20年4月1日生まれ）")
	neg("birth-range", "例：2000年1月1日生まれの場合")
	pos("birth-range", "jp-birthdate", "1990年1月1日生まれ。架空県出身。") // jp-pii-detector:ignore
	pos("birth-range", "jp-birthdate", "平成2年3月4日生まれ")         // jp-pii-detector:ignore

	// 書店・映画館・文書館の催し案内の登壇者（2026-10-31 00:00 実測の Medium の見逃し）と、
	// 文書館の近世文書目録の院号・戒名・官職名、施設名 + さん（同じ回に実測した高再現率の偽陽性）
	pos("talk-event", role, "【10/16開催】"+full(5, "")+"さん×"+full(6, "")+"さん トーク＆サイン会")
	pos("talk-event", role, "登壇："+full(7, "")+"さん（『架空の作品』）")
	pos("talk-event", role, "聞き手："+full(8, "")+"さん")
	pos("talk-event", role, "進行役："+full(9, "")+"さん")
	pos("talk-event", role, "上席公文書専門官　"+full(10, " ")+"さん")
	neg("talk-event", "架空院様五拾回御忌御法事之節御香奠等之儀")
	neg("talk-event", "架空院殿直指宗心居士")
	neg("talk-event", "２６７－００３０           4       新撰姓氏録")
	neg("talk-event", "架空記念館さんのご協力により")
	neg("talk-event", "黒石藩藩主は伏魔殿・おけら長屋に送り込む")
	neg("form-word", "・担当者名（部署・役職等）")

	// 自動車メーカー・持株会社の IR 資料の役員の注記（2026-10-31 02:00 実測の Medium の見逃し）と、
	// 宗教団体・道の駅・住宅会社のサイトの立場・神の尊称 + 敬称、環境報告書の年度の見出し
	// （同じ回に実測した高再現率・Low・Medium の偽陽性）
	pos("officer-shi", role, "取締役 "+full(11, "")+"氏は社外取締役です。")
	pos("officer-shi", role, "10. 常勤監査役 "+full(12, "")+"氏の重要な兼職先である架空株式会社")
	pos("officer-shi", role, "・社外取締役"+full(13, "")+"氏は、取締役会において")
	neg("officer-shi", "架空教の教主様のお言葉")
	neg("officer-shi", "お1家族様につき1枚限り")
	neg("officer-shi", "施工店様向けの説明会")
	neg("officer-shi", "月日御両神様のご守護")
	neg("officer-shi", "御神殿の前で参拝する")
	neg("officer-shi", "排出量 最終処分量 2019   2020 2021 2022    2023 年度")
	neg("form-word", "フリガナ（全角）")
	neg("form-word", "氏名（会員番号その他管理ID）")

	// スポーツチーム・映画祭のサイトのカタカナ読み・ローマ字併記の姓名と「<姓><名>選手」（2026-10-31 04:00 実測の
	// Medium の見逃し）と、祭り・アリーナ・和菓子店・政府機関のサイトの「氏子」「大さん橋」・取引先や神の尊称 + 敬称・
	// 記入指示（同じ回に実測した高再現率・Low の偽陽性）
	pos("reading-romaji", role, "ゼネラルマネージャー　"+full(14, " ")+"(ヤマダ タロウ)")
	pos("reading-romaji", role, full(15, " ")+"（スズキ　ハナコ）")
	pos("reading-romaji", role, "審査員 "+full(16, "")+"（YAMADA Taro ）")
	pos("reading-romaji", role, full(17, " ")+"（SATO Ichiro）")
	pos("reading-romaji", role, full(18, "")+"選手　退団のお知らせ")
	neg("reading-romaji", "架空駅（Tokyo Station）")
	neg("reading-romaji", "日本代表選手の活躍")
	neg("reading-romaji", "全日本選手権の結果")
	neg("reading-romaji", "架空神社氏子青年崇敬会")
	neg("reading-romaji", "架空港大さん橋ふ頭ビル")
	neg("reading-romaji", "同業他社さんとのお付き合い")
	neg("reading-romaji", "大国様の御神徳")
	neg("form-word", "氏名（受験時のもの）")

	// 天文台の年報の学外活動一覧「<学会名> 編集委員会編集委員：<姓><名>」「代議員： <姓><名>、<姓><名>」
	// （2026-10-31 06:00 実測の Medium の見逃し）と、競艇場・キャンプ場・天文台・企業・サーキットのサイトの
	// 「殿堂」・人数 + 名様・取引先や立場の一般語 + 敬称・記入指示（同じ回に実測した高再現率・Low の偽陽性）
	pos("member-colon", role, "・ 架空学会 将来計画委員会委員： "+full(19, ""))
	pos("member-colon", role, "・ 架空学会 代議員： "+full(20, "")+"、"+full(21, ""))
	pos("member-colon", role, "・ 架空法人 評議員："+full(22, " "))
	neg("member-colon", "委員：未定")
	neg("member-colon", "理事：3名")
	neg("member-colon", "架空殿堂選考委員会を開催")
	neg("member-colon", "二名様からのご利用となります")
	neg("member-colon", "教育機関様専用ご注文用紙")
	neg("member-colon", "架空中学校生徒さん制作のポスター")
	neg("member-colon", "風邪様症状の発生")
	neg("form-word", "クラス、カーNo.氏名（ドライバー名）、使用目的を明記")

	// Google Cloud のサービスアカウントのメールアドレス（ドメインが gserviceaccount.com または
	// そのサブドメイン）は個人ではなくワークロードの ID なので、どのモードでも検出しない（陰性）。
	// ローカル部のプロジェクト番号はマイナンバーの検査数字を満たす 12 桁も含める。
	// 個人のアドレスと、末尾一致しない似たドメインは従来どおり検出する（陽性）。
	// 自己走査で検出されないよう、アドレスは「@」の前後で分けて組み立てる。
	const email = "email-address"
	at := func(local, domain string) string { return local + "@" + domain }
	gsa := "gservice" + "account.com"
	mn := func(head string) string { return head + "00000" + "0012" } // 12 桁（検査数字を満たす）
	neg("gcp-service-account", at("deploy-bot", "kairo-proj-482913.iam."+gsa))
	neg("gcp-service-account", "client_email: "+at("runner", "kairo-proj.iam."+gsa))
	neg("gcp-service-account", at(mn("300")+"-compute", "developer."+gsa))
	neg("gcp-service-account", "SA："+at("service-"+mn("300"), "gcp-sa-pubsub.iam."+gsa))
	neg("gcp-service-account", at("service-"+mn("300"), "compute-system.iam."+gsa))
	neg("gcp-service-account", at("kairo-proj-482913", "appspot."+gsa))
	neg("gcp-service-account", "Cloud Build: "+at(mn("300"), "cloudbuild."+gsa))
	neg("gcp-service-account", "担当者メール "+at("Deploy-Bot", "Kairo-Proj.IAM.GServiceAccount.COM"))
	neg("gcp-service-account", "member: serviceAccount:"+at("taro-yamada", "kairo-proj.iam."+gsa))
	neg("gcp-service-account", "担当: "+at("やまだ", "kairo-proj.iam."+gsa))
	pos("gcp-service-account", email, "メール："+at("taro.yamada", "mail.home."+"arpa"))
	pos("gcp-service-account", email, at("taro.yamada+gcp", "mail.home."+"arpa"))
	pos("gcp-service-account", email, "連絡先 "+at("t-yamada", "home."+"arpa"))
	pos("gcp-service-account", email, at("hanako.sato", "corp.home."+"arpa"))
	pos("gcp-service-account", email, at("deploy", "kairo-proj."+gsa+".evil.home.arpa"))
	pos("gcp-service-account", email, at("deploy", "x"+gsa))
	pos("gcp-service-account", email, at("deploy", "gservice"+"account.co"))
	pos("gcp-service-account", email, "連絡先 "+at("taro.yamada", "mail.home."+"arpa")+" / SA: "+at("deploy-bot", "kairo-proj.iam."+gsa))
	// 運動公園のサイトの寄付者一覧「<姓>　<名>　様」と博物館の役員名簿「<姓>　<名>(理事長)」
	// （2026-10-31 08:00 実測の Medium の見逃し）と、治水施設・霊屋・遺跡・商店街・ウェブコミック・
	// 不動産のサイトの建物名の「殿」・通りの名前・物語の呼び名 + 敬称・申込様式の記入の指示
	// （同じ回に実測した高再現率・Low の偽陽性）
	pos("donor-roster", role, full(23, "　")+"　様")
	pos("donor-roster", role, full(24, "　")+"(理事長)")
	pos("donor-roster", role, full(25, "　")+"（外部理事）")
	neg("donor-roster", "地下神殿コース 55分 ５５名")
	neg("donor-roster", "架空鳳殿では秋の特別公開を予定しています")
	neg("donor-roster", "平城宮第一次大極殿院")
	neg("donor-roster", "架空乃木さん通り商店街")
	neg("donor-roster", "溺愛彼氏と私のヒミツな関係。")
	neg("donor-roster", "魔王様の城")
	neg("donor-roster", "住人さんたちが屋上に集まり")
	neg("donor-roster", "取引態様")
	neg("form-word", "氏名（署名）")
	neg("form-word", "①氏名（参加人数分）、②年齢をご記載ください。")
	// 申請書・受付票の「申請者 <姓> <名>」「届出人：<姓> <名>」「お客様氏名：<1 文字の姓> <名> 様」
	// （2026-10-31 20:00 の回、Pro の匿名化評価で見逃していた形を合成した例）と、申請者 + 一般語（陰性）
	const person = "person-name"
	pos("applicant-label", person, "申請者 "+full(26, " "))
	pos("applicant-label", person, "届出人："+full(27, " "))
	pos("applicant-label", person, "申請者氏名："+full(28, " "))
	pos("applicant-label", person, "お客様氏名：林 "+"ひなた"+" 様")
	pos("applicant-label", person, "氏名：林 "+"太郎")
	neg("applicant-label", "申請者 本人")
	neg("applicant-label", "申請者 各位")
	neg("applicant-label", "申請者 東京 都内在住")
	neg("applicant-label", "申請者 本田 技研")
	neg("applicant-label", "毎年 申請者 中川"+"町")
	neg("applicant-label", "申請者 所 在 地") // jp-pii-detector:ignore（陰性ケースの文字列。CLI の自己走査では引用符と括弧で文脈が変わる）
	// 個人に割り当てられる番号のラベル直後の値は、同じ行の「注文」「伝票」で棄却しない。
	// 空白区切り（4-4-4）の免許証番号も拾う。英字で始まるハイフン区切りのコードの
	// 一部（出荷番号）と、西暦の並びは拾わない。番号はすべて架空。
	pos("id-label-guard", "jp-pension-number", "基礎年金番号："+"7034-30"+"4059"+" 注文の控えは別送します")
	pos("id-label-guard", "jp-pension-number", "年金番号 "+"1234-56"+"7890"+" 伝票は同封しません")
	pos("id-label-guard", "jp-drivers-license", "免許証番号 "+"5649 0078 30"+"71")
	pos("id-label-guard", "jp-drivers-license", "運転免許証の番号 "+"3071 5649 00"+"78")
	neg("id-label-guard", "出荷番号 A-"+"2026"+"1105-0042 被保険者証を同封")
	// 被保険者証の記号・番号（処方箋・診療の記録の様式）。ラベルが値に直結する形だけを拾い、
	// 記号・番号だけのラベル、型番、記入例（番号が全桁同一）は拾わない。番号はすべて架空。
	pos("health-ins-symbol", "jp-health-insurance", "被保険者証記号・番号: QX7RZ-"+"4821"+"3906")
	pos("health-ins-symbol", "jp-health-insurance", "保険者番号は"+"3123"+"4567、被保険者証記号・番号は MK-"+"58"+"21、公費負担者番号は別紙です。")
	pos("health-ins-symbol", "jp-health-insurance", "被保険者証の記号・番号 7Q-"+"482"+"13-00")
	pos("health-ins-symbol", "jp-health-insurance", "保険証 記号: "+"45"+"21 番号: 37")
	neg("health-ins-symbol", "記号・番号: QX7RZ-"+"4821"+"3906")
	neg("health-ins-symbol", "型番 QX7RZ-"+"4821"+"3906")
	neg("health-ins-symbol", "被保険者証記号・番号: AB-"+"00"+"00")
	neg("health-ins-symbol", "被保険者証の記号・番号 2024 年度から変更")
	neg("id-label-guard", "免許の更新 2023 2024 2025 年度")
	neg("id-label-guard", "注文番号 "+"7034-30"+"4059"+" 年金")
	// 寺院・大学のサイトの「ゆかりのある<姓><名>氏より寄贈」「研究科の<姓><名>さんが受賞」
	// （2026-10-31 20:00 の回に実測した全モードの見逃し）と、美術館・寺院・掲示板・申込様式の
	// 「<模様>文様」「檀信徒様」「水神様」「分析さん」「氏名（英語表記で入力）」「氏名(学年)」
	// （同じ回に実測した高再現率・Low の偽陽性）
	pos("particle-honorific", "person-name-high-recall", "ゆかりのある"+full(29, "")+"氏より寄贈されました")
	// 「の<姓><名>さんが受賞」は既定の person-name-role-label が拾う（2026-11-12）ため、高再現率の陽性は
	// 見出しの「さん受賞」にする。
	pos("particle-honorific", "person-name-high-recall", "架空研究科の"+full(30, "")+"さん受賞")
	pos("particle-honorific", "person-name-high-recall", "撮影は"+full(31, "")+"氏")
	// 姓と名の間に空白がある形は、既定の person-name-role-label（personNameSpacedHonorificRe）が拾う。
	pos("particle-honorific", "person-name-role-label", "寄付者　"+n(32).sur+"　美文様")
	neg("particle-honorific", "鳳凰文様の大皿")
	neg("particle-honorific", "木造彩色・切金文様 像高31.4cm")
	neg("particle-honorific", "檀信徒様へのお知らせ")
	neg("particle-honorific", "境内の水神様をお祀りしています")
	neg("particle-honorific", "分析さんの投稿によると")
	neg("particle-honorific", "氏名（英語表記で入力）")
	neg("particle-honorific", "氏名(学年)")
	// 全国団体の事業報告書の役員名簿「<県名>知事     <姓 1 字> <姓 1 字> <名 1 字> <名 1 字>」、国の事業
	// 報告書の委員名簿「<姓> <名>（<所属>教授）」、学生寮の問合せ先「担当：<珍しい姓>（<よみ>）」
	// （2026-11-01 08:00 の回に実測した全モードの見逃し）と、葬儀社の口コミ・神社の由緒・観光案内・
	// ウェブ漫画・命名の案内・語学学校の出願案内の偽陽性（同じ回に実測した高再現率・Low の偽陽性）
	ls := func(i int, gap string) string {
		var parts []string
		for _, r := range n(i).sur + n(i).given {
			parts = append(parts, string(r))
		}
		return strings.Join(parts, gap)
	}
	pos("roster-spaced", role, "評議員         架空県知事     "+ls(33, " "))
	pos("roster-spaced", role, "理事        架空県東京事務所長   "+ls(34, " "))
	pos("roster-spaced", role, "◎ 架空県知事               "+ls(35, "    ")+"   （◎：委員長）")
	pos("roster-spaced", role, full(36, " ")+"（全国架空教育連盟専門委員長）")
	pos("roster-spaced", role, "委員 "+full(37, "  ")+"（架空大学名誉教授）（座長）")
	pos("roster-spaced", role, "平日の9:00～17:00、担当：架野"+"迫（かのさこ）まで。")
	pos("roster-spaced", role, "担当者　　架野"+"迫（かのさこ）")
	pos("roster-spaced", role, "架 空 県 知 事         "+ls(38, " "))
	pos("roster-spaced", role, "架空県知事     架 野 迫 "+"太 郎")
	neg("roster-spaced", "架 空 県 知 事   挨 拶 文 書")
	neg("roster-spaced", "担当：総務課（そうむか）まで")
	neg("roster-spaced", "担当：総務（そうむ）")
	neg("roster-spaced", "東京事務所長   総 務 課 長")
	neg("roster-spaced", "大阪 市（全国市長会会長）")
	neg("roster-spaced", "喪主の長男様と長女様にご挨拶")
	neg("roster-spaced", "担当さんが的確で、支配人さんも親切でした。")
	neg("roster-spaced", "お犬さま・御眷属様と親しまれ")
	neg("roster-spaced", "大河ドラマ「鎌倉殿の13人」の放映に合わせ")
	neg("roster-spaced", "ピュア姫×高慢殿下、新婚逆転ラブ！")
	neg("roster-spaced", "名前（姓・名）の字画数を判断します")
	neg("roster-spaced", "件名には、1）お名前（パスポートの英字名） 2）受験学科名")
	// 自治体・団体の連名の報道発表の「（市長：<姓><名>）」「（架空市 代表理事組合長：<姓><名>）」、
	// 講演会の案内の「講師：樹木医 <姓> <名>」、申込書の「申請者 <ひらがなの姓> <ひらがなの名>」
	// （2026-11-01 の追いつきサイクルで実測した見逃し）と、寺社・企業のサイトの「庚申さん」「地蔵様」
	// 「仁王像様」「御堂さん」「皆々様」「小売店様」「<地名>石材店様」、申込書の氏名欄の次の欄名
	// （同じ回に実測した高再現率・Low の偽陽性）
	pos("head-lecturer-kana", role, "架空県架空市（市長："+full(39, "")+"）、架空農協")
	pos("head-lecturer-kana", role, "JA 架空（架空市 代表理事組合長："+full(40, "")+"）、")
	pos("head-lecturer-kana", role, "架空県架空県民局（架空市 局長："+full(41, "")+"）")
	pos("head-lecturer-kana", role, "講師：樹木医 "+full(42, " "))
	pos("head-lecturer-kana", role, "講師：弁護士 "+full(43, "")+"氏（架空法律事務所）")
	pos("head-lecturer-kana", person, "申請者 やまの はなこ")
	pos("head-lecturer-kana", person, "届出人：かわの たろう 様")
	neg("head-lecturer-kana", "庚申さんの縁結び")
	neg("head-lecturer-kana", "地蔵様にお参りいただき")
	neg("head-lecturer-kana", "仁王像様　修繕を終えお戻りになられました")
	neg("head-lecturer-kana", "「御堂さんの屋根が見える」")
	neg("head-lecturer-kana", "皆々様を幸せに")
	neg("head-lecturer-kana", "小売店様やホームセンター様など")
	neg("head-lecturer-kana", "架空石材店様より蓮をご寄附戴きました")
	neg("head-lecturer-kana", "申請者    氏名：                     当日可能連絡先（携帯）：")
	neg("head-lecturer-kana", "申請者 による もの")
	neg("head-lecturer-kana", "市長：挨拶")
	// 大学のニュースの「<姓><名>教授」「<姓><名>特任准教授」、自治体の「<姓><名>市長」、
	// 団体の「会長 <姓><名>」「施設長<姓><名>へ」、公演一覧の「<姓><名>［ヴァイオリン］」
	// 「【作・演出】 <姓> <名>」、名簿の「<学科> 2年 <姓><名>」、表彰の「<社名>：<姓><名>」、
	// 「<メール>宛に」（2026-11-01 20:00 のサイクルで実測した見逃し）と、
	// 肩書きだけの語・「施設長谷川」・書式欄の括弧書き・神仏や役名 + 敬称（同じ回の偽陽性）
	pos("title-credit-form", role, "架空大学の"+full(44, "")+"教授が受賞しました")
	pos("title-credit-form", role, "・"+full(45, "")+"特任准教授（情報学）")
	pos("title-credit-form", role, full(46, "")+"弁護士が登壇します")
	pos("title-credit-form", role, full(47, "")+"理事長・学長のあいさつ")
	pos("title-credit-form", role, full(48, "")+"市長と面会")
	pos("title-credit-form", role, "会長 "+full(49, ""))
	pos("title-credit-form", role, "施設長"+full(50, "")+"へ花束を贈呈")
	pos("title-credit-form", role, "プロジェクト代表"+full(51, "")+"とともに")
	pos("title-credit-form", role, full(52, "")+"［ヴァイオリン］")
	pos("title-credit-form", role, full(53, " ")+"［ピアノ］")
	pos("title-credit-form", role, "【作・演出】 "+full(54, " "))
	pos("title-credit-form", role, "情報学科 2年 "+full(55, ""))
	pos("title-credit-form", role, "架空株式会社："+full(56, ""))
	pos("title-credit-form", email, "お申し込みは kikaku@home.arpa宛にお送りください。") // jp-pii-detector:ignore
	pos("title-credit-form", email, "【連絡先】seminar@home.arpaまでご連絡ください。")  // jp-pii-detector:ignore
	neg("title-credit-form", "客員教授が来日")
	neg("title-credit-form", "顧問弁護士に相談")
	neg("title-credit-form", "前市長と面会")
	neg("title-credit-form", "長岡京市長・市議会議長")
	neg("title-credit-form", "田原本町長")
	neg("title-credit-form", "神戸大学長が来訪")
	neg("title-credit-form", "会長 挨拶")
	neg("title-credit-form", "【会場】 中央公民館")
	neg("title-credit-form", "情報学科 2年 必修科目")
	neg("title-credit-form", "架空交響楽団［管弦楽］")
	neg("title-credit-form", "氏名（ヨミガナ）")
	neg("title-credit-form", "名前（事業者名）")
	neg("title-credit-form", "氏名(責任者)")
	neg("title-credit-form", "④ふりがな（全員分）")
	neg("title-credit-form", "お名前(カナ/Alphabet)")
	neg("title-credit-form", "大仏様に歌を奉納")
	neg("title-credit-form", "福娘さんの選考")
	neg("title-credit-form", "弁天さんと言えば")
	neg("title-credit-form", "オキツネさん、女性守護")
	// 会社概要の「代表取締役　<辞書にない姓>　<名>」（2026-11-02 08:00 のサイクルで実測した見逃し）と、
	// 自治体実績一覧の「<団体名>様」（康熙部首入りを含む）、記者会見の「<報道機関の略称>さん」、
	// 書式語 + 様、「さんご」「さん + カタカナ語」、カード名義の括弧書き、入力例の生年月日（同じ回の偽陽性）。
	// 姓「鍬形」は辞書にない合成の姓で、自己走査に掛からないよう部品から組み立てる
	rare := "鍬" + "形"
	pos("org-honorific-rare-officer", role, "代表取締役　"+rare+"　"+n(0).given)
	pos("org-honorific-rare-officer", role, "取締役　"+rare+" "+n(1).given)
	pos("org-honorific-rare-officer", role, "取締役 "+rare+n(2).given)
	pos("org-honorific-rare-officer", role, "監査役   "+rare+"   "+n(2).given)
	pos("org-honorific-rare-officer", "person-name-high-recall", n(0).sur+"様からのご依頼")
	pos("org-honorific-rare-officer", "person-name-high-recall", n(4).sur+"さんフェスタに参加")
	neg("org-honorific-rare-officer", "取締役 社外 "+n(2).given)
	neg("org-honorific-rare-officer", "取締役会 議事録")
	neg("org-honorific-rare-officer", "取締役 営業本部長")
	neg("org-honorific-rare-officer", "代表取締役 交代のお知らせ")
	neg("org-honorific-rare-officer", "取締役 常務執行役員")
	neg("org-honorific-rare-officer", "架空消防庁様")
	neg("org-honorific-rare-officer", "架空税関様")
	neg("org-honorific-rare-officer", "架空生命保険様")
	neg("org-honorific-rare-officer", "架空日報新聞様")
	neg("org-honorific-rare-officer", "【知事】産経さん。")
	neg("org-honorific-rare-officer", "日刊工さん、どうぞ")
	neg("org-honorific-rare-officer", "本人様の確認書類")
	neg("org-honorific-rare-officer", "連帯保証人様必要書類")
	neg("org-honorific-rare-officer", "「受験番号+カナ氏名」で保存")
	neg("org-honorific-rare-officer", "東京都江\u2f3e川区様")
	neg("org-honorific-rare-officer", "\u2f24同\u2f63命保険様")
	neg("org-honorific-rare-officer", "地球さんご賞作品集")
	neg("org-honorific-rare-officer", "「発達凸凹さんフェスタ」")
	neg("org-honorific-rare-officer", "お名前（カード名義）の変更")
	neg("org-honorific-rare-officer", "お名前(名義)")
	neg("org-honorific-rare-officer", "例）2005年１月５日生まれの方")
	neg("org-honorific-rare-officer", "例) 2005年1月5日生まれ")
	// 2026-11-02 20:00 のサイクルで実測した見逃し: 担当欄・委員欄の 2 人目以降（「担当者名：」ラベル、
	// スラッシュ区切り、並びの直後の補足の括弧、3・4 人目の委員）と、役職を「兼」でつないだ
	// 「代表取締役兼社長執行役員　<姓> <名>」。値は架空の定番名の部品の組み立てで、文書の値ではない。
	pos("tanto-list-multi", role, "担当："+n(0).sur+"、"+n(1).sur+"、"+n(2).sur+"（第一部）")
	pos("tanto-list-multi", role, "広報担当："+n(3).sur+" / "+n(4).sur)
	// 先頭の姓は「担当者名」ラベルで既存の person-name も正しく拾うため、期待は両方
	pos("tanto-list-multi", role+",person-name", "担当者名："+n(5).sur+"、"+n(0).sur+"、"+n(1).sur)
	pos("tanto-list-multi", role, "編集委員："+full(0, "")+"、"+full(1, "")+"、"+full(2, "")+"、")
	pos("tanto-list-multi", role, "編集委員："+full(3, "")+"、"+full(4, "")+"、"+full(5, "")+"、"+full(0, ""))
	pos("tanto-list-multi", role, "代表取締役兼社長執行役員　"+full(1, " "))
	pos("tanto-list-multi", role, "代表取締役 兼 会長 "+full(2, ""))
	neg("tanto-list-multi", "担当：総務、経理（第一部）")
	neg("tanto-list-multi", "広報担当：企画 / 広報")
	neg("tanto-list-multi", "代表取締役兼社長執行役員 営業本部長")
	neg("tanto-list-multi", "代表取締役 兼 務 解消")
	neg("tanto-list-multi", "編集委員：本年度、次年度、来年度、")
	// 2026-11-10 のサイクルで実測した見逃し: 職名の後の「<姓> <名>」が行末以外（読点・閉じ括弧・敬称）で
	// 終わる表記（省庁の担当者列挙・大学の記者発表の所属職名の括弧書き・大臣/理事長）と、
	// 「将来様々な」の「様々」を敬称と誤る偽陽性。値は架空の定番名の部品の組み立てで、文書の値ではない。
	pos("titled-name-list", role, "企画市場局 総務課 課長補佐 "+full(0, " ")+"、")
	pos("titled-name-list", role, "課長補佐 "+full(1, " ")+"、課長補佐 "+full(2, " "))
	pos("titled-name-list", role, "新技術を開発（工学研究院　教授　"+full(3, "　")+"）")
	pos("titled-name-list", role, "防災大臣　"+full(4, " "))
	pos("titled-name-list", role, "法人（理事長 "+full(5, " ")+"）は、新規課題を採択した。")
	pos("titled-name-list", role, "講師：財務局 総務課長 "+full(0, " ")+" 氏 他")
	neg("titled-name-list", "教授 "+n(1).sur+" 研究室、")
	neg("titled-name-list", "課長補佐 総務 担当、")
	neg("titled-name-list", "大臣 官房 総務課、")
	neg("titled-name-list", "社長 就任 のお知らせ、")
	neg("titled-name-list", "将来様々な分野で活躍する人材を育成します。")
	// 2026-11-11 のサイクルで実測した見逃し: 国会・議会の会議録の「<氏名>君」の定型。値は架空の定番名の
	// 部品の組み立てで、会議録の値ではない。陰性は「君」を含む一般語と姓だけの呼びかけ。
	pos("kun-minutes", role, "○議長（"+full(0, "")+"君）　ただいまから会議を開きます。")
	pos("kun-minutes", role, "○副議長（"+full(1, "")+"君）　"+full(2, "")+"君。")
	pos("kun-minutes", role, "○"+full(3, "")+"君　ただいま議題となりました法律案について御説明します。")
	pos("kun-minutes", role, "　　〔国務大臣"+full(4, "")+"君登壇、拍手〕")
	pos("kun-minutes", role, "　　〔"+full(5, "")+"君登壇〕")
	pos("kun-minutes", role, "　　〔"+full(1, "")+"君起立〕")
	pos("kun-minutes", role, "日程第一　架空法案（"+full(0, "")+"君外二名提出）")
	pos("kun-minutes", role, full(1, "　")+"君　　　"+full(2, "　　")+"君　　　"+full(3, "　")+"君")
	pos("kun-minutes", role, "総務大臣　　　"+full(4, "　　")+"君")
	neg("kun-minutes", "次の諸君を任命することについて同意を求めます。")
	neg("kun-minutes", "大河ドラマ「光る君へ」の放送にあわせた催し")
	neg("kun-minutes", n(0).sur+"君、それは違う。")
	neg("kun-minutes", "○議長（"+n(1).sur+"君）　ただいまから会議を開きます。")
	neg("kun-minutes", "暴君 として知られる王")
	// 同じ回に実測した誤検出: 協賛店一覧で番地と電話番号が並んだ数字列をカード番号（Luhn を偶然通る）・
	// 口座番号（3+4）とみなす形、様式の伏せ字のメール、催し名の「～超多様～」（高再現率）。陽性は正しい
	// 区切りのカード番号・口座番号。数字はすべて架空（Luhn の検査数字は実行時に計算する）。
	cardLike := luhnDigits("361201234567")
	neg("address-phone-run", "協賛店 架空町"+cardLike[0:1]+"-"+cardLike[1:2]+"-"+cardLike[2:4]+" "+cardLike[4:7]+"-"+cardLike[7:10]+"-"+cardLike[10:]+" 割引あり")
	// 電話番号は正しく拾い、番地 + 市外局番を口座番号として拾わないこと（陽性は電話番号だけ）。
	pos("address-phone-run", "jp-phone-number", "架空銀行 架空支店    架空町大字架空456 "+"0270-"+"00-0000  金利優遇")
	neg("address-phone-run", "メール：xxxxx@yyyyy.home.arpa")
	neg("address-phone-run", "「架空の催し～超多様～」内の展示")
	card := luhnDigits("453201234567890")
	pos("address-phone-run", "credit-card", "カード番号 "+card[0:4]+"-"+card[4:8]+"-"+card[8:12]+"-"+card[12:])
	pos("address-phone-run", "jp-bank-account", "架空銀行 架空支店 口座番号 "+"123 "+"4567")
	// 2026-11-12 の回に実測した見逃し: 大学・官公庁・企業の広報の本文で、職名・敬称・就任が氏名に直結する
	// 表記。陰性は同じ部品を含むが個人を指さない形（姓 + 職名、組織の英語名、部署名、一般語 + 敬称、故人）。
	pos("title-context", role, full(0, "")+"・架空学部教授が架空賞を受賞")
	pos("title-context", role, full(1, "　")+" 架空府大臣政務官")
	pos("title-context", role, full(2, "")+" 架空研究院 准教授 / "+full(3, "")+" 架空学院 大学院生")
	pos("title-context", role, "架空の研究成果を発表（架空学部・"+full(4, "")+" 特任助教）")
	pos("title-context", role, full(5, " ")+"（架空戦略担当大臣）")
	pos("title-context", role, "架空株式会社を設立。"+full(0, "")+"が代表取締役社長に就任")
	pos("title-context", role, "芸人の"+full(1, "")+"氏に架空大使を委嘱しました")
	pos("title-context", role, "架空研究科修士2年の"+full(2, "")+"さんがグランプリを受賞")
	pos("title-context", role, full(3, "")+"総長からのメッセージ")
	pos("title-context", role, full(2, "")+"さんが来場")
	pos("title-context", role, "架空大会で"+full(4, "")+"選手が優勝")
	pos("title-context", role, full(0, " ")+"（Taro Yamada）")
	neg("title-context", n(0).sur+"大臣・"+n(1).sur+"大臣の定例記者会見")
	neg("title-context", "架空大学（KAKUU UNIVERSITY）")
	neg("title-context", "高知さんさんテレビにて放送")
	neg("title-context", "故・"+full(3, "")+"氏をしのぶ会")
	// 会議録の指名・当選・発言者ラベル・名乗りと、本文で職名・敬称が氏名に直結する表記
	// （2026-11-13 に公開文書 2,179 件の人手確認で見つけた見逃しと誤検出。値はすべて架空）。
	const mc = "minutes-context"
	pos(mc, role, "　サンプル委員長に"+full(0, "")+"君を指名いたします。")
	pos(mc, role, "　"+full(1, "")+"君が委員長に当選した。")
	pos(mc, role, "その補欠として"+full(2, "")+"君が理事に当選した。")
	pos(mc, role, "○副市長（"+full(3, "")+"） 私からは、大きく２点お答えします。")
	pos(mc, role, "強化に向けた    ○副議長（"+n(4).sur+n(4).givenYomi+"） サンプル副市長。")
	pos(mc, role, "○教育長（"+full(5, " ")+"） お答えします。")
	pos(mc, role, "　この度、サンプル委員長に就任いたしました"+full(0, "")+"でございます。")
	pos(mc, role, "　サンプル副大臣の"+full(1, "")+"でございます。")
	pos(mc, role, "サンプル政務官を拝命いたしました"+full(2, "")+"と申します。")
	pos(mc, role, "講演会「サンプルの絵本」の"+full(3, "")+"先生に聞く")
	pos(mc, role, "サンプル大学の"+full(4, "")+"先生、ご講演ありがとうございました")
	pos(mc, role, "決算説明会で、取締役 専務執行役員 CFOの"+full(5, "")+"が、業績を説明しました。")
	pos(mc, role, "専務理事 "+full(0, "")+"／一般社団法人 サンプル協会")
	pos(mc, role, "サンプル化学系 "+full(1, "")+" 教授らの研究グループは、新しい色素を開発しました")
	pos(mc, role, "公開プレゼンテーションに"+full(2, "")+"准教授が登壇")
	pos(mc, role, full(3, " ")+" 議員")
	pos(mc, role, "起業家の"+full(4, "")+"さんなど、世界で活躍する方々をお招きします")
	pos(mc, role, "サンプル大会出場 "+full(5, "")+"さん表敬訪問")
	pos(mc, role, "この著者である"+full(0, "")+"さん、第一人者として活躍されています")
	pos(mc, role, "（本社：東京都、代表取締役社長：阿波 "+n(1).given+"、以下：サンプル社）")
	neg(mc, "委員長に"+n(0).sur+"君を指名いたします。")
	neg(mc, "サンプル課長の"+n(1).sur+"でございます。")
	neg(mc, "本日は通常国会でございます。")
	neg(mc, "担任の先生に相談してください。")
	neg(mc, "保健室の先生が対応します。")
	neg(mc, "社長の経営方針が、全社員に示されました。")
	neg(mc, "○議長（サンプル市議会） これより会議を開きます。")
	neg(mc, "専務理事 選任の件／サンプル協会")
	neg(mc, "市議会 議員")
	neg(mc, "サンプル大学の教授らの研究グループ")
	neg(mc, "主 催")
	neg(mc, "概 要")
	neg(mc, "整 備する。")
	neg(mc, "フォロー @123456789018")
	neg(mc, "喪主様名義の振込先口座のわかるもの")
	neg(mc, "施主様とのお打ち合わせ")
	// 空白区切りの姓名 + 敬称・職名・所属ほか（2026-11-14 に公開文書 7,083 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空）。
	const sh = "spaced-honorific"
	pos(sh, role, full(1, " ")+" さんサンプル県立サンプル高等学校 出身")
	pos(sh, role, "【毛筆部門・入選】 "+full(2, " ")+"さん（2年生）")
	pos(sh, role, full(3, "　")+"　君")
	pos(sh, role, "主任技術者  "+full(4, "  ")+" 氏 ")
	pos(sh, role, "建築大工の"+full(5, "　")+"さん、電気工事士の皆さん")
	pos(sh, role, "作者："+full(1, "　")+"　様　(サンプル市)")
	pos(sh, role, "サンプルセンター所長の"+full(2, " ")+" 先生よりお祝いの挨拶が述べられました")
	pos(sh, role, n(3).sur+" 架羽さんが受賞しました")
	pos(sh, role, full(4, "　")+"委員　　サンプル地区街づくり協議会相談役")
	pos(sh, role, full(5, " ")+"議員 質問資料(PDFファイル:1.6MB)")
	pos(sh, role, full(1, "  ")+"        サンプル省大臣官房総括審議官")
	pos(sh, role, full(2, " ")+"（サンプル大学） 11.超伝導")
	pos(sh, role, full(3, " ")+"（サンプル市立サンプル中学校3年生）")
	pos(sh, role, "問合せ先責任者（役職名）財務部長（氏名）"+full(4, "　")+"TEL  00-0000-0000")
	pos(sh, role, "サンプル町place（撮影："+full(5, "")+"）")
	pos(sh, role, "総合司会："+full(1, " ")+"（サンプル学会会長）")
	pos(sh, role, "質疑応答（モデレーター："+full(2, " ")+"　サンプル研究所主任研究員）")
	pos(sh, role, "2026年度入社式 "+full(3, "")+"さん来社")
	pos(sh, role, full(4, "")+"さん出演の動画を公開します")
	pos(sh, role, "（"+full(5, "")+"選手/教育学部3年）")
	pos(sh, role, "この場所における"+full(1, "")+"衆議院議員の、発言がありました")
	pos(sh, email, "ファクス00-0000-0000　電子メール"+at("corpusv2-madoguchi", "home.arpa"))
	neg(sh, "事務室 管理課長 廃棄")
	neg(sh, "取締役 監査等委員")
	neg(sh, "指名委員 監査委員")
	neg(sh, "衆議院 議院運営委員会 第29号")
	neg(sh, "写真："+n(0).sur+"社長、"+n(1).sur+"学長")
	neg(sh, "著者／発表者")
	neg(sh, n(0).sur+" 部長 様")
	neg(sh, "申請者 氏名 様式")
	neg(sh, "山口 事務所（サンプル法人）")
	neg(sh, "東 日本 様")
	neg(sh, "学 年  実施時期  サポート内容")
	neg(sh, "サンプル市  総務部  契約管財課")
	neg(sh, "場　　所　　サンプル会館（サンプル市中央区）")
	neg(sh, "お客 様 各位")
	neg(sh, "サンプル UK Ltd. の拠点名: サンプル 英国")
	neg(sh, "サンプル大学とサンプル銀行が協定書を締結 1234567...22")
	neg(sh, "※大学のアカウント（学籍番号@home.arpa）でのログインが必要です。")
	neg(sh, "大学が発行するアドレス（Sample Mail用アカウント＠home.arpa）が必要です。")
	// 活用語尾・接続の語・カタカナ語に直結する氏名ほか（2026-11-15 に公開文書 2,659 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空）。
	const pc = "prefix-context"
	pos(pc, role, "表彰式に出席する"+full(1, "")+"会長")
	pos(pc, role, "自然との調和を追求する"+full(2, "")+"氏と、建築家2名が語る")
	pos(pc, role, "「サンプルリング」を手掛けた"+full(3, "")+"氏、 世界を代表する建築家")
	pos(pc, role, "医学部の"+full(4, "")+"講師および学生が出展しました")
	pos(pc, role, "サンプル大学の研究グループ、同"+full(5, "")+"准教授、サンプル大学")
	pos(pc, role, "卒業生であり、指導士でもある"+full(1, "")+"さんが講師を担当しました")
	pos(pc, role, "婚活アドバイザー"+full(2, "")+"さんによるオンライン個別面談")
	pos(pc, role, "デフサッカー"+full(3, "")+"選手を新たにスポーツ大使に委嘱！")
	pos(pc, role, "サンプルスターズ"+full(4, "")+"監督らが本学を訪問")
	pos(pc, role, "サンプルソックス"+full(5, " ")+"選手「ボブルヘッド人形」デザイン公開")
	pos(pc, role, "記念事業　"+full(1, "")+"選手体操教室＆トークショー")
	pos(pc, role, full(2, "")+" 先生Webページ")
	pos(pc, role, full(3, " ")+" 助教（情報学研究系）とその研究チームによる論文")
	pos(pc, role, "本学工学部機械工学科の"+full(4, "")+" 教授が感謝状を授与")
	pos(pc, role, "学長 "+full(5, "")+"からのメッセージ")
	pos(pc, role, "弊社代表取締役社長・CEO "+full(1, " ")+"が「サンプル章」を受章")
	pos(pc, role, n(2).sur+"さくらさんとサンプル市長の対談動画")
	pos(pc, role, "まず、委員長の報告を求めます。農林水産委員長"+full(3, "")+"君。")
	pos(pc, role, "2012年12月21日："+full(4, " ")+" サンプル大学特別栄誉教授 フェローに選出")
	pos(pc, email, "サンプル村役場"+at("corpusv2-madoguchi", "home.arpa"))
	neg(pc, "ノーベル賞を受賞した"+n(0).sur+"栄誉教授の研究とは")
	neg(pc, "当時の"+n(1).sur+"厚生大臣が私見を述べた")
	neg(pc, "海洋研究開発機構の"+n(2).sur+"主任研究員らの研究")
	neg(pc, "世界選手権大会に出場する日本代表選手団")
	neg(pc, "プロ野球選手会が声明を発表した")
	neg(pc, "労働基準監督署の監督官が調査する")
	neg(pc, "決勝大会監督会議のお知らせ")
	neg(pc, "学長 選考会議からの報告")
	neg(pc, "会長 挨拶より")
	neg(pc, "森のくまさんと遊ぼう")
	neg(pc, "高齢のみなさんと交流しました")
	neg(pc, "出席した各委員会長")
	neg(pc, "委員長報告のとおり決するに賛成の諸君。")
	neg(pc, "○サンプル委員　日銀さんの意見は分かりましたので、次に移ります。")
	neg(pc, "この絵柄に採用したのは、「菊文様」と「波流水」。")
	neg(pc, "入力例："+at("corpusv2-taro", "home.arpa"))
	// 会議録の指名・括弧の中の氏名 + 職名ほか（2026-11-16 に公開文書 6,842 件の人手確認で見つけた見逃しと
	// 誤検出。値はすべて架空）。
	const cc = "call-context"
	pos(cc, role, "○サンプル委員長　次に、"+full(1, "")+"君。")
	pos(cc, role, "質疑の申出がありますので、順次これを許します。"+full(2, "")+"君。")
	pos(cc, role, "御異議なしと認めます。よって、"+full(3, "")+"君が委員長に御当選になりました。")
	pos(cc, role, "サンプル重工業（"+full(4, " ")+"社長）は、このたび環境報告書を発行した。")
	pos(cc, role, "サンプル薬剤師会（"+full(5, "")+"会長）は、協定を締結しました。")
	pos(cc, role, "第99代会長（"+full(1, "")+"名誉会員）を議長とする有識者会議を設立しました。")
	pos(cc, role, "壇上で式辞を述べる"+full(2, "")+"町長")
	pos(cc, role, "児童にあいさつする"+full(3, "")+"校長")
	pos(cc, role, "サンプル生産協議会 "+full(4, "")+"氏より、学校給食用の米が贈られました。")
	pos(cc, role, "○議長（伊吹"+n(0).given+"君）　起立多数。よって、本案は可決いたしました。")
	pos(cc, role, "　　　　　　北側　"+n(2).given+"君")
	pos(cc, "jp-birthdate", "プロフィール\n1964年2月1日生まれ、東京都出身。") // jp-pii-detector:ignore（合成ケース。検査用数字が合う架空の値）
	pos(cc, "jp-my-number", "個人番号 2015-0612-1014")         // jp-pii-detector:ignore（合成ケース。検査用数字が合う架空の値）
	neg(cc, "本件は承認すべきものと決するに賛成の諸君。")
	neg(cc, "○サンプル委員長　次に、"+n(1).sur+"君。")
	neg(cc, "　　　委員長　"+n(2).sur+"君")
	neg(cc, "　　　理事　　"+n(3).given+"君")
	neg(cc, "○議長（諸君）　静粛に願います。")
	neg(cc, "サンプル協会（全国市議会議長）からの要望")
	neg(cc, "会議に出席した各町内会長")
	neg(cc, "研修に参加した小学校長")
	neg(cc, "協定書に署名をする"+n(1).sur+"本部長（左）")
	neg(cc, "憲法担当の当時の"+n(2).sur+"第一部長らが答弁した")
	neg(cc, "文科省さんは、ここまでの質問ですので、退席されて結構です。")
	neg(cc, "運送業一般にそうでございますが、荷主さんに対してなかなか言えない。")
	neg(cc, "【医療機関様】　予防接種　実施要領等")
	neg(cc, "地域家電店様などお問合せをお待ちしています。")
	neg(cc, "首都圏さんりくサンプル人会")
	neg(cc, "史跡サンプル安東氏城館跡環境整備計画策定委員会設置要綱")
	neg(cc, "生年月日\n明治元年1月20日")
	neg(cc, "初期パスワード（1964年2月1日生まれの場合）")
	neg(cc, "https://example.jp/kyouiku/2015-0612-1014.pdf")
	// 職名に直結した氏名・名乗り・中黒 + 政党の職名・前/元 + 職名ほか（2026-11-17 に公開文書 8,699 件の
	// 人手確認で見つけた見逃しと誤検出。値はすべて架空）。
	const pc2 = "post-context"
	pos(pc2, role, "この際、発言を求められております。これを許します。内閣総理大臣"+full(1, "")+"君。")
	pos(pc2, role, "サンプル市長の"+full(2, "")+"です。")
	pos(pc2, role, "サンプル選挙区から出馬した"+full(3, "")+"・党代表は、２位当選を果たした。")
	pos(pc2, role, "この町は"+full(4, "")+"前首相の出身地としても知られています。")
	pos(pc2, role, "記念講演は"+full(5, "")+"元知事が務めました。")
	pos(pc2, role, "訳・解説　"+full(4, "")+"（人文学部文化学科准教授）")
	pos(pc2, role, "令和3年度サンプル大学国際学部教授"+full(1, "")+"さん実施報告")
	pos(pc2, role, "○"+n(0).sur+"まさみ君　サンプル党の"+n(0).sur+"です。")
	pos(pc2, role, "　質疑を続けます。"+n(2).sur+"ただし君。")
	pos(pc2, role, "○国務大臣（伊吹淳君）　お答えいたします。")
	pos(pc2, "person-name", "氏名: "+full(1, " "))
	pos(pc2, "jp-kaigo-insurance", "介護保険被保険者番号 0000123456")                              // jp-pii-detector:ignore（合成ケース。架空の値）
	pos(pc2, "jp-my-number", "個人番号　123456789018　555012345676　777000111222　888000999114") // jp-pii-detector:ignore（合成ケース。検査用数字が合う架空の値）
	neg(pc2, "これを許します。内閣総理大臣"+n(0).sur+"君。")
	neg(pc2, "会長の出身地です。")
	neg(pc2, "市長の定例会見です。")
	neg(pc2, "自民・党代表は、会見で述べた。")
	neg(pc2, "歴代市長・議員の一覧")
	neg(pc2, "当時の現職前知事が出席した。")
	neg(pc2, "資料　参考文献（サンプル大学教授）")
	neg(pc2, "○委員長（"+n(0).sur+"君）　次に移ります。")
	neg(pc2, "氏名: 札幌 花子")
	neg(pc2, "氏名\n\n千代田 太郎")
	neg(pc2, "介護保険事業者　サンプル県指定№2471200192")
	neg(pc2, "当選番号　123456789018　555012345670　777000111220　888000999110　100000000000")
	neg(pc2, "モデル園として、サンプル東保育園様にご参画いただいております。")
	neg(pc2, "工事関係・事業所様へ")
	neg(pc2, "本日の食材は、"+n(0).sur+"農園さんの「キャベツ」です。")
	// 読みがなの括弧・職名に続く字間を空けた氏名・所属 + 職名の行ほか（2026-11-18 に公開文書 4,198 件の
	// 人手確認で見つけた見逃しと誤検出。値はすべて架空）。
	const rc = "reading-context"
	spaced := func(i int, gap string) string {
		return strings.Join(strings.Split(n(i).sur+n(i).given, ""), gap)
	}
	pos(rc, role, "女子レスリングの"+full(1, "")+"（"+n(1).surYomi+" "+n(1).givenYomi+"）選手採用のお知らせ")
	pos(rc, role, full(2, " ")+"（"+n(2).surYomi+"・"+n(2).givenYomi+"） 作")
	pos(rc, role, "代表理事を務める、"+n(1).sur+"架空斗（"+n(1).surYomi+"かくと）さんです。")
	pos(rc, role, "同校3年の"+full(3, "")+"（"+n(3).givenYomi+"）さんが出場します。")
	pos(rc, role, "           問合せ先 代表取締役副社長執行役員 "+spaced(0, " "))
	pos(rc, role, "同訴訟代理人弁護士             "+spaced(2, "    "))
	pos(rc, role, " 取締役         "+spaced(5, "   ")+"   サンプル株式会社代表取締役社長")
	pos(rc, role, full(0, "　")+"　　　医学研究科　教授（1987-2014）")
	pos(rc, role, full(2, "")+" 医学部教授（サンプル学講座）が受賞しました。")
	pos(rc, role, "サンプル大学名誉教授の"+n(1).sur+"佰太郎氏をお迎えし、講演会を開きます。")
	pos(rc, role, "著者・"+n(4).sur+"架空子氏の講演会開催")
	pos(rc, role, "我が党の"+full(0, "")+"代表が、質問をしました。")
	pos(rc, role, "本校2年生『"+full(1, "　")+"』さんが出場しました。")
	pos(rc, role, "スペシャルムービー（"+full(2, "")+"さん主演）公開")
	pos(rc, role, "NPO法人サンプル　所長　"+n(0).sur+"ゆみ子氏")
	pos(rc, role, "　　問合せ先責任者　　社長室 "+n(0).sur+" 匡")
	pos(rc, "jp-my-number", "マイナンバー 1234 5678 9018") // jp-pii-detector:ignore（合成ケース。検査用数字が合う架空の値）
	neg(rc, "第２回地域通貨「杉小判（すぎこばん）」配布について")
	neg(rc, "サンプル資料館（さんぷるしりょうかん）")
	neg(rc, "（１）    取 締 役 会 決 議 日       2026 年 11 月 12 日")
	neg(rc, "     21,741        長 期 借 入 金          19,984")
	neg(rc, "  役   職      氏   名     就任年月日")
	neg(rc, "文学部　日本文学科　教授　一覧")
	neg(rc, "愛知県代表として出場します。")
	neg(rc, "伝説の元日本代表が直接指導します。")
	neg(rc, n(0).sur+"公明代表が、会見で述べた。")
	neg(rc, "会長 "+n(0).sur+"より様")
	neg(rc, "300 450 600 1234 5678 9018") // jp-pii-detector:ignore（合成ケース。数値の並び）
	neg(rc, "今回の改革において、農協さんの名誉のためにも申し上げます。")
	neg(rc, "サンプル証券取引所様の上場インタビューに掲載されました。")
	neg(rc, "寸劇で学ぶ入門講座～花子さんのみちしるべ～を開催します")
	// 氏名に直結する職名・空白区切りの氏名 + 職名ほか（2026-11-19 に公開文書 4,541 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空）。
	const kc = "rank-context"
	pos(kc, role, "サンプル賞レポート 2016 "+full(0, "")+"栄誉教授 | サンプル大学")
	pos(kc, role, "優秀表彰を受賞("+full(2, "")+"教授、"+full(3, "")+"技師)")
	pos(kc, role, "【新館ができるまで】"+full(3, "")+"課長インタビュー記事を公開しました")
	pos(kc, role, "循環器内科学の"+full(2, "")+"診療講師らの研究グループは、")
	pos(kc, role, "副センター長の"+full(4, " ")+"特任准教授が訪問しました。")
	pos(kc, role, "当日は"+full(5, " ")+"学長の代理として出席しました。")
	pos(kc, role, "サンプル大地域総合学部准教授 "+full(2, "")+"（サンプル市）")
	pos(kc, role, "サンプル製菓株式会社（サンプル県サンプル市、代表取締役社長・"+full(0, " ")+"）は、新商品を発売します。")
	pos(kc, role, "左：サンプル社 広報、右：サンプル製薬 社長兼CEO "+full(1, ""))
	pos(kc, role, "経営学部の"+n(3).sur+"架空斗教授が「サンプル賞」に入賞")
	pos(kc, role, "○議長（"+n(2).sur+"　彰君）　　これにて本日の会議を閉じます。")
	pos(kc, "jp-pension-number", "基礎年金番号 1234-567890 https://example.jp/nenkin") // jp-pii-detector:ignore（合成ケース。架空の値）
	pos(kc, "jp-birthdate", "生年月日：1985年1月2日")                                    // jp-pii-detector:ignore（合成ケース。架空の値）
	neg(kc, "総務部長、企画課長及び財政課長が出席した。")
	neg(kc, "市民生活部長（兼）危機管理室長")
	neg(kc, "憲法担当の当時の"+n(2).sur+"第二課長らが答弁した")
	neg(kc, "与党も野党もないんだということを"+n(2).sur+"本部長を中心に確認させていただいた")
	neg(kc, n(0).sur+"栄誉教授の講演会を開催します。")
	neg(kc, "医学部の特任教授が講演します。")
	neg(kc, "大学の客員准教授らが参加しました。")
	neg(kc, "代表取締役社長・最高経営責任者）を選任しました。")
	neg(kc, "社長兼CEO 就任のお知らせ")
	neg(kc, "准教授 募集要項（任期付き）")
	neg(kc, "第3章 国民年金,https://data.example.jp/dataset/231002_1300050000_01/resource/x")                    // jp-pii-detector:ignore（合成ケース。URL の中の数字）
	neg(kc, "a,221007,サンプル市,介護保険サービス提供事業者一覧,,ja,https://data.example.jp/dataset/221007-1748247124,,介護保険課") // jp-pii-detector:ignore（合成ケース。URL の中の数字）
	pos(kc, "jp-phone-number", "保険証の発行。給付係 0476-33-4464 0476-42-8901")                                     // jp-pii-detector:ignore（合成ケース。架空の電話番号。健康保険の番号としては報告しない）
	neg(kc, "発生年月日：2025年11月22日")
	neg(kc, "お知らせ(サンプル感染症学会様用)")
	neg(kc, "サンプル設計が二〇％以上総研さんにお支払いをされているという事実")
	neg(kc, "2025-10-06,十五夜さんの大綱引き,4980")
	neg(kc, "サンプル校区：大字千里、大字飯氏")
	// 括弧の役職の見出し + 読点区切りの氏名ほか（2026-11-20 に公開文書 6,129 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空）。
	const lc = "list-context"
	pos(lc, role, "         ｛評議員｝ "+full(0, "")+"、"+full(1, "")+"、"+full(2, "")+"、"+full(3, "")+"、")
	pos(lc, role, "【理事】"+full(4, "")+"、"+full(5, "")+"、"+full(0, ""))
	pos(lc, role, "理事　"+full(1, "")+"（サンプルライン株式会社代表取締役社長）")
	pos(lc, role, "監事　"+full(2, "")+"（一般社団法人サンプル協会専務理事）")
	pos(lc, role, "サンプル県庁では"+full(0, "")+"鳥取県知事、")
	pos(lc, role, "市役所では"+full(1, "")+"鳥取市長を表敬訪問し、")
	pos(lc, role, "令和8年11月17日（火曜）、"+full(4, "")+"港区長が記者発表を行いました")
	pos(lc, role, "学校法人サンプル学園理事長に"+full(3, " ")+"（健應）が就任")
	pos(lc, role, "サンプル文化センターで、サンプル大学 特任准教授 "+full(4, " ")+"...")
	pos(lc, role, "建築学部 建築学科 特別レクチャー "+full(5, "")+"氏")
	pos(lc, "jp-kaigo-insurance", "介護保険 被保険者番号 1748247124") // jp-pii-detector:ignore（合成ケース。架空の値）
	neg(lc, "｛会員｝ 東京都、大阪府、北海道、福岡県、")
	neg(lc, "【委員】総務部会、企画部会、広報部会")
	neg(lc, "評議員、理事、監事の選任について、")
	neg(lc, "理事 就任挨拶（令和8年度）")
	neg(lc, "歴代鳥取県知事、歴代鳥取市長の一覧")
	neg(lc, "前鳥取市長を表敬訪問しました。")
	neg(lc, "理事長に就任しました。")
	neg(lc, "理事長に新体制が就任する予定です。")
	neg(lc, "特任准教授 募集 要項...")
	neg(lc, "特別レクチャー 開催案内")
	neg(lc, "795,5,サンプル市,介護保険サービス提供事業者一覧,介護保険サービス提供事業者一覧（平成26年度）,221007_1748247124,x") // jp-pii-detector:ignore（合成ケース。データセットの ID）
	neg(lc, "12,国民年金の加入者数,231002_1300050000,y")                                        // jp-pii-detector:ignore（合成ケース。データセットの ID）
	neg(lc, "宅建免許番号 古物営業許可 サンプル県公安委員会 第304360809505号")                                 // jp-pii-detector:ignore（合成ケース。架空の許可番号）
	neg(lc, "R08/04,42005,丸干さんま,0,*合計*,29.5,27410")
	neg(lc, "先輩諸氏が長年にわたって築き上げてこられた歴史と伝統を受け継ぎ、")
	neg(lc, "会員諸氏のより充実した学術活動により、")
	neg(lc, "今朝は、八百屋さんが大きく育ったすいかを届けてくれました。")
	neg(lc, "Before: 〇〇〇@example.ac.jp After: 〇〇〇@ms.example.ac.jp")
	// 行末・空白・括弧に続く敬称付きの氏名ほか（2026-11-21 に公開文書 15,575 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空）。
	const hc = "honorific-context"
	pos(hc, role, "国際文化学科2年　"+full(0, "")+"さん")
	pos(hc, role, "3年 "+full(1, "")+"さん")
	pos(hc, role, "講　師　　"+full(2, "")+"　氏")
	pos(hc, role, "研究内容説明・"+full(3, "")+"氏")
	pos(hc, role, "【観劇日誌】"+full(4, "")+"さん「ことばの重さ」を掲載しました")
	pos(hc, role, "録音技師　"+full(5, "")+"さんトークショー")
	pos(hc, role, "サンプルインテリジェンス 代表 "+full(0, "")+"が特集に掲載されました")
	pos(hc, role, "サンプル株式会社 ブランディングチーム 部長 "+full(1, " ")+"のコメント")
	pos(hc, role, "サンプル市長　"+full(2, "")+"様")
	pos(hc, role, "このたび、サンプル法人理事長・"+full(3, "")+"の新刊が出版されます。")
	pos(hc, role, "【受付終了】絵本作家"+full(4, "")+"さんとみんなでつくる大きな絵")
	pos(hc, role, "【1月13日（水）】"+full(5, " ")+"特別任用教授 最終講義")
	pos(hc, role, full(0, " ")+" 教授 (サンプル ヨミ)")
	neg(hc, "○"+n(1).sur+"国務大臣　根本的には、国際競争力が非常に落ちている。")
	neg(hc, "部長 会議室の予約について")
	neg(hc, "代表 取締役が出席しました")
	neg(hc, "会長・副会長の選任について")
	neg(hc, "特別任用教授 募集要項")
	neg(hc, "名誉会長・"+full(2, "")+"が、92歳にて永眠しました。")
	neg(hc, "記入欄の氏名は楷書で書いてください")
	neg(hc, "サンプルソフト、サンプル自動織機様のAI自動補正システムの構築を支援")
	neg(hc, "特約店様向け情報")
	neg(hc, "製造業様向けDXサービス　カタログ")
	neg(hc, "【地域共創】サンプル市消防局様の事例を公開しました")
	neg(hc, "法定代理人様のご署名が必要です")
	neg(hc, "世帯主様あてに通知をお送りします")
	neg(hc, "連絡方法は、学園指定アドレス（ドメインが@example.ac.jp）のみを使用します。")

	// 所属・役員の職名に直結する氏名ほか（2026-11-22 に公開文書 7,736 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空）。
	const ac = "affil-context"
	pos(ac, role, "行動情報科学研究室（"+full(0, "")+"情報科学科教授）に所属した学生が提案しました。")
	pos(ac, role, "研究チーム（"+full(1, "")+"理工学研究科准教授）が発表")
	pos(ac, role, "委員"+full(2, "")+"君辞任につき、その補欠として")
	pos(ac, role, "の補欠として"+full(3, "")+"君及び"+full(4, "")+"君が議長の指名で委員に選任された。")
	pos(ac, role, "[就任]"+full(5, "　")+"( サンプル医科大学　医学部・大学院医学研究科　病理学講座機能病態学分野 教授 )")
	pos(ac, role, "サンプル医療センター（サンプル市中央区　理事長・院長　"+full(0, "")+"）と覚書を締結いたしました。")
	pos(ac, role, "サンプルセンター（院長　"+full(1, "")+"）と協定を結びました。")
	pos(ac, role, "カンファレンスにおいて、当社 "+full(2, " ")+"が登壇することをお知らせいたします。")
	pos(ac, role, "Webメディアに、当社社長の"+full(3, "")+"のインタビュー記事が掲載されました。")
	pos(ac, role, "事業の支援をしていただいているサンプルクラブの"+full(4, "")+"常務理事にも同行いただいた")
	pos(ac, role, "    （就任） 理事（理事長）            "+full(5, " ")+"（重任）")
	pos(ac, role, "対談"+full(0, "")+"様")
	pos(ac, role, "◎"+full(1, "　")+"　（元　サンプル県農林総合研究センター所長）")
	pos(ac, role, "農業環境部門  　"+full(2, "　")+"　（サンプル工学会専務理事）")
	pos(ac, role, "　"+full(3, "　")+"　（サンプル園芸農業協同組合連合会技術主管）")
	neg(ac, "（山形大学名誉教授）")
	neg(ac, "研究所所長（元山形大学農学部教授）　講演")
	neg(ac, "初代社長の"+full(4, "")+"が掲げた創業の精神に則り")
	neg(ac, "第二代所長の"+full(5, "")+"が編集にあたった業績集")
	neg(ac, "◎該当なし　（理事）")
	neg(ac, "共同研究（山口大学工学部教授）の成果")
	neg(ac, "（情報科学科教授）")
	neg(ac, "委員長の選任について")
	neg(ac, "当社 代表 取締役が出席しました")
	neg(ac, "社長の交代理由は次のとおりです。")
	neg(ac, "会長の選任方法を定める。")
	neg(ac, "理事（非常勤） 募集（新任）")
	neg(ac, "事務局の常務理事会資料")
	neg(ac, "【訃報】サンプル市長   "+full(1, " ")+"の逝去について")
	neg(ac, " (１) 氏  名："+full(2, " ")+"（享年７３歳）")
	neg(ac, "内容記述: 110007123450")
	neg(ac, "貸主様・借主様 | 賃貸ご検討中のお客様")
	neg(ac, "・施設様のニーズに合わせたシステム環境の構築が可能です")
	neg(ac, "院長がおっしゃったとおり、看護婦さんたちの評判がとてもいいんです。")
	neg(ac, "この地は毛利氏の支配下にあった。")
	neg(ac, "1．今川氏・織田氏の系譜")

	// 自分の組織を指す語・職名・クレジットに続く氏名ほか（2026-11-23 に公開文書 8,396 件の人手確認で
	// 見つけた見逃しと誤検出。値はすべて架空）。
	const sc = "selforg-context"
	pos(sc, role, "『サンプル新報』の特集に本学 "+full(0, "")+"教授のコメントが掲載されました")
	pos(sc, role, "問合せ先責任者（役職名）経理部長                    （氏名）"+full(1, " "))
	pos(sc, role, "代表者          （役職名） 代表取締役社長                     （氏名）椛 力斗")
	pos(sc, role, "サンプル流家元 "+full(2, "")+"先生×"+full(3, "")+"対談より")
	pos(sc, role, "第一部では、当院の"+full(4, "")+"医師が『肩こりのお話』の講演を行いました")
	pos(sc, role, "テレビ番組「サンプル特集」に"+full(5, "")+"医師が出演")
	pos(sc, role, "トップ > 医師紹介 > "+full(0, "　"))
	pos(sc, role+",jp-phone-number", "採用担当連絡先 "+full(1, "　")+"(090-1234-5678)") // jp-pii-detector:ignore（合成ケース。架空の携帯番号）
	pos(sc, role, "委員長　"+full(2, "　"))
	pos(sc, role, "担当者：地域連携室看護師長　"+full(3, ""))
	pos(sc, role, "看護部長 "+full(4, ""))
	pos(sc, role, "監修"+full(5, " "))
	pos(sc, role, "内科外来担当"+full(0, " "))
	pos(sc, role, full(1, "")+" 情報調査部長")
	neg(sc, "本学 情報工学教授の公募について")
	neg(sc, "（役職名）経理部長 （氏名）")
	neg(sc, "担当医師のご紹介")
	neg(sc, "産業医師会のお知らせ")
	neg(sc, "トップ > 医師紹介 > 外来 担当")
	neg(sc, "委員長　挨拶")
	neg(sc, "総務部長 挨拶要旨")
	neg(sc, "監修 サンプル 大学")
	neg(sc, "新製品 開発部長")
	neg(sc, "性別：オス 誕生日：2011年3月10日")
	neg(sc, "・新郎様・新婦様入場体験")
	neg(sc, "○委員長　右四氏の御報告に対しましては、申合せによりまして質疑を行います")
	neg(sc, "多くは軽い症状で済みますが、喘息様の症状を呈することもあります")
	neg(sc, "この社は渡来氏族が信仰したと伝わります。")
	neg(sc, "毛利氏の歴史")
	pos(sc, "jp-phone-number", "ファクス番号：(03)1234-5678")  // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(sc, "jp-phone-number", "ファックス番号 (03)1234-5678") // jp-pii-detector:ignore（合成ケース。架空の番号）
	neg(sc, "受付番号：(03)1234-5678")                       // jp-pii-detector:ignore（合成ケース。架空の番号）

	// 催し・名簿・役員紹介の中の氏名ほか（2026-11-24 に公開文書 7,564 件の人手確認で見つけた見逃しと
	// 誤検出。値はすべて架空）。
	const ec = "event-context"
	pos(ec, role, "10/25 (日) "+full(0, "")+"先生サイン会のお知らせ【駅前店】")
	pos(ec, role, full(1, "")+"先生卒寿を祝う会（2022.12.10)")
	pos(ec, role, "広報委員長　"+full(2, "　"))
	pos(ec, role, "サンプル専門医（小児科）　"+full(3, " ")+" 医師")
	pos(ec, role, "消化器内科　"+full(4, "　")+"　医長")
	pos(ec, role, "・"+full(5, "")+" 先生　・"+full(0, "")+" 先生")
	pos(ec, role, full(1, "")+"　委員（サンプル大学短期大学部教授）")
	pos(ec, role, full(2, "　")+"　委員（政策シンクタンクサンプル総研研究顧問")
	pos(ec, role, "とサンプル総合研究所"+full(3, "")+"社長（当時）の会見の場でも、大きな期待が寄せられた")
	pos(ec, role, "院長："+full(4, " "))
	pos(ec, role, "副院長："+full(5, ""))
	pos(ec, role, "執筆に携わったのが、文学部日本学科の"+full(0, "")+"講師です。現場を経験した後")
	pos(ec, role, "企画担当委員 "+full(1, "")+"（サンプル大学），"+full(2, "")+"（サンプル工業大学）")
	pos(ec, role, full(3, "")+"氏（サンプル文化財研究所）")
	pos(ec, role, "「健康サイト」に総合センター "+full(4, " ")+"医師の記事が掲載されました")
	pos(ec, role, "サンプル協会　理事長　"+full(5, "")+"　（サンプル流四世家元）")
	pos(ec, role, full(0, " ")+" 総監督")
	neg(ec, "担任の先生サイン会")
	neg(ec, "総務委員長　報告 事項")
	neg(ec, "外来 担当 医師")
	neg(ec, "検討会　委員（サンプル大学教授）")
	neg(ec, "サンプル銀行取締役会長の挨拶")
	neg(ec, "院長：外来 担当")
	neg(ec, "所長：挨拶要旨")
	neg(ec, "担当の特任講師です。")
	neg(ec, "石川県立（サンプル大学）")
	neg(ec, "理事長　挨拶要旨　（令和8年）")
	neg(ec, "男子 女子 監督")
	neg(ec, "キャリア支援課、"+full(1, "")+"さん（仮名）①")
	neg(ec, "相談に来た"+full(2, "")+"氏（仮名）は")
	neg(ec, full(3, "")+"さんを偲んで（３・完結編）")
	neg(ec, "名前：山北町")
	neg(ec, "代理店様が同システムから直接アクセスできます")
	neg(ec, "新婚さんはおトクなサービスが受けられます")
	neg(ec, "（優良さんぱいナビ）")
	neg(ec, "CSR活動 | 出雲殿グループ 【公式サイト】")
	neg(ec, "●拾九間長屋・松浦氏屋敷の燻蒸業務のお知らせ")
	neg(ec, "【講演会】鎌倉北条氏と南宋禅林")

	// 就任・写真の説明・次第の中の氏名ほか（2026-11-25 に公開文書 8,083 件の人手確認で見つけた見逃しと
	// 誤検出。値はすべて架空）。
	const apc = "appoint-context"
	pos(apc, role, full(0, "")+"が社長就任。社内改革を推進。")
	pos(apc, role, "2020年4月 "+full(1, "")+"氏が代表取締役社長に就任")
	pos(apc, role, "2016(平成28)年 5月　取締役交代　"+full(2, "")+"社長就任")
	pos(apc, role, "2018年度より、サンプル町内会長に就任した"+full(3, "")+"です。")
	pos(apc, role, "サンプル研究所の"+full(4, "")+"招へい教授、同研究所の"+full(5, "")+"特任准教授（常勤）")
	pos(apc, role, "2024.12.01お知らせ12月1日 新院長："+full(0, "")+" 先生・就任")
	pos(apc, role, "新院長："+full(1, ""))
	pos(apc, role, "報告："+full(2, "")+"氏")
	pos(apc, role, "講演："+full(3, " ")+"氏")
	pos(apc, role, "（左："+full(4, "")+" 代表取締役 、中央："+full(5, "")+"市長）")
	pos(apc, role, "右： 当社 "+full(0, "")+"代表取締役社長兼 CEO")
	pos(apc, role, "                             学校長 "+full(1, " ")+"                          ・   ")
	pos(apc, role, "本学サンプル学部の"+full(2, "")+"特命教授らの共同研究グループが")
	neg(apc, "前副社長が社長就任")
	neg(apc, "新会社社長就任のお知らせ")
	neg(apc, "会長に就任した当時の方針です")
	neg(apc, "院長 外来 担当")
	neg(apc, "会長 挨拶 要旨")
	neg(apc, "左：東京本社 取締役会")
	neg(apc, "報告：令和八年度事業計画")
	neg(apc, "当社 代表取締役社長")
	neg(apc, "未就園児さん向けのイベントも開催しています。")
	neg(apc, "【ミニ企画展】大工さんの記録")
	neg(apc, "寮長寮母さんが住み込みでしっかりサポート")
	neg(apc, "ピアトレーニングの依頼と実施（幹事様向け）")
	neg(apc, "詩のワークショップ　詩人さんめがね")
	neg(apc, "外題は「近江源氏先陣館盛綱陣屋の段」")
	neg(apc, "甲斐源氏の祖として知られている")
	neg(apc, "  ⑤ 介護保険指定番号 サンプル 3810528145 号") // jp-pii-detector:ignore（合成ケース。架空の番号）
	neg(apc, "被保険者 26,7,9.027777778,26.92307692,18.08066759,4.867872045")
	neg(apc, "2020年7月6日　26日前　日本郵便の皆さん")

	// 判決書の署名・旧字体の名・登壇の注記・副詞に続く敬称（2026-11-26 に公開文書 1,538 件の人手確認で
	// 見つけた見逃しと範囲の誤り。値はすべて架空）。
	const sig = "signature-context"
	pos(sig, role, "              裁判官           "+spaced(0, "   "))
	pos(sig, role, "         裁判長裁判官            "+spaced(1, "   "))
	pos(sig, role, "             裁判官           "+spaced(2, "       "))
	pos(sig, role, "                裁判官           "+strings.Join(strings.Split(n(3).sur, ""), "   ")+"   朔       東")
	pos(sig, role, "○議長（"+n(0).sur+"豐一君）　御異議ないと認めます。")
	pos(sig, role, "○政府委員（"+n(1).sur+"德次君）　お答えいたします。")
	pos(sig, role, "　　　　〔"+n(2).sur+"朔東君登壇〕")
	pos(sig, "person-name-high-recall", "○架空国務大臣　多分"+n(3).sur+"さんは御承知で言っておられる")
	pos(sig, "person-name-high-recall", "大体"+n(4).sur+"さんのおつしやるところでは")
	pos(sig, "person-name-high-recall", "政治家"+n(5).sur+"さんを信頼する")
	neg(sig, " この判決は裁判官全員一致の意見によるものである。")
	neg(sig, "              裁判官           全   員   一   致")
	neg(sig, "              裁判官           退       官")
	neg(sig, "              裁判官           氏   名   省   略")
	neg(sig, "         裁判長裁判官            公   判   中")
	neg(sig, "　　　　〔議長退席、副議長着席〕")
	neg(sig, "　　　〔国務大臣登壇、拍手〕")
	neg(sig, "院長 學校 醫療")
	neg(sig, "現在さんぽ中です")
	neg(sig, "本日様々なイベントを開催")

	// 会議録の本文の「<氏名>君」、判決書の本文の「裁判官<氏名>」、〒 の直後の住所・郵便番号（2026-11-27 に
	// 公開文書 1,439 件の人手確認で見つけた見逃し。値はすべて架空。郵便番号は 000-0000（未割当）か、実在するが個人を指さない番号）。
	const kic = "kun-inline-context"
	pos(kic, role, "本日は、まず民主党・無所属クラブの"+full(0, "")+"君、次に架空党の議員の順序で行います。")
	pos(kic, role, "架空法律案につきまして、"+full(1, "")+"君外八名提出の案の趣旨の説明がございます。")
	pos(kic, role, "それでは、理事に"+full(2, "")+"君を指名いたします。")
	pos(kic, role, "○委員長（架空君）　"+full(3, "")+"君、時間が来ております。")
	pos(kic, role, "この決定は裁判官"+full(4, "")+"の少数意見があるほか、裁判官全員一致の意見である。")
	pos(kic, role, "この判決は、論旨第一点に対する裁判官架空同"+full(5, "")+"の少数意見を除くほか")
	neg(kic, "この判決は裁判官全員一致の意見である。")
	neg(kic, "国歌君が代を斉唱し、諸君の健闘を祈る。")
	neg(kic, "次に、"+n(0).sur+"君、どうぞ。")
	neg(kic, "同社の"+n(1).sur+"君の報告によれば、")
	neg(kic, "裁判官の意見は、次のとおりである。")
	const pa = "postal-address-context"
	pos(pa, "jp-postal-code", "〒100-0001 千葉県架空郡架空町架空12") // jp-pii-detector:ignore（合成ケース。実在の郵便番号だが個人を指さない）
	pos(pa, "jp-address", "〒000-0000　大分市架空新町1番1号")       // jp-pii-detector:ignore（合成ケース）
	pos(pa, "jp-address", "所在地：〒000-0000 富山市架空1234")     // jp-pii-detector:ignore（合成ケース）
	pos(pa, "jp-address", "〒000-0000 千葉県佐倉市架空寺町12")      // jp-pii-detector:ignore（合成ケース）
	neg(pa, "〒000-0000 千代田区役所 2024年")                    // jp-pii-detector:ignore（合成ケース）
	neg(pa, "〒000-0000 市町村合計12")                         // jp-pii-detector:ignore（合成ケース）
	neg(pa, "合計 1500千円（前年度 1200 千円）")
	neg(pa, "見込み 1,200 千人")

	// 「*」に置き換えたメールアドレス、名簿・本文・一覧・問い合わせ先・見出しの氏名、「の」でつないだ番地
	// （2026-11-28 に公開文書 1,401 件の人手確認で見つけた見逃しと誤検出。値はすべて架空。メールのドメインは
	// 登録できない home.arpa、郵便番号は 000-0000（未割当））。
	const orc = "obfuscated-roster-context"
	pos(orc, email, "E-mail: kakuu-seminar*mail.home.arpa（*を@に置き換えてください）") // jp-pii-detector:ignore（合成ケース）
	pos(orc, email, "メール：soudan＊kakuu.home.arpa（「＊」を「＠」に置き換えてください）")       // jp-pii-detector:ignore（合成ケース）
	pos(orc, role, "　　　　"+n(6).sur+"はなこ君　　　　"+full(7, "　")+"君")
	pos(orc, role, "次に架空電力株式会社副社長"+full(8, "")+"君に願います。")
	pos(orc, role, "研究代表者　"+full(9, "")+"（架空研究部長）")
	pos(orc, role, "架空工業協会 広報部 "+full(10, " ")+" TEL：（代表へ）")
	pos(orc, role, "架空グループ　会長 兼 社長 CEO　"+full(11, "")+"メッセージ")
	pos(orc, "jp-address", "〒000-0000　東京都日野市架空1の12の1") // jp-pii-detector:ignore（合成ケース）
	neg(orc, "kakuu*kakuu.home.arpa")                  // jp-pii-detector:ignore（合成ケース）
	neg(orc, "xxxxx*yyyyy.jp（*を@に置き換えてください）")
	neg(orc, "次に副社長架空君に願います。")
	neg(orc, "代表者氏名（ふりがな）を記入")
	neg(orc, "総務課 企画 調整 TEL（内線）")
	neg(orc, "氏名 番号 花子")
	neg(orc, "27210201001,627,枚方市架空町１丁目,344,283,403") // jp-pii-detector:ignore（合成ケース）
	neg(orc, "横手市立さんない保育園運営事業")

	// 括弧付きの at・記号に置き換えたメールアドレス、改ページ文字で始まる行、会議録のカタカナの名
	// （2026-11-29 に公開文書 1,469 件の人手確認で見つけた見逃しと誤検出。値はすべて架空。メールのドメインは
	// 登録できない home.arpa）。
	const bak = "bracket-at-kana-kun-context"
	pos(bak, email, "Email：kakuu-lab［at］kakuu-u.home.arpa")                       // jp-pii-detector:ignore（合成ケース）
	pos(bak, email, "MAIL：koho[at]kakuu.home.arpa")                               // jp-pii-detector:ignore（合成ケース）
	pos(bak, email, "メール：soumu（アットマーク）kakuu.home.arpa")                           // jp-pii-detector:ignore（合成ケース）
	pos(bak, email, "電子メールアドレス: nyushi●staff.kakuu-u.home.arpa（●を＠に変換してください）")    // jp-pii-detector:ignore（合成ケース）
	pos(bak, email, "kakuu★kakuu.home.arpa （★は半角＠）")                              // jp-pii-detector:ignore（合成ケース）
	pos(bak, email, "E-mail kenkyu2＊kakuu.home.arpa（注）メールアドレスは、「@」を「＊」に置換しています。") // jp-pii-detector:ignore（合成ケース）
	pos(bak, role, "\f裁判官        "+n(0).sur[:3]+"   "+n(0).sur[3:]+"   "+n(0).given[:3]+"   "+n(0).given[3:])
	pos(bak, role, "○"+n(1).sur+"タケ子君　大臣、お尋ねします。")
	pos(bak, role, "○委員長（"+n(2).sur+"ギン子君）　御異議ないと認めます。")
	pos(bak, role, "　　　　"+n(3).sur+"　スミ君　　　　"+full(4, "　")+"君")
	neg(bak, "Mail：abc★kakuu.home.arpa")          // jp-pii-detector:ignore（合成ケース）
	neg(bak, "abc●kakuu.home.arpa（★を＠に変換してください）") // jp-pii-detector:ignore（合成ケース）
	neg(bak, "xxxxx[at]yyyyy.jp")
	neg(bak, "look [at] the results.")
	neg(bak, "○"+n(0).sur+"サン君　はい")
	neg(bak, "　　　　　メリット君")
	neg(bak, "         行 った。")
	neg(bak, "三つの線区にまたがって乗る人、車掌さんですね、の場合")

	// 会議録の委員長 + 氏名 + さん、判決書の署名できない裁判官、会頭、括弧書きの @ の指示のアドレス、
	// ラベルの後の数字だけの番地、町名と丁目の間の空白（2026-11-30 に公開文書 1,489 件の人手確認で見つけた
	// 見逃しと誤検出。値はすべて架空。メールのドメインは登録できない home.arpa、住所は実在の市に架空の町名）。
	const cjc = "chair-judge-context"
	pos(cjc, role, "　委員長の報告を求めます。災害対策特別委員長"+full(0, "")+"さん。")
	pos(cjc, role, "　委員長の報告を求めます。農林水産委員長"+full(1, "")+"さん。")
	pos(cjc, role, "裁判官"+full(2, "")+"は，転補につき，署名押印することができない。")
	pos(cjc, role, "裁判長裁判官"+full(3, "")+"は，差支えのため署名押印することができない。")
	pos(cjc, role, "架空商工会議所（架空県、"+full(4, "")+"会頭・カクウ商事）は、受講者を募集している。")
	pos(cjc, email, "E-mail: nyushi（ここに@を入れてください）kakuu-u.home.arpa") // jp-pii-detector:ignore（合成ケース）
	pos(cjc, email, "メールアドレス：johoka★(@に変換)city.kakuu.home.arpa")     // jp-pii-detector:ignore（合成ケース）
	pos(cjc, "jp-address", " 住所：高知県香美市架空町字見本1234")                   // jp-pii-detector:ignore（合成ケース）
	pos(cjc, "jp-address", "〒000-0000 兵庫県明石市架空 1丁目5-1")              // jp-pii-detector:ignore（合成ケース）
	neg(cjc, "　委員長の報告を求めます。")
	neg(cjc, "裁判官は，転補のため署名押印することができない。")
	neg(cjc, "本商工会議所会頭は、次のとおり述べた。")
	neg(cjc, "送信の際は（ここに@を入れてください）と書いた部分を直してください。")
	neg(cjc, "住所：架空市見本町1234")
	neg(cjc, "兵庫県明石市の 1丁目のイベント")
	neg(cjc, "第 "+"1234567890"+"18")
	neg(cjc, "架空津市営住宅１２－３４５他空室改修工事")

	// 会議録の「○<姓>（<名の頭の字>）委員」、名簿の「<姓><ひらがな>子君」・「三ッ<姓>」、町名と番地の間の空白、
	// 「<学部> <職名>」（2026-12-01 に公開文書 2,118 件の人手確認で見つけた見逃しと誤検出。氏名は架空の定番名、
	// 姓の「三ッ矢」は辞書の姓、住所は実在の町名に架空の番地）。
	const misb = "minutes-initial-banchi"
	initial := func(i int) string { return n(i).sur + "（" + string([]rune(n(i).given)[:1]) + "）" }
	pos(misb, role, "○"+initial(0)+"委員　ありがとうございます。")
	pos(misb, role, "○"+initial(1)+"委員　お尋ねいたします。")
	pos(misb, role, "　○"+initial(2)+"委員　終わります。")
	pos(misb, role, "○"+n(5).sur+"（次）委員　お尋ねします。")
	pos(misb, role, "　　　　　"+n(3).sur+"はな子君")
	pos(misb, role, "○"+n(4).sur+"ゆり子君　お尋ねします。")
	pos(misb, role, "　　　理事　三ッ矢"+n(5).given+"君　理事　")
	pos(misb, "jp-address", "東京都町田市森野 9-99")           // jp-pii-detector:ignore（合成ケース）
	pos(misb, "jp-address", "所在地　東京都千代田区麹町 9-98 架空ビル") // jp-pii-detector:ignore（合成ケース）
	neg(misb, "○委員長（"+n(0).sur+"）委員")
	neg(misb, "○架空（周）委員　ありがとうございます。")
	neg(misb, "○"+n(3).sur+"（続）委員　続けます。")
	neg(misb, "本日は"+initial(1)+"委員から質問がありました。")
	neg(misb, "　　　　　"+n(2).sur+"ね子君")
	neg(misb, "東京都千代田区大会 3-1 で勝利")
	neg(misb, "岡山県都窪郡早島町架空 360-1")
	neg(misb, "研究者情報")
	neg(misb, "                    法学部 助教")

	// 最高裁判所の判決書の裁判官の並び、政党の役職名が直結する氏名、辞書に足した姓、区切りなしで続く電話番号
	// （2026-12-02 に公開文書 1,361 件の人手確認で見つけた見逃し。氏名は架空の定番名、「島尻」「水波」は辞書の姓に
	// 架空の名、電話番号は 0 だけ）。
	const jlgc = "judge-list-glued-contact"
	pos(jlgc, role, "(裁 判 長 裁 判 官   "+full(0, "")+"   裁判官    "+full(1, "")+"   裁判官   "+full(2, "")+"   裁判官")
	pos(jlgc, role, n(3).sur+"    "+n(3).given+"   裁判官   "+full(4, "")+")")
	pos(jlgc, role, "（裁判長裁判官　"+full(5, "")+"　裁判官　"+full(0, "")+"）")
	pos(jlgc, role, "架空党・"+full(1, "")+"政調会長に要望書を提出")
	pos(jlgc, role, "同行した党の"+full(2, "")+"幹事長は、次のように述べた。")
	pos(jlgc, role, "架空党の"+full(3, "")+"代表代行がたちあがった。")
	pos(jlgc, role, "理事に島尻"+n(1).given+"君及び水波"+n(0).given+"君を指名いたします。")
	pos(jlgc, "jp-phone-number", "TEL：096-000-"+"0000FAX：")
	pos(jlgc, "jp-phone-number", "Tel：0774-00-"+"0000Fax：")
	neg(jlgc, "警察庁長官 "+full(0, "")+" 裁定")
	neg(jlgc, "(裁 判 長 裁 判 官   判決主文   裁判官    全員一致   裁判官")
	neg(jlgc, "上告理由   裁判官   補足意見)")
	neg(jlgc, "党の政調会長に要望書を提出")
	neg(jlgc, "自民党本部幹事長室に要望書を提出")
	neg(jlgc, "ID 03-0000-"+"0000abc を参照")
	neg(jlgc, "TEL：未定FAX：未定")

	// 国会の会議録の請願の「（<氏名>君紹介）」「これにて<氏名>君の質疑」、官職名に地続きの「審議官<氏名>君、」、
	// 「<氏名>君外<n>名提出」のひらがなの名、判決書のひらがなの名の署名、教員一覧の「<氏名> <学院> <系> <職名>」、
	// 「〒<3 桁> - <4 桁>」と町名・番地の間の空白（2026-12-03 に公開文書 1,487 件の人手確認で見つけた見逃し。
	// 氏名は架空の定番名、「重徳」「行貞」「武正」は姓の辞書に移した姓に架空の名、住所は実在の区に架空の町名）。
	const kpo = "kun-petition-official"
	pos(kpo, role, "　架空の制度の拡充に関する請願（"+full(0, "")+"君紹介）（第一〇一号）")
	pos(kpo, role, "　同（"+n(1).sur+"みどり君紹介）（第一〇二号）")
	pos(kpo, role, "　同（重徳"+n(2).given+"君紹介）（第一〇三号）")
	pos(kpo, role, "○委員長　これにて"+full(3, "")+"君の質疑は終了いたしました。")
	pos(kpo, role, "　本日、政府参考人として架空省大臣官房審議官"+full(4, "")+"君外十名の出席を求め")
	pos(kpo, role, "　架空局長"+full(5, "")+"君、架空庁次長")
	pos(kpo, role, "　架空制度法案（"+n(0).sur+"さゆり君外二名提出、衆法第一号）")
	pos(kpo, role, "　架空制度法案（武正"+n(1).given+"君外五名提出、衆法第二号）")
	pos(kpo, role, "            裁判長裁判官    "+n(2).sur+"   はなこ")
	pos(kpo, role, full(3, "")+" 理学院 物理学系 助教")
	pos(kpo, role, "            問合せ先     広報部長 行貞"+n(4).given)
	pos(kpo, "jp-postal-code", "〒100 - 0001")             // jp-pii-detector:ignore（合成ケース。実在の郵便番号だが個人を指さない）
	pos(kpo, "jp-address", "〒000-0000　東京都千代田区架空町 117")    // jp-pii-detector:ignore（合成ケース）
	pos(kpo, "jp-address", "〒000-0000　東京都千代田区架空町 748 番地") // jp-pii-detector:ignore（合成ケース）
	neg(kpo, "○委員長　これにて"+n(0).sur+"君の質疑は終了いたしました。")
	neg(kpo, "　同（諸君紹介）（第一〇四号）")
	neg(kpo, "　架空局長諸君、御苦労さまです。")
	neg(kpo, "  裁判官   これ   から")
	neg(kpo, "研究成果 理学院 物理学系 助教")
	neg(kpo, "範囲は 100 - 0001 まで")
	neg(kpo, "東京都千代田区架空町 117 人が参加")

	// 判決書の裁判官の並びで pdftotext が名の途中に空白を入れた形、「裁判官・<氏名>」、質疑者の割当て
	// 「<氏名>君（<会派>）　<n>分以内」、外交官の「<氏名>公使」、「学長 <姓> <名>    〒…」、〒の後の
	// ひらがなを含む市町村名と数字だけの番地（2026-12-04 に公開文書 1,737 件の人手確認で見つけた見逃し）と、
	// 高再現率モードの「<市>第<n>－<n>号公共緑地」の誤検出。氏名は架空の定番名、住所は実在の市に架空の町名。
	split := func(i int) string {
		g := []rune(n(i).given)
		return n(i).sur + string(g[:1]) + " " + string(g[1:])
	}
	const jsd = "judge-split-diplomat"
	pos(jsd, role, "(裁判長裁判 官   "+split(0)+"   裁判官   "+split(1)+"   裁判 官")
	pos(jsd, role, "            裁判官   "+split(2)+"   裁判官   "+full(3, "")+")")
	pos(jsd, role, "（裁判長裁判官・"+full(4, "")+"，裁判官・"+full(5, "")+"）")
	pos(jsd, role, full(0, "")+"君（自民）　10分以内　総理、文科")
	pos(jsd, role, n(1).sur+"みどり君（無所属）　15分以内　厚労")
	pos(jsd, role, "在架空国日本国大使館の"+full(2, "")+"公使は開会式で挨拶した。")
	pos(jsd, role, "式典には"+full(3, "")+"総領事が出席した。")
	pos(jsd, role, "学長 "+full(4, " ")+"    〒000-0000")
	pos(jsd, "jp-address", "〒000-0000　埼玉県さいたま市架空区架空町123") // jp-pii-detector:ignore（合成ケース）
	pos(jsd, "jp-address", "〒000-0000 茨城県つくばみらい市架空新田45")  // jp-pii-detector:ignore（合成ケース）
	neg(jsd, "(裁判長裁判 官   判決主 文   裁判官   全員一 致   裁判 官")
	neg(jsd, "（裁判長裁判官・弁護士，裁判官・書記官）")
	neg(jsd, n(0).sur+"君（自民）　10分以内　総理")
	neg(jsd, "在架空国日本国大使館の特命全権大使は挨拶した。")
	neg(jsd, "学長 外来 担当    受付は二階")
	neg(jsd, "さいたま市架空町で123人が参加した")
	neg(jsd, "401-011,堺市第９９－０１号公共緑地,公共緑地")

	// 参議院の会議録の「○<氏名>君（続）」と漢字 2 字の氏名の発言者ラベル、姓の辞書に足した姓、年・月・日の前後に
	// 空白の入った生年月日、郡と町村の間に空白の入った所在地、「(<市外局番>)-<n>-<n>」の電話番号（2026-12-05 に
	// 公開文書 1,446 件の人手確認で見つけた見逃し）。氏名は架空の定番名と架空の 2 字の名、住所は実在の郡・町に
	// 架空の町名、番号・日付は架空の値。
	const ssb = "speaker-short-birth-space"
	pos(ssb, role, "○"+full(0, "")+"君（続）　以上で質問を終わります。")
	pos(ssb, role, "○"+full(1, "")+"君（続）　次に伺います。")
	pos(ssb, role, "○森健君　日本架空の会の森健でございます。")
	pos(ssb, role, "○翠嶺君　総理に伺います。")
	pos(ssb, role, "○議長（森健君）　これより会議を開きます。")
	pos(ssb, role, "（財務省架空局長）　　　　可部　"+n(2).given+"君")
	pos(ssb, role, "理事　白須賀"+n(3).given+"君　理事　"+full(4, "　　")+"君")
	pos(ssb, "jp-birthdate", "生年月日   1990 年 1 月 1 日")       // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(ssb, "jp-birthdate", "生年月日：昭和50年 4 月 1 日")          // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(ssb, "jp-address", "〒000-0000 北海道石狩郡 当別町架空849番地20") // jp-pii-detector:ignore（合成ケース。実在の郡・町に架空の町名）
	pos(ssb, "jp-address", "所在地：北海道石狩郡 当別町架空1-2-3")         // jp-pii-detector:ignore（合成ケース。実在の郡・町に架空の町名）
	pos(ssb, "jp-phone-number", "架空店,架空市架空町1-1,(03)-"+"1234-5678")
	neg(ssb, "○山本君　総理に伺います。")
	neg(ssb, "○太郎君　総理に伺います。")
	neg(ssb, "○委員君　総理に伺います。")
	neg(ssb, "翠嶺君（続）　以上です。")
	neg(ssb, "発生年月日   2024 年 1 月 1 日")
	neg(ssb, "生年月日   1990 年 13 月 1 日")
	neg(ssb, "北海道石狩郡 当別町で 123 人が参加した")
	neg(ssb, "(03)-12-34")
	neg(ssb, "国宝 御本殿・三光門") // 高再現率モードの敬称「殿」の誤検出（社殿の名前）

	// 衆議院の会議録の政府側の発言者ラベル「○<姓>（<名の頭の字>）政府委員」など、議事の注記の「〔…<氏名>君着席〕」、
	// 昭和の判決書の「（裁判長判事 <氏名> 判事 <氏名> 判事 <氏名>）」の見逃しと、書式の見本のアドレス・事業所番号の
	// 誤字の誤検出（2026-12-06 に公開文書 2,109 件の人手確認で見つけたもの）。氏名は架空の定番名、番号・アドレスは架空の値。
	const osh = "official-seat-hanji"
	pos(osh, role, "○"+n(0).sur+"（太）政府委員　御指摘の点についてお答えします。")
	pos(osh, role, "○"+n(1).sur+"（花）説明員　現在の状況を申し上げます。")
	pos(osh, role, "○"+n(2).sur+"（一）小委員　この問題について伺います。")
	pos(osh, role, "○"+n(4).sur+"（美）議員　提案の理由を申し上げます。")
	pos(osh, role, "○"+n(3).sur+"（健）国務大臣　報告をいたします。")
	pos(osh, role, "　　　〔委員長退席、理事"+full(0, "")+"君着席〕")
	pos(osh, role, "　　　〔理事"+full(1, "")+"君退席、委員長着席〕")
	pos(osh, role, "　　　〔架空委員長"+full(2, "")+"君委員長席に着く〕")
	pos(osh, role, " （裁判長判事 "+full(3, "")+"）")
	pos(osh, role, " （裁判長判事 "+full(5, "")+" 判事 意見なし）")
	neg(osh, "○"+n(0).sur+"（代）政府委員　お答えします。")
	neg(osh, "○委員（太）政府委員　お答えします。")
	neg(osh, n(0).sur+"（太）政府委員の答弁のとおり")
	neg(osh, "　　　〔委員長退席、理事"+n(1).sur+"君着席〕")
	neg(osh, "　　　〔諸君着席〕")
	neg(osh, "理事 "+full(2, "")+" 判事の意見")
	neg(osh, " （裁判長判事 全員一致 判事 意見なし）")
	neg(osh, "例：abc@kakuu-shoji.jp") // jp-pii-detector:ignore（合成ケース。書式の見本の形・架空のドメイン）
	neg(osh, "例）abc@kakuu-shoji.jp") // jp-pii-detector:ignore（合成ケース。書式の見本の形・架空のドメイン）
	neg(osh, "事業所番所1234567890 (介護保険・　訪問介護）")
	// 食品営業許可などの一覧の「法人名」列に入った個人事業者の氏名（既定モード。csv_operator_name.go）。
	// 法人名・辞書で分割できない語・見出しが事業者名でない列は拾わない。
	const opHead = "NO,営業所名称,営業所所在地,法人名,許可番号\n"
	posFile(osh, "person-name", "eigyo_1.csv", opHead+"1,架空食堂,架空市架空町1-1,"+full(0, "")+",第0000000001号")
	posFile(osh, "person-name", "eigyo_2.csv", opHead+"2,架空菓子店,架空市架空町2-2,"+full(1, "　")+",第0000000002号")
	posFile(osh, "person-name", "eigyo_3.csv", "NO,営業所名称,営業者氏名\n3,架空商店,"+full(2, " "))
	negFile(osh, "eigyo_4.csv", opHead+"4,架空食堂,架空市架空町1-1,株式会社架空フーズ,第0000000004号")
	negFile(osh, "eigyo_5.csv", opHead+"5,架空食堂,架空市架空町1-1,架空農業協同組合,第0000000005号")
	negFile(osh, "eigyo_6.csv", "NO,営業所名称,備考\n6,架空食堂,"+full(3, ""))

	// 職名つきの発言者ラベルで姓名辞書を通らない氏名、「委員長代理<氏名>君より」、CSV の住所の列、「NO」列の通し番号
	// （2026-12-07 に公開文書 1,872 件の人手確認で見つけたもの）。氏名は架空の組み合わせ、住所の町名・番号は架空の値。
	const tsc = "titled-speaker-csv-address"
	pos(tsc, role, "○国務大臣（石段誠君）　お答えします。")
	pos(tsc, role, "○説明員（"+n(0).sur+"能君）　申し上げます。")
	pos(tsc, role, "○議長（石段誠君）　これより会議を開きます。")
	pos(tsc, role, "○政府委員（"+n(2).sur+"毅君）　お答えいたします。")
	pos(tsc, role, "　委員会におきましては、提出者衆議院架空対策特別委員長代理"+full(0, "")+"君より趣旨説明を聴取した後")
	pos(tsc, role, "　議長代理"+full(1, "")+"君より報告がありました。")
	neg(tsc, "○国務大臣（内閣府君）　お答えします。")
	neg(tsc, "○議長（本日休会君）")
	neg(tsc, "○委員長（事務局長君）")
	neg(tsc, "○（石段誠君）")
	pos(tsc, role, "　協議委員の"+full(3, "")+"君、"+full(4, "")+"君から、また、")
	neg(tsc, "　協議委員の"+n(3).sur+"君から、また、")
	neg(tsc, "　提出者衆議院架空対策特別委員長代理"+n(0).sur+"君より趣旨説明を聴取")
	pos(tsc, role, "発表者："+full(0, "")+"、"+full(1, "")+"、"+full(2, "")+"、")
	pos(tsc, role, "著者名："+full(3, "")+", "+full(4, "")+",")
	neg(tsc, "発表者：日本架空学会、架空研究会、")
	neg(tsc, "参加団体、架空協会、架空商店、")
	neg(tsc, "自然の山を利用した山城で、堺市で一番古い城跡の一つであり")
	neg(tsc, "発電会社が東海村でイギリス型の一号炉を建設した")
	const addrHead = "市区町村コード,教室名,実施施設名,実施施設住所,受講料\n"
	posFile(tsc, "jp-address", "kyoshitsu_1.csv", addrHead+"000000,架空教室,架空会館,横浜市中区架空町1-2-3 ※郵便不可,0")
	posFile(tsc, "jp-address", "kyoshitsu_2.csv", addrHead+"000000,架空教室,架空会館,札幌市中央区架空町2-3,0")
	posFile(tsc, "jp-address", "shisetsu_1.csv", "名称,所在地_連結表記,所在地_町字\n架空センター,京都府綾部市架空町9,架空町9")
	negFile(tsc, "kyoshitsu_3.csv", addrHead+"000000,架空教室,架空会館,架空市架空町1-2-3,0")
	negFile(tsc, "shisetsu_2.csv", "名称,所在地_町字,備考\n架空センター,架空町9,架空町9")
	posFile(tsc, "person-name", "kyoshitsu_4.csv", "教室名,連絡先担当者,連絡先電話番号\n架空にほんごクラス,"+full(5, "　")+",なし")
	negFile(tsc, "kyoshitsu_5.csv", "教室名,連絡先担当者,連絡先電話番号\n架空日本語の会,架空国際交流協会,なし")
	negFile(tsc, "catalog_1.csv", "団体コード,NO,都道府県名,データ名称\n000000,1234567890,架空県,【架空県】介護保険指定事業所・施設一覧")
	// 町名にかなの 1 字を含む住所の空白入りの番地、CSV の住所の列（市区町村が別の列・見出し行が 2 行目以降・改行入りの
	// レコード）、高再現率の丁目止まりの施設名・町丁の並び（2026-12-08 に公開文書 4,676 件の人手確認で見つけたもの）。
	// 市区町村名・町名は実在の地名、番地・施設名は架空の値。
	const cta = "csv-town-roster-row"
	pos(cta, "jp-address", "〒000-0000 東京都千代田区霞が関 9-99-9 架空ビル 14F") // jp-pii-detector:ignore（合成ケース。番地は架空）
	pos(cta, "jp-address", "東京都千代田区丸の内 9-99-9")                    // jp-pii-detector:ignore（合成ケース。番地は架空）
	neg(cta, "東京都千代田区架空が丘 9-99-9")
	neg(cta, "東京都千代田区大会が終 3-1 で勝利")
	const townHead = "都道府県名,市区町村名,名称,住所,電話番号\n"
	posFile(cta, "jp-address", "shisetsu_town_1.csv", townHead+"滋賀県,大津市,架空幼稚園,石山寺三丁目99-9,")
	posFile(cta, "jp-address", "shisetsu_town_2.csv", "全国地方公共団体コード,ID,地方公共団体名,名称,所在地_連結表記,緯度\n000000,1,静岡県静岡市,架空センター,駿河区小鹿二丁目99-99,0")
	negFile(cta, "shisetsu_town_3.csv", townHead+"滋賀県,大津市,架空保育園,架空町三丁目99-9,")
	negFile(cta, "shisetsu_town_4.csv", "名称,住所,電話番号\n架空幼稚園,石山寺三丁目99-9,")
	negFile(cta, "shisetsu_town_5.csv", townHead+"滋賀県,滋賀県,架空こども園,石山寺三丁目99-9,")
	const lateHead = "9,　架空福祉施設,,⑧　架空館,,,,\n"
	posFile(cta, "jp-address", "jidokan_1.csv", lateHead+"名称,,,郵便番号,所在地,電話番号,FAX番号,設置主体\n1,架空児童館,,000-0000,横浜市中区架空町99,,,架空市")
	negFile(cta, "jidokan_2.csv", lateHead+"名称,,,郵便番号,備考,電話番号,FAX番号,設置主体\n1,架空児童館,,000-0000,横浜市中区架空町99,,,架空市")
	posFile(cta, "jp-address", "hoiku_1.csv", "名称,住所,備考\n架空保育所,横浜市中区架空町99,\"土曜日は午前のみ\n日曜日は休み\"")
	negFile(cta, "hoiku_2.csv", "名称,備考,住所\n架空保育所,\"土曜日は午前のみ\n横浜市中区架空町88,日曜日は休み\",")
	neg(cta, "架空株式会社　小川町二丁目児童館（児童館）")
	neg(cta, "南蔵王町五丁目外１４か町地内")
	neg(cta, "幸町;新通二丁目;新富町三丁目の一部;新富町四丁目;新富町五丁目;清閑町")
	neg(cta, "市営八千代町団地6号棟売却事業")
	pos(cta, role, "架空協会奈良支部（会長："+full(0, " ")+"・架空株式会社 奈良支店長）は、")
	pos(cta, role, "架空協会（会長："+full(1, "")+"・架空株式会社 奈良支店長）は、")
	neg(cta, "架空協会（会長："+n(0).sur+"・"+n(1).sur+"）は、")
	neg(cta, "架空協会（会長：総務部長・架空株式会社 奈良支店長）は、")
	pos(cta, role, "○架空委員長　お諮りいたします。ただいま"+full(0, "")+"君より提案の、両党共同にかかる")
	pos(cta, role, "　只今"+full(1, "")+"君から発言を求められております")
	neg(cta, "ただいま委員長君より提案の")
	neg(cta, "ただいま"+n(0).sur+"君より提案の")
	pos(cta, role, "委員      "+full(0, "   ")+"   入試広報就職課長")
	pos(cta, role, "委員長    "+full(2, "   ")+"   副学長")
	neg(cta, "委員      総務   企画   入試広報就職課長")
	neg(cta, "委員      "+n(0).sur+"   入試広報就職課長")
	pos(cta, role, "【質疑内容】（回答者：代表取締役社長 "+n(0).sur+"貢）")
	neg(cta, "（回答者：代表取締役社長 本部長）")
	neg(cta, "（回答者：代表取締役 社長室）")
	pos(cta, role, "     （注）１．取締役  "+n(0).sur+"修氏、"+n(1).sur+"秀明氏及び"+n(2).sur+"百合子氏は社外取締役であります。また、当社は、三氏を架空証券取引所に独立役員として届")
	neg(cta, "列 車 番 号 ※6903       7003   7001   ※7503    5203           列 車 番 号 ※1234 5678 9018            ※7804")
	// 会議録の「君」の氏名・判決書の字間の広い氏名・CSV の住所の列（2026-12-09 に公開文書 1,602 件の人手確認で
	// 見つけたもの）。氏名は架空の組み合わせ（「続」「昶」は姓・名の辞書に無い字）、市区町村名・町名は実在の
	// 地名、番地・ビル名は架空の値。
	const kcb = "kokkai-kun-csv-building"
	pos(kcb, role, "○続"+n(1).given+"君　ただいま議題となりました法律案について伺います。")
	pos(kcb, role, "○"+n(4).sur+"昶君　ただいま議題となりました法律案について伺います。")
	pos(kcb, role, "○委員以外の議員（"+full(0, "")+"君）　お許しをいただきましたので")
	neg(kcb, "○委員長君　ただいま")
	neg(kcb, "○全会一致君　ただいま")
	neg(kcb, "○"+n(0).sur+"君の質問に")
	pos(kcb, role, "理事続"+n(1).given+"君から、理事辞任の申し出があります。")
	pos(kcb, role, "去る十五日、議員"+n(4).sur+"昶君から辞表が提出されました。")
	pos(kcb, role, "小委員"+full(2, "")+"君六月十八日委員辞任につき、その補欠として")
	pos(kcb, role, "〔"+full(3, "")+"君文書を提出〕")
	pos(kcb, role, "質疑の申し出がありますので、順次これを許します。"+full(5, "")+"君。")
	neg(kcb, "理事会君から")
	neg(kcb, "ただいまの議長君から")
	neg(kcb, "〔委員長君文書を提出〕")
	wide := func(s, gap string) string { return strings.Join(strings.Split(s, ""), gap) }
	pos(kcb, role, "同訴訟代理人弁護士             "+wide(full(4, ""), "           "))
	pos(kcb, role, "裁判官    "+wide(n(4).sur, "       ")+"   真由子")
	neg(kcb, "同訴訟代理人弁護士             "+wide("総務企画", "           "))
	posFile(kcb, "jp-address", "biyo_1.csv", "施設名称,施設所在地,施設ビル名\n架空美容室,福岡市中央区天神一丁目99番99号１Ｆ,")
	posFile(kcb, "jp-address", "biyo_2.csv", "施設名称,開設者法人名,開設者法人住所\n架空美容室,株式会社架空,福岡市東区箱崎三丁目99番99号架空ビル５階")
	negFile(kcb, "biyo_3.csv", "施設名称,施設所在地\n架空美容室,架空市架空町99番99号１Ｆ")
	negFile(kcb, "biyo_4.csv", "施設名称,施設所在地,施設ビル名\n架空美容室,ビル１Ｆ（番地は非公開）,")
	posFile(kcb, "jp-address", "baien_1.csv", "事業場名,所在地,\"燃料\n種類①\",規模\n架空工場,静岡市葵区追手町99-9,A重油,1")
	negFile(kcb, "baien_2.csv", "事業場名,所在地,\"燃料\n種類①\",規模\n架空工場,第99-9号ボイラー,A重油,1")
	posFile(kcb, "jp-address", "kikenbutsu_1.csv", "施設区分(施設)名,設置施設名(施設),設置場所-1,休止中\n給油取扱所,架空石油株式会社,牧之原市静波9999番地9,")
	negFile(kcb, "kikenbutsu_2.csv", "施設区分(施設)名,設置施設名(施設),設置場所-1,休止中\n給油取扱所,架空石油株式会社,屋外タンク9号,")
	neg(kcb, "シリーズ名：高槻市文化財調査概要１９９９－１")
	neg(kcb, "交野市埋蔵文化財調査報告１９９９－２")
	// 見出しに改行のある CSV・代表者の列の役職つきの氏名・会議録の「教授<氏名>君」・寺社の「住職：<氏名>」
	// （2026-12-10 に公開文書 2,804 件の人手確認で見つけたもの）。氏名は架空の組み合わせ（「続」は姓の辞書に、
	// 「穣昶」「昶善」は名の辞書に無い）、郵便番号は実在の公共の値（千代田区千代田）、施設名・法人名は架空の値。
	const cmh = "csv-multiline-header-temple"
	const mlHead = "指定番号,医療機関名,郵便番号,開設者名,\"指定年月日\n（開始）\",\"指定有効期間\n（終了）\"\n"
	posFile(cmh, "jp-postal-code", "shitei_1.csv", mlHead+"架001,架空薬局,100-0001,有限会社架空調剤,H30.7.1,R6.6.30")
	posFile(cmh, "person-name", "shitei_2.csv", "指定番号,医療機関名,開設者名,\"指定年月日\n（開始）\"\n架002,架空内科医院,"+full(0, "")+",H30.11.2")
	posFile(cmh, "person-name", "shitei_3.csv", "指定番号,医療機関名,開設者名,指定年月日\n架003,架空胃腸科,医療法人架空会　理事長　"+full(1, "")+",H19.2.1")
	negFile(cmh, "shitei_4.csv", "指定番号,医療機関名,管理番号,\"指定年月日\n（開始）\"\n架001,架空薬局,100-0001,H30.7.1")
	negFile(cmh, "shitei_5.csv", "指定番号,医療機関名,郵便番号,\"備考\n1\n2\n3\n4\n5\n6\"\n架001,架空薬局,100-0001,")
	negFile(cmh, "shitei_6.csv", "指定番号,医療機関名,開設者名,\"指定年月日\n（開始）\"\n架002,架空内科医院,有限会社架空調剤,H30.11.2")
	const repHead = "施設名称,開設者法人名（開設者氏名）,開設者法人代表者名及び役職,確認日\n"
	posFile(cmh, "person-name", "eisei_1.csv", repHead+"架空園,社会福祉法人　架空会,理事長　"+n(2).sur+"　穣昶,H21.07.30")
	posFile(cmh, "person-name", "eisei_2.csv", repHead+"架空会館,架空市役所労働組合,中央執行委員長　"+n(3).sur+"　稔,S57.11.25")
	negFile(cmh, "eisei_3.csv", repHead+"架空園,社会福祉法人　架空会,理事長　総務　企画,H21.07.30")
	negFile(cmh, "eisei_4.csv", repHead+"架空園,社会福祉法人　架空会,理事長　未定,H21.07.30")
	posFile(cmh, "person-name", "eisei_6.csv", "業態,施設_名称,申請者_氏名,代表者_氏名,確認日\n興行場,架空会館,架空市役所労働組合,中央執行委員長　"+n(4).sur+"　稔,S57.11.25")
	posFile(cmh, "person-name", "eisei_7.csv", "業態,施設_名称,申請者_氏名,代表者_氏名,確認日\n理容所,架空理容,"+full(5, "")+",,S57.11.25")
	negFile(cmh, "eisei_8.csv", "業態,施設_名称,申請者_氏名,代表者_氏名,確認日\n興行場,架空会館,株式会社架空興業,,S57.11.25")
	negFile(cmh, "eisei_5.csv", "施設名称,開設者法人名,備考,確認日\n架空園,社会福祉法人　架空会,旧称　架空　穣昶,H21.07.30")
	pos(cmh, role, "お手元に配付の参考人名簿のとおり、架空大学文学部教授"+full(4, "")+"君に御出席をいただきます。")
	pos(cmh, role, "架空大学名誉教授続"+n(1).given+"君及び架空研究所の方に御出席をいただきます。")
	neg(cmh, "名誉教授諸君に申し上げます。")
	neg(cmh, "教授全会一致君、")
	pos(cmh, role, "住職："+full(5, ""))
	pos(cmh, role, "住職："+n(0).sur+"昶善")
	pos(cmh, role, "宮司："+full(2, " "))
	neg(cmh, "住職：不在")
	neg(cmh, "宮司：総務企画")
	neg(cmh, "住職：本堂左手の寺務所")
	neg(cmh, "・介護保険課 第2099000123号 Wi-Fi型タブレット端末")
	// タブ区切りの表の行・見出しに空のセルがある CSV・著者の列・かな書きの議員名・「先生インタビュー」と、
	// 予算書の科目コード・事業所コード・競走馬の生年月日・表の見出しの誤検出（2026-12-11 に公開文書 1,735 件の
	// 人手確認で見つけたもの）。氏名は架空の組み合わせ（かなの姓・名は架空の定番名の読み）、郵便番号は実在の
	// 公共の値（千代田区千代田）、施設名・法人名・番号は架空の値。
	const tbk = "tab-title-blank-header-kana"
	posFile(tbk, role, "yakuin_1.txt", "代表取締役社長\t"+full(0, " "))
	posFile(tbk, role, "yakuin_2.txt", "架空大学 商学部 教授\t"+full(1, " "))
	posFile(tbk, role, "yakuin_3.txt", "特定非営利活動法人架空センター事務局長\t\t"+full(2, ""))
	posFile(tbk, role, "yakuin_4.txt", "理事長\t"+full(3, " "))
	negFile(tbk, "yakuin_5.txt", "代表取締役社長\t就任のお知らせ")
	negFile(tbk, "yakuin_6.txt", "教授\t総務 企画")
	negFile(tbk, "yakuin_7.txt", "所在地\t架空ビル")
	const blankHead = "指定番号,,事業所連番,指定介護事業所コード,介護機関名,法人名,指定年月日,郵便番号,廃止\n"
	posFile(tbk, "jp-postal-code", "jigyosho_1.csv", blankHead+",,2064,4599000017,架空訪問看護ステーション,,平成12年 4月 1日,100-0001,\n,,2065,4599000033,架空ケアプランセンター,,平成12年 4月 1日,100-0001,")
	negFile(tbk, "jigyosho_2.csv", "指定番号,,事業所連番,指定介護事業所コード,介護機関名,法人名,指定年月日,管理番号,廃止\n,,2064,4599000017,架空訪問看護ステーション,,平成12年 4月 1日,100-0001,\n,,2283,4599000025,架空介護保険事務所,,平成16年 3月 1日,100-0001,") // jp-pii-detector:ignore（合成ケース。架空の値）
	negFile(tbk, "jigyosho_3.csv", "名称,,,,,郵便番号,区分,備考\n架空薬局,,,,,甲,乙,なし\n架空医院,,,,,100-0001,甲,なし\n架空歯科,,,,,100-0001,甲,なし")                                                                        // jp-pii-detector:ignore（合成ケース。架空の値）
	const bookHead = "区分,整理番号,図書名,著者･編者,出版社\n"
	posFile(tbk, "person-name", "tosho_1.csv", bookHead+"法律契約,07T92,架空の契約入門,"+full(4, "")+",架空出版")
	posFile(tbk, "person-name", "tosho_2.csv", "区分,整理番号,図書名,著者名,出版社\n法律契約,07T95,架空の法律入門,"+full(5, "")+",架空出版")
	negFile(tbk, "tosho_3.csv", bookHead+"法律契約,07T93,架空の法律,架空出版編集部,架空出版")
	negFile(tbk, "tosho_4.csv", bookHead+"法律契約,07T94,架空の手引,架空県消費生活センター,架空出版")
	pos(tbk, role, "○"+n(0).surYomi+n(0).given+"君　質問いたします。")
	pos(tbk, role, "　"+n(1).surYomi+n(1).given+"君の動議に御異議はありませんか。")
	pos(tbk, role, "駅頭日程 – 衆議院議員 "+n(0).sur+n(0).givenYomi+"～架空党")
	pos(tbk, role, "参議院議員 "+n(1).sur+n(1).givenYomi)
	neg(tbk, "。でも正君は来なかった。")
	neg(tbk, "　みなさん諸君に申し上げます。")
	neg(tbk, "衆議院議員 "+n(0).sur+"です。")
	neg(tbk, "衆議院議員 "+n(0).sur+"として活動")
	pos(tbk, role, full(2, "")+"先生インタビュー特設ページ")
	neg(tbk, "担任先生インタビュー")
	const budgetHead = "会計,款,項,目,事業,状態,名称,区分,科目コード,科目名\n"
	negFile(tbk, "yosan_1.csv", budgetHead+"国保,保険給付費,療養諸費,21,一般被保険者療養費,使用可能,一般被保険者療養費,経常,11999900,その他")
	negFile(tbk, "yosan_2.csv", budgetHead+"国保,諸支出金,償還金,51,退職被保険者等保険税還付金,使用可能,退職被保険者等保険税還付金,経常,31999900,その他")
	negFile(tbk, "yosan_3.csv", budgetHead+"1：普通会計,総務費,徴税費,44,口座照会手数料,使用可能,口座照会手数料,経常,2020000,徴税費")
	negFile(tbk, "yosan_4.csv", budgetHead+"国保,保険給付費,移送費,21,一般被保険者移送費,使用可能,一般被保険者移送費,経常,11999900,その他") // jp-pii-detector:ignore（合成ケース。架空の値）
	pos(tbk, "jp-bank-account", "口座振替手数料の返金先 口座番号 2020000")                                            // jp-pii-detector:ignore（合成ケース。架空の値）
	negFile(tbk, "boshu.txt", "募集馬名 カクウノウマの24\t生年月日 2024年03月20日")
	negFile(tbk, "kessan.txt", "（単位：百万円、％）\n増減額 増減率")
	// 職名の後ろに本文が続く見出し・協同組合の代表者・読みがなの括弧つきの「代表」・歴代の一覧・辞書に無い
	// 1 字の姓の発言者ラベルと、「故」が付く氏名の誤検出（2026-12-12 に公開文書 1,812 件の人手確認で見つけた
	// もの）。氏名は架空の組み合わせ（1 字の姓「凪」は姓の辞書に無い字）、法人名は架空の値。
	const ttc = "title-text-coop-tenure-kana"
	pos(ttc, role, "特命教授　"+full(0, "")+"　展示会のお知らせ（終了しました）")
	pos(ttc, role, "館長 "+full(1, "")+" 講演会を開催します")
	neg(ttc, "教授　総務企画　について")
	neg(ttc, "館長 就任挨拶 を掲載しました")
	pos(ttc, role, "代表理事組合長　"+full(2, " "))
	pos(ttc, role, "組合長 "+full(3, ""))
	neg(ttc, "組合長 挨拶")
	neg(ttc, "代表理事組合長 就任のご挨拶")
	pos(ttc, role, "・架空サロン 代表　"+full(4, " ")+"（"+n(4).surYomi+n(4).givenYomi+"） 氏が開発。")
	neg(ttc, "代表 電話 番号（だいひょうでんわ）")
	pos(ttc, role, full(0, "　　")+"（1987年5月28日〜1997年1月20日）")
	pos(ttc, role, "歴代理事長 "+full(1, "　")+"（1997年1月21日〜2003年3月31日）")
	neg(ttc, "山口 支部（1987年5月28日〜1990年4月26日）")
	neg(ttc, "東京 大阪（2020年1月1日〜2021年1月1日）")
	pos(ttc, role, "○凪より子君　委員長、よろしいですか。")
	pos(ttc, role, "○凪みち子君　質問いたします。")
	neg(ttc, "○諸君　静粛に")
	neg(ttc, "○議長より君　委員長。")
	posFile(ttc, "person-name", "staff_1.txt", full(3, " ")+"TAKAHASHI Kenta")
	posFile(ttc, "person-name", "staff_2.txt", "研究者一覧\n"+full(4, "　")+"　Misaki Tanaka\n"+full(5, "　")+"　Naoki Ito")
	negFile(ttc, "staff_3.txt", "山口 支店 Yamaguchi Branch")
	negFile(ttc, "staff_4.txt", "東京 大阪 Tokyo Osaka")
	neg(ttc, "故 "+full(5, " ")+"様 ご略歴")
	neg(ttc, "　故 "+full(2, " ")+" 様")
	neg(ttc, "　貴女様と触れ合って") // 高再現率の敬称のルールで二人称の代名詞を氏名としない
	// 氏名の後ろの大臣の職名・団体の職名に空白なしで続く氏名・宗教法人の代表者・1〜2 字の役割のラベル・氏名の後ろの
	// 「著」・名がかなの氏名 + 所属 + 職名・研究室の名前・縦書き用のコロン、ラベルの後ろが空白の所在地・「本社：」の
	// 所在地・列に分かれた CSV の住所と、接頭辞つきの番号・逝去の文脈の誤検出（2026-12-13 に公開文書 3,412 件の
	// 人手確認で見つけたもの）。氏名は架空の組み合わせ（姓「凪原」は姓の辞書に無い）、法人名・番地・番号は架空の値。
	const mcl = "minister-credit-lab-split-address"
	pos(mcl, role, "要望書を"+full(0, "")+"厚生労働大臣（代理）に手渡しました。")
	pos(mcl, role, "当時の"+full(1, "")+"外務大臣が出席した。")
	neg(mcl, n(0).sur+"外務大臣は会見で述べた。")
	neg(mcl, "厚生労働大臣（代理）に提出しました。")
	neg(mcl, "本日は、"+n(0).sur+"厚生労働大臣に、所信についてお尋ねします。")
	neg(mcl, n(1).sur+"元総務大臣の地元")
	neg(mcl, "「長谷山厚生労働大臣と面会」を掲載")
	pos(mcl, role, "架空連絡会代表幹事"+full(2, "")+"（ＮＰＯ架空協議会理事長）")
	pos(mcl, role, "架空クラブ役員"+full(3, "")+"。")
	pos(mcl, role, "事務局長"+full(4, "")+"（架空法人）")
	neg(mcl, "役員報酬等。")
	neg(mcl, "事務局長会議（第 3 回）")
	pos(mcl, role, "代表役員 "+full(5, "")+"就任。")
	pos(mcl, role, "架空寺貫主　"+full(0, "")+"により本堂を再建。")
	neg(mcl, "代表役員 就任")
	neg(mcl, "貫主 交代により法要を延期。")
	pos(mcl, role, "著："+full(1, "　"))
	pos(mcl, role, "文："+full(2, ""))
	pos(mcl, role, "写真／"+full(3, " "))
	pos(mcl, role, "著：凪原　"+n(4).given)
	neg(mcl, "注文："+full(0, ""))
	neg(mcl, "構成："+n(0).sur+" 事務所")
	neg(mcl, "写真：編集部 一同")
	neg(mcl, "文：東京 支社")
	pos(mcl, role, "「架空の故郷を歩く｣ "+full(5, "")+"･著(架空書房)／｢架空ものがたり」")
	pos(mcl, role, full(0, " ")+"(著)")
	pos(mcl, role, full(1, "")+" 著")
	neg(mcl, "東京大学 著")
	neg(mcl, "編集委員会･編(架空書房)")
	pos(mcl, role, "「架空の対策」"+n(3).sur+"ゆかり・架空大学総合研究センター教授・プロジェクト代表")
	neg(mcl, "私たち架空大学教授")
	neg(mcl, "こちら架空大学附属研究所所長室")
	pos(mcl, role, "【"+full(2, "")+" 研究室】架空大学社会学部")
	pos(mcl, role, full(4, "")+"研究室")
	neg(mcl, "物理化学研究室")
	neg(mcl, n(0).sur+"研究室")
	neg(mcl, "応用 化学 研究室")
	pos(mcl, role, "株式会社架空（本社\uFE13東京都千代田区、代表取締役社長\uFE13"+full(5, "")+"、以下架空）は、")
	neg(mcl, "受付時間\uFE139:00〜17:00")
	pos(mcl, "jp-address", "住所         岩手県盛岡市架空工業団地 100")             // jp-pii-detector:ignore（合成ケース。架空の番地）
	pos(mcl, "jp-address", "株式会社架空 （本社：岩手県盛岡市架空団地 10、設立：1990 年）は、")   // jp-pii-detector:ignore（合成ケース。架空の番地）
	pos(mcl, "jp-address", " (2) 所在地            千代田区架空町四丁目 9 番 99 号") // jp-pii-detector:ignore（合成ケース。架空の番地）
	neg(mcl, "本社：岩手県盛岡市架空工業団地 100社が立地")
	neg(mcl, "住所 岩手県盛岡市の人口 100")
	const splitHead = "全国地方公共団体コード,ID,名称,所在地_都道府県,所在地_市区町村,所在地_町字,所在地_番地以下,緯度\n"
	posFile(mcl, "jp-address", "shisetsu_1.csv", splitHead+"131016,1,架空交番,東京都,千代田区,丸の内,999番地9,35.0")   // jp-pii-detector:ignore（合成ケース。架空の番地）
	posFile(mcl, "jp-address", "shisetsu_2.csv", splitHead+"131016,2,架空公園,東京都,千代田区,霞が関,99-99-99,35.0") // jp-pii-detector:ignore（合成ケース。架空の番地）
	negFile(mcl, "shisetsu_3.csv", splitHead+"131016,3,架空広場,東京都,千代田区,架空町,5,35.0")
	negFile(mcl, "shisetsu_4.csv", splitHead+"131016,4,架空会館,東京都,千代田区,丸の内,未定,35.0")
	negFile(mcl, "shisetsu_5.csv", "名称,町字,備考,番地以下\n架空交番,丸の内,なし,999番地9")
	neg(mcl, "口座番号：X12-1203456　架空の企画") // jp-pii-detector:ignore（合成ケース。架空の番号）
	neg(mcl, full(0, "")+"先生の急逝に、深い悲しみを覚えます。")
	neg(mcl, "本学元学部長 "+full(1, "")+"名誉教授 ご逝去のお知らせ")
	neg(mcl, "先日亡くなった"+full(2, "")+"環境大臣は、その理念で取り組まれました。")
	// 委員名簿の所属の括弧・表の催しの役・読点で区切る就任・学年の後ろのかなの名・出席者の行の職名の括弧・
	// CJK 互換漢字・タブ区切りの表の職名のセル・氏名が並ぶ CSV の「備考」の列・括弧で閉じた生年月日のラベルと、
	// 区分の語「第 1 号被保険者」・生没年の括弧の誤検出（2026-12-14 に公開文書 2,092 件の人手確認で見つけたもの）。
	// 氏名は架空の組み合わせ（姓「凪原」は姓の辞書に無い）、法人名・コード・日付は架空の値。
	const rpe = "roster-paren-event-tab-headerless"
	pos(rpe, role, "委員　　"+full(0, "　")+"（架空大）")
	pos(rpe, role, "委員長　"+full(1, "　　")+"（架空市）")
	pos(rpe, role, "委員　　凪原　"+n(2).given+"（架空大）")
	pos(rpe, role, "幹事　　"+full(3, "　")+"（架空歯大）")
	neg(rpe, "委員　　総務　企画（架空市）")
	neg(rpe, "委員　　東京　支部（架空会）")
	neg(rpe, "委員　　"+full(0, "　"))
	pos(rpe, role, "第 12 回   架空大学     実行委員長   "+full(4, "")+"   2008 年 6 月")
	pos(rpe, role, "第2回      架空大学     代表世話人   "+full(5, "")+"   1998 年 11 月")
	pos(rpe, role, "会長   "+full(0, ""))
	neg(rpe, "実行委員長   挨拶   2008 年 6 月")
	neg(rpe, "会長   山口大学   平成 20 年")
	neg(rpe, "実行委員長   "+n(0).sur+"   2008 年")
	pos(rpe, role, "●"+full(1, "　")+"、代表取締役社長に就任。")
	pos(rpe, role, full(2, "")+"、理事長に就任")
	pos(rpe, role, full(3, " ")+"が代表取締役に就任")
	neg(rpe, "東京 支店が支店長に就任")
	neg(rpe, "●新工場、社長に就任した年に竣工。")
	neg(rpe, "東京支店、支店長に就任")
	pos(rpe, role, "・2022年4月1日～　架空大学国際教養学部3年　"+n(2).sur+"はるかさん、")
	pos(rpe, role, "架空高等学校2年　"+n(3).sur+"さくらさん")
	neg(rpe, "架空大学国際教養学部3年　みなさん、")
	pos(rpe, role, "\t 　"+n(0).sur+"富"+n(0).given+"（架空国税局長）")
	pos(rpe, role, "\t 　"+full(1, "　 ")+"（架空全国会会長・公認会計士・税理士）")
	pos(rpe, role, "\t 　飯\uFA10　"+n(3).given+"（架空全国会会長・税理士）")
	pos(rpe, "person-name", "氏名：大\uFA10 "+n(3).given) // jp-pii-detector:ignore（合成ケース。架空の氏名）
	neg(rpe, "\t 　架空商事（代表取締役）")
	neg(rpe, "東京本社（架空ビル管理部長）に提出してください。")
	// タブ区切りの表の行はファイル単位の経路（ScanContent）で拾うので、ファイル単位のケースにする。
	posFile(rpe, "person-name", "iinkai_1.txt", "総務委員会\t"+full(0, "　")+"\t架空コムテック(株)\t代表取締役")
	posFile(rpe, "person-name", "iinkai_2.txt", "交流推進委員会\t"+full(1, "　")+"\t(株)架空フロンテクス\t代表取締役社長")
	posFile(rpe, "person-name", "iinkai_3.txt", "架空部会\t"+full(2, " ")+"\t架空工業(株)\t取締役 工場長")
	negFile(rpe, "iinkai_4.txt", "総務委員会\t山口　支店\t架空(株)\t支店長")
	negFile(rpe, "iinkai_5.txt", "総務委員会\t"+full(0, "　")+"\t架空(株)\t東京都")
	negFile(rpe, "iinkai_6.txt", "委員会名\t委員長名\t会社名\t役職名")
	negFile(rpe, "iinkai_7.txt", "総務委員会\t総務　企画\t架空(株)\t代表取締役")
	const kyokaHead = "名称,区分,許可年月日,備考\n"
	kyokaRow := func(shop, v string) string { return shop + ",飲食店営業,令和5年11月15日," + v + "\n" }
	posFile(rpe, "person-name", "kyoka_1.csv", kyokaHead+kyokaRow("架空食堂", full(0, " "))+kyokaRow("架空亭", full(1, " "))+
		kyokaRow("架空屋", full(2, " "))+kyokaRow("架空庵", full(3, " "))+kyokaRow("架空軒", full(4, " "))+kyokaRow("架空店", ""))
	negFile(rpe, "kyoka_2.csv", kyokaHead+kyokaRow("架空食堂", full(0, " "))+kyokaRow("架空亭", full(1, " "))+
		kyokaRow("架空屋", "東部 地区")+kyokaRow("架空庵", "西部 地区")+kyokaRow("架空軒", "南部 地区")+kyokaRow("架空店", "北部 地区"))
	negFile(rpe, "kyoka_3.csv", kyokaHead+kyokaRow("架空食堂", full(0, " "))+kyokaRow("架空亭", full(1, " ")))
	pos(rpe, "jp-birthdate", "【生年月日】1997年11月20日") // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(rpe, "jp-birthdate", "[生年月日] 1997/11/20") // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(rpe, "jp-birthdate", "＜誕生日＞1997年11月20日")  // jp-pii-detector:ignore（合成ケース。架空の日付）
	neg(rpe, "【生年月日】を西暦で記入してください。")
	neg(rpe, "【開催日】1997年11月20日")
	negFile(rpe, "jigyo_1.csv", "部局コード,部局名,室課コード,室課名,事業コード,事業名,事業概要\n"+
		"25000,福祉部,11272,架空課,\"20151826\",\"低所得者保険料軽減負担金\",\"所得の少ない第１号被保険者の介護保険料について負担を軽減する\"") // jp-pii-detector:ignore（合成ケース。架空のコード）
	pos(rpe, "jp-health-insurance", "第1号被保険者の被保険者番号：20151826") // jp-pii-detector:ignore（合成ケース。架空の番号）
	neg(rpe, "また"+full(3, "")+"氏（1901～1994）は文部省の委員を務めた。")
	neg(rpe, "作詞は"+full(4, "")+"氏(1903年-1988年)です。")
	pos(rpe, role, "また"+full(5, "")+"氏（1950～）は委員を務めた。")
	// 文の形を手がかりにする氏名（組織名の後ろの「博士」・「先生をお迎えして」・中黒 + 元/前の職・会派の役職・謝辞の
	// 「助手」「協力者」・「作曲は<氏名>氏」・施設の長だけの行）、謝辞の結びの直前に並ぶ氏名、町名に「の」「が」のある
	// 〒 の直後の住所と、亡くなった人の氏名・生年月日、馬の紹介の生年月日の誤検出（2026-12-15 に公開文書 2,046 件の
	// 人手確認で見つけたもの）。氏名は架空の組み合わせ（名「凪彦」は名の辞書に無い）、町名・番地・日付は架空の値。
	const std = "sentence-thanks-deceased-horse"
	pos(std, role, "架空大学　"+full(0, "")+"博士")
	pos(std, role, "架空総合研究所 "+full(1, "")+"博士")
	neg(std, "架空大学　工学博士")
	neg(std, "架空大学　"+n(0).sur+"博士")
	pos(std, role, "トップサイエンティストに認定された"+full(2, "")+"先生をお迎えして、セミナーを開催しました。")
	pos(std, role, "講師に"+full(3, "")+"先生をお招きしました。")
	neg(std, "担任の先生をお迎えして、懇談会を開きました。")
	neg(std, "外部講師の先生をお招きしました。")
	pos(std, role, "初代会長は、"+full(4, "")+"・元参議院議員（架空会事務局長）。")
	pos(std, role, "講演は"+full(5, "")+"・前架空市長が行った。")
	neg(std, "東京支部・元支部長が挨拶した。")
	pos(std, role, "また、我が党の"+full(0, "")+"議員会長は、次のように述べられたのであります。")
	pos(std, role, "これは"+full(1, "")+"書記局長が記者会見で述べたとおりです。")
	neg(std, "我が党の議員会長は、次のように述べました。")
	neg(std, "自由民主党幹事長は記者会見で述べました。")
	pos(std, role, "初期の助手"+full(2, "")+"と、資料の整理に当たりました。")
	pos(std, role, "web管理の協力者"+full(3, "")+"、ほか多くの方に支えられました。")
	neg(std, "研究協力者各位に配布しました。")
	neg(std, "助手席側とは反対のドアから降ります。")
	pos(std, role, "校歌の作曲は"+full(4, "")+"氏です。")
	pos(std, role, "題字は、"+full(5, " ")+"先生にお願いしました。")
	neg(std, "作曲は初めてでしたが、楽しく取り組みました。")
	neg(std, "設計は架空建設さんにお願いしました。")
	pos(std, role, "　　　　園長　"+n(0).sur+"凪彦")
	pos(std, role, "館長 "+full(1, ""))
	neg(std, "校長　小林挨拶")
	neg(std, "所長　山田支所")
	neg(std, "院長　外来担当")
	// 謝辞の結びの直前の氏名はファイル単位の経路（ScanContent）で拾うので、ファイル単位のケースにする。
	posFile(std, "person-name", "shaji_1.txt", "新デザインを担当した学生、"+full(0, "")+"、"+full(1, "")+"、"+full(2, "")+"に、心から感謝いたします。")
	posFile(std, "person-name", "shaji_2.txt", "資料の整理に当たった"+full(3, "")+"と"+full(4, "")+"に深く感謝します。")
	posFile(std, "person-name", "shaji_3.txt", "最後に、校正を手伝ってくれた卒業生、"+full(5, "")+"に御礼申し上げます。")
	negFile(std, "shaji_4.txt", "関係者の皆様に、心から感謝いたします。")
	negFile(std, "shaji_5.txt", "ご協力いただいた学生、教職員、卒業生に感謝します。")
	negFile(std, "shaji_6.txt", "架空市、架空商工会議所に御礼申し上げます。")
	negFile(std, "shaji_7.txt", n(0).sur+"、"+n(1).sur+"に感謝します。")
	pos(std, "jp-address", "〒000-0000　茨城県つくば市架空の里1 法人番号 0000000000000") // jp-pii-detector:ignore（合成ケース。架空の町名・番地）
	pos(std, "jp-address", "〒000-0000 京都府福知山市架空が丘389")                  // jp-pii-detector:ignore（合成ケース。架空の町名・番地）
	neg(std, "茨城県つくば市架空の里は研究機関の多い地区で、2024年に再整備されました。")
	neg(std, "つくば市の人口の5割が研究学園地区に住んでいます。")
	// 亡くなった人の氏名・生年月日と、馬の紹介の生年月日（ファイル単位）。
	negFile(std, "senjin_1.txt", "架空市公式ホームページ／"+full(0, " ")+"\nトップ > 観光情報 > 架空の先人たち > "+full(0, " ")+"\n"+
		full(0, " ")+"（かくう たろう）【1892（明治25）～1951（昭和26）】\n◆思想家")
	negFile(std, "senjin_2.txt", full(1, "")+"のプロフィール\n"+full(1, " ")+"（かくう・はなこ）\n1913年1月27日生まれ、1997年2月25日逝去\n架空大学 名誉教授")        // jp-pii-detector:ignore（合成ケース。架空の日付）
	posFile(std, "person-name-role-label,jp-birthdate", "senjin_3.txt", full(2, " ")+"（かくう・いちろう）\n1963年1月27日生まれ、架空県出身\n架空大学 教授") // jp-pii-detector:ignore（合成ケース。架空の日付）
	negFile(std, "uma_1.txt", "プロフィール\n生年月日\n2007/03/27\n性別\nセン馬\n毛色\n鹿毛\n生産地\n架空町")                                             // jp-pii-detector:ignore（合成ケース。架空の日付）
	negFile(std, "uma_2.txt", "プロフィール\n生年月日\n1990/03/03\n永眠\n2018/06/21\n性別\n牝馬\n毛色\n黒鹿毛")                                       // jp-pii-detector:ignore（合成ケース。架空の日付）
	posFile(std, "jp-birthdate", "hito_1.txt", "プロフィール\n生年月日\n1990/03/03\n性別\n女性\n出身地\n架空県")                                     // jp-pii-detector:ignore（合成ケース。架空の日付）
	// モデル同梱版だけが拾っていた形: 会議録の「以上で<氏名>君の質疑」「引き続き<氏名>君の質疑」・委員の異動、
	// 役員一覧の行「執行役員 <姓> <名>」、「広報窓口:<姓> <名>（」、「E-Mail...<アドレス>」。
	pos(std, role, "　予算三案を議題とし、午前に引き続き"+full(0, "")+"君の質疑を行います。")
	pos(std, role, "以上で"+full(1, "")+"君の質疑は終了いたしました。（拍手）")
	pos(std, role, "、"+full(2, "")+"君補欠、…月")
	pos(std, role, "同日、"+full(3, "")+"君辞任につき、その補欠として選任された。")
	neg(std, "以上で本日の質疑は終了いたしました。")
	neg(std, "午前に引き続き質疑を行います。")
	neg(std, "委員長君辞任、補欠選任の件")
	pos(std, role, "執行役員　"+full(4, "　"))
	pos(std, role, "常務執行役員 "+full(5, " "))
	neg(std, "執行役員　経営　企画")
	neg(std, "執行役員　"+n(0).sur)
	pos(std, role, "広報窓口:"+full(0, " ")+"（広報部長）")
	neg(std, "相談窓口：東京 支店（平日のみ）")
	neg(std, "広報窓口:広報 部（平日 9 時〜17 時）")
	pos(std, "email-address", "E-Mail...soumu1@town.kakuu-machi.lg.jp") // jp-pii-detector:ignore（合成ケース。架空のアドレス）
	neg(std, "詳しくは...@マークの後ろを確認してください。")
	neg(std, "E-Mail...（準備中）")
	// 書誌・スタッフ欄・資格の語の後ろ・沿革の就任・委員名簿の読点の後ろ・役員の異動の表・役員の職名に地続きの氏名と、
	// 市区町村名・大学名 + 職名の頭・亡くなった人の氏名・享年つきの生年月日の誤検出（2026-12-16 に公開文書 3,372 件の
	// 人手確認で見つけたもの）。氏名は架空の組み合わせ、書名・法人名・日付は架空の値。
	const asa = "author-staff-appoint-kyonen"
	pos(asa, role, "『架空を拓く』架空株式会社創立記念出版（"+full(0, "")+"著）")
	pos(asa, role, "(引用 "+full(1, "")+"著「架空むかしばなし」")
	pos(asa, role, full(2, "")+"編著『架空入門』")
	neg(asa, "不朽の名著「架空論」を読む。")
	neg(asa, "東京都編著『架空白書』")
	neg(asa, "（架空商事著）")
	pos(asa, role, "撮影監督："+full(3, ""))
	pos(asa, role, "脚本："+full(4, ""))
	pos(asa, role, "録音:"+full(5, "")+"／美術:"+full(0, ""))
	neg(asa, "脚本：未定")
	neg(asa, "編集：架空編集部")
	neg(asa, "照明：架空照明株式会社")
	pos(asa, role, "気象予報士・防災士の"+full(1, "")+"への講演・執筆のご依頼はこちらから")
	pos(asa, role, "弁護士の"+full(2, "")+"が講演します。")
	neg(asa, "弁護士の資格取得を目指します。")
	neg(asa, "看護師の配置基準が見直されました。")
	neg(asa, "薬剤師の"+n(3).sur+"が対応します。")
	pos(asa, role, "　三代校長　"+full(3, "　")+"　就任。")
	pos(asa, role, "・第4代会長に、"+full(4, "")+"が就任")
	pos(asa, role, "第2代園長 "+full(5, "")+" 着任")
	neg(asa, "第4代会長に、架空商事が就任")
	neg(asa, "三代校長　就任")
	pos(asa, role, "                        、"+full(0, "")+"（地域住民代表）")
	neg(asa, "、架空商事（幹事会社代表）")
	neg(asa, "、関係団体（地域住民代表）")
	pos(asa, role, "代表取締役社長           （再任）   "+full(1, "    ")+"   COO （Chief Operating Officer）")
	pos(asa, role, "取締役      （新任）    "+full(2, "   "))
	neg(asa, "代表取締役社長           （再任）   未定    未定")
	pos(asa, role, "取締役副社長        （再任）   "+n(3).sur+"    凪彦   CFO")
	neg(asa, "取締役      （新任）    "+n(4).sur+"   事務局")
	neg(asa, "取締役      （新任）    東京   支店")
	pos(asa, role, "ファウンダー・評議員"+full(3, " ")+"いちろう")
	pos(asa, role, "監事"+full(4, " ")+"（架空会計事務所）")
	neg(asa, "顧問弁護士 "+n(5).sur)
	neg(asa, "評議員会 開催")
	neg(asa, "監事監査 規程")
	// 人の氏名でないもの（市区町村名、大学名 + 職名の頭）と、亡くなった人の氏名・生年月日。
	neg(asa, ">　湯沢町　[一覧]")
	neg(asa, "森町 [地図]")
	neg(asa, "架空大学助手、一橋大学助教授、架空大学客員研究員を経て現職。")
	neg(asa, "本賞は、初代会長である故・"+full(0, "")+"先生のご遺族から寄贈された資金をもとにした表彰制度です。")
	neg(asa, "1．　故 人 "+full(1, "　")+"（かくう　はなこ）")
	neg(asa, "故人："+full(2, " "))
	neg(asa, "2．　生年月日 1923年1月29日（享年102歳）")               // jp-pii-detector:ignore（合成ケース。架空の日付）
	neg(asa, "生年月日：1930/01/29（享年95歳）")                   // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(asa, "jp-birthdate", "2．　生年月日 1983年1月29日（満43歳）") // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(asa, role, full(3, "")+"［ヴァイオリン］")
	pos(asa, role, "交通事故・"+full(4, "")+"教授が解説します。")
	// 閉じ括弧の前の「<氏名>先生」・斜線で区切る職名と氏名・括弧の中で職名の後ろに肩書きが続く名簿・PDF の役員名簿の行の氏名、
	// 次の項目のラベルが区切りなしで続くメールアドレス、拠点のラベルの後ろの所在地、2 つの列に分かれた CSV の住所と、
	// 建物名 + 式典の名前・亡くなった人の氏名・没年月日の項目が続く生年月日の誤検出（2026-12-17 に公開文書 2,962 件の
	// 人手確認で見つけたもの）。氏名は架空の組み合わせ、法人名・アドレス・番号・日付は架空の値（町名は実在、番地は架空）。
	const bsb = "bracket-slash-board-glued-label"
	pos(bsb, role, "歯医者へ通う頻度の正解は？【架空歯科医院・"+full(0, "")+"先生】")
	pos(bsb, role, "特集「"+full(1, "")+"先生」")
	neg(bsb, "【担任の先生】")
	neg(bsb, "【"+n(2).sur+"先生】")
	neg(bsb, "「架空商事先生」")
	pos(bsb, role, "[連載]架空を知っているか⑦架空大学名誉教授／"+full(2, " "))
	pos(bsb, role, "架空大学准教授／"+full(3, ""))
	neg(bsb, "講師／助教 若干名")
	neg(bsb, "教授／准教授 公募")
	pos(bsb, role, full(4, "　")+"（架空大学院大学教授・総合政策コースディレクター、架空大・法・平5）")
	neg(bsb, "事務 局（架空大学教授・事務局長、担当）")
	pos(bsb, role, "協議しました。                                理事       "+full(5, " ")+"     架空開発株式会社 代表取締役社長")
	pos(bsb, role, "                                       監事       "+full(0, " "))
	neg(bsb, "理事       会計 監査     あり")
	neg(bsb, "委員    未定    未定")
	neg(bsb, "会長   架空 商事   代表")
	pos(bsb, "email-address", "Mail：info@kakuu-kyokai.or.jpTEL：（準備中）") // jp-pii-detector:ignore（合成ケース。架空のアドレス・番号）
	pos(bsb, "email-address", "メール：soumu@kakuu-shoji.comFAX：なし")       // jp-pii-detector:ignore（合成ケース。架空のアドレス・番号）
	neg(bsb, "info@kakuu-kyokai.or.jptel")
	pos(bsb, "jp-address", "東京事務所：港区台場9-98-97架空ビル4F") // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
	neg(bsb, "事務所：未定")
	neg(bsb, "支店：2024-01-05")
	neg(bsb, "営業所：年中無休 9-17時")
	posFile(bsb, "jp-address", "shelters_1.csv", "\"NO\",\"避難所名\",\"所在地1\",\"所在地2\",\"備考\"\n\"1\",\"架空小学校体育館\",\"滋賀県大津市\",\"日吉台一丁目99-98\",\"\"") // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
	negFile(bsb, "shelters_2.csv", "\"NO\",\"避難所名\",\"所在地1\",\"所在地2\",\"備考\"\n\"1\",\"架空公民館\",\"滋賀県大津市\",\"未定\",\"\"")
	posFile(bsb, "jp-address", "boards_1.csv", "市町村コード,都道府県名,市町村名,整理番号,設置場所,地番又は番地,設置方法\n122271,千葉県,浦安市,107,架空第四街区公園,東野9-98,フェンス") // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
	negFile(bsb, "boards_2.csv", "市町村コード,都道府県名,市町村名,整理番号,設置場所,地番又は番地,設置方法\n122271,千葉県,浦安市,108,架空公園,123-4,フェンス")
	posFile(bsb, "jp-postal-code", "clinics_1.csv", "指定番号,医療機関コード,医療機関名,郵便番号,住所,電話番号,開設者名,指定年月日,,,,,,,,,,,,,,,,,,,,,,\n,6400001,架空薬局,100-0001,架空県架空市架空町,,,平成21年 1月 1日,,,,,,,,,,,,,,,,,,,,,,") // jp-pii-detector:ignore（合成ケース。郵便番号は実在、施設は架空）
	negFile(bsb, "clinics_2.csv", "1,6400001,架空薬局,100-0001,,,,,,,,,,,,\n2,6400002,架空薬局二号,100-0002,,,,,,,,,,,,")                                                                               // jp-pii-detector:ignore（合成ケース）
	negFile(bsb, "enkaku_1.txt", "昭和15年10月19日\n\n架空殿　立柱式。\n\n昭和15年11月")
	negFile(bsb, "enkaku_2.txt", "架空堂　地鎮祭。")
	negFile(bsb, "enkaku_3.txt", n(1).sur+"殿　立柱式。") // 姓と同じ形の建物名（高再現率モードの敬称「殿」でも拾わない）
	posFile(bsb, "person-name", "shomei_1.txt", full(1, "　")+"。")
	negFile(bsb, "shashi_1.txt", "設計は架空建築事務所で、工事途中の59年11月に"+full(2, "")+"氏が亡くなるという不幸にも遭遇した。")
	negFile(bsb, "shashi_2.txt", "創業者の"+full(3, "")+"氏の没後、事業は長男に引き継がれた。")
	posFile(bsb, role, "toudan_1.txt", "講師の"+full(4, "")+"氏が登壇します。")
	negFile(bsb, "kensho_1.txt", "1978年／特別\n\n生年月日\n1919年1月2日\n\n没年月日\n1999年3月4日")  // jp-pii-detector:ignore（合成ケース。架空の日付）
	negFile(bsb, "kensho_2.txt", "生年月日：1919年1月2日\n没年月日：1999年3月4日")                  // jp-pii-detector:ignore（合成ケース。架空の日付）
	posFile(bsb, "jp-birthdate", "prof_1.txt", "生年月日\n1973年5月18日\n\nデビュー\n1995年4月") // jp-pii-detector:ignore（合成ケース。架空の日付）

	// 対談の題名・紹介ページ・公募の結果・人事のお知らせ・講演の一覧表の氏名、空白で区切った住所と、個人の番号でない
	// 値（統計表の ID・カレンダーの日付の並び・文書の分類コード）の誤検出（2026-12-18 に公開文書 5,316 件の人手確認で
	// 見つけたもの）。氏名は架空の組み合わせ、法人名・番号は架空の値（町名は実在、番地は架空）。
	const tzp = "taidan-zaiju-paren-spaced-addr-code"
	pos(tzp, role, "架空の会の代表・"+n(0).sur+"ゆりえさんに聞く")
	pos(tzp, role, "会長・"+n(2).sur+"さくらさんのお話")
	neg(tzp, "代表・みなさん")
	neg(tzp, "代表・皆さん")
	pos(tzp, role, "聞き手さん×KKU"+full(1, "")+"さん")
	neg(tzp, "聞き手さん×KKU事務局さん")
	pos(tzp, role, "センター長のご紹介 "+full(2, " ")+" 教授 略歴・研究業績の詳細はこちら")
	pos(tzp, role, "登壇者 "+full(3, " ")+" 准教授")
	neg(tzp, "学部のご紹介 経済 学部 教授 一覧")
	neg(tzp, "募集 若干 名 教授")
	pos(tzp, role, "応募のあった209点の中から架空県在住の"+full(4, "")+"氏の作品が選ばれました。")
	pos(tzp, role, "架空県在住の"+n(2).sur+"空海斗さんが最優秀賞に選ばれました。")
	neg(tzp, "架空県在住の外国人さんへ")
	neg(tzp, "架空県在住の日本人氏は")
	neg(tzp, "架空県在住の方")
	pos(tzp, role, "現 大学総括理事（架空工業大学長）"+full(5, "")+" の任期満了に伴い")
	pos(tzp, role, "実行委員長（架空商工会会長）"+full(0, " ")+"、副委員長")
	neg(tzp, "（架空商工会会長）挨拶 の後")
	neg(tzp, "（架空大学長）未定 の予定")
	pos(tzp, role, "最近の動向\t"+full(1, "")+"（架空協会会長）\t経営のための基盤整備")
	neg(tzp, "最近の動向\t事務局（架空協会会長）\t経営")
	neg(tzp, "最近の動向\t架空商事（架空協会代表）\t経営")
	neg(tzp, "昭和51年徳山教諭が顧問の時、全国大会に進出している。") // 「年」+ 地名と同形の姓（氏名ではない）
	pos(tzp, role, "令和3年に"+full(3, "")+"教諭が着任した。")
	pos(tzp, role, "   \u202d"+full(2, " ")+"\u202c         \u202d 架空税理士法人 理事長\u202c")
	neg(tzp, "   \u202d会計 監査\u202c         \u202d 架空税理士法人 理事長\u202c")
	pos(tzp, "jp-address", "東京都 千代田区 千代田9-98")                                                                                   // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
	pos(tzp, "jp-address", "滋賀県 大津市 日吉台一丁目99番98号")                                                                               // jp-pii-detector:ignore（合成ケース。町名は実在、番地は架空）
	neg(tzp, "東京都 千代田区 未定9-98")                                                                                                  // 町名が実在しない
	neg(tzp, "東京都 架空市 千代田9-98")                                                                                                  // 市区町村が実在しない
	neg(tzp, "東京都 千代田区 大会 3-1")                                                                                                  // 得点
	negFile(tzp, "toukei_1.html", "<a href=\"/files?page=1&amp;toukei=00300100&amp;tclass1=000001234560&amp;layout=datalist\">") // jp-pii-detector:ignore（合成ケース。架空の ID）
	negFile(tzp, "toukei_2.html", "data-value1=\"000012345674\"")                                                                // jp-pii-detector:ignore（合成ケース。架空の ID）
	posFile(tzp, "jp-my-number", "kojin_1.txt", "個人番号: 000001234560")                                                            // jp-pii-detector:ignore（合成ケース。架空の番号）
	posFile(tzp, "jp-my-number", "kojin_2.txt", "/api/user?mynumber=123456789018&x=1 マイナンバー")                                    // jp-pii-detector:ignore（合成ケース。架空の番号）
	negFile(tzp, "calendar_1.html", "252627282930")
	negFile(tzp, "calendar_2.html", "121314151617")
	negFile(tzp, "bunsho_1.csv", "番号,部局,分類コード,所属,年度,文書の内容,文書名\n1401,知事部局,02B01230000000,架空課,2016,雇用保険に関する事項,収入調定書")   // jp-pii-detector:ignore（合成ケース。架空のコード）
	negFile(tzp, "bunsho_2.csv", "番号,部局,分類コード,所属,年度,文書の内容,文書名\n1402,知事部局,02C04560000000,架空課,2016,住民票コードの管理に関する事項,台帳") // jp-pii-detector:ignore（合成ケース。架空のコード）
	posFile(tzp, "jp-juminhyo-code", "jumin_1.txt", "住民票コード 12345678902")                                             // jp-pii-detector:ignore（合成ケース。架空の番号）

	// あいさつ文・教員の一覧・選手のページ・催しの案内・就任のお知らせ・PDF の表・公演のスタッフ欄・選考結果の氏名、
	// 番地の直後に電話のラベルが続く所在地、「_AT_」に置き換えたアドレスと、個人の氏名・番号でない値の誤検出
	// （2026-12-19 に公開文書 5,457 件の人手確認で見つけたもの）。氏名は架空の組み合わせ、法人名・番号・アドレスは
	// 架空の値（町名は実在、番地は架空）。
	const rfr = "reading-faculty-run-permit-at"
	pos(rfr, role, " 校長   "+n(0).sur+"嗣朋（"+n(0).surYomi+"つぐとも）です。どうぞよろしくお願いいたします。")
	neg(rfr, "校長   挨拶文（あいさつぶん）です。")
	pos(rfr, role, "湊崎 嗣朋（社会学部准教授）専門分野:情報社会学")
	neg(rfr, "経済 学部（経済学部教授）一覧")
	neg(rfr, "募集 要項（工学研究科助教）について")
	pos(rfr, role, full(0, "")+" 選手プロフィール｜架空リーグ公式サイト")
	neg(rfr, "代表 選手プロフィール")
	pos(rfr, role, "旺盛な活躍をみせている作家、"+full(1, "")+"。本展では新作を展示します。")
	neg(rfr, "活躍をみせている作家、日本画家。本展では")
	pos(rfr, role, "架空同盟と、"+full(2, "")+"などが所属していた架空同好会の学生たち")
	neg(rfr, "多くの団体などが所属していた連盟")
	pos(rfr, role, "トークゲスト："+n(0).sur+"由朋（監督）、"+full(2, ""))
	neg(rfr, "トークゲスト：未定（監督）、調整中")
	pos(rfr, role, "広報誌の「活躍する卒業生」で卒業生の"+full(0, "")+" さんを紹介しています。")
	neg(rfr, "卒業生の皆様 さんを")
	pos(rfr, role, "新任代表取締役の湊崎太郎氏は、研究者として実績を残す一方、") // jp-pii-detector:ignore（合成ケース。架空の値）
	pos(rfr, role, "式に出席した架空大学学長の"+n(0).sur+"正義氏からは、")
	neg(rfr, "代表取締役の後任氏は")
	pos(rfr, role, "教育開発課長      "+n(0).sur+"保嗣")
	neg(rfr, "教育開発課長      事務取扱")
	neg(rfr, "前架空村長                    山田野関係")
	pos(rfr, role, "応用生物科学部長         山田 徹       令4.4.1～") // jp-pii-detector:ignore（合成ケース。架空の値）
	neg(rfr, "歴代副町長          代 位    氏    名 就任年月日 退任年月日")
	pos(rfr, role, "舞台監督："+n(0).sur+"　毅")
	pos(rfr, role, "編曲："+full(2, ""))
	neg(rfr, "舞台監督：未定")
	pos(rfr, role, "出席の選考委員、"+n(0).sur+"信子、"+n(1).sur+"賢治、"+n(2).sur+"昌宏、"+n(3).sur+"和哉の各氏")
	neg(rfr, "対象の地区、東京都、大阪府、北海道、神奈川県の各会場")
	neg(rfr, "協賛、架空重工、架空化学、架空物産、架空商事の各社")
	pos(rfr, role, "   ２８６０７２             "+n(0).sur+"    進 准教授")
	neg(rfr, "   ２８６０７２             会計    監査 准教授")
	neg(rfr, "山田組組長（やまだぐみ・くみちょう）【7-7】")
	neg(rfr, "山田町会長（やまだちょうかいちょう）→町会長")
	neg(rfr, "・山田町教育長（3期）")
	pos(rfr, role, "・"+full(0, "")+"教育長（3期）")
	neg(rfr, "当時、架空研究センターに所属する"+full(0, "")+"教授（1995年当時架空大学教授、2010年に逝去）が購入した。") // 括弧書きから亡くなったと分かる人
	pos(rfr, role, "架空研究センターに所属する"+full(0, "")+"教授（1995年当時架空大学教授）が購入した。")
	pos(rfr, "jp-postal-code,jp-address,jp-phone-number", "架空村役場〒100-0001東京都千代田区千代田100代表電話：03-0000-0000") // jp-pii-detector:ignore（合成ケース。町名は実在、番地・番号は架空）
	pos(rfr, "jp-postal-code,jp-address,jp-phone-number", "〒100-0001東京都千代田区千代田2829TEL : 03-0000-0000")    // jp-pii-detector:ignore（合成ケース。町名は実在、番地・番号は架空）
	pos(rfr, "email-address", "yamada_AT_astr.kakuu-u.ac.jp（_AT_→@）")                                     // jp-pii-detector:ignore（合成ケース。架空のアドレス）
	pos(rfr, "email-address", "t.yamada_at_kakuu-u.ac.jp （_at_ を @ に置き換えてください）")                          // jp-pii-detector:ignore（合成ケース。架空のアドレス）
	neg(rfr, "yamada_AT_astr.kakuu-u.ac.jp")                                                              // jp-pii-detector:ignore（合成ケース。置き換えの指示が無い）
	neg(rfr, "created_at_index.rs updated_at_time.md（_AT_ の説明）")
	negFile(rfr, "at_1.txt", "（_at_ を @ に置き換えてください）\ncreated_at_index.rs updated_at_time.md") // jp-pii-detector:ignore（合成ケース。架空の値）
	negFile(rfr, "kyoka_1.txt", "特定労働者派遣免許 特13-000000\n\n架空県公安委員会許可307156490078号")            // jp-pii-detector:ignore（合成ケース。架空の番号）
	posFile(rfr, "jp-drivers-license", "menkyo_1.txt", "運転免許証の番号 307156490078")               // jp-pii-detector:ignore（合成ケース。架空の番号）
	negFile(rfr, "shohyo_1.txt", "取引銀行\t架空銀行　架空信用金庫\n\n商標登録番号\t・架空局　登録第2020000号")             // jp-pii-detector:ignore（合成ケース。架空の番号）
	// 見出し・記事の「<氏名>教授【…】」「<氏名>社長）は」、公演・番組のクレジット、奥付・掲示のラベル、演奏会の出演者、
	// 図書の一覧の著者と、氏名の切り出し誤り・組織の名前・亡くなった人の誤検出（2026-12-20 に公開文書 9,608 件の
	// 人手確認で見つけたもの）。氏名は架空の組み合わせ、法人名・書名は架空の値。
	const gtc = "glued-title-credit-performer-author"
	pos(gtc, role, full(0, "")+"教授【プレスリリース】架空の研究成果を発表")
	pos(gtc, role, "架空デザイン賞受賞、工学部・"+full(1, "")+"教授2026-01-02")
	pos(gtc, role, "架空コーポレーション（東京・渋谷区、"+full(2, "")+"社長）は福岡市で事業を始めた。")
	pos(gtc, role, full(4, "")+"院長のもと、様々な年代の女性に寄り添う医療を行っています。")
	pos(gtc, role, "専門紙「架空ニュース」の"+full(3, "")+"記者の予想会を開催しました")
	pos(gtc, role, "また、同様に弊社クラブ使用の"+full(1, "")+"プロが2位となりました！")
	pos(gtc, role, "委員会委員長の"+full(5, "")+"先生より講演がありました。")
	pos(gtc, role, full(0, "")+" 選手")
	neg(gtc, "山田准教授、佐藤教授が受賞しました。")
	neg(gtc, "模擬講義は鈴木准教授による「架空の量子力学」です。")
	neg(gtc, "架空リーグ高橋元監督の天然芝球場")
	neg(gtc, "次に田中大蔵大臣にお尋ねを申し上げます。")
	neg(gtc, "伊藤厚生大臣は一体何をするのか")
	neg(gtc, "大船渡市長の挨拶")
	neg(gtc, "筑波大学長")
	neg(gtc, "東北大教授らの研究グループ")
	neg(gtc, "日本代表監督が会見した。")
	neg(gtc, "新人選手の紹介")
	neg(gtc, "外国人選手（3名）")
	neg(gtc, "顧問弁護士の紹介")
	neg(gtc, "総合診療医師の募集")
	neg(gtc, "高度情報教授法の研究")
	pos(gtc, role, "出演："+full(1, "")+"　KAKUU BAND")
	pos(gtc, role, "演出："+full(2, "")+"＠架空劇場　他")
	pos(gtc, role, "（原作："+full(3, "")+"、制作：架空動画）")
	pos(gtc, role, "フラダンス監修："+full(4, "")+"（架空スタジオ）")
	pos(gtc, role, "MC："+full(5, "")+" 氏")
	neg(gtc, "出演：未定")
	neg(gtc, "演出：調整中＠架空劇場")
	neg(gtc, "（架空劇場 / 演出：架空イサム） – 主演："+full(0, "")+" 役") // 演じた役の名前
	pos(gtc, role, "著者　"+full(0, ""))
	pos(gtc, role, "写真　"+full(1, ""))
	pos(gtc, role, "訳 "+full(4, "")+"　跋")
	pos(gtc, role, "動物取扱責任者 "+full(2, ""))
	pos(gtc, role, "（研究代表者"+full(3, "")+"）")
	pos(gtc, role, "研究課題  研究代表者  "+full(5, " "))
	neg(gtc, "著者　紹介")
	neg(gtc, "写真　提供")
	neg(gtc, "担当 窓口（総務課）")
	pos(gtc, role, "コーディネーター"+full(0, "　")+" 氏")
	pos(gtc, role, "初代会長　"+full(1, "")+"（会員150名）")
	pos(gtc, role, "文責　架空クリニック院長　"+full(2, "")+"（架空学会専門医）")
	pos(gtc, role, "（日）夜の部 "+full(4, "")+"（フルート）"+full(3, "")+"（クラリネット）"+full(5, "")+"（ピアノ）")
	pos(gtc, role, full(0, "")+"(テノール)")
	pos(gtc, role, full(1, "")+"（ボーカル・ピアノ）")
	neg(gtc, "吹奏楽部（フルート）の練習日程")
	pos(gtc, role, "本学の作業療法士 "+full(2, "　")+"（准教授）が担当しました。")
	pos(gtc, role, "主催者を代表し、"+full(4, "")+"（代表幹事）より贈賞させていただきました。")
	neg(gtc, "役員構成（会長）および（代表幹事）の選出")
	pos(gtc, role, full(3, "")+" プロフィール")
	pos(gtc, role, "【"+full(5, "")+"　プロフィール】ピアニスト")
	neg(gtc, "会社 プロフィール")
	pos(gtc, role, "『架空とは何か』"+full(0, "")+"著（架空社）2025年")
	pos(gtc, role, "11 "+full(1, " ")+"著                  架空の書名    架空書房")
	pos(gtc, role, "1990年1月2日発行の"+full(2, "")+"著「架空工学」")
	neg(gtc, "効果は顕著（前年比）であった")
	pos(gtc, role, "イベント：5月10日（日）"+full(4, "")+"さんお話会")
	neg(gtc, "追悼・"+full(0, "")+"先生「架空の題名」") // 「追悼・」とある人（亡くなった人）
	neg(gtc, "ア    亡Ｄは，昭和５年１月２日生まれの女性であり，平成２０年に死亡した。")
	neg(gtc, "生年月日：1950年1月2日～2015年3月4日")               // jp-pii-detector:ignore（合成ケース。没年月日へ続く範囲）
	pos(gtc, "jp-birthdate", "生年月日　1950年1月2日　出身地 架空県") // jp-pii-detector:ignore（合成ケース。架空の値）

	// 2026-12-21: コロンのラベル・括弧つきの職名・カタカナの役割の語・字間を空けた職名・ダッシュ・所属の括弧・
	// 役割のラベルの後ろの列の氏名、同じ番号が 2 回つながった電話番号、番号でない 12 桁
	const cll = "colon-label-list-affil-phone-serial"
	pos(cll, role, "準備委員長："+full(0, "　"))
	pos(cll, role, "架空まつり実行委員会(架空県架空市、委員長："+full(1, " ")+"、事務局：架空協会)")
	pos(cll, role, "旅行業務取扱管理者："+full(2, "　"))
	pos(cll, role, "担当者\t個人情報保護管理者："+full(4, " "))
	pos(cll, role, "○\t代表者略歴\t：\t"+full(3, "　"))
	pos(cll, role, "架空牧場（代表："+full(0, "")+" 北海道架空町）から申請がありました。")
	neg(cll, "代表：未定")
	neg(cll, "委員長：調整中")
	neg(cll, "個人情報保護管理者：総務部長")
	pos(cll, role, "監査役（非常勤）　 "+full(1, "　"))
	pos(cll, role, "取締役 監査等委員（社外）\t"+full(2, " "))
	neg(cll, "監査役（非常勤）　 2名")
	pos(cll, role, "チーフアドバイザー　"+full(4, "　"))
	pos(cll, role, "架空化学グループ　グループリーダー　"+full(3, " "))
	pos(cll, role, "架空監査法人 入社3年目 スタッフ "+full(5, " ")+" です。")
	neg(cll, "チーフアドバイザー　募集 要項")
	neg(cll, "スタッフ 募集 中です")
	pos(cll, role, "                     校 長    "+full(0, "   "))
	pos(cll, role, "講   師   "+full(1, "          ")+"（架空市教育委員会生涯学習課）")
	neg(cll, "校 長    挨拶   文")
	neg(cll, "講 師   関 実 太 郎") // 1 字ずつ字間を空けた氏名（先頭 2 字を氏名にしない）
	pos(cll, role, "創設者 & 代表理事 – "+full(2, " "))
	neg(cll, "代表 - 窓口のご案内")
	pos(cll, role, full(4, " ")+"（架空庁　架空局企画課）")
	pos(cll, role, full(3, " ")+" （科学ジャーナリスト）")
	pos(cll, role, full(5, "　")+"　（架空支部）")
	pos(cll, role, "架空 一、"+full(0, " ")+"（架空建築設計事務所）")
	neg(cll, "東京 太郎（総務課）")
	neg(cll, "高松 市内（観光センター）")
	posFile(cll, person, "live_1.txt", "ライブ（ゲスト：KAKUU、"+full(4, "")+"、Kuu）\n")
	posFile(cll, person, "roudoku_1.txt", "朗読 架空朗読の会："+full(3, " ")+"、"+full(5, " ")+"、"+full(0, " ")+"\n")
	posFile(cll, person, "senkou_1.txt", "短歌の部、選者：架空 一・"+full(1, "")+"・"+full(2, "")+"\n")
	posFile(cll, role+","+person, "toudan_1.txt", "登壇者：架空大学・"+full(4, "")+"、架空設計事務所・"+full(3, "")+"\n")
	negFile(cll, "list_neg_1.txt", "講師：高松市民・松山城\n会場：山田会館、佐藤公民館\n委員：総務部長、市民課長、教育長\n出演：劇団架空、架空座\n")
	pos(cll, "jp-phone-number", "電話："+"048-000-"+"1234"+"048-000-"+"1234（代表）")
	pos(cll, "jp-phone-number", "TEL"+"075-000-"+"4321"+"075-000-"+"4321")
	neg(cll, "ID "+"048-000-"+"1234"+"048-000-"+"1234abc")
	negFile(cll, "footer_1.txt", "Copyright (c) KAKUU\n\nVer. 2030010209"+"09\n")
	neg(cll, "build 2030010209"+"17 released")
	negFile(cll, "kobutsu_1.txt", "古物商の一覧\n1\n9901000000"+"08\n架空商会\n2\n9901000000"+"16\n（株）架空販売\n3\n9901000000"+"24\n架空堂\n4\n9901000000"+"32\n架空モータース\n"+
		"5\n9901000000"+"40\n架空商店\n6\n9901000000"+"59\n架空リサイクル\n7\n9901000000"+"01\n架空古書店\n")
	pos(cll, "jp-my-number", "個人番号 2030010209"+"09")

	// 2026-12-22: 隣の行が職名・氏名のラベル・ローマ字の氏名・読みがなだけの行である氏名だけの行、
	// 「音楽監督 <氏名>×<…>」「司会　<氏名>」、「担当：<資格名>　<姓>　<名>」、町名の読みがなの括弧をはさんだ住所、
	// 京都市の通り名の住所
	const acn = "adjacent-cue-credit-kyoto-address"
	posFile(acn, person, "kyouin_1.txt", "教授\n"+full(0, "　")+"\n定年退職\n准教授\n"+full(1, " ")+"\n採用\n")
	posFile(acn, person, "yakuin_1.txt", "代表取締役社長\n"+full(2, " ")+"\n設立\n")
	posFile(acn, person, "yakuin_2.txt", "架空協会 理事長\n"+full(3, " ")+"\n\n理事（総務委員長）\n"+full(4, "　")+"\n架空工業（株）\n")
	posFile(acn, person, "yakuin_3.txt", "架空研究所\n"+full(5, " ")+"\n客員教授\n")
	posFile(acn, person, "profile_1.txt", "■ 本名\n"+full(0, " ")+"\n■ 出身地\n架空県\n")
	posFile(acn, person, "daihyo_1.txt", "代表者名\n"+full(1, " ")+"\nメールアドレス\n")
	posFile(acn, person, "romaji_1.txt", "2010 架空大へ\n"+full(0, " ")+"\nYAMADA, Taro\n")
	posFile(acn, person, "romaji_2.txt", "SATO HANAKO\n"+full(1, "　")+"\n詳細ページへ\n")
	posFile(acn, person, "yomi_1.txt", "園芸家\n"+full(2, " ")+"\nすずき　いちろう\n")
	posFile(acn, person, "yomi_2.txt", "タナカ　ミサキ\n"+full(3, "　")+"\n営業\n")
	negFile(acn, "nocue_1.txt", "お知らせ\n"+full(4, " ")+"\n新着情報\n")
	negFile(acn, "spaced_word_1.txt", "教授\n平 成\n所長\n岡 山\n店長\n募集 要項\n")
	negFile(acn, "english_1.txt", "VIEW MORE\n新着 情報\nRead More\n")
	negFile(acn, "kinyuurei_1.txt", "教授\n東京 太郎\n")
	pos(acn, role, "【第3回 特別講義】 音楽監督 "+full(0, "")+"×架空楽団メンバーが高校で講義")
	pos(acn, role, "司会　"+full(1, ""))
	pos(acn, role, "作曲・編曲・指揮　"+full(2, ""))
	pos(acn, role, "担当：架空看護認定看護師　"+full(4, "　"))
	pos(acn, role, "担当: 管理栄養士 "+full(5, " ")+"（内線 100）")
	neg(acn, "司会　未定")
	neg(acn, "指揮　練習曲")
	neg(acn, "担当：看護師　募集 要項")
	neg(acn, "担当：管理栄養士　東京 太郎")
	pos(acn, "jp-address", "〒999-9999 架空県架空市架空区架空木（かくうぎ）12-3") // jp-pii-detector:ignore（合成ケース。架空の住所）
	pos(acn, "jp-address", "東京都架空区架空河岸（かくうがし）7-8 架空ビル")        // jp-pii-detector:ignore（合成ケース。架空の住所）
	pos(acn, "jp-address", "京都市下京区架空通架空小路下る架空町123")            // jp-pii-detector:ignore（合成ケース。架空の住所）
	pos(acn, "jp-address", "（京都市中京区架空通架空上ル架空屋町45架空ビル1階")       // jp-pii-detector:ignore（合成ケース。架空の住所）
	pos(acn, "jp-address", "京都府京都市下京区架空橋通架空西入架空町67番地の8 架空ビル")  // jp-pii-detector:ignore（合成ケース。架空の住所）
	neg(acn, "京都市下京区の架空通を西入した先の会場で100人が参加")
	neg(acn, "架空県架空市の人口（じんこう）は12-3月に減った")
	neg(acn, "京都市架空区架空通架空下る架空町123")

	// 2026-12-23: 会派の名乗り、権利表記・署名、かぎ括弧 + 敬称、制作スタッフ、公式サイトの題名、
	// 「<職業>の<氏名>。」、姓だけ字間の空いた氏名、区切りに空白・中黒の入った電話番号、「（アット）」のアドレス、
	// 「<日付>生/」「<日付>、<地名>生まれ」
	const pcb = "party-copyright-byline-phone-space"
	pos(pcb, role, "○佐藤委員 架空党の"+full(0, "")+"です。")
	pos(pcb, role, "架空党・新架空の会の"+full(1, " ")+"でございます。")
	pos(pcb, role, "©"+full(2, "")+"・架空社／架空製作委員会")
	pos(pcb, role, "Copyright © 2024 "+full(3, " ")+" All Rights Reserved.")
	pos(pcb, role, "Photos by "+full(4, ""))
	pos(pcb, role, "Text by "+full(5, " ")+"(Kakuu)")
	pos(pcb, role, "司会は女優の「"+full(0, "")+"」さんです。")
	pos(pcb, role, "原作の「"+full(1, " ")+"」先生を迎える講座")
	pos(pcb, role, "ヘアメイク："+full(2, ""))
	pos(pcb, role, "ブックデザイン："+full(3, ""))
	pos(pcb, role, "表紙イラスト: "+full(4, " "))
	pos(pcb, role, full(5, "")+" オフィシャルサイト")
	pos(pcb, role, full(0, "")+"公式ブログ")
	pos(pcb, role, "監修は、映画監督の"+full(3, "")+"。")
	pos(pcb, role, "落語家の"+full(4, "")+"さん取材")
	pos(pcb, role, "架空大学・教授                高 橋      健太")       // jp-pii-detector:ignore（合成ケース。架空の氏名）
	pos(pcb, "jp-phone-number", "TEL:045- 000- 1234")          // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(pcb, "jp-phone-number", "TEL 070 - 0000 - 1234")       // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(pcb, "jp-phone-number", "Fax：(03)0000 - 1234")         // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(pcb, "jp-phone-number", "TEL 011・000・1234")            // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(pcb, "jp-phone-number", "お問合せ：0120-0000-12")           // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(pcb, "email-address", "office（アット）kakuu-office.co.jp") // jp-pii-detector:ignore（合成ケース。架空のアドレス）
	pos(pcb, "jp-birthdate", "1982年1月2日生/架空県出身/B型")            // jp-pii-detector:ignore（合成ケース。架空の日付）
	pos(pcb, "jp-birthdate", "1995年1月2日、東京都生まれ。")              // jp-pii-detector:ignore（合成ケース。架空の日付）
	neg(pcb, "架空党の基本政策です。")
	neg(pcb, "© 架空大学 All Rights Reserved.")
	neg(pcb, "by 編集部")
	neg(pcb, "「架空大学」さんとの共同研究")
	neg(pcb, "デザイン：全面改訂")
	neg(pcb, "架空市役所 公式サイト")
	neg(pcb, "三木町公式ホームページ")
	neg(pcb, "医師の判断。")
	neg(pcb, "会議の後で宮崎教区長の退任を認めた")
	neg(pcb, "03 04 05 06 07 08")
	neg(pcb, "会期 10:00・011・000・1234") // jp-pii-detector:ignore（合成ケース。架空の番号）
	neg(pcb, "2025年1月2日以降生まれの方")
	neg(pcb, "p.170. https://hdl.example/2027/kakuu.30000000000004(accessed 02-12)") // jp-pii-detector:ignore（合成ケース。架空の値）
	negFile(pcb, "hasshinmoto_1.txt", "年金の相談の案内\n0300001234は架空カードの支払い窓口｜SMSの確認\n")   // jp-pii-detector:ignore（合成ケース。架空の番号）

	// 2026-12-24: 氏名の直後の括弧（楽器・大学・職業）、配役・スタッフ・報告者のラベル、会派の名乗り、催しの見出し、
	// 自己紹介、投稿のタグ・見出し、表の診療科の欄、実在一覧に無い郵便番号、ひらがなで始まる町名、「(a)」のアドレス
	const prc = "paren-role-credit-tag-table-postal"
	pos(prc, role, full(0, "")+"（Pf）の演奏")
	pos(prc, role, full(1, " ")+" (クラリネット奏者)")
	pos(prc, role, "第3回\t"+full(2, " ")+"（架空大）\t優秀賞")
	pos(prc, role, full(3, "")+"（映画監督）、架空作品の上映")
	pos(prc, role, "架空の役（CV:"+full(4, "")+"）")
	pos(prc, role, "音楽プロデューサー："+full(5, " ")+"｜架空社")
	pos(prc, role, "人形美術 ："+full(0, ""))
	pos(prc, role, "報告 : "+full(1, " "))
	pos(prc, role, "架空民主・社民の"+full(2, "")+"です。")
	pos(prc, role, "架空維新の会、"+full(3, "")+"です。")
	pos(prc, role, full(4, "")+"プロデュース 新公演")
	pos(prc, role, "※3月に"+full(5, "")+"による新作発表会が")
	pos(prc, role, "特別対談　カクウ×"+full(0, ""))
	pos(prc, role, full(1, "")+" Official Website")
	pos(prc, role, "理学療法士の"+full(2, "")+"です。")
	pos(prc, role, "働かせていただいています"+full(3, "")+"と申します。")
	pos(prc, role, "配信中 #"+full(4, "")+" #架空の番組")
	pos(prc, role, "【"+full(5, " ")+"】の作品")
	pos(prc, role, "架空学科 教授 "+full(0, " ")+" 13:40 ～ 14:40")
	pos(prc, role, "架空の症例の検討\t呼吸器内科\t"+full(1, " "))
	pos(prc, "jp-postal-code", "〒420-9999 静岡県静岡市葵区の架空事業所")   // jp-pii-detector:ignore（合成ケース。架空の番号）
	pos(prc, "email-address", "office(a)kakuu-office.co.jp") // jp-pii-detector:ignore（合成ケース。架空のアドレス）
	neg(prc, "【塩尻峠】の入口。")
	neg(prc, "#富士山 #架空の旅")
	neg(prc, "公演 春はあけぼの×高隈山")
	neg(prc, "【入場順】A→B")
	neg(prc, "架空大、八幡大（現架空国際大）、")
	neg(prc, "音楽：全面改訂")
	neg(prc, "この大岡山です。")
	neg(prc, "架空の会、本日休業です。")
	neg(prc, "医療法人による新規事業")
	neg(prc, "デザイナー "+full(2, "")+"氏 お別れの会のご案内")
	neg(prc, "〒420-9999 住所をご記入ください")
	neg(prc, "〒123-4567 東京都千代田区")
	neg(prc, "y = max(a)obj.name")
	neg(prc, "架空ビル20Ｆ           5200-0000 5200-0004") // jp-pii-detector:ignore（合成ケース。検査用数字だけ合う架空の番号）
	neg(prc, "介護保険事業所番号           架空県 1390600002  号")
	negFile(prc, "bokujo_1.txt", "繁殖牝馬\n\n2014年3月31日生まれ\n\n牝\n") // jp-pii-detector:ignore（合成ケース。馬の生年月日）

	// 2026-12-25: ラベルの無い氏名の列、隣の行の職業・所属などの手がかり、氏名の直後の年齢・学年・会社の括弧、斜線の役割、
	// 電話番号が続く都道府県の無い住所、生年月日でない日付
	const dlw = "delimited-list-wide-cue-attr-phone-addr"
	const pn = "person-name"
	posFile(dlw, pn, "list_1.txt", full(0, " ")+"＊１・"+full(1, " ")+"＊２・"+full(2, " ")+"＊３"+"\n")
	posFile(dlw, pn, "list_2.txt", full(3, "")+"（架空商事）、"+full(4, "")+"（架空(株)）、"+full(5, "")+"（架空工業）"+"\n")
	posFile(dlw, pn, "list_3.txt", full(0, "")+"; "+full(2, "")+"; "+full(4, "")+"\n")
	posFile(dlw, pn, "list_4.txt", full(1, " ")+" / "+full(3, " ")+" / "+full(5, " ")+"\n")
	posFile(dlw, pn, "staff_1.txt", "サウンドデザイナー\n"+full(0, " ")+"\n作品一覧\n")
	posFile(dlw, pn, "staff_2.txt", "外科医師（非常勤）\n"+full(1, "　")+"\n架空学会 専門医\n")
	posFile(dlw, pn, "staff_3.txt", "仕事の紹介\n"+full(2, " ")+"\n2020年入社\n")
	posFile(dlw, pn, "staff_4.txt", "この記事を書いた人\n"+full(3, " ")+"\n趣味は登山\n")
	posFile(dlw, pn, "staff_5.txt", "架空の仕組みの解明\n"+full(4, "　")+"\n架空大学\n")
	posFile(dlw, pn, "staff_6.txt", "Writer\n"+full(5, " ")+"\n記事の一覧\n")
	pos(dlw, role, full(0, "　")+"（男　47歳）")
	pos(dlw, role, full(1, "")+"（学部3年）")
	pos(dlw, role, full(2, "　")+"（高99回）　教育功労")
	pos(dlw, role, full(3, "")+" (株式会社架空製作所)")
	pos(dlw, role, "✕"+full(4, " ")+"（架空ジム）")
	pos(dlw, role, "・『架空の作品』（監督/"+full(5, "")+"）主演")
	pos(dlw, role, "責任著者："+full(0, ""))
	pos(dlw, role, full(1, " ")+" 弁護士")
	pos(dlw, pn, "架空大学　"+full(2, "　"))
	pos(dlw, pn, "　　９代　　"+full(3, "　")+"　　　　平成２５年１０月１日～令和　２年")
	pos(dlw, pn, full(4, "　")+" （ かくう　たろう ）")
	pos(dlw, "jp-address", "架空射撃場　　静岡市葵区追手町9999　電話でお問い合わせください") // jp-pii-detector:ignore（合成ケース。架空の番地）
	neg(dlw, "渋谷、新宿、池袋、上野")
	neg(dlw, "会計・庶務・渉外・企画")
	neg(dlw, "織田信長、豊臣秀吉、徳川家康が登場する映画")
	neg(dlw, "●登場人物："+full(0, "")+"・"+full(1, "")+"・"+full(2, ""))
	neg(dlw, "\t富士通(株)")
	neg(dlw, "演出/全面改訂")
	neg(dlw, "架空大学　募集　要項")
	neg(dlw, "新着情報　Read More")
	negFile(dlw, "coach_1.txt", "コーチ\n募集 要項\n")
	negFile(dlw, "news_1.txt", "新着情報\n"+full(3, " ")+"\nもっと見る\n")
	neg(dlw, "静岡市葵区大会 3-1　電話で問い合わせ")
	neg(dlw, "亡Ｄ（昭和３３年５月６日生，死亡時５８歳）は，")                         // jp-pii-detector:ignore（合成ケース。亡くなった人）
	neg(dlw, "現1年生 (2005年4月2日- 2006年4月1日生まれ)：募集")               // jp-pii-detector:ignore（合成ケース。対象の範囲）
	neg(dlw, "　令和2年4月2日生　～")                                    // jp-pii-detector:ignore（合成ケース。対象の範囲）
	negFile(dlw, "blog_1.txt", "【5月誕生日】\n2023.5.9　ブログ更新しました\n") // jp-pii-detector:ignore（合成ケース。お知らせの日付）
	return out
}

// luhnDigits は数字列 body の末尾に Luhn の検査数字を付けた架空の番号を返す。
func luhnDigits(body string) string {
	for c := '0'; c <= '9'; c++ {
		if checksum.Luhn(body + string(c)) {
			return body + string(c)
		}
	}
	panic("luhnDigits: no check digit")
}

// NotationCases は notationSpecs を評価ケースへ変換する。同じコードからは
// 常に同じケース列を返す。
func NotationCases() []evalcase.Case {
	seq := map[string]int{}
	var out []evalcase.Case
	for _, s := range notationSpecs() {
		polarity := "negative"
		if s.want != "" {
			polarity = "positive"
		}
		seq[s.category+polarity]++
		c := evalcase.Case{
			ID:   fmt.Sprintf("public-notation-%s-%s-%03d", s.category, polarity[:3], seq[s.category+polarity]),
			Line: s.line,
			Tags: []string{"layout:line", "source:public-synthetic", "polarity:" + polarity, "notation:" + s.category},
		}
		if s.file != "" {
			c.Line, c.File, c.Content = "", s.file, s.content
			c.Tags[0] = "layout:content"
		}
		if s.want != "" {
			c.SourceClass = "public-synthetic"
			// want は「,」区切りで複数のルールを書ける（同じ値を 2 つのルールが正しく拾う行用）。
			for _, w := range strings.Split(s.want, ",") {
				c.Want = append(c.Want, w)
				c.Tags = append(c.Tags, "rule:"+w)
			}
		} else {
			c.SourceClass = "hard-negative"
			c.Tags = append(c.Tags, "scenario:hard-negative-notation-"+s.category)
		}
		out = append(out, c)
	}

	return out
}

// notationCategoryOf は ID から分類名を返す（テスト・集計用）。
func notationCategoryOf(c evalcase.Case) string {
	for _, t := range c.Tags {
		if strings.HasPrefix(t, "notation:") {
			return strings.TrimPrefix(t, "notation:")
		}
	}
	return ""
}
