package rule

import "strings"

// deceasedPersons20261229 は、広く知られた故人（4 字以上の氏名）。個人情報は生存する個人に関する情報なので、手がかりの弱い形では
// 氏名として報告しない。2026-12-29 に公開文書で、手がかりの無い氏名として拾った値の誤りの多くが、展覧会・書評・地域の歴史の記事に
// 出てくる故人だった。historicalPersons20261228 に足して使う。亡くなったことが確かな人だけを入れる。
var deceasedPersons20261229 = map[string]bool{
	"牧野富太郎": true, "田中芳男": true, "柳田国男": true, "折口信夫": true, "吉田秀和": true, "山根敏子": true, "赤塚不二夫": true, "間宮芳生": true,
	"小泉八雲": true, "小泉信三": true, "福地桜痴": true, "福地源一郎": true, "金田一京助": true, "金田一春彦": true, "南方熊楠": true, "西田幾多郎": true,
	"和辻哲郎": true, "九鬼周造": true, "鈴木大拙": true, "内村鑑三": true, "津田梅子": true, "大隈重信": true, "山県有朋": true, "黒田清隆": true,
	"松方正義": true, "陸奥宗光": true, "小村寿太郎": true, "尾崎行雄": true, "高橋是清": true, "浜口雄幸": true, "若槻礼次郎": true, "鈴木貫太郎": true,
	"東郷平八郎": true, "乃木希典": true, "秋山真之": true, "秋山好古": true, "児玉源太郎": true, "吉田松陰": true, "高杉晋作": true, "久坂玄瑞": true,
	"桂小五郎": true, "岩倉具視": true, "三条実美": true, "江藤新平": true, "副島種臣": true, "大村益次郎": true, "後藤象二郎": true, "中岡慎太郎": true,
	"武市半平太": true, "山内容堂": true, "島津久光": true, "小松帯刀": true, "永倉新八": true, "山南敬助": true, "山岡鉄舟": true, "佐藤栄作": true,
	"池田勇人": true, "鳩山一郎": true, "石橋湛山": true, "田中角栄": true, "福田赳夫": true, "大平正芳": true, "三木武夫": true, "中曽根康弘": true,
	"宮沢喜一": true, "小渕恵三": true, "橋本龍太郎": true, "安倍晋太郎": true, "安倍晋三": true, "石原慎太郎": true, "手塚治虫": true, "石ノ森章太郎": true,
	"藤子不二雄": true, "水木しげる": true, "長谷川町子": true, "松本零士": true, "さくらももこ": true, "小津安二郎": true, "溝口健二": true, "成瀬巳喜男": true,
	"木下惠介": true, "伊丹十三": true, "円谷英二": true, "三船敏郎": true, "石原裕次郎": true, "勝新太郎": true, "萬屋錦之介": true, "大原麗子": true,
	"夏目雅子": true, "樹木希林": true, "高峰秀子": true, "森繁久彌": true, "西田敏行": true, "田村正和": true, "菅原文太": true, "美空ひばり": true,
	"忌野清志郎": true, "坂本龍一": true, "高橋幸宏": true, "大瀧詠一": true, "筒美京平": true, "服部良一": true, "古関裕而": true, "古賀政男": true,
	"山田耕筰": true, "滝廉太郎": true, "瀧廉太郎": true, "朝比奈隆": true, "小澤征爾": true, "中村紘子": true, "芥川也寸志": true, "團伊玖磨": true,
	"伊福部昭": true, "松村禎三": true, "谷川俊太郎": true, "萩原朔太郎": true, "高村光太郎": true, "高村光雲": true, "室生犀星": true, "中原中也": true,
	"立原道造": true, "島崎藤村": true, "田山花袋": true, "国木田独歩": true, "徳冨蘆花": true, "徳富蘇峰": true, "幸田露伴": true, "尾崎紅葉": true,
	"二葉亭四迷": true, "坪内逍遥": true, "永井荷風": true, "武者小路実篤": true, "有島武郎": true, "有島生馬": true, "横光利一": true, "梶井基次郎": true,
	"井伏鱒二": true, "坂口安吾": true, "織田作之助": true, "林芙美子": true, "宇野千代": true, "吉川英治": true, "山本周五郎": true, "司馬遼太郎": true,
	"池波正太郎": true, "藤沢周平": true, "松本清張": true, "江戸川乱歩": true, "横溝正史": true, "小松左京": true, "安部公房": true, "遠藤周作": true,
	"大江健三郎": true, "井上ひさし": true, "三浦綾子": true, "向田邦子": true, "瀬戸内寂聴": true, "河合誓徳": true, "東郷青児": true, "石牟礼道子": true,
	"吉行淳之介": true, "野坂昭如": true, "寺山修司": true, "与謝野鉄幹": true, "若山牧水": true, "斎藤茂吉": true, "高浜虚子": true, "種田山頭火": true,
	"尾崎放哉": true, "金子みすゞ": true, "新美南吉": true, "小川未明": true, "野口雨情": true, "西條八十": true, "黒田清輝": true, "岸田劉生": true,
	"藤島武二": true, "藤田嗣治": true, "佐伯祐三": true, "安井曾太郎": true, "梅原龍三郎": true, "上村松園": true, "鏑木清方": true, "伊東深水": true,
	"川合玉堂": true, "菱田春草": true, "下村観山": true, "速水御舟": true, "東山魁夷": true, "平山郁夫": true, "岡本太郎": true, "棟方志功": true,
	"北大路魯山人": true, "濱田庄司": true, "河井寛次郎": true, "葛飾北斎": true, "伊藤若冲": true, "曾我蕭白": true, "長沢芦雪": true, "円山応挙": true,
	"俵屋宗達": true, "尾形光琳": true, "尾形乾山": true, "本阿弥光悦": true, "酒井抱一": true, "狩野永徳": true, "狩野探幽": true, "長谷川等伯": true,
	"雪舟等楊": true, "喜多川歌麿": true, "東洲斎写楽": true, "歌川国貞": true, "月岡芳年": true, "河鍋暁斎": true, "伊能忠敬": true, "平賀源内": true,
	"杉田玄白": true, "前野良沢": true, "緒方洪庵": true, "華岡青洲": true, "二宮尊徳": true, "二宮金次郎": true, "上杉鷹山": true, "新井白石": true,
	"荻生徂徠": true, "本居宣長": true, "松浦武四郎": true, "間宮林蔵": true, "高田屋嘉兵衛": true, "近松門左衛門": true, "井原西鶴": true, "十返舎一九": true,
	"曲亭馬琴": true, "滝沢馬琴": true, "上田秋成": true, "安藤昌益": true, "大塩平八郎": true, "佐久間象山": true, "横井小楠": true, "橋本左内": true,
	"江川英龍": true, "勝麟太郎": true, "河井継之助": true, "天璋院篤姫": true, "伊達政宗": true, "直江兼続": true, "真田信之": true, "真田昌幸": true,
	"加藤清正": true, "福島正則": true, "藤堂高虎": true, "池田輝政": true, "前田利長": true, "蒲生氏郷": true, "高山右近": true, "小西行長": true,
	"大谷吉継": true, "宇喜多秀家": true, "毛利輝元": true, "小早川隆景": true, "小早川秀秋": true, "吉川元春": true, "長宗我部元親": true, "大友宗麟": true,
	"龍造寺隆信": true, "島津義弘": true, "島津家久": true, "北条氏康": true, "北条氏政": true, "北条早雲": true, "今川義元": true, "斎藤道三": true,
	"浅井長政": true, "朝倉義景": true, "柴田勝家": true, "丹羽長秀": true, "豊臣秀長": true, "豊臣秀頼": true, "豊臣秀次": true, "松平信綱": true,
	"松平春嶽": true, "松平慶永": true, "保科正之": true, "柳沢吉保": true, "水野忠邦": true, "阿部正弘": true, "井伊直孝": true, "本多忠勝": true,
	"榊原康政": true, "酒井忠次": true, "服部半蔵": true, "大久保忠世": true, "鳥居元忠": true, "戸田氏鉄": true, "北条義時": true, "北条政子": true,
	"北条泰時": true, "北条時宗": true, "足利義政": true, "足利義昭": true, "楠木正成": true, "新田義貞": true, "古田織部": true, "小堀遠州": true,
	"武野紹鴎": true, "空也上人": true, "聖徳太子": true, "蘇我馬子": true, "藤原道長": true, "藤原定家": true, "藤原鎌足": true, "菅原道真": true,
	"坂上田村麻呂": true, "阿倍仲麻呂": true, "吉備真備": true, "柿本人麻呂": true, "山上憶良": true, "大伴家持": true, "在原業平": true, "小野小町": true,
	"安倍晴明": true, "木曽義仲": true, "豊田佐吉": true, "豊田喜一郎": true, "松下幸之助": true, "本田宗一郎": true, "盛田昭夫": true, "出光佐三": true,
	"稲盛和夫": true, "五島慶太": true, "堤康次郎": true, "渋沢敬三": true, "安田善次郎": true, "大原孫三郎": true, "御木本幸吉": true, "鮎川義介": true,
	"浅野総一郎": true, "古河市兵衛": true, "森永太一郎": true, "山葉寅楠": true, "志田林三郎": true, "湯川秀樹": true, "朝永振一郎": true, "仁科芳雄": true,
	"長岡半太郎": true, "寺田寅彦": true, "福井謙一": true, "南部陽一郎": true, "小柴昌俊": true, "高峰譲吉": true, "鈴木梅太郎": true, "辰野金吾": true,
	"丹下健三": true, "前川國男": true, "村野藤吾": true, "黒川紀章": true, "吉阪隆正": true, "坂倉準三": true, "今和次郎": true, "伊東忠太": true,
	"小川治兵衛": true, "沢村栄治": true, "川上哲治": true, "長嶋茂雄": true, "野村克也": true, "星野仙一": true, "金田正一": true, "衣笠祥雄": true,
	"双葉山定次": true, "嘉納治五郎": true, "金栗四三": true, "前畑秀子": true, "人見絹枝": true, "植村直己": true, "田部井淳子": true, "三遊亭圓朝": true,
	"古今亭志ん生": true, "立川談志": true, "大橋巨泉": true, "上岡龍太郎": true, "平塚雷鳥": true, "市川房枝": true, "与謝野晶子": true, "樋口一葉": true,
	"伊藤野枝": true, "幸徳秋水": true, "吉野作造": true, "美濃部達吉": true, "丸山眞男": true, "丸山真男": true, "梅棹忠夫": true, "網野善彦": true,
	"宮本常一": true, "日野原重明": true, "緒方貞子": true, "杉原千畝": true, "新渡戸稲造": true, "山極勝三郎": true, "荻野久作": true, "後藤新平": true,
	"吉原治良": true, "曽野綾子": true, "富田砕花": true, "川島雄三": true, "高松悟峰": true, "逸見直造": true,
	// 2026-12-30 に公開文書で、氏名として拾った値の誤りから足した故人（3 字の氏名を含む）。
	"山下清": true, "三遊亭円丈": true, "有賀さつき": true, "白川静": true, "堂本印象": true, "志賀直哉": true, "里見弴": true, "桂歌丸": true, "橋本忍": true,
}

// KnownDeceased は、値が広く知られた故人・歴史上の人物の氏名かを返す（空白の有無は問わない）。行の並び・列など、氏名の並びだけが
// 手がかりの経路で使う。並びの判定には数えたうえで、報告だけをしない。
func KnownDeceased(v string) bool {
	key := strings.Join(strings.Fields(v), "")
	return historicalPersons20261228[key] || deceasedPersons20261229[key]
}
