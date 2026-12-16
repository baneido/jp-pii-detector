package detect

import (
	"reflect"
	"testing"
)

// 2026-12-16 の公開文書 3,372 件の確認（人・連絡先の手がかり語のある無作為 380 行の人手の正解 151 個、検出の
// 層別サンプル 154 件、会議録以外の氏名の検出 70 件ほか）で見つけた見逃し・誤検出の「形」を、合成値だけで
// 再現したケース。氏名は架空の定番名の組み合わせ、法人名・町名・日付は架空の値。収集した文書の内容は使わない。

// TestCreditAndAppointNames20261216 は、既定モードで見逃していた氏名の形を拾うことを確認する。本の著者・作品の
// スタッフ・資格を持つ講師・学校や団体の長・委員・会社の役員の氏名は生存する個人を識別でき、個人情報に当たる
// （公表されていても変わらない）。
func TestCreditAndAppointNames20261216(t *testing.T) {
	d := newDetector(t, "")
	tests := []struct {
		text string
		want []string
	}{
		// 書誌の「（<氏名>著）」「<氏名>著「<書名>」」
		{"『架空を拓く』架空株式会社創立記念出版（山田太郎著）\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"(引用 佐藤花子著「架空むかしばなし」\n", []string{"佐藤花子"}},        // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"鈴木一郎編著『架空入門』\n", []string{"鈴木一郎"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// スタッフ欄の「撮影監督：<氏名>」「脚本：<氏名>」
		{"撮影監督：高橋健一\n", []string{"高橋健一"}},               // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"脚本：田中美咲\n", []string{"田中美咲"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"録音:伊藤健太／照明:山田太郎\n", []string{"伊藤健太", "山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「<資格・職業>の<氏名>への」「<資格・職業>の<氏名>が」
		{"気象予報士・防災士の山田太郎への講演・執筆のご依頼はこちらから\n", []string{"山田太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"弁護士の佐藤花子が講演します。\n", []string{"佐藤花子"}},                 // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 沿革の「三代校長　<姓>　<名>　就任。」「第4代会長に、<氏名>が就任」
		{"　三代校長　鈴木　一郎　就任。\n", []string{"鈴木　一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"・第4代会長に、高橋健一が就任\n", []string{"高橋健一"}},  // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"第2代園長 田中美咲 着任\n", []string{"田中美咲"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 委員名簿の「、<氏名>（地域住民代表）」
		{"                        、伊藤健太（地域住民代表）\n", []string{"伊藤健太"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 役員の異動の表の「<職名>   （再任）   <姓>    <名>   COO」
		{"代表取締役社長           （再任）   山田    太郎   COO （Chief Operating Officer）\n", []string{"山田    太郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"取締役      （新任）    佐藤   花子\n", []string{"佐藤   花子"}},
		{"取締役副社長        （再任）   鈴木    栄二郎   CFO\n", []string{"鈴木    栄二郎"}}, // jp-pii-detector:ignore（合成ケース。定番の姓 + 名の辞書に無い 3 字の名）                                           // jp-pii-detector:ignore（合成ケース。架空の氏名）
		// 「評議員<姓> <名><よみ>」
		{"ファウンダー・評議員鈴木 一郎いちろう\n", []string{"鈴木 一郎"}}, // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"監事高橋 健一（架空会計事務所）\n", []string{"高橋 健一"}},    // jp-pii-detector:ignore（合成ケース。架空の氏名）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, text := range []string{
		"不朽の名著「架空論」を読む。\n",                    // 一般語
		"東京都編著『架空白書』\n",                       // 自治体
		"（架空商事著）\n",                           // 組織
		"脚本：未定\n",                             // 氏名なし
		"編集：架空編集部\n",                          // 組織
		"照明：架空照明株式会社\n",                       // 組織
		"弁護士の資格取得を目指します。\n",                   // 一般語
		"看護師の配置基準が見直されました。\n",                 // 一般語
		"薬剤師の山田が対応します。\n",                     // jp-pii-detector:ignore（合成ケース。姓だけ）
		"第4代会長に、架空商事が就任\n",                    // 組織
		"三代校長　就任\n",                           // 氏名なし
		"、架空商事（幹事会社代表）\n",                     // 組織
		"、関係団体（地域住民代表）\n",                     // 一般語
		"代表取締役社長           （再任）   未定    未定\n", // 氏名なし
		"取締役      （新任）    山田   事務局\n",         // jp-pii-detector:ignore（合成ケース。姓 + 一般語）
		"取締役      （新任）    東京   支店\n",          // 組織
		"顧問弁護士 山田\n",                          // jp-pii-detector:ignore（合成ケース。姓だけ）
		"評議員会 開催\n",                           // 一般語
		"監事監査 規程\n",                           // 一般語
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
}

// TestNonPersonAndDeceased20261216 は、人の氏名でないもの（市区町村名、大学名 + 職名の頭）と、亡くなった人の氏名・
// 生年月日を報告しないことを確認する。個人情報保護法の個人情報は生存する個人に関する情報で、「故・」「故人」
// 「享年」が書かれた人の氏名・生年月日は当たらない。市区町村名・大学名は個人の情報ではない。
func TestNonPersonAndDeceased20261216(t *testing.T) {
	d := newDetector(t, "")
	for _, text := range []string{
		// 道路情報の見出し「>　<町名>　[一覧]」（町名が姓 + 名に分割できる形）
		"国道000号 架空高架橋\n\n>　湯沢町　[一覧]\n\n国道000号 架空\n",
		"森町 [地図]\n",
		// 略歴の「<大学名>大学助教授」（大学名が姓の辞書と同形）
		"架空大学助手、一橋大学助教授、架空大学客員研究員を経て現職。\n",
		// 「故・<氏名>先生」（前がかな）、訃報の「故 人 <姓> <名>（<よみ>）」
		"本賞は、初代会長である故・山田太郎先生のご遺族から寄贈された資金をもとにした表彰制度です。\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"1．　故 人 佐藤　花子（さとう　はなこ）\n",                         // jp-pii-detector:ignore（合成ケース。架空の氏名）
		"故人：鈴木 一郎\n", // jp-pii-detector:ignore（合成ケース。架空の氏名）
	} {
		if got := ruleMatches(d, "f.txt", text, "person-name"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	// 享年つきの生年月日は報告しない。享年の無い生年月日は従来どおり報告する。
	for _, text := range []string{
		"2．　生年月日 1923年1月29日（享年102歳）\n", // jp-pii-detector:ignore（合成ケース。架空の日付）
		"生年月日：1930/01/29（享年95歳）\n",     // jp-pii-detector:ignore（合成ケース。架空の日付）
	} {
		if got := ruleMatches(d, "f.txt", text, "jp-birthdate"); len(got) != 0 {
			t.Errorf("%q: got %q, want none", text, got)
		}
	}
	if got := ruleMatches(d, "f.txt", "2．　生年月日 1983年1月29日（満43歳）\n", "jp-birthdate"); len(got) != 1 { // jp-pii-detector:ignore（合成ケース。架空の日付）
		t.Errorf("享年の無い生年月日: got %q, want 1 件", got)
	}
	// 従来どおり拾う形（回帰の確認）。
	tests := []struct {
		text string
		want []string
	}{
		{"山田太郎［ヴァイオリン］\n", []string{"山田太郎"}},       // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"佐藤花子教授が受賞しました。\n", []string{"佐藤花子"}},     // jp-pii-detector:ignore（合成ケース。架空の氏名）
		{"交通事故・鈴木一郎教授が解説します。\n", []string{"鈴木一郎"}}, // jp-pii-detector:ignore（合成ケース。「事故」の「故」は故人の意味ではない）
	}
	for _, tt := range tests {
		if got := ruleMatches(d, "f.txt", tt.text, "person-name"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}
