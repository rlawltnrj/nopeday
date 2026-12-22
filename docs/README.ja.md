# nopeday

**既知の脆弱性のうち、このコンピューターに関係するものは? 修正が入るまで何をすればよい?**

[English](../README.md) | [한국어](README.ko.md) | 日本語 | [中文](README.zh.md) | [Español](README.es.md)

いまや AI は、人が読むより速く脆弱性を見つけます。大企業には担当チームがありますが、サーバー1台で営む店舗、診療所、工房、
小さな事務所にはセキュリティ担当者がいません。nopeday はそうした現場の助けになりたくて作りました。コマンドは1つ、結果は
わかりやすい短い一覧、そして次に入力するコマンドを示します。無料で、これからも無料です。

名前の由来: 0-day は nope-day であるべきです。

## インストール

Python 3.11 以降の Linux で動きます ([uv](https://docs.astral.sh/uv/) なら必要な Python も自動で入ります)。Windows では WSL の中で動き、Linux 側だけを調べます。

```console
$ uv tool install git+https://github.com/rlawltnrj/nopeday
$ nopeday                          # このコンピューターを点検し、最初にすることを表示
$ nopeday check CVE-2026-140097    # 1件を詳しく、公開済みの回避策つきで
```

初回は公開リストを最大 350 MB ダウンロードします。2回目以降は1分もかかりません。点検は読むだけで、何も変更せず、攻撃や
テストもしません。何かを変更するのは `nopeday fix` だけです。apt・nvm・conda などの更新を一つずつたずね、「はい」と答えたものだけを
端末で実行します。サイトやプロジェクトを壊しうるもの (WordPress、Composer、コンテナーなど) はコマンドを表示するだけです。

そのほかに `nopeday scan --all` (すべての詳細)、`nopeday scan --html report.html` (ブラウザー用レポート)、`nopeday ignore CVE-...`
(除外。隠した件数は常に表示) があります。

root 権限がなくても動き、調べられなかったフォルダーや他のユーザーのプログラムは知らせます。サーバーでは
`sudo "$(command -v nopeday)" scan` ですべてを調べられます。

## 調べるもの

| 場所 | 対象 |
|---|---|
| システムパッケージ | Ubuntu、Debian、Alpine |
| ディスク上のプログラムとプロジェクト | npm、Python、PHP (Composer)、Java (jar・war)、Ruby |
| WordPress | 本体、プラグイン、テーマ |
| Python・Node.js・PHP 本体 | nvm・uv・conda で入れたものも対象、サポート終了も確認 |
| コンテナー | 実行中の Docker・Podman のイメージ (`--images` ですべて) |
| コンピューター | カーネル、再起動の要否、自動更新、サポート終了 |

## 言語

コンピューターの言語設定に従います (WSL では Windows の言語)。`--lang ja` または `NOPEDAY_LANG=ja` で指定もできます。

## プライバシー

何がインストールされているかは、このコンピューターの外に出ません。誰にとっても同じ公開リストをダウンロードし、ここで比較します。
情報源にわかるのは、どのリストを取得したかと、`nopeday check` で尋ねた番号だけです。自分で `GITHUB_TOKEN` を設定した場合は、GitHub には
そのアカウントもわかります。`--show-queries` ですべてのリクエストを
確認できます。

## 精度と限界

測定結果、まだ測定していないこと、対象外のものは[英語版 README](../README.md#how-well-does-it-work) にあります。WordPress プラグインの公開リストは
2022年から始まるため、それより前の WordPress で最後にテストしたと書かれているプラグインは名前を挙げて知らせます。「なし」は安全という
意味ではなく、調べた場所に既知のものが見つからなかったという意味です。

ライセンス: Apache-2.0
