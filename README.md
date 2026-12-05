# Paypay-WebAPI

z1（`paypayu.py` / `paypaython_web_mobile.py`）を、PayPay Web版 5.76.0（2026-12-04 確認）の仕様に
合わない所だけ直したもの。**機能・関数名・引数・戻り値・保存形式は z1 と同じ。**

> 非公式。PayPay の利用規約は自分で確認すること。

> **位置づけ: リファレンス専用。** 本番で動くのは Discord-Yui-Server の
> TypeScript 実装 `apps/worker/src/vending-payments.ts`(= 正本 / canonical)。
> 管理bot は Cloudflare Workers 上で動くため全体が TypeScript で、この Python は
> bot のランタイム依存ではない。ここは「現行 PayPay Web の観測仕様」を記録し、
> TS 実装の整合先として残す。PayPay が変わったら、まずここを更新し、同じ変更を
> TS 実装へ移植して `apps/worker/test/money-integrity.test.mjs` で固定すること
> (二重実装をドリフトさせない)。

## z1 から変えた所（`paypayu.py` のみ。`# [2026-12]` の印の所）

| # | 場所 | z1 | 修正後 | 根拠（現行Web版） |
|---|---|---|---|---|
| 1 | `validate_link_info` / `receive_payment` | `requestAt` に `message.data.transactionAt` を使い、無ければ `message_incomplete` | `pendingP2PInfo.createdAt` を使う | 受け取り処理は `createdAt` を送る。JS に `transactionAt` を使う箇所は無い |
| 2 | `receive_payment` | `iosMinimumVersion` / `androidMinimumVersion` は `3.45.0` 固定 | リンク情報の `message` の値（無ければ `3.45.0`） | 受け取り処理は `message` の値を送る |
| 3 | `validate_accept_reply` | `payload.orderStatus == 'COMPLETED'` も必須 | `resultCode == 'S0000'` かつ `error` 無し | Web版はこれで成功扱い。状態名は `SUCCESS` / `COMPLETED` が混在する |
| 4 | `_provider_hold_code` | `backendResultCode` を見ない | `error.backendResultCode` と `error.displayErrorResponse.backendResultCode` も見る | 現行のエラーコードはこの欄に入る |
| 5 | `parse_oauth_reply` | パスワード違いの判定が英語の `Bad credentials` のみ | `result_code_id == '01102004'` も | 実測: HTTP 400 / `01102004` / 日本語メッセージ |
| 6 | `OAuthFlow.login_password` / `login_otp` | `language: 'ja'` | `'ja-JP'` | 実測: Web版は `ja-JP` を送る |

`paypaython_web_mobile.py` と `requirements.txt` は z1 と同じ（無変更）。

### z1 のまま残したもの（今の仕様と合っている）

- ログイン: パスワード → SMS 4桁（`/app/v1/oauth/token`）。順番も中身も現行と同じ
- リンク照会はログイン済みのときだけ（現行も未ログインは 401 / S0001）
- 暗号化アカウント保存、1時間ごとの更新、SQLite 台帳による二重受け取り防止
- 保留（42007013〜42007016）→ `PayPayTemporaryHold`・`on_hold`・`HOLD_NOTICE`、台帳 `pending`
- 応答消失は「結果不明」で再送しない

### ログインCookie（調査済み・z1 のままで正しい）

z1 は `token` という名前の Cookie 1個だけを保存・送信する。現行PayPayを調べた結果、これで正しい。

| 調査 | 結果 |
|---|---|
| `GET /app/v1/getUserProfile` に Cookie 無し | `Access token not found` |
| 同じく `token=ダミー` | `Cannot fetch data from UM`（値を受け取り検証しに行った） |
| `access_token` / `accessToken` / `TOKEN` / `JSESSIONID` / `Authorization` ヘッダーにダミー | すべて `Access token not found`（読まれていない） |
| ログアウト画面 `/app/account/logout` | `token` だけを削除する |
| `JSESSIONID` | 未ログインにも毎回発行され、送り返しても毎回別の値に置き換わる（ログイン状態を保持しない） |
| ログイン・API・ログアウトの処理サーバー | 同じ Express の中継サーバー（`x-powered-by: Express`） |
| Web版 JS | 通常ログイン後はアクセストークンを保存も送信もしない（`Authorization` を付けるのは電話番号変更・外部連携だけ） |

→ ブラウザがログイン状態になる手段は「ログインAPIの成功応答が `token` Cookie を発行する」しかなく、
サーバーが認証に読むのも `token` だけ。

## 入れ方・テスト

```
pip install -r requirements.txt
pip install pytest
pytest -q
```

`tests/fake_server.py` は現行の挙動（未ログイン照会は 401、パスワード違いは 01102004、
リンクに `transactionAt` 無し、保留は `backendResultCode`）を再現する模擬PayPay。
z1 のコードは変えずに、`www.paypay.ne.jp` の名前解決だけを模擬サーバーに向けて検証する。
同じテストを z1 原本で動かすと、受け取りは全部 `message_incomplete` で失敗する。
