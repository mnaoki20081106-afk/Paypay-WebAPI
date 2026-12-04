# Paypay-WebAPI

PayPay Web版（`www.paypay.ne.jp/app`）を Python（asyncio）から使うクライアント。
**2026-12 時点の Web版 5.76.0 に合わせて修正済み。** 自販機BOTの送金リンク受け取り用。

> 非公式。PayPay の利用規約は自分で確認すること。

## なぜ動かなくなったか

PayPay Web版の **送金リンク画面の処理の順番** が変わった。

| | 旧 | 現行（5.76.0） |
|---|---|---|
| リンク画面 | リンク照会 → （必要なら）ログイン | **ログイン確認 → ログイン済みならリンク照会** |
| 未ログインの `getP2PLinkInfo` | 照会できた | **HTTP 401 / `S0001`** で拒否 |

旧 `paypayu.py` は

- `check_link()` … 未ログインでリンク照会 → 401 で必ず `False`（「有効なPayPayリンクを入力してください」）
- `link_rev()` … 「リンク照会 → ログイン → 受け取り」の順 → 最初の照会で失敗

だったので、どちらも最初の1歩で落ちる。

ログインそのもの（`/app/v1/oauth/token` のパスワード → SMS 4桁）は今も同じ形で動いている。

あわせて、受け取りのリクエストを現行Web版の組み立てに合わせた:

- `requestAt` = `pendingP2PInfo.createdAt`（旧: 現在時刻 / `transactionAt`）
- `iosMinimumVersion` / `androidMinimumVersion` = リンク情報の `message` の値（旧: `3.45.0` 固定）
- ログイン状態はCookieを **全部** 保持（旧: `token` 1個だけ、または毎回ログインし直し）

## 入れ方

```
pip install -r requirements.txt
```

`curl_cffi` は Chrome の TLS 指紋を装う HTTP クライアント（AWS WAF のボット判定に引っかかりにくい）。

## 使い方

```python
from paypay_web import PayPayWeb

# 初回（SMSが届く）
client = PayPayWeb()
prefix = await client.start_login("09012345678", "password")
if prefix is not None:
    await client.verify_otp("1234")          # SMS の {prefix}- のあとの4桁
client.save("paypay.json")                   # key=Fernet鍵 で暗号化保存も可

# 2回目以降（同じ client_uuid なので再ログインは通常SMSなし）
client = PayPayWeb.load("paypay.json")
await client.ensure_login()                  # 期限切れなら自動で入り直す
info = await client.link_info("https://pay.paypay.ne.jp/XXXX")
await client.receive(info.code, info=info, expected_amount=500)
client.save("paypay.json")
```

`example.py` に対話式の例がある。

### メソッド

| 機能 | メソッド |
|---|---|
| パスワードでログイン | `start_login(phone, password)` → SMS要なら prefix、不要なら `None` |
| SMS認証 | `verify_otp(code)` / 再送 `resend_otp()` |
| 期限チェック＋自動再ログイン | `ensure_login(otp_callback=None)`（SMSが要るのに callback が無ければ `PayPayOTPRequired`） |
| ログインが生きているか（通信1回） | `check_login()` |
| 残高 / プロフィール | `get_balance()` / `get_profile()` |
| リンク照会 | `link_info(link)` → `LinkInfo` |
| 受け取り | `receive(link, passcode=, info=, expected_amount=, min_amount=, on_order=)` |
| 受け取れたか確認 | `confirm_received(link)` → `True` / `False` / `None`（まだ受け取り待ち） |
| 保留対応つき受け取り | `receive_with_hold(link, on_hold=...)` → `"RECEIVED"` / `"GONE"` / `"TIMEOUT"` |
| 保存 / 復元 | `save(path, key=None)` / `PayPayWeb.load(path, key=None)` |

ログイン必須のAPIは、途中でセッションが切れても（401/S0001）**1回だけ自動で入り直して** やり直す。

### 例外

```
PayPayError
├─ PayPayNetworkError          通信失敗・混雑(429/5xx)・AWS WAF・IPブロック(01101007)
│   └─ PayPayAcceptUnknown     受け取りを送ったが結果不明 → 再送せず confirm_received
├─ PayPayLoginError            パスワード違い(01102004)・セッション切れ
│   └─ PayPayOTPRequired       SMSが必要（.prefix）
├─ PayPayLinkError             リンク不正・受け取り済み・期限切れ・金額違い・パスコード
└─ PayPayAcceptError           受け取りを断られた（お金は動いていない）
    └─ PayPayHold              一時保留（42007013〜42007016）
```

`except` は細かいほうから順に書く。`e.code` で結果コード、`describe(e.data)` で人が読める文。

## 自販機BOT（旧 paypayu.py）からの乗り換え

`paypayu.py` は旧版と **同じ関数名・引数・戻り値** の互換層。BOTの `paypayu.py` を、このリポジトリの
`paypayu.py` と `paypay_web.py` の2つに差し替えるだけで Cogs はそのまま動く。

| 関数 | 戻り値 |
|---|---|
| `login(phone, password, uuid)` | PayPay の応答 dict（SMSなら `otp_reference_id` / `otp_prefix` 入り。失敗は `response_type == "ErrorResponse"`） |
| `login_otp(uuid, otp, otpid, otp_pre)` | `"OK"` / `"ERR"` |
| `check_link(cd, uuid=None)` | 受け取り待ちならリンク情報 dict、それ以外 `False` |
| `link_rev(cd, phone, password, uuid, link_password=None)` | `True` / `False` / `"LOGINERR"` |

- ログインCookieは `PAYPAY_SESSION_DIR`（既定 `./paypay_sessions/`）に uuid ごとに保存される
- `PAYPAY_SESSION_KEY` に Fernet 鍵を入れると暗号化保存
- `PAYPAY_PROXY` でプロキシ指定（`host:port` なら `http://` を補う）
- `useragent_changer` は不要になった
- `check_link` はログインが要る。`uuid` を省くと最後に保存したセッションで照会する。
  販売者が複数いるなら `paypayu.check_link(link, owner_credentials["uuid"])` と渡すのが確実
- `link_rev` は保留・結果不明のとき **同じリンクを再送せず**、リンクの状態（自分が受取人で完了か）で判定する
- **既存の登録は一度 `/paypayログイン` し直す必要がある**（旧版は Cookie を保存していないため）。
  同じ uuid を使い続ける限り、以降の再ログインは通常SMSなし

## テスト

```
pip install -r requirements-dev.txt
pytest -q
```

`tests/fake_paypay.py` が現行PayPayの挙動（未ログイン照会は 401/S0001、パスワード→SMS、
uuid を覚えていれば SMS 省略、保留コード、応答消失）を再現し、全分岐をオフラインで検証する。

## 確認済みのこと（2026-12-04）

- Web版のバージョンは 5.76.0（`cdn.assets.paypay.ne.jp/cdn/apps/prod/web/5-76-0/`）
- サインイン画面は「携帯電話番号＋パスワード」→ SMS 4桁（`/app/account/otp`）
- パスワード段のリクエスト: `scope=SIGN_IN, grant_type=password, add_otp_prefix=true, language=ja-JP`
- パスワード違いは HTTP 400 / `01102004`
- 未ログインの `getP2PLinkInfo` は HTTP 401 / `S0001`
- 受け取りの組み立ては Web版の `getP2PAcceptRequestPayload` と同じ（`requestId` は毎回新しい UUID）

## できないこと（Web版の制限）

- 送金リンクの作成・相手指定の送金（Web版に無い）
- データセンターIPなどPayPayのブロック対象からは `01101007` で全部弾かれる
- SMSログインを続けて失敗するとアカウントが一時ロックされる。短時間に何度も入り直さない
