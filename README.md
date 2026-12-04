# Paypay-WebAPI

PayPay Web版（`www.paypay.ne.jp/app`）の非公式 Python（asyncio）実装。自販機BOTの送金リンク受け取り用。
**2026-12 時点の Web版 5.76.0 に合わせて修正済み。** 機能・関数名・引数・戻り値は修正前と同じ。

> 非公式。PayPay の利用規約は自分で確認すること。

## 何が壊れていて、何を直したか

PayPay Web版の **送金リンク画面の処理の順番** が変わった。

| | 旧 | 現行（5.76.0） |
|---|---|---|
| リンク画面 | リンク照会 | **ログイン確認 → ログイン済みならリンク照会** |
| 未ログインの `getP2PLinkInfo` | 照会できた | **HTTP 401 / `S0001`** で拒否 |

ログイン自体（`/app/v1/oauth/token` のパスワード → SMS 4桁）は今も同じ形。

修正点:

1. ログインCookieを **全部** 暗号化保存して送る（旧: `token` 1個だけ）。PayPayが途中でCookieを差し替えたら保存し直す
2. セッション切れ（401 / `S0001`）は、保存した uuid で **1回だけ自動再ログイン** して再試行（通常SMSなし）。
   受け取りの POST は「未認証で弾かれた＝処理されていない」ときだけ再試行する
3. 期限切れのまま照会しない。照会の前に再ログインする（今の画面と同じ順番）
4. リンク検証と受け取りの中身を現行Web版に合わせた
   - `requestAt` = `pendingP2PInfo.createdAt`（無ければ旧来の `transactionAt`）
   - `iosMinimumVersion` / `androidMinimumVersion` = リンク情報の値（無ければ `3.45.0`）
   - `isLinkBlocked` / `isSetPasscode` は「欄が無い＝設定なし」として扱う
5. **保留・結果不明の後始末** `recheck_payment()` を追加。同じリンクを再送せず、リンクの状態で受け取れたか判定する
6. AWS WAF のボット確認（HTTP 202）と、IPブロック（`01101007`）を判別できるようにした

## 入れ方

```
pip install -r requirements.txt
```

## 使い方

```python
from paypaython_web_mobile import PayPayWebClient, PayPayTemporaryHold, PayPayPaymentError

async def send_hold_dm(hold: PayPayTemporaryHold):
    await buyer.send(hold.public_message)      # 購入者向けの保留案内（HOLD_NOTICE）

client = PayPayWebClient(on_hold=send_hold_dm)

# 登録（管理者コマンドなどで1回）
r = await client.start_login("09012345678", "password")
if r["status"] == "otp_required":
    r = await client.submit_otp("1234")        # SMS の {otp_prefix}- のあとの4桁
# r == {"status": "logged_in", "payment_ready": True}

# BOTのイベントループで1時間ごとの更新を回す
stop = asyncio.Event()
asyncio.create_task(client.hourly_refresh_loop(stop))

# 購入
try:
    payment_id = await client.accept_link(link, expected_amount=price, purchase_id=order_no)
    # ここに来たら受け取り確定 → 商品を渡す
except PayPayTemporaryHold as hold:
    # on_hold で購入者に案内済み。あとで確認する
    state = await client.recheck_payment(link, hold.payment_id)   # "paid" / "pending" / "gone"
except PayPayPaymentError as e:
    await buyer.send(e.public_message)
```

### PayPayWebClient

| メソッド | 内容 |
|---|---|
| `start_login(phone, password, *, client_uuid=None)` | `{'status': 'otp_required', 'otp_prefix': ...}` / `{'status': 'logged_in', 'payment_ready': bool}`。同じ電話番号なら保存済みの uuid を使う |
| `submit_otp(code)` | SMSの4桁。同じCookieセッションで送る |
| `status()` | 登録・有効期限・最後のエラーなど |
| `refresh(*, due_only=True)` | 保存した uuid で更新（SMSは自動では要求しない）。`renewed` / `not_due` / `otp_required` / `failed` / `not_registered` |
| `hourly_refresh_loop(stop_event)` | 1時間ごとの更新ループ |
| `link_info(link)` | リンク照会（受け取らない） |
| `accept_link(link, *, expected_amount, purchase_id)` | 受け取り。確定したときだけ台帳ID（`payment_id`）を返す |
| `recheck_payment(link, payment_id)` | **追加**。保留・結果不明の確定。`paid` / `pending` / `gone` |
| `close()` | 後片付け |

### 受け取りの安全装置（修正前と同じ）

- 1プロセスで同時に1件だけ受け取る（`asyncio.Lock`）
- 受け取りを送る **前に** SQLite 台帳（`data/paypay_payments.sqlite3`）へ予約。同じリンク・同じ注文・同じ購入IDは二重に処理しない
- 金額はぴったり一致のみ。ブロック中・パスコード付き・期限切れ・自分宛てのリンクは受け取らない
- 応答が届かない（タイムアウト）は **結果不明**。再送しない（台帳 `review`）
- `42007013`〜`42007016` は **一時保留** → `PayPayTemporaryHold`、`on_hold` に購入者向け案内（台帳 `pending`）
- 保留・結果不明は `recheck_payment()` で確定（台帳 `paid` / `gone`）

### 保存されるもの

- `data/paypay.enc` … 電話番号・パスワード・uuid・トークン・Cookie（`data/paypay.key` で Fernet 暗号化）
- `data/paypay_payments.sqlite3` … 受け取り台帳
- どちらもパーミッション600。**`data/` は絶対にコミット・共有しない**（`.gitignore` 済み）
- 修正前に保存したアカウントもそのまま読める（`token` Cookie だけ引き継ぐ）。照会で401になるなら一度ログインし直す

### 例外

- `PayPayAuthError` … `reason`（`oauth_rejected` / `network_error` / `waf_challenge` / `provider_busy` など）、`provider_code`、`reason_hint`（`bad_credentials` / `otp_validation_failed` / `ip_blacklisted`）
- `PayPayPaymentError` … `kind` と購入者に見せてよい `public_message`
  - `PayPayTemporaryHold` … `provider_code`、`payment_id`

## テスト

```
pip install pytest
pytest -q
```

`tests/fake_server.py` がローカルに模擬PayPay（現行の挙動: 未ログイン照会は 401/S0001、
パスワード→SMS、uuid を覚えていれば SMS 省略、Cookie の差し替え、保留、応答消失）を立て、
本物の aiohttp 通信経路ごと全分岐を検証する。

## 確認済みのこと（2026-12-04）

- Web版のバージョンは 5.76.0
- サインインは「携帯電話番号＋パスワード」→ SMS 4桁。パスワード違いは HTTP 400 / `01102004`
- 未ログインの `getP2PLinkInfo` は HTTP 401 / `S0001`
- 受け取りの組み立ては Web版の `getP2PAcceptRequestPayload` と同じ

## 制限

- 送金リンクの作成・送金はできない（Web版に無い）
- データセンターIPなどは `01101007` で全部弾かれることがある。日本の一般回線で動かす
- SMSログインを続けて失敗すると一時ロックされる。短時間に何度も入り直さない
