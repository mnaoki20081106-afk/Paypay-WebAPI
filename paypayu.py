"""旧 paypayu.py と同じ呼び方で使える互換層（自販機BOTの Cogs をそのまま動かす用）。

旧:   check_link(cd)                     未ログインでリンク照会 → 今は 401 で失敗
      link_rev(cd, phone, pw, uuid)      リンク照会 → ログイン → 受け取り の順 → 最初の照会で失敗
新:   どちらも「ログイン（保存したCookie / 同じuuidで再ログイン）→ 照会 → 受け取り」の順。

関数名・引数・戻り値は旧版と同じ:
    login(phone, password, uuid)              -> dict（PayPayの応答。OTPなら otp_reference_id 入り）
    login_otp(uuid, otp, otpid, otp_pre)      -> "OK" / "ERR"
    check_link(cd, uuid=None)                 -> リンク情報 dict（受け取り待ち）/ False
    link_rev(cd, phone, pw, uuid, link_password=None) -> True / False / "LOGINERR"

ログインCookieは PAYPAY_SESSION_DIR（既定 ./paypay_sessions）に uuid ごとに保存する。
PAYPAY_SESSION_KEY に Fernet 鍵を入れると暗号化して保存する。
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path

from paypay_web import (
    PayPayAcceptUnknown, PayPayError, PayPayHold, PayPayLinkError, PayPayLoginError,
    PayPayNetworkError, PayPayWeb, describe, link_code,
)

log = logging.getLogger("paypayu")

SESSION_DIR = Path(os.environ.get("PAYPAY_SESSION_DIR", "paypay_sessions"))
SESSION_KEY = os.environ.get("PAYPAY_SESSION_KEY") or None
PROXY_URL = os.environ.get("PAYPAY_PROXY", "")

# SMS待ちのログイン（パスワード段と同じCookieでOTPを送るため保持する）
_pending: dict[str, tuple[PayPayWeb, float]] = {}
_PENDING_TTL = 600


def _path(uuid: str) -> Path:
    return SESSION_DIR / f"{uuid}.json"


def _load(uuid: str | None) -> PayPayWeb | None:
    if not uuid:
        return None
    return PayPayWeb.load(_path(uuid), key=SESSION_KEY, proxy=PROXY_URL or None)


def _save(client: PayPayWeb) -> None:
    client.save(_path(client.client_uuid), key=SESSION_KEY)


def _latest_uuid() -> str | None:
    if not SESSION_DIR.exists():
        return None
    files = sorted(SESSION_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0].stem if files else None


def _error_response(message: str, data: dict | None = None) -> dict:
    if data and data.get("response_type") == "ErrorResponse":
        return data
    return {"response_type": "ErrorResponse", "result_info": {"result_status": "F", "result_msg": message}}


async def _drop_expired_pending() -> None:
    now = time.time()
    for key in [k for k, (_, t) in _pending.items() if now - t > _PENDING_TTL]:
        client, _ = _pending.pop(key)
        await client.close()


async def login(phoneNumber: str, password: str, uuid: str) -> dict:
    """パスワード段。成功（SMS不要）なら access_token 入り、SMSなら otp_reference_id 入りの dict。"""
    await _drop_expired_pending()
    old = _pending.pop(uuid, None)
    if old:
        await old[0].close()
    client = _load(uuid) or PayPayWeb(uuid, proxy=PROXY_URL or None)
    try:
        prefix = await client.start_login(phoneNumber, password)
    except PayPayError as e:
        await client.close()
        log.warning("PayPay login failed: %s", describe(e.data) if e.data else e)
        return _error_response(str(e), e.data)
    if prefix is None:
        _save(client)
        await client.close()
        return {"access_token": "saved", "response_type": "AccessTokenResponse",
                "result_info": {"result_status": "S"}}
    _pending[uuid] = (client, time.time())
    return {"otp_reference_id": client.otp_reference_id, "otp_prefix": prefix,
            "response_type": "OtpResponse"}


async def login_otp(set_uuid: str, otp: str, otpid: str, otp_pre: str) -> str:
    """SMS段。"OK" / "ERR"。"""
    entry = _pending.get(set_uuid)
    if entry:
        client = entry[0]
    else:
        # BOT再起動などで保持が消えた場合: 同じuuidで組み直す
        client = _load(set_uuid) or PayPayWeb(set_uuid, proxy=PROXY_URL or None)
    client.otp_reference_id, client.otp_prefix = otpid, str(otp_pre)
    try:
        await client.verify_otp(otp)
    except PayPayError as e:
        log.warning("PayPay OTP failed: %s", e)
        return "ERR"
    _pending.pop(set_uuid, None)
    _save(client)
    await client.close()
    return "OK"


async def _ready_client(uuid: str | None, phone: str | None = None, password: str | None = None) -> PayPayWeb | None:
    client = _load(uuid)
    if client is None:
        if not (uuid and phone and password):
            return None
        client = PayPayWeb(uuid, phone=phone, password=password, proxy=PROXY_URL or None)
    if phone and password:
        client.phone, client.password = phone, password
    try:
        await client.ensure_login()
    except PayPayError as e:
        log.warning("PayPay session unavailable: %s", e)
        await client.close()
        return None
    return client


async def check_link(cd: str, uuid: str | None = None):
    """受け取り待ちのリンクなら旧版と同じ形のリンク情報 dict、それ以外は False。

    照会にはログインが要るので、uuid を渡す（省略時は最後に保存したセッションを使う）。
    """
    try:
        code = link_code(cd)
    except PayPayLinkError:
        return False
    client = await _ready_client(uuid or _latest_uuid())
    if client is None:
        return False
    try:
        info = await client.link_info(code)
        _save(client)
        return info.raw if info.pending else False
    except PayPayError as e:
        log.warning("PayPay link check failed: %s", e)
        return False
    finally:
        await client.close()


async def link_rev(cd: str, phoneNumber: str, password: str, uuid: str, link_password: str | None = None):
    """受け取り。True=受け取り完了 / False=失敗 / "LOGINERR"=ログインできない（SMS再認証が必要など）。"""
    try:
        code = link_code(cd)
    except PayPayLinkError:
        return False
    client = await _ready_client(uuid, phoneNumber, password)
    if client is None:
        return "LOGINERR"
    try:
        for attempt in (1, 2):
            try:
                await client.receive(code, passcode=link_password)
                return True
            except (PayPayHold, PayPayAcceptUnknown) as e:
                # 保留・結果不明: 同じリンクを再送せず、リンクの状態で受け取れたか確かめる
                log.warning("PayPay receive uncertain/held: %s", e)
                return (await client.confirm_received(code)) is True
            except PayPayLoginError:
                # 認証で弾かれた＝処理されていない（お金は動いていない）→ 1回だけ入り直して再送
                if attempt == 2:
                    raise
                client.expires_in = 0.0
                await client.ensure_login()
        return False
    except PayPayLoginError as e:
        log.warning("PayPay login required: %s", e)
        return "LOGINERR"
    except (PayPayLinkError, PayPayNetworkError, PayPayError) as e:
        log.warning("PayPay receive failed: %s", e)
        return False
    finally:
        _save(client)
        await client.close()
