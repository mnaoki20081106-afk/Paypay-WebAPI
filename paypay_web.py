"""PayPay Web版 (www.paypay.ne.jp/app) 非同期クライアント。

2026-12 時点の Web版 5.76.0 の画面ロジックに合わせてある。

旧ライブラリが動かなくなった理由（Web版の画面の順番の変更）:
    送金リンク画面は「ログイン確認 → ログイン済みならリンク照会」の順になった。
    未ログインで getP2PLinkInfo を叩くと HTTP 401 / S0001 で拒否される。
    旧コードは「未ログインでリンク照会 → その後ログイン」の順だったので最初の照会で失敗する。

このモジュールは常に「ログイン（Cookieセッション）→ リンク照会 → 受け取り」の順で動く。
非公式。PayPay の利用規約は自分で確認すること。
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import time
import uuid as _uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

BASE = "https://www.paypay.ne.jp"
WEB_VERSION = "5.76.0"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
)
IMPERSONATE = "chrome"
TIMEOUT = 30
# 有効期限の何秒前から「切れた」とみなすか
EXPIRY_MARGIN = 120
# PayPay が一時保留として受け取りを断るコード
HOLD_CODES = frozenset({"42007013", "42007014", "42007015", "42007016"})
# 既知の結果コード
BAD_CREDENTIALS = "01102004"
IP_BLACKLIST = "01101007"
LINK_RE = re.compile(r"(?:https?://)?pay\.paypay\.ne\.jp/([A-Za-z0-9]{6,128})", re.I)
CODE_RE = re.compile(r"[A-Za-z0-9]{6,128}")
DEFAULT_MIN_APP_VERSION = "3.45.0"


# ---------------------------------------------------------------- errors

class PayPayError(Exception):
    """PayPay から失敗が返った。data は応答JSON（あれば）。"""

    def __init__(self, message: str, data: dict | None = None, status: int | None = None):
        super().__init__(message)
        self.data = data or {}
        self.status = status

    @property
    def code(self) -> str:
        return error_code(self.data)


class PayPayNetworkError(PayPayError):
    """通信できなかった・混雑（429/5xx）・AWS WAF のボット確認。"""


class PayPayLoginError(PayPayError):
    """ログインできない（パスワード違い・ロック・セッション切れなど）。"""


class PayPayOTPRequired(PayPayLoginError):
    """SMS認証が必要。prefix は SMS に書かれる英字の部分。"""

    def __init__(self, prefix: str):
        super().__init__(f"SMS認証が必要です（{prefix}-xxxx）")
        self.prefix = prefix


class PayPayLinkError(PayPayError):
    """リンクが不正・受け取り済み・期限切れ・パスコード付きなど。"""


class PayPayAcceptError(PayPayError):
    """受け取りを PayPay が明確に断った（お金は動いていない）。"""


class PayPayHold(PayPayAcceptError):
    """一時保留（42007013 など）。少し待つと受け取れることがある。"""


class PayPayAcceptUnknown(PayPayNetworkError):
    """受け取りを送ったが結果が分からない。同じリンクで再送せず confirm_received で確かめること。"""


def _dict(value: Any, key: str) -> dict:
    if isinstance(value, dict):
        inner = value.get(key)
        if isinstance(inner, dict):
            return inner
    return {}


def error_code(data: Any) -> str:
    """応答JSONから結果コードを1つ取り出す。"""
    if not isinstance(data, dict):
        return ""
    err = _dict(data, "error")
    candidates = (
        err.get("backendResultCode"),
        err.get("code"),
        _dict(data, "result_info").get("result_code_id"),
        _dict(data, "header").get("resultCode"),
    )
    for value in candidates:
        if isinstance(value, (str, int)) and str(value):
            return str(value)
    return ""


def _hold_code(data: Any) -> str | None:
    """結果コードの欄だけを見て一時保留コードを探す（本文の文字列検索はしない）。"""
    if not isinstance(data, dict):
        return None
    blocks = [data, _dict(data, "header"), _dict(data, "error"), _dict(data, "result_info"), _dict(data, "resultInfo")]
    errors = data.get("errors")
    if isinstance(errors, list):
        blocks += [e for e in errors[:10] if isinstance(e, dict)]
    for block in blocks:
        for field in ("resultCode", "result_code", "result_code_id", "errorCode", "error_code",
                      "backendResultCode", "code"):
            value = block.get(field)
            if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value) in HOLD_CODES:
                return str(value)
    return None


def describe(data: Any) -> str:
    """人が読めるエラー文（コード付き）。"""
    if not isinstance(data, dict):
        return str(data)[:200]
    err = _dict(data, "error")
    display = _dict(err, "displayErrorResponse") or _dict(err, "displayInfo")
    parts = [str(display.get(k)).replace("\\n", " ").strip() for k in ("title", "description") if display.get(k)]
    text = " ".join(parts) or str(
        _dict(data, "header").get("resultMessage") or _dict(data, "result_info").get("result_msg") or ""
    )
    code = error_code(data)
    return (text or "PayPayエラー") + (f"（コード: {code}）" if code else "")


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value)
    return None


def link_code(link: str) -> str:
    """URL・コード・通知文のコピペからリンクのコードを取り出す。"""
    if not isinstance(link, str):
        raise PayPayLinkError("PayPay送金リンクが正しくありません")
    text = link.strip()
    if CODE_RE.fullmatch(text):
        return text
    codes = set(LINK_RE.findall(text))
    if len(codes) != 1:
        raise PayPayLinkError("PayPay送金リンクが正しくありません")
    return codes.pop()


# ---------------------------------------------------------------- link info

@dataclass(frozen=True)
class LinkInfo:
    code: str
    order_id: str
    amount: int
    status: str            # PENDING / COMPLETED / REJECTED / EXPIRED / CANCELLED ...
    order_status: str
    has_passcode: bool
    is_blocked: bool
    is_receiver: bool      # 自分が受け取り手か（受け取り後に True）
    sender_name: str
    sender_external_id: str
    sender_icon: str
    chat_room_id: str
    message_id: str
    created_at: str
    expired_at: str
    money: int | None       # PayPayマネーで送られた額
    money_light: int | None  # PayPayマネーライトで送られた額
    raw: dict

    @property
    def pending(self) -> bool:
        return self.status == "PENDING" or self.order_status == "PENDING"

    @property
    def received_by_me(self) -> bool:
        return self.is_receiver and self.status in ("COMPLETED", "SUCCESS")

    @classmethod
    def from_response(cls, code: str, data: dict) -> "LinkInfo":
        payload = _dict(data, "payload")
        pending = _dict(payload, "pendingP2PInfo")
        message = _dict(payload, "message")
        mdata = _dict(message, "data")
        sender = _dict(payload, "sender")
        split = _dict(mdata, "subWalletSplit")
        return cls(
            code=code,
            order_id=str(pending.get("orderId") or mdata.get("orderId") or ""),
            amount=_int(pending.get("amount")) or _int(mdata.get("amount")) or 0,
            status=str(mdata.get("status") or payload.get("orderStatus") or "").upper(),
            order_status=str(payload.get("orderStatus") or "").upper(),
            has_passcode=bool(pending.get("isSetPasscode")),
            is_blocked=bool(pending.get("isLinkBlocked")),
            is_receiver=_dict(payload, "receiver").get("isReceiver") is True,
            sender_name=str(sender.get("displayName") or ""),
            sender_external_id=str(sender.get("externalId") or ""),
            sender_icon=str(sender.get("photoUrl") or ""),
            chat_room_id=str(message.get("chatRoomId") or ""),
            message_id=str(message.get("messageId") or ""),
            created_at=str(pending.get("createdAt") or ""),
            expired_at=str(pending.get("expiredAt") or ""),
            money=_int(split.get("senderEmoneyAmount")),
            money_light=_int(split.get("senderPrepaidAmount")),
            raw=data,
        )


@dataclass(frozen=True)
class Balance:
    total: int | None
    usable: int | None
    money: int | None
    money_light: int | None
    points: int | None
    raw: dict


# ---------------------------------------------------------------- HTTP

class _Http:
    """curl_cffi（Chrome の TLS 指紋を装う）を使う。無ければ aiohttp。"""

    def __init__(self, proxy: str | None):
        self.proxy = proxy
        self._session: Any = None
        self._kind = ""

    def _open(self):
        if self._session is not None:
            return
        try:
            from curl_cffi.requests import AsyncSession
            self._session = AsyncSession(impersonate=IMPERSONATE)
            self._kind = "curl_cffi"
        except ImportError:  # pragma: no cover - fallback
            import aiohttp
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=TIMEOUT))
            self._kind = "aiohttp"

    async def request(self, method: str, url: str, *, headers: dict, params: dict | None, body: dict | None):
        self._open()
        if self._kind == "curl_cffi":
            proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else None
            r = await self._session.request(
                method, url, headers=headers, params=params, json=body, proxies=proxies, timeout=TIMEOUT
            )
            return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text
        async with self._session.request(  # pragma: no cover - fallback
            method, url, headers=headers, params=params, json=body, proxy=self.proxy
        ) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, await r.text()

    # --- cookies (HttpOnly のログインCookieを含めて全部保持する) ---
    def export_cookies(self) -> list[dict]:
        self._open()
        if self._kind == "curl_cffi":
            jar = self._session.cookies.jar
        else:  # pragma: no cover
            jar = self._session.cookie_jar
            return [{"name": c.key, "value": c.value, "domain": c["domain"], "path": c["path"] or "/"} for c in jar]
        return [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path or "/"} for c in jar]

    def import_cookies(self, cookies: list[dict]):
        self._open()
        for c in cookies or []:
            if not isinstance(c, dict) or not c.get("name"):
                continue
            if self._kind == "curl_cffi":
                self._session.cookies.set(c["name"], c.get("value") or "", domain=c.get("domain") or "", path=c.get("path") or "/")
            else:  # pragma: no cover
                from yarl import URL
                self._session.cookie_jar.update_cookies({c["name"]: c.get("value") or ""}, URL(BASE))

    def clear_cookies(self):
        self._open()
        if self._kind == "curl_cffi":
            self._session.cookies.clear()
        else:  # pragma: no cover
            self._session.cookie_jar.clear()

    async def close(self):
        if self._session is None:
            return
        session, self._session = self._session, None
        if self._kind == "curl_cffi":
            await session.close()
        else:  # pragma: no cover
            await session.close()


# ---------------------------------------------------------------- client

OtpCallback = Callable[[str], "str | Awaitable[str]"]


class PayPayWeb:
    """1アカウント・1 client_uuid 分のログインセッション。

    使い方::

        client = PayPayWeb()
        prefix = await client.start_login(phone, password)
        if prefix:                      # SMSが送られた
            await client.verify_otp(input(f"{prefix}- のあとの4桁: "))
        client.save("paypay.json")

        client = PayPayWeb.load("paypay.json")
        await client.ensure_login()     # 期限切れなら同じuuidで入り直す（通常SMSなし）
        info = await client.link_info(url)
        await client.receive(url, expected_amount=500)
    """

    def __init__(
        self,
        client_uuid: str | None = None,
        *,
        phone: str | None = None,
        password: str | None = None,
        cookies: list[dict] | None = None,
        saved_at: float = 0.0,
        expires_in: float = 0.0,
        proxy: str | None = None,
    ):
        self.client_uuid = client_uuid or str(_uuid.uuid4())
        if not re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", self.client_uuid):
            raise ValueError("client_uuid が UUID の形ではありません")
        self.phone = phone
        self.password = password
        self.saved_at = float(saved_at or 0.0)
        self.expires_in = float(expires_in or 0.0)
        self.otp_prefix: str | None = None
        self.otp_reference_id: str | None = None
        proxy = proxy if proxy is not None else (os.environ.get("PAYPAY_PROXY") or "").strip() or None
        if proxy and "://" not in proxy:
            proxy = "http://" + proxy
        self._http = _Http(proxy)
        self._lock = asyncio.Lock()
        if cookies:
            self._http.import_cookies(cookies)

    # ------------------------------------------------------------ plumbing

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    async def close(self):
        await self._http.close()

    def _headers(self, referer: str) -> dict:
        return {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "ja-JP,ja;q=0.9",
            "Content-Type": "application/json",
            "Origin": BASE,
            "Referer": referer,
            "User-Agent": USER_AGENT,
        }

    async def _send(self, method: str, path: str, *, params: dict | None = None,
                    body: dict | None = None, referer: str | None = None) -> tuple[int, dict]:
        try:
            status, headers, text = await self._http.request(
                method, BASE + path, headers=self._headers(referer or f"{BASE}/app/"), params=params, body=body
            )
        except asyncio.CancelledError:
            raise
        except Exception as e:
            raise PayPayNetworkError(f"PayPayに接続できませんでした: {type(e).__name__}") from None
        if status == 202 and headers.get("x-amzn-waf-action"):
            raise PayPayNetworkError("PayPay側のボット確認（AWS WAF）で止められました", status=status)
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            raise PayPayNetworkError(f"PayPayの応答を読めませんでした（HTTP {status}）", status=status) from None
        if not isinstance(data, dict):
            raise PayPayNetworkError(f"PayPayの応答が想定外です（HTTP {status}）", status=status)
        if error_code(data) == IP_BLACKLIST:
            raise PayPayNetworkError("接続元IPがPayPayにブロックされています（データセンターIP等）", data, status)
        return status, data

    async def _api(self, method: str, path: str, *, params: dict | None = None,
                   body: dict | None = None, referer: str | None = None) -> dict:
        status, data = await self._send(method, path, params=params, body=body, referer=referer)
        code = _dict(data, "header").get("resultCode")
        if status == 401 or code == "S0001":
            self.expires_in = 0.0
            raise PayPayLoginError("PayPayのログインが切れています", data, status)
        if status == 429 or status >= 500:
            raise PayPayNetworkError(f"PayPayが混雑しています（HTTP {status}）", data, status)
        if code != "S0000":
            raise PayPayError(describe(data), data, status)
        return data

    # ------------------------------------------------------------ login

    async def _token(self, body: dict) -> dict:
        status, data = await self._send(
            "POST", "/app/v1/oauth/token", body=body, referer=f"{BASE}/app/account/sign-in"
        )
        if status == 429 or status >= 500:
            raise PayPayNetworkError(f"PayPayが混雑しています（HTTP {status}）", data, status)
        return data

    def _take_token(self, data: dict) -> bool:
        if not data.get("access_token"):
            return False
        self.saved_at = time.time()
        expires = _int(data.get("expires_in"))
        self.expires_in = float(expires) if expires and expires > 0 else 3600.0
        self.otp_prefix = self.otp_reference_id = None
        return True

    async def start_login(self, phone: str, password: str) -> str | None:
        """パスワードでログイン。SMSが要るときは英字の prefix を返し、要らなければ None。"""
        phone = re.sub(r"\D", "", str(phone))
        if not phone or not password:
            raise PayPayLoginError("電話番号とパスワードを入れてください")
        async with self._lock:
            # ブラウザと同じく、入る前に古いログインCookieを捨てる
            self._http.clear_cookies()
            data = await self._token({
                "scope": "SIGN_IN",
                "client_uuid": self.client_uuid,
                "grant_type": "password",
                "username": phone,
                "password": password,
                "add_otp_prefix": True,
                "language": "ja-JP",
            })
            self.phone, self.password = phone, password
            if self._take_token(data):
                return None
            if data.get("otp_reference_id"):
                self.otp_reference_id = str(data["otp_reference_id"])
                self.otp_prefix = str(data.get("otp_prefix") or "")
                return self.otp_prefix
            if error_code(data) == BAD_CREDENTIALS:
                raise PayPayLoginError("電話番号かパスワードが違います（コード: 01102004）", data)
            raise PayPayLoginError(describe(data), data)

    async def verify_otp(self, otp: str) -> None:
        """SMSの4桁を送る。start_login と同じ PayPayWeb（同じCookie）で呼ぶこと。"""
        if not self.otp_reference_id:
            raise PayPayLoginError("先に start_login を呼んでください")
        digits = re.sub(r"\D", "", str(otp))
        if len(digits) != 4:
            raise PayPayLoginError("SMSに書かれた4桁の数字を入れてください")
        async with self._lock:
            data = await self._token({
                "scope": "SIGN_IN",
                "grant_type": "otp",
                "client_uuid": self.client_uuid,
                "otp": digits,
                "otp_prefix": self.otp_prefix,
                "otp_reference_id": self.otp_reference_id,
                "username_type": "MOBILE",
                "language": "ja-JP",
            })
            if not self._take_token(data):
                raise PayPayLoginError("SMS認証に失敗しました: " + describe(data), data)

    async def resend_otp(self) -> str:
        if not self.otp_reference_id:
            raise PayPayLoginError("先に start_login を呼んでください")
        status, data = await self._send(
            "POST", f"/app/v1/otp/mobile/resend/{self.otp_reference_id}",
            body={"add_otp_prefix": True}, referer=f"{BASE}/app/account/otp",
        )
        if data.get("otp_reference_id"):
            self.otp_reference_id = str(data["otp_reference_id"])
            self.otp_prefix = str(data.get("otp_prefix") or self.otp_prefix or "")
        elif status >= 400:
            raise PayPayLoginError("SMSを再送できませんでした: " + describe(data), data, status)
        return self.otp_prefix or ""

    def expires_at(self) -> float:
        return self.saved_at + self.expires_in if self.saved_at and self.expires_in else 0.0

    def is_alive(self) -> bool:
        """通信せずに、有効期限内かだけを見る。"""
        return self.expires_at() > time.time() + EXPIRY_MARGIN

    async def check_login(self) -> bool:
        """1回通信してログインが生きているか確かめる（P2P画面と同じ getUserProfile）。"""
        try:
            await self._api("GET", "/app/v1/getUserProfile")
            return True
        except PayPayLoginError:
            return False

    async def relogin(self) -> str | None:
        if not self.phone or not self.password:
            raise PayPayLoginError("電話番号・パスワードが保存されていません。start_login からやり直してください")
        return await self.start_login(self.phone, self.password)

    async def ensure_login(self, otp_callback: OtpCallback | None = None) -> None:
        """期限切れなら同じ client_uuid で入り直す。SMSが要るときは otp_callback(prefix) で4桁を受け取る。"""
        if self.is_alive():
            return
        if not self.saved_at and self._http.export_cookies():
            # 期限が分からない保存データ: いきなり入り直さず、1回だけ生存確認する
            if await self.check_login():
                self.saved_at, self.expires_in = time.time(), 600.0
                return
        prefix = await self.relogin()
        if prefix is None:
            return
        if otp_callback is None:
            raise PayPayOTPRequired(prefix)
        code = otp_callback(prefix)
        if asyncio.iscoroutine(code) or isinstance(code, asyncio.Future):
            code = await code
        await self.verify_otp(str(code))

    async def _logged_in(self, call):
        """ログイン必須APIを呼ぶ。セッション切れ（S0001）なら1回だけ入り直して再実行。"""
        await self.ensure_login()
        try:
            return await call()
        except PayPayLoginError:
            self.expires_in = 0.0
            await self.ensure_login()
            return await call()

    # ------------------------------------------------------------ account

    async def get_balance(self) -> Balance:
        data = await self._logged_in(lambda: self._api(
            "GET", "/app/v1/bff/getBalanceInfo", params={"client_uuid": self.client_uuid}
        ))
        payload = _dict(data, "payload")
        summary, detail = _dict(payload, "walletSummary"), _dict(payload, "walletDetail")
        return Balance(
            _int(_dict(summary, "allTotalBalanceInfo").get("balance")),
            _int(_dict(summary, "usableBalanceInfoWithoutCashback").get("balance")),
            _int(_dict(detail, "emoneyBalanceInfo").get("balance")),
            _int(_dict(detail, "prepaidBalanceInfo").get("balance")),
            _int(_dict(detail, "cashBackBalanceInfo").get("balance")),
            data,
        )

    async def get_profile(self) -> dict:
        return await self._logged_in(lambda: self._api("GET", "/app/v1/getUserProfile"))

    # ------------------------------------------------------------ P2P link

    async def _link_raw(self, code: str) -> dict:
        referer = f"{BASE}/app/p2p/{code}"
        status, data = await self._send(
            "GET", "/app/v2/p2p-api/getP2PLinkInfo",
            params={"verificationCode": code, "client_uuid": self.client_uuid}, referer=referer,
        )
        if status == 401 or _dict(data, "header").get("resultCode") == "S0001":
            self.expires_in = 0.0
            raise PayPayLoginError("PayPayのログインが切れています", data, status)
        if status == 429 or status >= 500:
            raise PayPayNetworkError(f"PayPayが混雑しています（HTTP {status}）", data, status)
        if _dict(data, "header").get("resultCode") != "S0000" or not _dict(data, "payload"):
            raise PayPayLinkError("リンクを確認できませんでした: " + describe(data), data, status)
        return data

    async def link_info(self, link: str) -> LinkInfo:
        """リンクを照会する（ログイン必須。受け取りはしない）。"""
        code = link_code(link)
        data = await self._logged_in(lambda: self._link_raw(code))
        return LinkInfo.from_response(code, data)

    async def receive(
        self,
        link: str,
        *,
        passcode: str | None = None,
        info: LinkInfo | None = None,
        expected_amount: int | None = None,
        min_amount: int | None = None,
        on_order: Callable[[str, int], Any] | None = None,
    ) -> LinkInfo:
        """送金リンクを受け取る。成功したら受け取り後のリンク情報を返す。

        expected_amount: 金額がちょうどこれでなければ受け取らない
        min_amount:      金額がこれ未満なら受け取らない
        on_order:        送信直前に (order_id, amount) で1回呼ぶ。結果不明に備えて控えておく用
        """
        code = link_code(link)
        if info is None or info.code != code:
            info = await self.link_info(code)
        else:
            await self.ensure_login()

        if not info.pending:
            raise PayPayLinkError(f"このリンクは受け取り待ちではありません（{info.status or '不明'}）", info.raw)
        if info.is_blocked:
            raise PayPayLinkError("このリンクはブロックされています", info.raw)
        if info.has_passcode and not passcode:
            raise PayPayLinkError("このリンクにはパスコードが設定されています", info.raw)
        if expected_amount is not None and info.amount != expected_amount:
            raise PayPayLinkError(f"金額が違います（リンク {info.amount}円 / 必要 {expected_amount}円）", info.raw)
        if min_amount is not None and info.amount < min_amount:
            raise PayPayLinkError(f"金額が足りません（リンク {info.amount}円 / 必要 {min_amount}円）", info.raw)

        payload = _dict(info.raw, "payload")
        message = _dict(payload, "message")
        # 現行Web版の getP2PAcceptRequestPayload と同じ組み立て
        body = {
            "requestAt": info.created_at,
            "orderId": info.order_id,
            "verificationCode": code,
            "requestId": str(_uuid.uuid4()),
            "senderMessageId": info.message_id,
            "senderChannelUrl": info.chat_room_id,
            "iosMinimumVersion": message.get("iosMinimumVersion") or DEFAULT_MIN_APP_VERSION,
            "androidMinimumVersion": message.get("androidMinimumVersion") or DEFAULT_MIN_APP_VERSION,
            "client_uuid": self.client_uuid,
        }
        if info.has_passcode:
            body["passcode"] = str(passcode)
        if not all(body[k] for k in ("requestAt", "orderId", "senderMessageId", "senderChannelUrl")):
            raise PayPayLinkError("リンクの受け取りに必要な情報が足りません", info.raw)
        if on_order is not None:
            res = on_order(info.order_id, info.amount)
            if asyncio.iscoroutine(res):
                await res

        try:
            status, data = await self._send(
                "POST", "/app/v2/p2p-api/acceptP2PSendMoneyLink", body=body,
                referer=f"{BASE}/app/p2p/{code}",
            )
        except PayPayNetworkError as e:
            raise PayPayAcceptUnknown(f"受け取りの結果が分かりません: {e}", info.raw) from None

        header = _dict(data, "header")
        result = header.get("resultCode")
        if status == 401 or result == "S0001":
            # 認証で弾かれた＝処理されていない。呼び出し側で入り直してやり直せる
            self.expires_in = 0.0
            raise PayPayLoginError("PayPayのログインが切れています", data, status)
        if result == "S0000" and not data.get("error"):
            payload = _dict(data, "payload")
            if payload and str(payload.get("orderStatus") or "COMPLETED").upper() not in ("COMPLETED", "SUCCESS"):
                raise PayPayAcceptUnknown("受け取りの状態が完了になっていません", data, status)
            # Web版と同じく受け取り後にリンクを読み直す。読めなくても受け取りは成功している
            try:
                return LinkInfo.from_response(code, await self._link_raw(code))
            except PayPayError:
                done = LinkInfo.from_response(code, info.raw)
                return LinkInfo(**{**done.__dict__, "status": "COMPLETED", "order_status": "SUCCESS",
                                   "is_receiver": True})
        if _hold_code(data):
            raise PayPayHold("PayPay側で一時保留になりました: " + describe(data), data, status)
        if not header:
            raise PayPayAcceptUnknown("受け取りの応答が想定外です", data, status)
        if result == "S2206":
            raise PayPayLinkError("このリンクは期限切れか、すでに処理済みです", data, status)
        if result in ("S2230", "S2231"):
            raise PayPayLinkError("パスコードが違います", data, status)
        raise PayPayAcceptError("受け取りを断られました: " + describe(data), data, status)

    async def confirm_received(self, link: str) -> bool | None:
        """結果不明・保留の後に使う。True=自分が受け取った / False=受け取れない状態 / None=まだ受け取り待ち。"""
        info = await self.link_info(link)
        if info.received_by_me:
            return True
        if info.pending:
            return None
        return False

    async def receive_with_hold(
        self,
        link: str,
        *,
        passcode: str | None = None,
        expected_amount: int | None = None,
        min_amount: int | None = None,
        on_hold: Callable[[LinkInfo | None], Any] | None = None,
        poll_seconds: float = 15.0,
        retry_seconds: float = 60.0,
        max_seconds: float = 40 * 60,
    ) -> str:
        """受け取り＋保留・結果不明の自動判定。戻り値: "RECEIVED" / "GONE" / "TIMEOUT"。

        保留（42007013 等）や結果不明のときは on_hold を1回呼び、リンクを照会し続けて確定させる。
        まだ受け取り待ちなら retry_seconds ごとに受け取りを再試行する（保留が解けるのを待つ）。
        """
        first: LinkInfo | None = None
        try:
            await self.receive(link, passcode=passcode, expected_amount=expected_amount, min_amount=min_amount)
            return "RECEIVED"
        except (PayPayHold, PayPayAcceptUnknown):
            pass
        try:
            first = await self.link_info(link)
        except PayPayError:
            first = None
        if on_hold is not None:
            res = on_hold(first)
            if asyncio.iscoroutine(res):
                await res
        deadline = time.monotonic() + max_seconds
        last_retry = time.monotonic()
        while time.monotonic() < deadline:
            await asyncio.sleep(poll_seconds)
            try:
                state = await self.confirm_received(link)
            except (PayPayNetworkError, PayPayLoginError):
                continue
            except PayPayLinkError:
                return "GONE"
            if state is True:
                return "RECEIVED"
            if state is False:
                return "GONE"
            if time.monotonic() - last_retry >= retry_seconds:
                last_retry = time.monotonic()
                try:
                    await self.receive(link, passcode=passcode, expected_amount=expected_amount, min_amount=min_amount)
                    return "RECEIVED"
                except (PayPayHold, PayPayAcceptUnknown, PayPayNetworkError, PayPayLoginError):
                    continue
                except PayPayLinkError:
                    continue  # 次の照会で状態を判定する
        return "TIMEOUT"

    # ------------------------------------------------------------ persistence

    def to_dict(self) -> dict:
        return {
            "version": 2,
            "phone": self.phone,
            "password": self.password,
            "client_uuid": self.client_uuid,
            "cookies": self._http.export_cookies(),
            "saved_at": self.saved_at,
            "expires_in": self.expires_in,
        }

    @classmethod
    def from_dict(cls, data: dict, *, proxy: str | None = None) -> "PayPayWeb":
        return cls(
            data.get("client_uuid") or data.get("uuid"),
            phone=data.get("phone"),
            password=data.get("password"),
            cookies=data.get("cookies") or None,
            saved_at=float(data.get("saved_at") or 0.0),
            expires_in=float(data.get("expires_in") or 0.0),
            proxy=proxy,
        )

    def save(self, path: str | os.PathLike, *, key: bytes | str | None = None) -> None:
        """JSONで保存（原子的に書き換え・パーミッション600）。key を渡すと Fernet で暗号化。"""
        save_json(Path(path), self.to_dict(), key=key)

    @classmethod
    def load(cls, path: str | os.PathLike, *, key: bytes | str | None = None,
             proxy: str | None = None) -> "PayPayWeb | None":
        data = load_json(Path(path), key=key)
        return cls.from_dict(data, proxy=proxy) if data else None


# ---------------------------------------------------------------- storage helpers

def _fernet(key: bytes | str):
    from cryptography.fernet import Fernet
    return Fernet(key.encode() if isinstance(key, str) else key)


def save_json(path: Path, data: dict, *, key: bytes | str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    if key:
        raw = _fernet(key).encrypt(raw)
    fd, tmp = tempfile.mkstemp(prefix=".paypay_", dir=path.parent)
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_json(path: Path, *, key: bytes | str | None = None) -> dict | None:
    if not path.exists():
        return None
    try:
        raw = path.read_bytes()
        if key:
            raw = _fernet(key).decrypt(raw)
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


__all__ = [
    "PayPayWeb", "LinkInfo", "Balance",
    "PayPayError", "PayPayNetworkError", "PayPayLoginError", "PayPayOTPRequired",
    "PayPayLinkError", "PayPayAcceptError", "PayPayHold", "PayPayAcceptUnknown",
    "link_code", "error_code", "describe", "save_json", "load_json",
]
