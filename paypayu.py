"""Standalone PayPay Web login and P2P link functions.

Based on user-observed browser requests. Not an official PayPay SDK.
"""
from __future__ import annotations


"""PayPay browser OAuth authentication and hourly renewal.

Implementation is based on the owner's observed browser login / OTP traffic.
No order acceptance or payment delivery is performed by this module.
Never log raw responses, credentials, cookies or bearer tokens.
"""

import asyncio
import json
import logging
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

import aiohttp
from cryptography.fernet import Fernet

AUTH_LOG = logging.getLogger('paypaython.auth')
AUTH_ROOT = Path(__file__).resolve().parent
AUTH_DATA = AUTH_ROOT / 'data'
KEY_FILE = AUTH_DATA / 'paypay.key'
STATE_FILE = AUTH_DATA / 'paypay.enc'
TOKEN_ENDPOINT = 'https://www.paypay.ne.jp/app/v1/oauth/token'
REFRESH_SECONDS = 3600
# Browser token expires_in can be ~24 hours, but the user reports that their
# Web API usable session lasts approximately two hours. Use the shorter bound.
SESSION_MAX_SECONDS = 7200
TIMEOUT_SECONDS = 25
BROWSER_USER_AGENT = (
    'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) '
    'AppleWebKit/605.1.15 (KHTML, like Gecko) '
    'Version/18.0 Mobile/15E148 Safari/604.1'
)
BROWSER_CLIENT_HINTS = {}


def browser_headers(referer: str, *, json_body: bool = True) -> dict:
    headers = {
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
        'Origin': 'https://www.paypay.ne.jp',
        'Referer': referer,
        'User-Agent': BROWSER_USER_AGENT,
        **BROWSER_CLIENT_HINTS,
    }
    if json_body:
        headers['Content-Type'] = 'application/json'
    return headers


class PayPayAuthError(Exception):
    """A sanitized error; do not retain the raw response or request."""
    def __init__(self, reason: str, *, status: int | None = None, provider_code: str | None = None, response_type: str | None = None, reason_hint: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status
        self.provider_code = provider_code
        self.response_type = response_type
        self.reason_hint = reason_hint


@dataclass(frozen=True)
class AuthResult:
    kind: str  # token / otp
    access_token: str = ''
    expires_in: int = 0
    otp_reference_id: str = ''
    otp_prefix: str = ''


UUID_RE = re.compile(r'^[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}$')
OTP_CODE_RE = re.compile(r'^[0-9]{4}$')


def _extract_code(data: dict) -> str | None:
    if not isinstance(data, dict):
        return None
    candidates = [data.get('error_code'), data.get('code'), data.get('result_code'),
                  (data.get('result_info') or {}).get('result_code') if isinstance(data.get('result_info'), dict) else None]
    for value in candidates:
        if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,60}', value):
            return value
    return None


def parse_oauth_reply(data: object, http_status: int) -> AuthResult:
    """A success requires a real access_token. OTP is an explicit challenge."""
    if not isinstance(data, dict):
        raise PayPayAuthError('unexpected_response', status=http_status)
    code = _extract_code(data)
    if 200 <= http_status < 300 and isinstance(data.get('access_token'), str) and len(data['access_token']) >= 10:
        raw_expiry = data.get('expires_in')
        if isinstance(raw_expiry, (int, float)) and raw_expiry > 0:
            seconds = min(int(raw_expiry), SESSION_MAX_SECONDS)
        else:
            seconds = SESSION_MAX_SECONDS
        return AuthResult('token', access_token=data['access_token'], expires_in=seconds)
    otp_id, otp_prefix = data.get('otp_reference_id'), data.get('otp_prefix')
    # Some OAuth implementations return a challenge with HTTP 400.
    if isinstance(otp_id, str) and otp_id and isinstance(otp_prefix, str) and re.fullmatch(r'[A-Za-z]{2,8}', otp_prefix):
        return AuthResult('otp', otp_reference_id=otp_id, otp_prefix=otp_prefix)
    response_type = data.get('response_type')
    if not isinstance(response_type, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,50}', response_type):
        response_type = None
    # Only recognize exact, known diagnostic messages. Do not surface arbitrary
    # provider text, which may contain account identifiers or sensitive data.
    info = data.get('result_info')
    result_message = info.get('result_msg') if isinstance(info, dict) else None
    reason_hint = None
    # [2026-12] 現行PayPayはパスワード違いを日本語メッセージ + result_code_id 01102004 で返す
    if result_message == 'Bad credentials' or (isinstance(info, dict) and info.get('result_code_id') == '01102004'):
        reason_hint = 'bad_credentials'
    elif isinstance(result_message, str) and result_message.startswith('Validate OTP call to notification service'):
        reason_hint = 'otp_validation_failed'
    raise PayPayAuthError('oauth_rejected', status=http_status, provider_code=code, response_type=response_type, reason_hint=reason_hint)


def _cipher() -> Fernet:
    AUTH_DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not KEY_FILE.exists():
        if STATE_FILE.exists():
            raise PayPayAuthError('missing_encryption_key')
        try:
            fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(Fernet.generate_key())
        except FileExistsError:
            pass
    return Fernet(KEY_FILE.read_bytes().strip())


def load_account() -> dict | None:
    if not STATE_FILE.exists():
        return None
    try:
        data = json.loads(_cipher().decrypt(STATE_FILE.read_bytes()))
        if not isinstance(data, dict):
            raise ValueError('not a dictionary')
        required = ('phone', 'password', 'uuid', 'access_token')
        if not all(isinstance(data.get(key), str) and data[key] for key in required):
            raise ValueError('missing credential field')
        if not UUID_RE.fullmatch(data['uuid']):
            raise ValueError('invalid UUID')
        return data
    except (ValueError, TypeError, KeyError) as exc:
        raise PayPayAuthError('invalid_saved_account') from None
    except Exception as exc:
        raise PayPayAuthError('cannot_decrypt_saved_account') from None


def save_account(account: dict):
    """Atomic encrypted write; never put secrets in backups or logs."""
    AUTH_DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    encrypted = _cipher().encrypt(json.dumps(account, ensure_ascii=False).encode('utf-8'))
    fd, temp = tempfile.mkstemp(prefix='.paypay_', dir=AUTH_DATA)
    try:
        os.chmod(temp, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(encrypted)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, STATE_FILE)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def account_valid(account: dict | None, now: float | None = None) -> bool:
    if not account or not account.get('access_token'):
        return False
    current = time.time() if now is None else now
    return current < float(account.get('expires_at') or 0) - 60


class OAuthFlow:
    """Keeps browser-like cookies within password -> OTP authentication."""
    def __init__(self):
        self.session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=TIMEOUT_SECONDS))
        self.closed = False

    def authenticated_cookie(self) -> str:
        """HttpOnly token set by PayPay after OAuth success; never log it."""
        from yarl import URL
        jar = self.session.cookie_jar.filter_cookies(URL('https://www.paypay.ne.jp/'))
        morsel = jar.get('token')
        value = morsel.value if morsel else ''
        # Only allow a cookie value; refuse injected header characters.
        return value if isinstance(value, str) and value and not any(ch in value for ch in '\r\n;') else ''

    async def close(self):
        if not self.closed:
            self.closed = True
            await self.session.close()

    async def request(self, payload: dict, *, referer: str) -> AuthResult:
        headers = browser_headers(referer)
        AUTH_LOG.info('PayPay OAuth POST starting grant_type=%s', payload.get('grant_type', '-'))
        try:
            async with self.session.post(TOKEN_ENDPOINT, json=payload, headers=headers) as response:
                status = response.status
                try:
                    body = await response.json(content_type=None)
                except (ValueError, aiohttp.ContentTypeError):
                    raise PayPayAuthError('invalid_json', status=status) from None
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            AUTH_LOG.warning('PayPay OAuth network failure type=%s grant_type=%s', type(exc).__name__, payload.get('grant_type', '-'))
            raise PayPayAuthError('network_error') from None
        if isinstance(body, dict):
            code = _extract_code(body)
        else:
            code = None
        AUTH_LOG.info('PayPay OAuth response http_status=%s result_code=%s grant_type=%s',
                 status, code or '-', payload.get('grant_type', '-'))
        return parse_oauth_reply(body, status)

    async def login_password(self, phone: str, password: str, uuid: str) -> AuthResult:
        return await self.request({
            'scope': 'SIGN_IN', 'client_uuid': uuid, 'grant_type': 'password',
            # [2026-12] 現行Web版は language に 'ja-JP' を送る
            'username': phone, 'password': password, 'add_otp_prefix': True, 'language': 'ja-JP',
        }, referer='https://www.paypay.ne.jp/app/account/sign-in')

    async def login_otp(self, uuid: str, otp: str, otp_prefix: str, otp_reference_id: str) -> AuthResult:
        if not OTP_CODE_RE.fullmatch(otp):
            raise PayPayAuthError('invalid_otp_format')
        return await self.request({
            'scope': 'SIGN_IN', 'grant_type': 'otp', 'client_uuid': uuid,
            'otp': otp, 'otp_prefix': otp_prefix, 'otp_reference_id': otp_reference_id,
            'username_type': 'MOBILE', 'language': 'ja-JP',
        }, referer='https://www.paypay.ne.jp/app/account/sign-in')


class PayPayAuthManager:
    def __init__(self):
        self._lock = asyncio.Lock()
        self.last_error = ''
        self.last_http_status = None
        self.last_provider_code = None
        self.last_response_type = None
        self.last_attempt_at: float | None = None
        self.requires_otp = False

    def status(self) -> dict:
        account = load_account()
        return {
            'registered': bool(account),
            'payment_ready': bool(account_valid(account) and account and account.get('session_cookie')),
            'valid': account_valid(account),
            'expires_at': float(account.get('expires_at') or 0) if account else 0,
            'refreshed_at': float(account.get('refreshed_at') or 0) if account else 0,
            'requires_otp': self.requires_otp,
            'last_error': self.last_error,
            'last_status': self.last_http_status,
            'last_provider_code': self.last_provider_code,
            'last_response_type': self.last_response_type,
            'last_attempt_at': self.last_attempt_at,
        }

    async def register_success(self, phone: str, password: str, uuid: str, result: AuthResult, *, session_cookie: str = ''):
        if result.kind != 'token' or not result.access_token:
            raise PayPayAuthError('missing_access_token')
        if not UUID_RE.fullmatch(uuid):
            raise PayPayAuthError('invalid_uuid')
        # The OAuth token indicates login success independently of the browser
        # HttpOnly cookie used for link acceptance. Never conflate the two.
        now = time.time()
        async with self._lock:
            save_account({'phone': phone, 'password': password, 'uuid': uuid,
                          'access_token': result.access_token, 'session_cookie': session_cookie,
                          'expires_at': now + result.expires_in,
                          'refreshed_at': now})
        self._success()

    def _success(self):
        self.last_error = ''
        self.last_http_status = None
        self.last_provider_code = None
        self.last_response_type = None
        self.requires_otp = False
        self.last_attempt_at = time.time()

    async def refresh(self, *, due_only: bool = False) -> str:
        """Renew token with the SAVED UUID. Never request OTP automatically."""
        async with self._lock:
            try:
                account = load_account()
            except PayPayAuthError as exc:
                self.last_error = exc.reason
                AUTH_LOG.warning('PayPay encrypted credentials unavailable reason=%s', exc.reason)
                return 'failed'
            if account is None:
                return 'not_registered'
            now = time.time()
            if due_only and account_valid(account) and now - float(account.get('refreshed_at') or 0) < REFRESH_SECONDS:
                return 'not_due'
            # One renewal attempt per hour on failure, to avoid hammering OAuth/OTP.
            if due_only and self.last_attempt_at is not None and now - self.last_attempt_at < REFRESH_SECONDS:
                return 'not_due'
            self.last_attempt_at = now
            flow = OAuthFlow()
            try:
                result = await flow.login_password(account['phone'], account['password'], account['uuid'])
                if result.kind == 'otp':
                    self.requires_otp = True
                    self.last_error = 'otp_required'
                    self.last_http_status = None
                    return 'otp_required'
                fresh_cookie = flow.authenticated_cookie()
                if not fresh_cookie:
                    AUTH_LOG.warning('PayPay OAuth token renewed, but no browser session cookie was returned; receive not verified')
                now = time.time()
                account.update({'access_token': result.access_token, 'session_cookie': fresh_cookie, 
                                'expires_at': now + result.expires_in,
                                'refreshed_at': now})
                save_account(account)
                self._success()
                AUTH_LOG.info('PayPay session renewal succeeded; credential UUID retained')
                return 'renewed'
            except PayPayAuthError as exc:
                self.last_error = exc.reason
                self.last_http_status = exc.status
                self.last_provider_code = exc.provider_code
                self.last_response_type = exc.response_type
                AUTH_LOG.warning('PayPay session renewal failed reason=%s status=%s code=%s',
                            exc.reason, exc.status, exc.provider_code or '-')
                return 'failed'
            except Exception:
                self.last_error = 'unexpected_error'
                self.last_http_status = None
                self.last_provider_code = None
                self.last_response_type = None
                AUTH_LOG.exception('PayPay renewal encountered unexpected local failure; inspect secure logs')
                return 'failed'
            finally:
                await flow.close()

    def registered_uuid_for_phone(self, phone: str) -> str | None:
        account = load_account()
        if account and account.get('phone') == phone and UUID_RE.fullmatch(account.get('uuid', '')):
            return account['uuid']
        return None

    def payment_session_if_valid(self) -> dict | None:
        account = load_account()
        if account_valid(account) and account.get('session_cookie'):
            return {'uuid': account['uuid'], 'session_cookie': account['session_cookie']}
        return None

    def get_token_if_valid(self) -> str | None:
        account = load_account()
        return account.get('access_token') if account_valid(account) else None


manager = PayPayAuthManager()



"""PayPay P2P link acceptance from owner-observed browser network format.

A timeout after POST means UNKNOWN, never retry.
The four user-supplied provider codes are handled as temporary holds.
"""

import asyncio
from datetime import datetime, timezone
import hashlib
import os
from contextlib import contextmanager
import logging
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit
from uuid import uuid4

import aiohttp


GATEWAY_LOG = logging.getLogger('paypaython.payment')
GATEWAY_ROOT = Path(__file__).resolve().parent
LEDGER = GATEWAY_ROOT / 'data' / 'paypay_payments.sqlite3'
LINK_CHECK_ENDPOINT = 'https://www.paypay.ne.jp/app/v2/p2p-api/getP2PLinkInfo'
LINK_ACCEPT_ENDPOINT = 'https://www.paypay.ne.jp/app/v2/p2p-api/acceptP2PSendMoneyLink'
USER_AGENT = BROWSER_USER_AGENT
LINK_RE = re.compile(r'https://pay\.paypay\.ne\.jp/([A-Za-z0-9]{6,128})(?![A-Za-z0-9])', re.I)
LINK_CODE_RE = re.compile(r'[A-Za-z0-9]{6,128}\Z')
_LOCK = asyncio.Lock()
HOLD_CODES = frozenset({'42007013', '42007014', '42007015', '42007016'})
HOLD_NOTICE = (
    'PayPay側で一時保留になっている可能性があります。'
    'PayPayアプリで送金の状態を確認し、解除操作が表示される場合は解除してください。'
    '解除後は販売者側で受取状況を再確認します。'
    '確認が終わるまで、同じリンクを再送したり新しい送金をしたりしないでください。'
)


class PayPayPaymentError(Exception):
    """Sanitized message; does not expose payment URLs, cookies, IDs or tokens."""
    def __init__(self, kind: str, public_message: str):
        super().__init__(kind)
        self.kind = kind
        self.public_message = public_message


class PayPayTemporaryHold(PayPayPaymentError):
    """Hold indicated by a specific provider code after an accept attempt.

    The payment is not confirmed. Integrations may display public_message to
    the buyer; payment_id is the local ledger key, not proof of receipt.
    """

    def __init__(self, provider_code: str, payment_id: str):
        super().__init__('temporary_hold', HOLD_NOTICE)
        self.provider_code = provider_code
        self.payment_id = payment_id


def _provider_hold_code(body: object) -> str | None:
    """Read only structured result-code fields, never arbitrary message text."""
    if not isinstance(body, dict):
        return None
    candidates = []
    def collect(obj):
        if not isinstance(obj, dict):
            return
        # [2026-12] 現行PayPayはエラーコードを backendResultCode で返す
        for field in ('resultCode', 'result_code', 'errorCode', 'error_code', 'code', 'backendResultCode'):
            value = obj.get(field)
            if type(value) in (str, int):
                candidates.append(str(value))
    collect(body)
    for key in ('header', 'error', 'result_info', 'resultInfo'):
        collect(body.get(key))
    if isinstance(body.get('error'), dict):
        collect(body['error'].get('displayErrorResponse'))
    errors = body.get('errors')
    if isinstance(errors, list):
        for obj in errors[:10]:
            collect(obj)
    for code in candidates:
        if code in HOLD_CODES:
            return code
    return None


def normalize_link(raw: str) -> str | None:
    """Support bare link, code, and copied notification with a single unambiguous link."""
    if not isinstance(raw, str) or not 1 <= len(raw) <= 4000:
        return None
    raw = raw.strip()
    if LINK_CODE_RE.fullmatch(raw):
        return raw
    urls = LINK_RE.findall(raw)
    if not urls or len(set(urls)) != 1:
        return None
    # Reject any other URL including a hidden Markdown target or phishing link.
    all_urls = re.findall(r'https?://[^\s<>\[\]\(\)"\']+', raw, re.I)
    for url in all_urls:
        try:
            parts = urlsplit(url.rstrip('.,;。'))
            if parts.scheme != 'https' or parts.hostname != 'pay.paypay.ne.jp':
                return None
            if not re.fullmatch('/' + re.escape(urls[0]) + '/?', parts.path):
                return None
            if parts.username or parts.password or parts.port or parts.fragment or parts.query:
                return None
        except ValueError:
            return None
    return urls[0]


def _parse_iso(value: str) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        date = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return date if date.tzinfo else None
    except ValueError:
        return None


def validate_link_info(body: object, amount: int) -> dict:
    """Check a valid pending link without requiring a configured receiver ID."""
    if not isinstance(body, dict) or (body.get('header') or {}).get('resultCode') != 'S0000':
        raise PayPayPaymentError('invalid_link', 'PayPayリンクを確認できませんでした。')
    p = body.get('payload')
    if not isinstance(p, dict) or p.get('orderStatus') != 'PENDING':
        raise PayPayPaymentError('not_pending', 'このリンクは未受取状態ではありません。別のリンクを使用してください。')
    info = p.get('pendingP2PInfo')
    message = p.get('message')
    if not isinstance(info, dict) or not isinstance(message, dict):
        raise PayPayPaymentError('missing_fields', '送金リンクの取引情報が不足しています。')
    if type(info.get('amount')) is not int or info['amount'] != amount or amount < 1:
        raise PayPayPaymentError('amount_mismatch', 'PayPayリンクの送金金額と商品の合計額が一致しません。')
    if info.get('isLinkBlocked') is not False or info.get('isSetPasscode') is not False:
        raise PayPayPaymentError('blocked_or_passcode', 'ブロック中またはパスコード付きのリンクは利用できません。')
    expires_at = _parse_iso(info.get('expiredAt'))
    if expires_at is None or expires_at <= datetime.now(timezone.utc):
        raise PayPayPaymentError('expired', 'PayPayリンクの有効期限が切れているか、確認できません。')
    receiver = p.get('receiver')
    sender = p.get('sender')
    if not isinstance(receiver, dict) or not isinstance(sender, dict):
        raise PayPayPaymentError('identity_missing', '送金元・受取先を確認できませんでした。')
    receiver_id = receiver.get('externalId')
    sender_id = sender.get('externalId')
    if not isinstance(receiver_id, str) or not receiver_id or not isinstance(sender_id, str) or not sender_id:
        raise PayPayPaymentError('identity_missing', '送金元・受取先の識別情報が不足しています。')
    if sender_id == receiver_id:
        raise PayPayPaymentError('self_payment', '送金元と受取先が同一のリンクは利用できません。')
    data = message.get('data')
    if not isinstance(data, dict):
        raise PayPayPaymentError('message_missing', 'リンクのメッセージ情報が不足しています。')
    order_id = info.get('orderId')
    if not isinstance(order_id, str) or not order_id or data.get('orderId') != order_id:
        raise PayPayPaymentError('order_mismatch', 'リンクの注文情報が一致しません。')
    if data.get('amount') != amount or data.get('status') != 'PENDING':
        raise PayPayPaymentError('message_mismatch', 'リンクの金額・状態が一致しません。')
    message_id, chat_id = message.get('messageId'), message.get('chatRoomId')
    # [2026-12] 現行Web版は requestAt に pendingP2PInfo.createdAt を使い、transactionAt は使わない
    request_at = info.get('createdAt')
    if not all(isinstance(v, str) and v for v in (message_id, chat_id, request_at)) or not _parse_iso(request_at):
        raise PayPayPaymentError('message_incomplete', 'リンクの受取パラメータが不足しています。')
    return {'order_id': order_id, 'message_id': message_id, 'chat_id': chat_id,
            'request_at': request_at, 'amount': amount, 'sender_id': sender_id, 'receiver_id': receiver_id,
            # [2026-12] 現行Web版はアプリ最低バージョンをリンク情報の message から送る
            'ios_min': message.get('iosMinimumVersion') or '3.45.0',
            'android_min': message.get('androidMinimumVersion') or '3.45.0'}


def validate_accept_reply(body: object) -> bool:
    # [2026-12] 現行Web版は resultCode S0000 かつ error 無しを受け取り成功とする
    # （payload.orderStatus は見ない。リンク側の状態名は SUCCESS / COMPLETED が混在する）
    return (isinstance(body, dict) and isinstance(body.get('header'), dict) and
            body['header'].get('resultCode') == 'S0000' and not body.get('error'))


@contextmanager
def _db():
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(LEDGER, timeout=20)
    if os.name != 'nt':
        os.chmod(LEDGER, 0o600)
    try:
        conn.execute('PRAGMA busy_timeout=20000')
        conn.execute('''CREATE TABLE IF NOT EXISTS accepted_links (
            code_hash TEXT PRIMARY KEY,
            order_id TEXT NOT NULL UNIQUE,
            purchase_id TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL,
            amount INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )''')
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def reserve_link(code: str, order_id: str, purchase_id: str, amount: int):
    # Persist reservation BEFORE attempting the non-idempotent accept operation.
    digest = hashlib.sha256(code.encode('utf-8')).hexdigest()
    with _db() as con:
        try:
            con.execute('''INSERT INTO accepted_links(code_hash,order_id,purchase_id,status,amount)
                           VALUES (?, ?, ?, 'attempted', ?)''', (digest, order_id, purchase_id, amount))
        except sqlite3.IntegrityError:
            raise PayPayPaymentError('duplicate', 'このPayPayリンクは既に処理中または使用済みです。再購入せず販売者に確認してください。') from None
    return digest


def mark_status(digest: str, status: str):
    if status not in ('paid', 'pending', 'review', 'delivered', 'delivery_failed'):
        raise ValueError('invalid local payment status')
    with _db() as con:
        con.execute('UPDATE accepted_links SET status=?,updated_at=CURRENT_TIMESTAMP WHERE code_hash=?', (status, digest))


async def _get_link(session: aiohttp.ClientSession, code: str, uuid: str) -> object:
    try:
        async with session.get(LINK_CHECK_ENDPOINT, params={'verificationCode': code, 'client_uuid': uuid}) as response:
            if response.status != 200:
                raise PayPayPaymentError('link_http', 'PayPayリンクの確認に失敗しました。')
            return await response.json(content_type=None)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        raise PayPayPaymentError('link_network', 'PayPayリンク確認で通信エラーが発生しました。') from None


async def receive_payment(raw_link: str, amount: int, purchase_id: str) -> str:
    """Return persisted payment digest ONLY after confirmed remote acceptance."""
    code = normalize_link(raw_link)
    if not code:
        raise PayPayPaymentError('bad_link', 'PayPay送金リンクが正しくありません。')
    # Exactly one payment operation at a time in this BOT process. SQLite
    # uniqueness also defends against concurrent processes and restarts.
    async with _LOCK:
        try:
            account = manager.payment_session_if_valid()
        except PayPayAuthError:
            account = None
        if not account:
            raise PayPayPaymentError('login_required', 'PayPayログイン状態を確認できません。管理者が /paypay登録 を実行してください。')
        # Recreate the non-secret browser headers; session cookies are taken
        # from this bot's own successful OAuth response, not copied from DevTools.
        link_referer = (
            f'https://www.paypay.ne.jp/app/p2p/{code}'
            f'?pid=SMS&link_key={code}'
            '&af_dp=paypay%3A%2F%2Fpending%2Fdetail%3Fsource%3Dsns_link'
        )
        headers = browser_headers(link_referer)
        # Browser observation used an authenticated HttpOnly `token` cookie.
        # Use only the one returned by successful OAuth login, never synthetic
        # WAF/CAPTCHA values or previously exposed browser credentials.
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25),
                                          headers=headers, cookies={'token': account['session_cookie']}) as session:
            body = await _get_link(session, code, account['uuid'])
            verified = validate_link_info(body, amount)
            digest = reserve_link(code, verified['order_id'], purchase_id, amount)
            payload = {
                'requestAt': verified['request_at'],
                'orderId': verified['order_id'],
                'requestId': str(uuid4()),
                'senderChannelUrl': verified['chat_id'],
                'senderMessageId': verified['message_id'],
                'verificationCode': code,
                'client_uuid': account['uuid'],
                'iosMinimumVersion': verified['ios_min'],
                'androidMinimumVersion': verified['android_min'],
            }
            try:
                async with session.post(LINK_ACCEPT_ENDPOINT, json=payload) as response:
                    http_status = response.status
                    # Error responses (including HTTP 400) can carry a hold code.
                    # Read JSON first instead of rejecting non-200 responses.
                    try:
                        reply = await response.json(content_type=None)
                    except (ValueError, aiohttp.ContentTypeError, UnicodeError):
                        reply = None
                if http_status == 200 and validate_accept_reply(reply):
                    mark_status(digest, 'paid')
                    return digest
                hold_code = _provider_hold_code(reply)
                if hold_code:
                    mark_status(digest, 'pending')
                    raise PayPayTemporaryHold(hold_code, digest)
                mark_status(digest, 'review')
                if http_status != 200:
                    raise PayPayPaymentError('accept_http', 'PayPay受取結果を確定できませんでした。再購入せず販売者にお問い合わせください。')
                raise PayPayPaymentError('accept_unconfirmed', 'PayPay受取結果を確認できませんでした。再購入せず販売者にお問い合わせください。')
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                mark_status(digest, 'review')
                raise PayPayPaymentError('accept_uncertain', 'PayPayの受取結果が不明です。同じリンクを再利用せず販売者にお問い合わせください。') from None
