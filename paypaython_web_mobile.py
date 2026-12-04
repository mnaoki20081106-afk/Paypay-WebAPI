"""Convenience client for the standalone PayPay Web implementation.

No Mobile API is implemented; the zip name is retained as requested.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
from typing import Callable
from uuid import uuid4

import aiohttp

from paypayu import (
    OAuthFlow, PayPayAuthError, PayPayPaymentError, PayPayTemporaryHold,
    browser_headers, manager, normalize_link, receive_payment,
    _get_link, UUID_RE,
)


class PayPayWebClient:
    def __init__(self, *, on_hold: Callable[[PayPayTemporaryHold], object] | None = None):
        self._flow: OAuthFlow | None = None
        self._challenge: dict | None = None
        # Optional application callback (e.g. Discord DM sender). This library
        # contains no Discord client, so it cannot send messages by itself.
        self.on_hold = on_hold

    async def start_login(self, phone: str, password: str, *, client_uuid: str | None = None) -> dict:
        """Request sign-in. Return {'status': 'otp_required', 'otp_prefix': ...}
        or {'status': 'logged_in', 'payment_ready': bool}.

        A successful OTP challenge means PayPay should send the SMS, not Python.
        """
        await self.close()
        phone = phone.strip()
        if not phone or not password:
            raise ValueError('phone and password are required')
        client_uuid = client_uuid or manager.registered_uuid_for_phone(phone) or str(uuid4())
        if not UUID_RE.fullmatch(client_uuid):
            raise ValueError('invalid UUID')
        flow = OAuthFlow()
        try:
            result = await flow.login_password(phone, password, client_uuid)
            if result.kind == 'otp':
                self._flow = flow
                self._challenge = {
                    'phone': phone, 'password': password, 'uuid': client_uuid,
                    'otp_prefix': result.otp_prefix, 'otp_reference_id': result.otp_reference_id,
                }
                return {'status': 'otp_required', 'otp_prefix': result.otp_prefix}
            cookie = flow.authenticated_cookie()
            await manager.register_success(phone, password, client_uuid, result, session_cookie=cookie)
            return {'status': 'logged_in', 'payment_ready': bool(cookie)}
        finally:
            if self._flow is not flow:
                await flow.close()

    async def submit_otp(self, code: str) -> dict:
        """Submit the 4-digit SMS code using the same UUID and cookie session."""
        if self._flow is None or self._challenge is None:
            raise PayPayAuthError('no_pending_otp')
        challenge = self._challenge
        flow = self._flow
        try:
            result = await flow.login_otp(challenge['uuid'], code,
                                          challenge['otp_prefix'], challenge['otp_reference_id'])
            if result.kind != 'token':
                raise PayPayAuthError('unexpected_otp_challenge')
            cookie = flow.authenticated_cookie()
            await manager.register_success(challenge['phone'], challenge['password'],
                                           challenge['uuid'], result, session_cookie=cookie)
            return {'status': 'logged_in', 'payment_ready': bool(cookie)}
        finally:
            await self.close()

    def status(self) -> dict:
        return manager.status()

    async def refresh(self, *, due_only: bool = True) -> str:
        """Renew the Web token with saved login data and UUID; default hourly limit."""
        return await manager.refresh(due_only=due_only)

    async def hourly_refresh_loop(self, stop_event: asyncio.Event) -> None:
        """Call from your application's own event loop to maintain hourly renewal."""
        while not stop_event.is_set():
            await manager.refresh(due_only=True)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=60)
            except asyncio.TimeoutError:
                pass

    async def link_info(self, link: str) -> dict:
        """Read the observed PayPay link JSON. Does not receive money."""
        code = normalize_link(link)
        if code is None:
            raise PayPayPaymentError('bad_link', 'Invalid PayPay link')
        try:
            account = manager.payment_session_if_valid()
        except PayPayAuthError:
            account = None
        if not account:
            raise PayPayPaymentError('login_required', 'Authenticated cookie session unavailable')
        referer = (
            f'https://www.paypay.ne.jp/app/p2p/{code}'
            f'?pid=SMS&link_key={code}'
            '&af_dp=paypay%3A%2F%2Fpending%2Fdetail%3Fsource%3Dsns_link'
        )
        headers = browser_headers(referer)
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=25),
            headers=headers, cookies={'token': account['session_cookie']},
        ) as session:
            body = await _get_link(session, code, account['uuid'])
        return body

    async def accept_link(self, link: str, *, expected_amount: int, purchase_id: str) -> str:
        """Attempt one receive; returns ledger ID only on confirmed success.

        A 42007013-42007016 code raises PayPayTemporaryHold. If on_hold was
        registered, it automatically receives the customer-safe notice.
        Never automatically retry an uncertain or temporarily held POST.
        """
        try:
            return await receive_payment(link, expected_amount, purchase_id)
        except PayPayTemporaryHold as hold:
            if self.on_hold is not None:
                try:
                    result = self.on_hold(hold)
                    if inspect.isawaitable(result):
                        await result
                except Exception:
                    logging.getLogger('paypaython.payment').warning(
                        'PayPay hold notice callback failed (no payment retry)'
                    )
            raise

    async def close(self) -> None:
        flow, self._flow = self._flow, None
        self._challenge = None
        if flow is not None:
            await flow.close()


__all__ = ['PayPayWebClient', 'PayPayAuthError', 'PayPayPaymentError', 'PayPayTemporaryHold']
