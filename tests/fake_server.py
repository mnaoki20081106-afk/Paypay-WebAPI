"""テスト用の模擬PayPay（Web版 5.76.0 で観測・確認した挙動を再現する aiohttp サーバー）。

- 未ログインの getP2PLinkInfo / acceptP2PSendMoneyLink は HTTP 401 / S0001
- パスワード段: 覚えている client_uuid なら即トークン、そうでなければ SMS（otp_reference_id）
- パスワード違いは HTTP 400 / result_code_id 01102004（日本語メッセージ）
- リンク情報に transactionAt は入れない（現行Web版は使っていない）
- 受け取り成功は header S0000・error 無し。保留は error.backendResultCode
"""
from __future__ import annotations

import socket

import aiohttp
from aiohttp import web
from aiohttp.abc import AbstractResolver


class FakePayPay:
    PHONE = "09012345678"
    PASSWORD = "correct-pass"
    OTP = "1234"

    def __init__(self):
        self.trusted_uuids: set[str] = set()
        self.tokens: set[str] = set()
        self.calls: list[str] = []
        self.links: dict[str, dict] = {}
        self.accept_mode = "ok"   # ok / hold / hold_display / reject
        self.accept_bodies: list[dict] = []
        self.login_languages: list[str] = []
        self._n = 0
        self.port = 0
        self._runner: web.AppRunner | None = None

    def url(self, path: str) -> str:
        return f"http://www.paypay.ne.jp:{self.port}{path}"

    def add_link(self, code: str, amount: int, *, passcode: bool = False, status: str = "PENDING"):
        self.links[code] = {
            "header": {"resultCode": "S0000", "resultMessage": ""},
            "payload": {
                "orderStatus": status,
                "pendingP2PInfo": {"orderId": f"ORD-{code}", "amount": amount, "isSetPasscode": passcode,
                                   "isLinkBlocked": False, "createdAt": "2026-12-04T10:00:00Z",
                                   "expiredAt": "2099-12-31T00:00:00Z"},
                "message": {"messageId": f"MSG-{code}", "chatRoomId": f"sendbird_group_channel_{code}",
                            "iosMinimumVersion": "4.10.0", "androidMinimumVersion": "4.10.1",
                            "data": {"orderId": f"ORD-{code}", "amount": amount, "status": status,
                                     "requestId": f"REQ-{code}"}},
                "sender": {"displayName": "Buyer", "externalId": "sender-ext", "photoUrl": ""},
                "receiver": {"isReceiver": False, "externalId": "receiver-ext"},
            },
        }

    UNAUTH = {"header": {"resultCode": "S0001",
                         "resultMessage": "Session refresh request because of AccessToken is revoked"}, "error": {}}

    def _logged_in(self, request: web.Request) -> bool:
        return request.cookies.get("token", "") in self.tokens

    def _issue(self) -> web.Response:
        self._n += 1
        tok = f"tok-{self._n}"
        self.tokens.add(tok)
        resp = web.json_response({"access_token": f"jwt-access-token-{self._n}", "expires_in": 86400,
                                  "response_type": "AccessTokenResponse", "result_info": {"result_status": "S"}})
        resp.set_cookie("token", tok, httponly=True, path="/")
        return resp

    async def token(self, request: web.Request):
        body = await request.json()
        self.calls.append(f"token:{body['grant_type']}")
        self.login_languages.append(body.get("language"))
        if body["grant_type"] == "password":
            if body["username"] != self.PHONE or body["password"] != self.PASSWORD:
                return web.json_response({"response_type": "ErrorResponse", "result_info": {
                    "result_status": "F", "result_code_id": "01102004",
                    "result_code": "INTERNAL_AUTH_INVALID_GRANT_ERROR",
                    "result_msg": "ユーザ名かパスワードが正しくありません"}}, status=400)
            if body["client_uuid"] in self.trusted_uuids:
                return self._issue()
            return web.json_response({"otp_reference_id": "REF-1", "otp_prefix": "ABCD",
                                      "response_type": "OtpResponse"})
        if body["otp"] == self.OTP and body["otp_reference_id"] == "REF-1":
            self.trusted_uuids.add(body["client_uuid"])
            return self._issue()
        return web.json_response({"response_type": "ErrorResponse", "result_info": {
            "result_status": "F", "result_code_id": "01103001",
            "result_msg": "Validate OTP call to notification service failed"}}, status=400)

    async def link(self, request: web.Request):
        self.calls.append("link")
        if not self._logged_in(request):
            return web.json_response(self.UNAUTH, status=401)
        code = request.query["verificationCode"]
        if code not in self.links:
            return web.json_response({"header": {"resultCode": "S9999", "resultMessage": "not found"}})
        return web.json_response(self.links[code])

    async def accept(self, request: web.Request):
        self.calls.append("accept")
        if not self._logged_in(request):
            return web.json_response(self.UNAUTH, status=401)
        body = await request.json()
        self.accept_bodies.append(body)
        if self.accept_mode == "hold":
            return web.json_response({"header": {"resultCode": "E0000", "resultMessage": ""},
                                      "error": {"backendResultCode": "42007013",
                                                "displayErrorResponse": {"title": "一時保留"}}}, status=400)
        if self.accept_mode == "hold_display":
            return web.json_response({"header": {"resultCode": "E0000", "resultMessage": ""},
                                      "error": {"displayErrorResponse": {"backendResultCode": "42007014"}}})
        if self.accept_mode == "reject":
            return web.json_response({"header": {"resultCode": "E9999", "resultMessage": ""},
                                      "error": {"backendResultCode": "99999999"}})
        p = self.links[body["verificationCode"]]["payload"]
        p["orderStatus"], p["message"]["data"]["status"], p["receiver"]["isReceiver"] = "SUCCESS", "COMPLETED", True
        # 成功応答。orderStatus は COMPLETED とは限らない
        return web.json_response({"header": {"resultCode": "S0000", "resultMessage": ""},
                                  "payload": {"orderStatus": "SUCCESS"}})

    async def __aenter__(self):
        app = web.Application()
        app.router.add_post("/app/v1/oauth/token", self.token)
        app.router.add_get("/app/v2/p2p-api/getP2PLinkInfo", self.link)
        app.router.add_post("/app/v2/p2p-api/acceptP2PSendMoneyLink", self.accept)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        await self._runner.cleanup()


class LocalResolver(AbstractResolver):
    """www.paypay.ne.jp をローカルの模擬サーバーに向ける（z1 のコードは変えずに済む）。"""

    async def resolve(self, host, port=0, family=socket.AF_INET):
        return [{"hostname": host, "host": "127.0.0.1", "port": port, "family": socket.AF_INET,
                 "proto": 0, "flags": socket.AI_NUMERICHOST}]

    async def close(self):
        pass


def patched_client_session(original=aiohttp.ClientSession):
    def factory(*args, **kwargs):
        kwargs.setdefault("connector", aiohttp.TCPConnector(resolver=LocalResolver()))
        return original(*args, **kwargs)
    return factory
