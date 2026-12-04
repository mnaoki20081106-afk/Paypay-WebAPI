"""テスト用の模擬PayPay（Web版 5.76.0 で観測した挙動を再現する aiohttp サーバー）。

- 未ログインの getP2PLinkInfo / acceptP2PSendMoneyLink は HTTP 401 / S0001
- パスワード段: 覚えている client_uuid なら即トークン（Cookie発行）、そうでなければ SMS
- パスワード違いは HTTP 400 / 01102004
- ログインCookieは token と JSESSIONID の2つ。両方そろわないと未ログイン扱い
"""
from __future__ import annotations

import asyncio

from aiohttp import web


class FakePayPay:
    PHONE = "09012345678"
    PASSWORD = "correct-pass"
    OTP = "1234"

    def __init__(self):
        self.trusted_uuids: set[str] = set()
        self.sessions: set[tuple[str, str]] = set()
        self.calls: list[str] = []
        self.links: dict[str, dict] = {}
        self.accept_mode = "ok"   # ok / hold / drop / s0001_once / weird_success_id / reject
        self.accept_bodies: list[dict] = []
        self.rotate_jsession_on_link = False
        self._n = 0
        self.base = ""
        self._runner: web.AppRunner | None = None

    # ------------------------------------------------------------ links
    def add_link(self, code: str, amount: int, *, passcode: bool | None = False, status: str = "PENDING",
                 with_transaction_at: bool = False, blocked_flag_missing: bool = False):
        pending = {"orderId": f"ORD-{code}", "amount": amount, "isSetPasscode": passcode,
                   "isLinkBlocked": False, "createdAt": "2026-12-04T10:00:00Z",
                   "expiredAt": "2099-12-31T00:00:00Z"}
        if blocked_flag_missing:
            pending.pop("isLinkBlocked")
            pending.pop("isSetPasscode")
        data = {"orderId": f"ORD-{code}", "amount": amount, "status": status, "requestId": f"REQ-{code}"}
        if with_transaction_at:
            data["transactionAt"] = "2026-12-04T10:00:01Z"
        self.links[code] = {
            "header": {"resultCode": "S0000", "resultMessage": ""},
            "payload": {
                "orderStatus": status,
                "pendingP2PInfo": pending,
                "message": {"messageId": f"MSG-{code}", "chatRoomId": f"sendbird_group_channel_{code}",
                            "iosMinimumVersion": "4.10.0", "androidMinimumVersion": "4.10.1", "data": data},
                "sender": {"displayName": "Buyer", "externalId": "sender-ext", "photoUrl": ""},
                "receiver": {"isReceiver": False, "externalId": "receiver-ext"},
            },
        }

    def complete(self, code: str, *, me: bool = True):
        p = self.links[code]["payload"]
        p["orderStatus"] = "SUCCESS" if me else "COMPLETED"
        p["message"]["data"]["status"] = "COMPLETED"
        p["receiver"]["isReceiver"] = me

    def expire(self, code: str):
        p = self.links[code]["payload"]
        p["orderStatus"] = "EXPIRED"
        p["message"]["data"]["status"] = "EXPIRED"

    def revoke_all(self):
        self.sessions.clear()

    # ------------------------------------------------------------ server
    def _logged_in(self, request: web.Request) -> bool:
        return (request.cookies.get("token", ""), request.cookies.get("JSESSIONID", "")) in self.sessions

    def _issue(self) -> web.Response:
        self._n += 1
        tok, jsid = f"tok-{self._n}", f"JS-{self._n}"
        self.sessions.add((tok, jsid))
        resp = web.json_response({"access_token": f"jwt-access-token-{self._n}", "expires_in": 86400,
                                  "response_type": "AccessTokenResponse", "result_info": {"result_status": "S"}})
        resp.set_cookie("token", tok, httponly=True, path="/")
        resp.set_cookie("JSESSIONID", jsid, httponly=True, path="/")
        return resp

    UNAUTH = {"header": {"resultCode": "S0001",
                         "resultMessage": "Session refresh request because of AccessToken is revoked"}, "error": {}}

    async def token(self, request: web.Request):
        body = await request.json()
        self.calls.append(f"token:{body['grant_type']}")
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
        resp = web.json_response(self.links[code])
        if self.rotate_jsession_on_link:
            old = (request.cookies["token"], request.cookies["JSESSIONID"])
            self._n += 1
            new = (old[0], f"JS-rot-{self._n}")
            self.sessions.discard(old)
            self.sessions.add(new)
            resp.set_cookie("JSESSIONID", new[1], httponly=True, path="/")
        return resp

    async def accept(self, request: web.Request):
        self.calls.append("accept")
        if self.accept_mode == "s0001_once":
            self.accept_mode = "ok"
            self.revoke_all()
            return web.json_response(self.UNAUTH, status=401)
        if not self._logged_in(request):
            return web.json_response(self.UNAUTH, status=401)
        body = await request.json()
        self.accept_bodies.append(body)
        code = body["verificationCode"]
        if self.accept_mode == "drop":
            self.complete(code)  # サーバー側では受け取れたが応答が届かない
            await asyncio.sleep(5)
        if self.accept_mode == "hold":
            return web.json_response({"header": {"resultCode": "E0000", "resultMessage": "hold"},
                                      "error": {"backendResultCode": "42007013",
                                                "displayErrorResponse": {"title": "一時保留"}}}, status=400)
        if self.accept_mode == "reject":
            return web.json_response({"header": {"resultCode": "E9999", "resultMessage": "rejected"},
                                      "error": {"backendResultCode": "99999999"}})
        self.complete(code)
        payload = {"orderStatus": "COMPLETED"}
        if self.accept_mode == "weird_success_id":
            payload["orderId"] = "42007013"
        return web.json_response({"header": {"resultCode": "S0000", "resultMessage": ""}, "payload": payload,
                                  "error": None})

    async def __aenter__(self):
        app = web.Application()
        app.router.add_post("/app/v1/oauth/token", self.token)
        app.router.add_get("/app/v2/p2p-api/getP2PLinkInfo", self.link)
        app.router.add_post("/app/v2/p2p-api/acceptP2PSendMoneyLink", self.accept)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{port}"
        return self

    async def __aexit__(self, *exc):
        await self._runner.cleanup()
