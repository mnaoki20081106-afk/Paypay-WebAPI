"""テスト用の模擬PayPay（Web版 5.76.0 で観測した挙動を再現する）。

- 未ログインの getP2PLinkInfo / acceptP2PSendMoneyLink は HTTP 401 / S0001
- パスワード段: 覚えている client_uuid なら即トークン、そうでなければ SMS（otp_reference_id）
- パスワード違いは HTTP 400 / 01102004
"""
from __future__ import annotations

import json


class FakePayPay:
    PHONE = "09012345678"
    PASSWORD = "correct-pass"
    OTP = "1234"

    def __init__(self):
        self.trusted_uuids: set[str] = set()
        self.valid_tokens: set[str] = set()
        self.calls: list[tuple[str, str, dict | None]] = []
        self.links: dict[str, dict] = {}
        self.accept_mode = "ok"       # ok / hold / network / passcode / s0001_once / weird_success_id
        self.accept_bodies: list[dict] = []
        self._n = 0

    # ---- links ----
    def add_link(self, code: str, amount: int, *, passcode: bool = False, status: str = "PENDING"):
        self.links[code] = {
            "header": {"resultCode": "S0000", "resultMessage": ""},
            "payload": {
                "orderStatus": status,
                "pendingP2PInfo": {
                    "orderId": f"ORD-{code}", "amount": amount, "isSetPasscode": passcode,
                    "isLinkBlocked": False, "createdAt": "2026-12-04T10:00:00Z",
                    "expiredAt": "2099-12-31T00:00:00Z",
                },
                "message": {
                    "messageId": f"MSG-{code}", "chatRoomId": f"sendbird_group_channel_{code}",
                    "iosMinimumVersion": "4.10.0", "androidMinimumVersion": "4.10.1",
                    "data": {"orderId": f"ORD-{code}", "amount": amount, "status": status,
                             "requestId": f"REQ-{code}", "transactionAt": "2026-12-04T10:00:01Z",
                             "subWalletSplit": {"senderEmoneyAmount": amount, "senderPrepaidAmount": 0}},
                },
                "sender": {"displayName": "Buyer", "externalId": "sender-ext", "photoUrl": ""},
                "receiver": {"isReceiver": False, "externalId": "receiver-ext"},
            },
        }

    def _complete(self, code: str):
        p = self.links[code]["payload"]
        p["orderStatus"] = "SUCCESS"
        p["message"]["data"]["status"] = "COMPLETED"
        p["receiver"]["isReceiver"] = True

    # ---- transport ----
    def _token_cookie(self, cookies: dict) -> str | None:
        t = cookies.get("token")
        return t if t in self.valid_tokens else None

    def handle(self, method: str, url: str, params: dict | None, body: dict | None, cookies: dict):
        path = url.replace("https://www.paypay.ne.jp", "")
        self.calls.append((method, path, body if body is not None else params))
        set_cookies: dict[str, str] = {}

        def resp(status: int, data: dict):
            return status, {}, json.dumps(data), set_cookies

        if path == "/app/v1/oauth/token":
            if body["grant_type"] == "password":
                if body["username"] != self.PHONE or body["password"] != self.PASSWORD:
                    return resp(400, {"response_type": "ErrorResponse", "result_info": {
                        "result_status": "F", "result_code_id": "01102004",
                        "result_code": "INTERNAL_AUTH_INVALID_GRANT_ERROR",
                        "result_msg": "ユーザ名かパスワードが正しくありません"}})
                if body["client_uuid"] in self.trusted_uuids:
                    return self._issue(resp, set_cookies)
                return resp(200, {"otp_reference_id": "REF-1", "otp_prefix": "ABCD",
                                  "response_type": "OtpResponse"})
            if body["grant_type"] == "otp":
                if body["otp"] == self.OTP and body["otp_reference_id"] == "REF-1":
                    self.trusted_uuids.add(body["client_uuid"])
                    return self._issue(resp, set_cookies)
                return resp(400, {"response_type": "ErrorResponse", "result_info": {
                    "result_status": "F", "result_code_id": "01103001",
                    "result_msg": "Validate OTP call to notification service failed"}})

        logged_in = self._token_cookie(cookies) is not None
        unauth = {"header": {"resultCode": "S0001",
                             "resultMessage": "Session refresh request because of AccessToken is revoked"},
                  "error": {}}

        if path == "/app/v1/getUserProfile":
            return resp(200, {"header": {"resultCode": "S0000"}, "payload": {"displayName": "Seller"}}) \
                if logged_in else resp(401, unauth)

        if path == "/app/v2/p2p-api/getP2PLinkInfo":
            if not logged_in:
                return resp(401, unauth)
            code = params["verificationCode"]
            if code not in self.links:
                return resp(200, {"header": {"resultCode": "S9999", "resultMessage": "not found"}})
            return resp(200, json.loads(json.dumps(self.links[code])))

        if path == "/app/v2/p2p-api/acceptP2PSendMoneyLink":
            if self.accept_mode == "s0001_once":
                self.accept_mode = "ok"
                self.valid_tokens.clear()
                return resp(401, unauth)
            if not logged_in:
                return resp(401, unauth)
            self.accept_bodies.append(body)
            code = body["verificationCode"]
            if self.accept_mode == "network":
                self._complete(code)  # サーバー側では受け取れているが応答が消えた
                raise ConnectionError("connection reset")
            if self.accept_mode == "hold":
                return resp(200, {"header": {"resultCode": "E0000", "resultMessage": "hold"},
                                  "error": {"backendResultCode": "42007013",
                                            "displayErrorResponse": {"title": "一時保留", "description": "確認中"}}})
            if self.accept_mode == "passcode":
                return resp(200, {"header": {"resultCode": "S2230", "resultMessage": "invalid passcode"}})
            self._complete(code)
            payload = {"orderStatus": "COMPLETED"}
            if self.accept_mode == "weird_success_id":
                payload["orderId"] = "X42007013X"
            return resp(200, {"header": {"resultCode": "S0000", "resultMessage": ""}, "payload": payload})

        if path == "/app/v1/bff/getBalanceInfo":
            if not logged_in:
                return resp(401, unauth)
            return resp(200, {"header": {"resultCode": "S0000"}, "payload": {
                "walletSummary": {"allTotalBalanceInfo": {"balance": 1500},
                                  "usableBalanceInfoWithoutCashback": {"balance": 1400}},
                "walletDetail": {"emoneyBalanceInfo": {"balance": 1000},
                                 "prepaidBalanceInfo": {"balance": 400},
                                 "cashBackBalanceInfo": {"balance": 100}}}})

        return resp(404, {"header": {"resultCode": "S9404"}})

    def _issue(self, resp, set_cookies):
        self._n += 1
        token = f"tok-{self._n}"
        self.valid_tokens.add(token)
        set_cookies["token"] = token
        return resp(200, {"access_token": f"jwt-{self._n}", "expires_in": 86400,
                          "response_type": "AccessTokenResponse", "result_info": {"result_status": "S"}})

    def paths(self) -> list[str]:
        return [p for _, p, _ in self.calls]


class FakeHttp:
    """paypay_web._Http の差し替え。Cookie はサーバーが返したものを保持する。"""
    server: FakePayPay

    def __init__(self, proxy=None):
        self.cookies: dict[str, dict] = {}

    async def request(self, method, url, *, headers, params, body):
        jar = {k: v["value"] for k, v in self.cookies.items()}
        status, hdrs, text, set_cookies = self.server.handle(method, url, params, body, jar)
        for k, v in set_cookies.items():
            self.cookies[k] = {"name": k, "value": v, "domain": ".paypay.ne.jp", "path": "/"}
        return status, hdrs, text

    def export_cookies(self):
        return list(self.cookies.values())

    def import_cookies(self, cookies):
        for c in cookies or []:
            self.cookies[c["name"]] = dict(c)

    def clear_cookies(self):
        self.cookies.clear()

    async def close(self):
        pass
