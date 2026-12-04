"""z1 の動作（変更なし部分）と、現行PayPayに合わせた修正部分の検証。"""
import asyncio
import sys
from pathlib import Path

import aiohttp
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import paypayu  # noqa: E402
from fake_server import FakePayPay, patched_client_session  # noqa: E402
from paypaython_web_mobile import PayPayWebClient  # noqa: E402
from paypayu import PayPayAuthError, PayPayPaymentError, PayPayTemporaryHold  # noqa: E402

PHONE, PW, OTP = FakePayPay.PHONE, FakePayPay.PASSWORD, FakePayPay.OTP


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    data = tmp_path / "data"
    monkeypatch.setattr(paypayu, "AUTH_DATA", data)
    monkeypatch.setattr(paypayu, "KEY_FILE", data / "paypay.key")
    monkeypatch.setattr(paypayu, "STATE_FILE", data / "paypay.enc")
    monkeypatch.setattr(paypayu, "LEDGER", data / "paypay_payments.sqlite3")
    monkeypatch.setattr(aiohttp, "ClientSession", patched_client_session())
    m = paypayu.manager
    m.last_error, m.last_http_status, m.last_provider_code = "", None, None
    m.last_response_type, m.last_attempt_at, m.requires_otp = None, None, False


def with_server(test):
    def wrapper(monkeypatch):
        async def main():
            async with FakePayPay() as srv:
                monkeypatch.setattr(paypayu, "TOKEN_ENDPOINT", srv.url("/app/v1/oauth/token"))
                monkeypatch.setattr(paypayu, "LINK_CHECK_ENDPOINT", srv.url("/app/v2/p2p-api/getP2PLinkInfo"))
                monkeypatch.setattr(paypayu, "LINK_ACCEPT_ENDPOINT", srv.url("/app/v2/p2p-api/acceptP2PSendMoneyLink"))
                await test(srv)
        asyncio.run(main())
    wrapper.__name__ = test.__name__
    return wrapper


async def login(client=None):
    client = client or PayPayWebClient()
    assert await client.start_login(PHONE, PW) == {"status": "otp_required", "otp_prefix": "ABCD"}
    assert await client.submit_otp(OTP) == {"status": "logged_in", "payment_ready": True}
    return client


# ---------------------------------------------------------------- z1 のまま（ログイン）

@with_server
async def test_login_password_then_sms(srv):
    c = await login()
    st = c.status()
    assert st["registered"] and st["payment_ready"] and st["valid"]
    assert srv.calls == ["token:password", "token:otp"]
    assert PW.encode() not in paypayu.STATE_FILE.read_bytes()   # 暗号化保存


@with_server
async def test_language_is_ja_jp(srv):  # 修正
    await login()
    assert srv.login_languages == ["ja-JP", "ja-JP"]


@with_server
async def test_bad_password_hint(srv):  # 修正
    with pytest.raises(PayPayAuthError) as e:
        await PayPayWebClient().start_login(PHONE, "wrong")
    assert e.value.reason_hint == "bad_credentials"


@with_server
async def test_wrong_otp(srv):
    c = PayPayWebClient()
    await c.start_login(PHONE, PW)
    with pytest.raises(PayPayAuthError) as e:
        await c.submit_otp("9999")
    assert e.value.reason_hint == "otp_validation_failed"


@with_server
async def test_relogin_with_saved_uuid_skips_sms(srv):
    c = await login()
    assert await c.refresh() == "not_due"
    assert await c.refresh(due_only=False) == "renewed"
    srv.trusted_uuids.clear()
    assert await c.refresh(due_only=False) == "otp_required"


# ---------------------------------------------------------------- リンク照会（z1 のまま。ログイン必須）

@with_server
async def test_link_info_requires_login(srv):
    srv.add_link("AAAAAAAA", 500)
    with pytest.raises(PayPayPaymentError) as e:
        await PayPayWebClient().link_info("https://pay.paypay.ne.jp/AAAAAAAA")
    assert e.value.kind == "login_required" and srv.calls == []


@with_server
async def test_link_info_after_login(srv):
    srv.add_link("AAAAAAAA", 500)
    c = await login()
    body = await c.link_info("https://pay.paypay.ne.jp/AAAAAAAA")
    assert body["payload"]["pendingP2PInfo"]["amount"] == 500


# ---------------------------------------------------------------- 受け取り

@with_server
async def test_accept_with_current_link_format(srv):  # 修正（transactionAt 無し・成功判定）
    srv.add_link("BBBBBBBB", 700)
    c = await login()
    digest = await c.accept_link("https://pay.paypay.ne.jp/BBBBBBBB", expected_amount=700, purchase_id="p1")
    body = srv.accept_bodies[-1]
    assert body["requestAt"] == "2026-12-04T10:00:00Z"                   # pendingP2PInfo.createdAt
    assert body["iosMinimumVersion"] == "4.10.0" and body["androidMinimumVersion"] == "4.10.1"
    assert body["orderId"] == "ORD-BBBBBBBB" and body["senderMessageId"] == "MSG-BBBBBBBB"
    assert body["senderChannelUrl"] == "sendbird_group_channel_BBBBBBBB"
    assert len(digest) == 64


@with_server
async def test_duplicate_link_blocked_by_ledger(srv):
    srv.add_link("CCCCCCCC", 100)
    c = await login()
    await c.accept_link("CCCCCCCC", expected_amount=100, purchase_id="p1")
    srv.links["CCCCCCCC"]["payload"]["orderStatus"] = "PENDING"   # 仮にまだ受け取り待ちに見えても
    srv.links["CCCCCCCC"]["payload"]["message"]["data"]["status"] = "PENDING"
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("CCCCCCCC", expected_amount=100, purchase_id="p2")
    assert e.value.kind == "duplicate" and len(srv.accept_bodies) == 1


@with_server
async def test_amount_mismatch_and_passcode_not_sent(srv):
    srv.add_link("DDDDDDDD", 300)
    srv.add_link("EEEEEEEE", 300, passcode=True)
    c = await login()
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("DDDDDDDD", expected_amount=500, purchase_id="p1")
    assert e.value.kind == "amount_mismatch"
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("EEEEEEEE", expected_amount=300, purchase_id="p2")
    assert e.value.kind == "blocked_or_passcode"
    assert srv.accept_bodies == []


@with_server
async def test_hold_in_backend_result_code(srv):  # 修正
    srv.add_link("FFFFFFFF", 100)
    notices = []
    c = await login(PayPayWebClient(on_hold=lambda h: notices.append(h.public_message)))
    srv.accept_mode = "hold"
    with pytest.raises(PayPayTemporaryHold) as e:
        await c.accept_link("FFFFFFFF", expected_amount=100, purchase_id="p1")
    assert e.value.provider_code == "42007013"
    assert notices == [paypayu.HOLD_NOTICE]


@with_server
async def test_hold_in_display_error_response(srv):  # 修正
    srv.add_link("GGGGGGGG", 100)
    c = await login()
    srv.accept_mode = "hold_display"
    with pytest.raises(PayPayTemporaryHold) as e:
        await c.accept_link("GGGGGGGG", expected_amount=100, purchase_id="p1")
    assert e.value.provider_code == "42007014"


@with_server
async def test_rejected_is_unconfirmed(srv):
    srv.add_link("HHHHHHHH", 100)
    c = await login()
    srv.accept_mode = "reject"
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("HHHHHHHH", expected_amount=100, purchase_id="p1")
    assert e.value.kind == "accept_unconfirmed"


# ---------------------------------------------------------------- 純粋関数

def test_validate_accept_reply():  # 修正
    ok = {"header": {"resultCode": "S0000"}}
    assert paypayu.validate_accept_reply(ok)
    assert paypayu.validate_accept_reply({**ok, "payload": {"orderStatus": "SUCCESS"}, "error": None})
    assert not paypayu.validate_accept_reply({**ok, "error": {"backendResultCode": "X"}})
    assert not paypayu.validate_accept_reply({"header": {"resultCode": "S0001"}})


def test_normalize_link():
    n = paypayu.normalize_link
    assert n("https://pay.paypay.ne.jp/AbC123xyz") == "AbC123xyz"
    assert n("受け取って https://pay.paypay.ne.jp/AbC123xyz よろしく") == "AbC123xyz"
    assert n("https://pay.paypay.ne.jp/AbC123xyz https://evil.example/x") is None
