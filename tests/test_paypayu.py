import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import paypayu  # noqa: E402
from fake_server import FakePayPay  # noqa: E402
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
    monkeypatch.setattr(paypayu, "TIMEOUT_SECONDS", 1)
    m = paypayu.manager
    m.last_error, m.last_http_status, m.last_provider_code = "", None, None
    m.last_response_type, m.last_attempt_at, m.requires_otp = None, None, False
    yield


def with_server(test):
    def wrapper(monkeypatch):
        async def main():
            async with FakePayPay() as srv:
                monkeypatch.setattr(paypayu, "TOKEN_ENDPOINT", srv.base + "/app/v1/oauth/token")
                monkeypatch.setattr(paypayu, "LINK_CHECK_ENDPOINT", srv.base + "/app/v2/p2p-api/getP2PLinkInfo")
                monkeypatch.setattr(paypayu, "LINK_ACCEPT_ENDPOINT", srv.base + "/app/v2/p2p-api/acceptP2PSendMoneyLink")
                await test(srv)
        asyncio.run(main())
    wrapper.__name__ = test.__name__
    return wrapper


async def login(client: PayPayWebClient | None = None):
    client = client or PayPayWebClient()
    r = await client.start_login(PHONE, PW)
    assert r == {"status": "otp_required", "otp_prefix": "ABCD"}
    r = await client.submit_otp(OTP)
    assert r == {"status": "logged_in", "payment_ready": True}
    return client


def expire_saved_session():
    acc = paypayu.load_account()
    acc["expires_at"] = 0
    paypayu.save_account(acc)


# ---------------------------------------------------------------- login

@with_server
async def test_login_password_then_sms_saves_all_cookies_encrypted(srv):
    await login()
    raw = paypayu.STATE_FILE.read_bytes()
    assert PW.encode() not in raw and b"tok-" not in raw
    acc = paypayu.load_account()
    assert {c["name"] for c in acc["cookies"]} == {"token", "JSESSIONID"}
    assert acc["session_cookie"] == "tok-1"
    st = paypayu.manager.status()
    assert st["registered"] and st["payment_ready"] and st["valid"]
    assert srv.calls == ["token:password", "token:otp"]


@with_server
async def test_bad_password(srv):
    with pytest.raises(PayPayAuthError) as e:
        await PayPayWebClient().start_login(PHONE, "wrong")
    assert e.value.provider_code == "01102004" and e.value.reason_hint == "bad_credentials"


@with_server
async def test_wrong_otp_and_format(srv):
    c = PayPayWebClient()
    await c.start_login(PHONE, PW)
    with pytest.raises(PayPayAuthError) as e:
        await c.submit_otp("9999")
    assert e.value.reason_hint == "otp_validation_failed"
    await c.start_login(PHONE, PW)
    with pytest.raises(PayPayAuthError):
        await c.submit_otp("12")


@with_server
async def test_second_login_reuses_uuid_and_skips_sms(srv):
    await login()
    uuid = paypayu.load_account()["uuid"]
    r = await PayPayWebClient().start_login(PHONE, PW)
    assert r == {"status": "logged_in", "payment_ready": True}
    assert paypayu.load_account()["uuid"] == uuid


@with_server
async def test_refresh_due_logic_and_otp_required(srv):
    c = await login()
    assert await c.refresh() == "not_due"
    assert await c.refresh(due_only=False) == "renewed"
    srv.trusted_uuids.clear()
    assert await c.refresh(due_only=False) == "otp_required"
    assert c.status()["requires_otp"] is True


# ---------------------------------------------------------------- the order change

@with_server
async def test_link_info_requires_login_first(srv):
    srv.add_link("AAAAAAAA", 500)
    with pytest.raises(PayPayPaymentError) as e:
        await PayPayWebClient().link_info("https://pay.paypay.ne.jp/AAAAAAAA")
    assert e.value.kind == "login_required"
    assert srv.calls == []  # 未ログインでリンク照会しない（今のPayPayは401になる）


@with_server
async def test_link_info_after_login(srv):
    srv.add_link("AAAAAAAA", 500)
    c = await login()
    body = await c.link_info("https://pay.paypay.ne.jp/AAAAAAAA")
    assert body["payload"]["pendingP2PInfo"]["amount"] == 500


@with_server
async def test_expired_session_renews_before_lookup_without_sms(srv):
    srv.add_link("AAAAAAAA", 500)
    c = await login()
    expire_saved_session()
    srv.calls.clear()
    await c.link_info("AAAAAAAA")
    assert srv.calls == ["token:password", "link"]


@with_server
async def test_revoked_session_renews_once_and_retries(srv):
    srv.add_link("AAAAAAAA", 500)
    c = await login()
    srv.revoke_all()
    srv.calls.clear()
    await c.link_info("AAAAAAAA")
    assert srv.calls == ["link", "token:password", "link"]


@with_server
async def test_revoked_and_sms_needed_reports_login_required(srv):
    srv.add_link("AAAAAAAA", 500)
    c = await login()
    srv.revoke_all()
    srv.trusted_uuids.clear()
    with pytest.raises(PayPayPaymentError) as e:
        await c.link_info("AAAAAAAA")
    assert e.value.kind == "login_required"
    assert c.status()["requires_otp"] is True


@with_server
async def test_rotated_cookie_is_saved(srv):
    srv.add_link("AAAAAAAA", 500)
    c = await login()
    srv.rotate_jsession_on_link = True
    await c.link_info("AAAAAAAA")
    srv.rotate_jsession_on_link = False
    srv.calls.clear()
    await c.link_info("AAAAAAAA")  # 新しいJSESSIONIDで通る（再ログイン不要）
    assert srv.calls == ["link"]
    assert len(paypayu.load_account()["cookies"]) == 2


@with_server
async def test_legacy_saved_account_without_cookie_list_loads(srv):
    await login()
    acc = paypayu.load_account()
    acc.pop("cookies")
    paypayu.save_account(acc)
    assert paypayu.load_account()["cookies"] == [
        {"name": "token", "value": "tok-1", "domain": "paypay.ne.jp", "path": "/"}]


# ---------------------------------------------------------------- receive

@with_server
async def test_accept_payload_matches_current_web_and_ledger(srv):
    srv.add_link("BBBBBBBB", 700)
    c = await login()
    digest = await c.accept_link("https://pay.paypay.ne.jp/BBBBBBBB", expected_amount=700, purchase_id="p1")
    body = srv.accept_bodies[-1]
    assert body["requestAt"] == "2026-12-04T10:00:00Z"
    assert body["iosMinimumVersion"] == "4.10.0" and body["androidMinimumVersion"] == "4.10.1"
    assert body["orderId"] == "ORD-BBBBBBBB" and body["senderMessageId"] == "MSG-BBBBBBBB"
    assert body["senderChannelUrl"] == "sendbird_group_channel_BBBBBBBB"
    assert body["client_uuid"] == paypayu.load_account()["uuid"] and len(body["requestId"]) == 36
    assert paypayu.ledger_entry(digest)["status"] == "paid"


@with_server
async def test_link_without_flags_or_transaction_at_is_accepted(srv):
    srv.add_link("BBBBBBBB", 700, blocked_flag_missing=True)
    c = await login()
    await c.accept_link("BBBBBBBB", expected_amount=700, purchase_id="p1")


@with_server
async def test_duplicate_link_rejected(srv):
    srv.add_link("CCCCCCCC", 100)
    c = await login()
    await c.accept_link("CCCCCCCC", expected_amount=100, purchase_id="p1")
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("CCCCCCCC", expected_amount=100, purchase_id="p2")
    assert e.value.kind in ("duplicate", "not_pending")


@with_server
async def test_amount_mismatch_and_passcode_do_not_send(srv):
    srv.add_link("CCCCCCCC", 300)
    srv.add_link("DDDDDDDD", 300, passcode=True)
    c = await login()
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("CCCCCCCC", expected_amount=500, purchase_id="p1")
    assert e.value.kind == "amount_mismatch"
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("DDDDDDDD", expected_amount=300, purchase_id="p2")
    assert e.value.kind == "blocked_or_passcode"
    assert srv.accept_bodies == []


@with_server
async def test_hold_calls_on_hold_then_recheck_settles(srv):
    srv.add_link("EEEEEEEE", 100)
    notices = []
    c = await login(PayPayWebClient(on_hold=lambda h: notices.append(h.public_message)))
    srv.accept_mode = "hold"
    with pytest.raises(PayPayTemporaryHold) as e:
        await c.accept_link("EEEEEEEE", expected_amount=100, purchase_id="p1")
    hold = e.value
    assert hold.provider_code == "42007013" and notices == [paypayu.HOLD_NOTICE]
    assert paypayu.ledger_entry(hold.payment_id)["status"] == "pending"
    assert await c.recheck_payment("EEEEEEEE", hold.payment_id) == "pending"
    srv.complete("EEEEEEEE")            # 保留が解けてPayPay側で受け取り完了
    assert await c.recheck_payment("EEEEEEEE", hold.payment_id) == "paid"
    assert paypayu.ledger_entry(hold.payment_id)["status"] == "paid"
    assert len(srv.accept_bodies) == 1  # 再送していない


@with_server
async def test_hold_then_expired_is_gone(srv):
    srv.add_link("EEEEEEEE", 100)
    c = await login()
    srv.accept_mode = "hold"
    with pytest.raises(PayPayTemporaryHold) as e:
        await c.accept_link("EEEEEEEE", expected_amount=100, purchase_id="p1")
    srv.expire("EEEEEEEE")
    assert await c.recheck_payment("EEEEEEEE", e.value.payment_id) == "gone"


@with_server
async def test_received_by_someone_else_is_gone(srv):
    srv.add_link("EEEEEEEE", 100)
    c = await login()
    srv.accept_mode = "hold"
    with pytest.raises(PayPayTemporaryHold) as e:
        await c.accept_link("EEEEEEEE", expected_amount=100, purchase_id="p1")
    srv.complete("EEEEEEEE", me=False)
    assert await c.recheck_payment("EEEEEEEE", e.value.payment_id) == "gone"


@with_server
async def test_dropped_response_is_uncertain_then_recheck_paid(srv):
    srv.add_link("FFFFFFFF", 100)
    c = await login()
    srv.accept_mode = "drop"
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("FFFFFFFF", expected_amount=100, purchase_id="p1")
    assert e.value.kind == "accept_uncertain"
    digest = paypayu.hashlib.sha256(b"FFFFFFFF").hexdigest()
    assert paypayu.ledger_entry(digest)["status"] == "review"
    assert await c.recheck_payment("FFFFFFFF", digest) == "paid"
    assert len(srv.accept_bodies) == 1


@with_server
async def test_accept_401_is_retried_once_after_renewal(srv):
    srv.add_link("GGGGGGGG", 100)
    c = await login()
    srv.accept_mode = "s0001_once"
    digest = await c.accept_link("GGGGGGGG", expected_amount=100, purchase_id="p1")
    assert paypayu.ledger_entry(digest)["status"] == "paid"
    assert len(srv.accept_bodies) == 1


@with_server
async def test_success_with_hold_digits_elsewhere_is_success(srv):
    srv.add_link("HHHHHHHH", 100)
    c = await login()
    srv.accept_mode = "weird_success_id"
    await c.accept_link("HHHHHHHH", expected_amount=100, purchase_id="p1")


@with_server
async def test_rejected_marks_review(srv):
    srv.add_link("IIIIIIII", 100)
    c = await login()
    srv.accept_mode = "reject"
    with pytest.raises(PayPayPaymentError) as e:
        await c.accept_link("IIIIIIII", expected_amount=100, purchase_id="p1")
    assert e.value.kind == "accept_unconfirmed"


@with_server
async def test_recheck_rejects_mismatched_payment_id(srv):
    srv.add_link("JJJJJJJJ", 100)
    c = await login()
    with pytest.raises(PayPayPaymentError):
        await c.recheck_payment("JJJJJJJJ", "0" * 64)


# ---------------------------------------------------------------- pure helpers

def test_normalize_link():
    n = paypayu.normalize_link
    assert n("https://pay.paypay.ne.jp/AbC123xyz") == "AbC123xyz"
    assert n("AbC123xyz") == "AbC123xyz"
    assert n("受け取って https://pay.paypay.ne.jp/AbC123xyz よろしく") == "AbC123xyz"
    assert n("https://pay.paypay.ne.jp/AbC123xyz https://evil.example/x") is None
    assert n("https://pay.paypay.ne.jp/AAAAAAAA https://pay.paypay.ne.jp/BBBBBBBB") is None
    assert n("") is None


def test_parse_oauth_reply_ip_blacklist():
    with pytest.raises(PayPayAuthError) as e:
        paypayu.parse_oauth_reply({"response_type": "ErrorResponse",
                                   "result_info": {"result_code_id": "01101007"}}, 403)
    assert e.value.reason_hint == "ip_blacklisted"
