import asyncio
import importlib
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import paypay_web  # noqa: E402
from fake_paypay import FakeHttp, FakePayPay  # noqa: E402
from paypay_web import (  # noqa: E402
    PayPayAcceptUnknown, PayPayHold, PayPayLinkError, PayPayLoginError, PayPayOTPRequired, PayPayWeb,
)

PHONE, PW, OTP = FakePayPay.PHONE, FakePayPay.PASSWORD, FakePayPay.OTP


@pytest.fixture
def server(monkeypatch):
    srv = FakePayPay()
    FakeHttp.server = srv
    monkeypatch.setattr(paypay_web, "_Http", FakeHttp)
    return srv


def run(coro):
    return asyncio.run(coro)


async def logged_in_client(server) -> PayPayWeb:
    c = PayPayWeb()
    prefix = await c.start_login(PHONE, PW)
    assert prefix == "ABCD"
    await c.verify_otp(OTP)
    return c


# ---------------------------------------------------------------- login

def test_password_then_sms(server):
    async def main():
        c = PayPayWeb()
        assert await c.start_login("090-1234-5678", PW) == "ABCD"
        sent = server.calls[-1][2]
        assert sent["username"] == PHONE and sent["grant_type"] == "password" and sent["add_otp_prefix"] is True
        await c.verify_otp("12-34")
        assert c.is_alive()
        assert any(x["name"] == "token" for x in c.to_dict()["cookies"])
    run(main())


def test_bad_password(server):
    async def main():
        with pytest.raises(PayPayLoginError) as e:
            await PayPayWeb().start_login(PHONE, "wrong")
        assert e.value.code == "01102004"
    run(main())


def test_wrong_otp(server):
    async def main():
        c = PayPayWeb()
        await c.start_login(PHONE, PW)
        with pytest.raises(PayPayLoginError):
            await c.verify_otp("9999")
        with pytest.raises(PayPayLoginError):
            await c.verify_otp("12")
    run(main())


def test_same_uuid_skips_sms(server):
    async def main():
        c = await logged_in_client(server)
        c2 = PayPayWeb(c.client_uuid)
        assert await c2.start_login(PHONE, PW) is None
    run(main())


# ---------------------------------------------------------------- the order change

def test_unauthenticated_link_info_is_rejected_like_current_paypay(server):
    """旧コードの「未ログインでリンク照会」が今は 401/S0001 になることの再現。"""
    server.add_link("AAAAAAAA", 500)

    async def main():
        c = PayPayWeb()  # 電話番号もパスワードも無い = ログインできない
        with pytest.raises(PayPayLoginError):
            await c.link_info("https://pay.paypay.ne.jp/AAAAAAAA")
    run(main())
    assert server.paths() == []  # 照会前にログイン不能と判定し、無駄打ちしない


def test_link_info_logs_in_before_lookup(server):
    server.add_link("AAAAAAAA", 500)

    async def main():
        c = await logged_in_client(server)
        c.expires_in = 0.0  # 期限切れ
        server.calls.clear()
        info = await c.link_info("https://pay.paypay.ne.jp/AAAAAAAA")
        assert info.amount == 500 and info.pending
    run(main())
    # 期限切れ → 同じuuidで再ログイン（SMSなし）→ その後に照会
    assert server.paths() == ["/app/v1/oauth/token", "/app/v2/p2p-api/getP2PLinkInfo"]


def test_session_revoked_mid_way_relogs_once(server):
    server.add_link("AAAAAAAA", 500)

    async def main():
        c = await logged_in_client(server)
        server.valid_tokens.clear()  # PayPay側でセッション失効
        server.calls.clear()
        info = await c.link_info("AAAAAAAA")
        assert info.order_id == "ORD-AAAAAAAA"
    run(main())
    assert server.paths() == ["/app/v2/p2p-api/getP2PLinkInfo", "/app/v1/oauth/token",
                              "/app/v2/p2p-api/getP2PLinkInfo"]


def test_otp_required_on_relogin_raises(server):
    async def main():
        c = await logged_in_client(server)
        server.trusted_uuids.clear()  # PayPayがuuidを忘れた
        c.expires_in = 0.0
        with pytest.raises(PayPayOTPRequired) as e:
            await c.ensure_login()
        assert e.value.prefix == "ABCD"
        # コールバックがあればそのままSMS認証まで進む
        c.expires_in = 0.0
        await c.ensure_login(lambda prefix: OTP)
        assert c.is_alive()
    run(main())


# ---------------------------------------------------------------- receive

def test_receive_payload_matches_current_web(server):
    server.add_link("BBBBBBBB", 700)

    async def main():
        c = await logged_in_client(server)
        info = await c.receive("pay.paypay.ne.jp/BBBBBBBB", expected_amount=700)
        assert info.received_by_me
        return c.client_uuid
    uuid = run(main())
    body = server.accept_bodies[-1]
    assert body["requestAt"] == "2026-12-04T10:00:00Z"         # pendingP2PInfo.createdAt
    assert body["iosMinimumVersion"] == "4.10.0"                # message の値を使う
    assert body["androidMinimumVersion"] == "4.10.1"
    assert body["orderId"] == "ORD-BBBBBBBB"
    assert body["senderMessageId"] == "MSG-BBBBBBBB"
    assert body["senderChannelUrl"] == "sendbird_group_channel_BBBBBBBB"
    assert body["client_uuid"] == uuid
    assert body["requestId"] != "REQ-BBBBBBBB" and len(body["requestId"]) == 36
    assert "passcode" not in body


def test_amount_checks_do_not_send(server):
    server.add_link("CCCCCCCC", 300)

    async def main():
        c = await logged_in_client(server)
        with pytest.raises(PayPayLinkError):
            await c.receive("CCCCCCCC", expected_amount=500)
        with pytest.raises(PayPayLinkError):
            await c.receive("CCCCCCCC", min_amount=301)
    run(main())
    assert server.accept_bodies == []


def test_passcode_link(server):
    server.add_link("DDDDDDDD", 100, passcode=True)

    async def main():
        c = await logged_in_client(server)
        with pytest.raises(PayPayLinkError):
            await c.receive("DDDDDDDD")
        assert server.accept_bodies == []
        await c.receive("DDDDDDDD", passcode="1111")
        assert server.accept_bodies[-1]["passcode"] == "1111"
    run(main())


def test_wrong_passcode(server):
    server.add_link("DDDDDDDD", 100, passcode=True)
    server.accept_mode = "passcode"

    async def main():
        c = await logged_in_client(server)
        with pytest.raises(PayPayLinkError, match="パスコード"):
            await c.receive("DDDDDDDD", passcode="0000")
    run(main())


def test_already_received_link(server):
    server.add_link("EEEEEEEE", 100, status="COMPLETED")

    async def main():
        c = await logged_in_client(server)
        with pytest.raises(PayPayLinkError):
            await c.receive("EEEEEEEE")
    run(main())


def test_hold(server):
    server.add_link("FFFFFFFF", 100)
    server.accept_mode = "hold"

    async def main():
        c = await logged_in_client(server)
        with pytest.raises(PayPayHold) as e:
            await c.receive("FFFFFFFF")
        assert e.value.code == "42007013"
    run(main())


def test_success_with_hold_digits_in_id_is_still_success(server):
    server.add_link("GGGGGGGG", 100)
    server.accept_mode = "weird_success_id"

    async def main():
        c = await logged_in_client(server)
        await c.receive("GGGGGGGG")
    run(main())


def test_unknown_result_then_confirm(server):
    server.add_link("HHHHHHHH", 100)
    server.accept_mode = "network"

    async def main():
        c = await logged_in_client(server)
        with pytest.raises(PayPayAcceptUnknown):
            await c.receive("HHHHHHHH")
        assert await c.confirm_received("HHHHHHHH") is True
    run(main())


def test_receive_with_hold_resolves(server):
    server.add_link("IIIIIIII", 100)
    server.accept_mode = "hold"
    held = []

    async def main():
        c = await logged_in_client(server)

        async def release_later():
            await asyncio.sleep(0.05)
            server.accept_mode = "ok"
        asyncio.get_running_loop().create_task(release_later())
        return await c.receive_with_hold("IIIIIIII", on_hold=held.append,
                                         poll_seconds=0.02, retry_seconds=0.03, max_seconds=2)
    assert run(main()) == "RECEIVED"
    assert len(held) == 1


def test_balance(server):
    async def main():
        c = await logged_in_client(server)
        b = await c.get_balance()
        assert (b.total, b.usable, b.money, b.money_light, b.points) == (1500, 1400, 1000, 400, 100)
    run(main())


# ---------------------------------------------------------------- persistence

def test_save_load_roundtrip_plain_and_encrypted(server, tmp_path):
    from cryptography.fernet import Fernet
    server.add_link("JJJJJJJJ", 100)
    key = Fernet.generate_key()

    async def main():
        c = await logged_in_client(server)
        c.save(tmp_path / "plain.json")
        c.save(tmp_path / "enc.json", key=key)
        assert b"correct-pass" not in (tmp_path / "enc.json").read_bytes()
        for loaded in (PayPayWeb.load(tmp_path / "plain.json"), PayPayWeb.load(tmp_path / "enc.json", key=key)):
            assert loaded.client_uuid == c.client_uuid and loaded.is_alive()
            server.calls.clear()
            await loaded.link_info("JJJJJJJJ")
            assert server.paths() == ["/app/v2/p2p-api/getP2PLinkInfo"]  # Cookieが引き継がれ再ログイン不要
        assert PayPayWeb.load(tmp_path / "enc.json", key=Fernet.generate_key()) is None
    run(main())


def test_old_bot_data_with_cookies_but_no_expiry_checks_before_relogin(server):
    async def main():
        c = await logged_in_client(server)
        d = c.to_dict()
        d["saved_at"] = 0
        d["expires_in"] = 0
        c2 = PayPayWeb.from_dict(d)
        server.calls.clear()
        await c2.ensure_login()
    run(main())
    assert server.paths() == ["/app/v1/getUserProfile"]


def test_link_code_parsing():
    from paypay_web import link_code
    assert link_code("https://pay.paypay.ne.jp/AbC123xyz") == "AbC123xyz"
    assert link_code("  AbC123xyz ") == "AbC123xyz"
    assert link_code("受け取ってね https://pay.paypay.ne.jp/AbC123xyz よろしく") == "AbC123xyz"
    for bad in ["", "https://evil.example/AbC123xyz",
                "https://pay.paypay.ne.jp/AAAAAAAA https://pay.paypay.ne.jp/BBBBBBBB"]:
        with pytest.raises(PayPayLinkError):
            link_code(bad)


# ---------------------------------------------------------------- old bot compatibility

@pytest.fixture
def compat(server, tmp_path, monkeypatch):
    monkeypatch.setenv("PAYPAY_SESSION_DIR", str(tmp_path / "sessions"))
    import paypayu
    importlib.reload(paypayu)
    return paypayu


def test_compat_full_bot_flow(compat, server):
    server.add_link("KKKKKKKK", 800)
    uuid = "11111111-2222-4333-8444-555555555555"

    async def main():
        r = await compat.login(PHONE, PW, uuid)
        assert r["otp_reference_id"] and r["otp_prefix"] == "ABCD"
        assert await compat.login_otp(uuid, OTP, r["otp_reference_id"], r["otp_prefix"]) == "OK"
        info = await compat.check_link("https://pay.paypay.ne.jp/KKKKKKKK")
        assert info["payload"]["message"]["data"]["amount"] == 800   # vending.py が読む場所
        assert await compat.link_rev("https://pay.paypay.ne.jp/KKKKKKKK", PHONE, PW, uuid) is True
        assert await compat.check_link("https://pay.paypay.ne.jp/KKKKKKKK") is False  # 受け取り済み
    run(main())


def test_compat_bad_password_shape(compat, server):
    async def main():
        r = await compat.login(PHONE, "nope", "11111111-2222-4333-8444-555555555555")
        assert r.get("response_type") == "ErrorResponse"
    run(main())


def test_compat_wrong_otp(compat, server):
    uuid = "11111111-2222-4333-8444-555555555555"

    async def main():
        r = await compat.login(PHONE, PW, uuid)
        assert await compat.login_otp(uuid, "0000", r["otp_reference_id"], r["otp_prefix"]) == "ERR"
    run(main())


def test_compat_link_rev_relogs_after_expiry_without_sms(compat, server):
    server.add_link("LLLLLLLL", 100)
    uuid = "11111111-2222-4333-8444-555555555555"

    async def main():
        r = await compat.login(PHONE, PW, uuid)
        await compat.login_otp(uuid, OTP, r["otp_reference_id"], r["otp_prefix"])
        server.valid_tokens.clear()      # 翌日などでセッションが切れた
        assert await compat.link_rev("LLLLLLLL", PHONE, PW, uuid) is True
    run(main())


def test_compat_link_rev_loginerr_when_sms_needed(compat, server):
    server.add_link("MMMMMMMM", 100)
    uuid = "11111111-2222-4333-8444-555555555555"

    async def main():
        assert await compat.link_rev("MMMMMMMM", PHONE, PW, uuid) == "LOGINERR"
    run(main())
    assert server.accept_bodies == []


def test_compat_accept_401_retries_once(compat, server):
    server.add_link("NNNNNNNN", 100)
    uuid = "11111111-2222-4333-8444-555555555555"

    async def main():
        r = await compat.login(PHONE, PW, uuid)
        await compat.login_otp(uuid, OTP, r["otp_reference_id"], r["otp_prefix"])
        server.accept_mode = "s0001_once"
        assert await compat.link_rev("NNNNNNNN", PHONE, PW, uuid) is True
    run(main())
    assert len(server.accept_bodies) == 1


def test_compat_unknown_result_confirmed(compat, server):
    server.add_link("OOOOOOOO", 100)
    uuid = "11111111-2222-4333-8444-555555555555"

    async def main():
        r = await compat.login(PHONE, PW, uuid)
        await compat.login_otp(uuid, OTP, r["otp_reference_id"], r["otp_prefix"])
        server.accept_mode = "network"
        assert await compat.link_rev("OOOOOOOO", PHONE, PW, uuid) is True
    run(main())
    assert len(server.accept_bodies) == 1  # 結果不明でも再送しない
