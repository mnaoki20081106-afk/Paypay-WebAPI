"""手元で動かす例:  python example.py

1回目: 電話番号・パスワード → SMSの4桁 → paypay.json に保存
2回目以降: paypay.json から復元（期限切れなら同じuuidで自動再ログイン。通常SMSなし）
"""
import asyncio
import getpass
import os

from paypay_web import PayPayHold, PayPayAcceptUnknown, PayPayError, PayPayWeb, describe

SESSION = "paypay.json"
KEY = os.environ.get("PAYPAY_SESSION_KEY")  # Fernet 鍵を入れると暗号化保存


async def main():
    client = PayPayWeb.load(SESSION, key=KEY)
    if client is None:
        client = PayPayWeb()
        prefix = await client.start_login(input("電話番号: "), getpass.getpass("パスワード: "))
        if prefix is not None:
            await client.verify_otp(input(f"SMSの {prefix}- のあとの4桁: "))
    async with client:
        await client.ensure_login(otp_callback=lambda p: input(f"SMSの {p}- のあとの4桁: "))
        client.save(SESSION, key=KEY)

        balance = await client.get_balance()
        print("残高:", balance.total, "円")

        link = input("送金リンク（空なら終了）: ").strip()
        if not link:
            return
        info = await client.link_info(link)
        print(f"{info.sender_name} から {info.amount}円 / 状態 {info.status} / パスコード {info.has_passcode}")
        if input("受け取る？ [y/N] ").lower() != "y":
            return
        try:
            await client.receive(link, passcode=input("パスコード: ") if info.has_passcode else None, info=info)
            print("受け取りました")
        except (PayPayHold, PayPayAcceptUnknown) as e:
            print("保留/結果不明:", e, "→ 確認:", await client.confirm_received(link))
        except PayPayError as e:
            print("失敗:", describe(e.data) if e.data else e)
        finally:
            client.save(SESSION, key=KEY)


if __name__ == "__main__":
    asyncio.run(main())
