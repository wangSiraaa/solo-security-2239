#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""封存柜端到端测试：直接驱动 CLI，不依赖第三方包。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "seal_cabinet.py"


class SealCabinetTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.work = Path(self._tmp.name)
        self.home = self.work / "cabinet"
        self.env = os.environ.copy()
        self.env["SEALCAB_HOME"] = str(self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def cli(self, *args: str, expected_rc: int = 0):
        p = subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            env=self.env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(
            p.returncode,
            expected_rc,
            msg=f"args={args}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}",
        )
        try:
            data = json.loads(p.stdout)
        except json.JSONDecodeError:
            data = None
        return p, data

    def init_old_volume(self) -> str:
        _, data = self.cli("init", "--json")
        self.assertEqual(data["receipt_kind_zh"] if "receipt_kind_zh" in data else "complete", "complete")
        return data["old_seal_id"]

    def test_boot_old_volume_restart_and_fetch(self) -> None:
        seal7 = self.init_old_volume()
        self.cli("verify", seal7, "--json")
        self.cli("restart", "--json")
        out = self.work / "fetched7"
        _, data = self.cli("fetch", seal7, "--out", str(out), "--json")
        self.assertEqual(len(data["retrieved"]), 4)
        self.assertTrue((out / "A-catalog.txt").is_file())

    def test_gen8_complete_independent_bundle(self) -> None:
        self.init_old_volume()
        self.cli("scenario", "gen8")
        _, order = self.cli(
            "order", "submit", "--generation", "8", "--all",
            "--code", "T-G8", "--json",
        )
        oid = order["order_id"]
        self.cli("copy", "receive", oid, "A", "--from-source", "--json")
        self.cli("copy", "receive", oid, "B", "--from-source", "--json")
        _, sealed = self.cli("seal", oid, "--json")
        seal8 = sealed["seal_id"]
        bundle = self.work / "bundle8"
        self.cli("export-bundle", seal8, "--out", str(bundle), "--json")

        retrieve = self.work / "reviewer8"
        _, report = self.cli(
            "verify", "--bundle", str(bundle), seal8,
            "--retrieve-to", str(retrieve), "--json",
        )
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["verified_blocks"], ["A", "B", "C", "D"])
        self.assertIn("A8", (retrieve / "A-catalog.txt").read_text(encoding="utf-8"))
        self.assertIn("B8", (retrieve / "B-signoff.txt").read_text(encoding="utf-8"))

        # 独立复核包不应依赖柜内状态：换一个不存在的 HOME 也能验。
        env_backup = self.env["SEALCAB_HOME"]
        self.env["SEALCAB_HOME"] = str(self.work / "never-created-home")
        try:
            _, independent = self.cli("verify", "--bundle", str(bundle), seal8, "--json")
            self.assertEqual(independent["status"], "complete")
            self.assertFalse(Path(self.env["SEALCAB_HOME"]).exists())
        finally:
            self.env["SEALCAB_HOME"] = env_backup

    def test_gen9_pair_is_partial_fragment(self) -> None:
        self.init_old_volume()
        self.cli("scenario", "gen9")
        _, order = self.cli(
            "order", "submit", "--generation", "9", "--blocks", "B,C", "--json",
        )
        oid = order["order_id"]
        self.cli("copy", "receive", oid, "B", "--from-source", "--json")
        self.cli("copy", "receive", oid, "C", "--from-source", "--json")
        _, sealed = self.cli("seal", oid, "--json")
        seal9 = sealed["seal_id"]
        bundle = self.work / "bundle9"
        self.cli("deliver", seal9, "--to", "reviewer", "--bundle-out", str(bundle), "--json")

        retrieve = self.work / "reviewer9"
        # deliver 默认把 receipt 放在 bundle 父目录；本测试显式指定 bundle 路径。
        receipt = bundle.parent / "delivery-receipt.json"
        _, report = self.cli(
            "verify", "--bundle", str(bundle), seal9,
            "--receipt", str(receipt), "--retrieve-to", str(retrieve), "--json",
        )
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["verified_blocks"], ["B", "C"])
        self.assertTrue((retrieve / "B-signoff.txt").is_file())
        self.assertTrue((retrieve / "C-handover.txt").is_file())
        self.assertFalse((retrieve / "A-catalog.txt").exists())
        self.assertFalse((bundle / "replica" / "A.bin").exists())

    def test_cross_generation_witness_fails_then_narrow_b_succeeds(self) -> None:
        seal7 = self.init_old_volume()
        good7 = self.work / "good7"
        self.cli("export-bundle", seal7, "--out", str(good7), "--json")
        snapshot = self.work / "src7"
        self.cli("source", "snapshot", "--out", str(snapshot), "--json")
        self.cli("scenario", "gen8")

        bad_witness = self.work / "bad-witness"
        self.cli(
            "demo-witness-swap", "--bundle", str(good7), "--out", str(bad_witness), "--json",
        )
        _, bad_report = self.cli(
            "verify", "--bundle", str(bad_witness), seal7, "--json", expected_rc=3,
        )
        self.assertEqual(bad_report["status"], "invalid")

        bad_mix = self.work / "bad-mix"
        _, mix = self.cli(
            "demo-mix", "--bundle", str(good7), "--out", str(bad_mix), "--json",
        )
        _, mix_report = self.cli(
            "verify", "--bundle", str(bad_mix), mix["forged_seal_number"], "--json", expected_rc=3,
        )
        self.assertTrue(mix_report["block_self_hashes_valid"])
        self.assertTrue(any(c["code"] == "cross_generation_conflict" for c in mix_report["conflicts"]))

        self.cli("source", "restore", "--input", str(snapshot), "--yes", "--json")
        _, order = self.cli(
            "order", "submit", "--generation", "7", "--blocks", "B",
            "--code", "B-ONLY-TEST", "--json",
        )
        oid = order["order_id"]
        self.cli("copy", "receive", oid, "B", "--from-source", "--json")
        _, sealed = self.cli("seal", oid, "--json")
        seal_b = sealed["seal_id"]
        bundle_b = self.work / "b-only"
        self.cli("export-bundle", seal_b, "--out", str(bundle_b), "--json")
        retrieve = self.work / "b-retrieve"
        _, report = self.cli(
            "verify", "--bundle", str(bundle_b), seal_b,
            "--retrieve-to", str(retrieve), "--json",
        )
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["verified_blocks"], ["B"])
        self.assertFalse((bundle_b / "replica" / "A.bin").exists())

    def test_half_finished_copy_switching_generation_fails(self) -> None:
        self.init_old_volume()
        self.cli("scenario", "gen8")
        _, order = self.cli("order", "submit", "--generation", "8", "--all", "--json")
        oid = order["order_id"]

        # 镜像拷到一半：A8 已入柜，随后源端换到第九代，B 才拷完。
        self.cli("copy", "receive", oid, "A", "--from-source", "--json")
        self.cli("scenario", "gen9")
        self.cli("copy", "receive", oid, "B", "--from-source", "--json")

        p, error = self.cli("seal", oid, "--json", expected_rc=3)
        self.assertFalse(error["ok"])
        self.assertEqual(error["error"], "CROSS_GENERATION_PROOF_FAILED")
        codes = [c["code"] for c in error["details"]["conflicts"]]
        self.assertIn("cross_generation_conflict", codes)
        _, current_order = self.cli("order", "show", oid, "--json")
        self.assertIsNone(current_order.get("seal_id"))

    def test_two_worm_slots_do_not_overwrite(self) -> None:
        self.init_old_volume()
        self.cli("scenario", "gen8")
        _, order = self.cli("order", "submit", "--generation", "8", "--all", "--json")
        oid = order["order_id"]
        self.cli("copy", "receive", oid, "A", "--from-source", "--json")
        self.cli("copy", "receive", oid, "B", "--from-source", "--json")

        # 同一位收到不同内容必须拒绝。
        _, current_b = self.cli("source", "block", "B")
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "copy", "receive", oid, "B", "different B8 content", "--json"],
            env=self.env, text=True, capture_output=True,
        )
        self.assertNotEqual(p.returncode, 0)

        self.cli("scenario", "gen9")
        _, order9 = self.cli("order", "submit", "--generation", "9", "--blocks", "B,C", "--json")
        # 两个新位置已被 A8/B8 占用，B9 不能覆盖。
        self.cli("copy", "receive", order9["order_id"], "B", "--from-source", "--json", expected_rc=4)


class TransportTest(unittest.TestCase):
    """运输调度：同简称两份委托、预约派车、路联披露、幂等与凭原票续班。"""

    setUp = SealCabinetTest.setUp
    tearDown = SealCabinetTest.tearDown
    cli = SealCabinetTest.cli
    init_old_volume = SealCabinetTest.init_old_volume

    def _mk_sealed_order(self, generation: int, blocks: list[str], code: str) -> str:
        self.cli("scenario", f"gen{generation}")
        _, order = self.cli(
            "order", "submit", "--generation", str(generation),
            "--blocks", ",".join(blocks), "--code", code, "--json",
        )
        oid = order["order_id"]
        for b in blocks:
            self.cli("copy", "receive", oid, b, "--from-source", "--json")
        self.cli("seal", oid, "--json")
        return oid

    def test_same_code_two_orders_are_distinguished(self) -> None:
        self.init_old_volume()
        # 同一短代号的两份正式委托：一份只收签收页 B，另一份要签收页 + 交接说明。
        oid_b = self._mk_sealed_order(8, ["B"], "DA-DUP-01")
        oid_bc = self._mk_sealed_order(8, ["B", "C"], "DA-DUP-01")
        # 同代号查单：必须列出两份，来源与范围各不同。
        _, cand = self.cli("transport", "candidates", "DA-DUP-01", "--json")
        self.assertEqual(cand["match_count"], 2)
        self.assertTrue(cand["ambiguous"])
        self.assertEqual({c["order_id"] for c in cand["candidates"]}, {oid_b, oid_bc})
        # 用短代号出件会被拒（歧义），必须用 order_id 指向具体一份。
        self.cli("transport", "driver-register", "--driver-id", "D1", "--slots", "STANDARD", "--json")
        self.cli("transport", "record", "--order", "DA-DUP-01", "--driver", "D1", "--json", expected_rc=1)
        # 用 order_id 出件：只披露该份范围，未公开块不出件。
        rdir = self.work / "route-b"
        _, rec = self.cli(
            "transport", "record", "--order", oid_b, "--driver", "D1",
            "--bundle", str(rdir), "--json",
        )
        self.assertEqual(rec["order_id"], oid_b)
        self.assertEqual(rec["disclosed_blocks"], ["B"])
        self.assertTrue((rdir / "documents" / "B-signoff.txt").is_file())
        self.assertFalse((rdir / "documents" / "C-handover.txt").exists())
        self.assertFalse((rdir / "replica" / "C.bin").exists())
        self.assertFalse((rdir / "replica" / "A.bin").exists())
        _, ver = self.cli("transport", "verify", "--record", rec["record_id"], "--json")
        self.assertEqual(ver["status"], "partial")
        self.assertEqual(ver["verified_blocks"], ["B"])
        # 另一份要“新的交接说明”，用另一司机/另一路联，范围含 B,C。
        self.cli("transport", "driver-register", "--driver-id", "D2", "--slots", "STANDARD", "--json")
        rdir2 = self.work / "route-bc"
        _, rec2 = self.cli(
            "transport", "record", "--order", oid_bc, "--driver", "D2",
            "--bundle", str(rdir2), "--json",
        )
        self.assertEqual(rec2["disclosed_blocks"], ["B", "C"])
        self.assertTrue((rdir2 / "documents" / "C-handover.txt").is_file())
        _, ver2 = self.cli("transport", "verify", "--record", rec2["record_id"], "--json")
        self.assertEqual(ver2["status"], "partial")
        self.assertEqual(ver2["verified_blocks"], ["B", "C"])

    def _driver_and_vehicle(self, policy: str, with_next: bool = False) -> None:
        self.cli("transport", "driver-register", "--driver-id", "DA", "--name", "甲", "--slots", "CABIN-1", "--json")
        self.cli("transport", "driver-register", "--driver-id", "DB", "--name", "乙", "--slots", "CABIN-1", "--json")
        args = [
            "transport", "vehicle-register", "--vehicle-id", "V1",
            "--cabins", "CABIN-1,STANDARD",
            "--depart-at", "当日16:30", "--window", "当日08:00-10:00",
            "--scope-policy", policy, "--json",
        ]
        if with_next:
            args[args.index("--json"):args.index("--json")] = [
                "--next-depart-at", "次日07:30", "--next-window", "次日07:00-09:00",
            ]
        self.cli(*args)

    def _reservation(self, oid: str) -> dict:
        _, res = self.cli(
            "transport", "reservation-create", "--order", oid, "--driver", "DA",
            "--vehicle", "V1", "--departure", "DEP-1", "--cabin", "CABIN-1",
            "--reservation-at", "当日08:00-10:00", "--valid-until", "当日16:30",
            "--approved-by", "当班柜员", "--json",
        )
        return res

    def test_active_reservation_on_time_and_idempotent_drive(self) -> None:
        self.init_old_volume()
        oid = self._mk_sealed_order(8, ["B", "C"], "DA-DUP-02")
        self._driver_and_vehicle("active_reservation")
        rdir = self.work / "route-on-time"
        self.cli("transport", "record", "--order", oid, "--driver", "DA", "--bundle", str(rdir), "--json")
        res = self._reservation(oid)
        _, load = self.cli("transport", "load", "--reservation", res["reservation_id"], "--json")
        self.assertTrue(load["on_time"])
        self.assertEqual(load["binding_mode"], "active_reservation")
        self.assertEqual(load["delivery_date"], "当日08:00-10:00")
        self.assertEqual(load["status"], "bound")
        # 同一预约重复装车：读回同一笔，不重复登记。
        _, load_again = self.cli("transport", "load", "--reservation", res["reservation_id"], "--json")
        self.assertTrue(load_again.get("idempotent"))
        self.assertEqual(load_again["attempt_id"], load["attempt_id"])
        _, drive = self.cli("transport", "drive", "--reservation", res["reservation_id"], "--json")
        self.assertEqual(drive["status"], "driven")
        # 离开再回班：重复出车只能读回原笔，不能有第二笔派车。
        _, drive_again = self.cli("transport", "drive", "--reservation", res["reservation_id"], "--json")
        self.assertTrue(drive_again.get("idempotent") or drive_again.get("already_driven"))
        _, status = self.cli("transport", "status", "--json")
        self.assertEqual(len(status["drives"]), 1)
        self.assertEqual(len(status["attempts"]), 1)

    def test_revalidate_at_load_misses_signing_window(self) -> None:
        self.init_old_volume()
        oid = self._mk_sealed_order(8, ["B", "C"], "DA-DUP-03")
        self._driver_and_vehicle("revalidate_at_load")
        rdir = self.work / "route-reval"
        self.cli("transport", "record", "--order", oid, "--driver", "DA", "--bundle", str(rdir), "--json")
        res = self._reservation(oid)
        _, load = self.cli("transport", "load", "--reservation", res["reservation_id"], "--json")
        self.assertFalse(load["on_time"])
        self.assertEqual(load["status"], "signing_missed")
        self.assertEqual(load["binding_mode"], "revalidate_at_load")
        # 落空的班次不能出车；凭原票续下一班。
        _, drive = self.cli("transport", "drive", "--reservation", res["reservation_id"], "--json")
        self.assertFalse(drive["ok"])
        self.assertEqual(drive["status"], "not_driven")

    def test_reassign_only_driver_refuses_mismatch(self) -> None:
        self.init_old_volume()
        oid = self._mk_sealed_order(8, ["B"], "DA-DUP-04")
        self._driver_and_vehicle("active_reservation")
        rdir = self.work / "route-reassign"
        _, rec = self.cli("transport", "record", "--order", oid, "--driver", "DA", "--bundle", str(rdir), "--json")
        res = self._reservation(oid)
        # 只改变同一路联的委派（改为乙），预约仍指派甲。
        self.cli("transport", "reassign", "--record", rec["record_id"], "--driver", "DB", "--json")
        # 委派改变后，路联仍只对应原页 B，未多出任何材料。
        _, after = self.cli("transport", "verify", "--record", rec["record_id"], "--json")
        self.assertEqual(after["verified_blocks"], ["B"])
        self.assertFalse((rdir / "replica" / "C.bin").exists())
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "transport", "load", "--reservation", res["reservation_id"], "--json"],
            env=self.env, text=True, capture_output=True,
        )
        self.assertEqual(p.returncode, 1)
        err = json.loads(p.stdout)
        self.assertEqual(err["error"], "E_DRIVER_MISMATCH")
        self.assertEqual(err["details"]["reservation_driver"], "DA")
        self.assertEqual(err["details"]["record_bound_driver"], ["DB"])

    def test_defer_carries_original_ticket_to_next_departure(self) -> None:
        self.init_old_volume()
        oid = self._mk_sealed_order(8, ["B", "C"], "DA-DUP-05")
        self._driver_and_vehicle("revalidate_at_load", with_next=True)
        rdir = self.work / "route-defer"
        self.cli("transport", "record", "--order", oid, "--driver", "DA", "--bundle", str(rdir), "--json")
        res = self._reservation(oid)
        _, load = self.cli("transport", "load", "--reservation", res["reservation_id"], "--json")
        self.assertFalse(load["on_time"])
        _, carried = self.cli("transport", "defer", "--attempt", load["attempt_id"], "--json")
        self.assertEqual(carried["status"], "carried_forward")
        self.assertEqual(carried["departure_id"], "DEP-2")
        self.assertEqual(carried["reservation_id"], res["reservation_id"])
        self.assertTrue(carried["no_reopen_required"])
        _, drive = self.cli("transport", "drive", "--reservation", res["reservation_id"], "--json")
        self.assertEqual(drive["status"], "driven")
        _, status = self.cli("transport", "status", "--json")
        self.assertEqual(len(status["drives"]), 1)

    def test_oral_codenames_lookup_and_actual_departure(self) -> None:
        self.init_old_volume()
        # 两个正式委托各带一个口头代号；司机只报口头代号到柜领件，柜台仍按 order_id 出件。
        self.cli("scenario", "gen8")
        _, o1 = self.cli("order", "submit", "--generation", "8", "--blocks", "B,C",
                         "--code", "DA-REAL-61", "--alias", "口头甲", "--json")
        self.cli("copy", "receive", o1["order_id"], "B", "--from-source", "--json")
        self.cli("copy", "receive", o1["order_id"], "C", "--from-source", "--json")
        self.cli("seal", o1["order_id"], "--json")
        _, o2 = self.cli("order", "submit", "--generation", "8", "--blocks", "B",
                         "--code", "DA-REAL-62", "--alias", "口头乙", "--json")
        self.cli("copy", "receive", o2["order_id"], "B", "--from-source", "--json")
        self.cli("seal", o2["order_id"], "--json")

        # 口头代号解析到各自唯一 order_id，来源与范围不混。
        for alias, oid, scope in [("口头甲", o1["order_id"], ["B", "C"]), ("口头乙", o2["order_id"], ["B"])]:
            _, cand = self.cli("order", "lookup", alias, "--json")
            self.assertEqual(cand["match_count"], 1)
            self.assertEqual(cand["candidates"][0]["order_id"], oid)
            self.assertEqual(cand["candidates"][0]["scope"], scope)
            self.assertIn(alias, cand["candidates"][0]["aliases"])

        self.cli("transport", "driver-register", "--driver-id", "DA", "--name", "甲", "--slots", "CABIN-1", "--json")
        self.cli("transport", "driver-register", "--driver-id", "DB", "--name", "乙", "--slots", "CABIN-1", "--json")
        self.cli("transport", "vehicle-register", "--vehicle-id", "V1", "--cabins", "CABIN-1",
                 "--depart-at", "当日16:30", "--window", "当日08:00-10:00",
                 "--scope-policy", "active_reservation", "--json")
        r1 = self.work / "r1"
        _, rec1 = self.cli("transport", "record", "--order", o1["order_id"], "--driver", "DA", "--bundle", str(r1), "--json")
        self.assertTrue((r1 / "RECEIVED.txt").is_file())
        res1 = self.cli("transport", "reservation-create", "--order", o1["order_id"], "--driver", "DA",
                        "--vehicle", "V1", "--departure", "DEP-1", "--cabin", "CABIN-1",
                        "--reservation-at", "当日08:00-10:00", "--valid-until", "当日16:30",
                        "--approved-by", "当班柜员", "--json")[1]
        _, load1 = self.cli("transport", "load", "--reservation", res1["reservation_id"], "--json")
        self.assertTrue(load1["on_time"])
        self.assertEqual(load1["ticket"]["departure_id"], "DEP-1")
        self.assertIn("封条号", (r1 / "RECEIVED.txt").read_text(encoding="utf-8"))

    def test_scope_change_is_refused_by_original_route(self) -> None:
        """只改变保全委托范围：预约一旦被改指另一份更宽的原件，装车核指印即拒绝。"""
        self.init_old_volume()
        # 同简称同代次、但范围不同的两份：路联锚定只收 B 的那份。
        self.cli("scenario", "gen8")
        _, o_b = self.cli("order", "submit", "--generation", "8", "--blocks", "B", "--code", "SC-1", "--json")
        self.cli("copy", "receive", o_b["order_id"], "B", "--from-source", "--json")
        self.cli("seal", o_b["order_id"], "--json")
        _, o_bc = self.cli("order", "submit", "--generation", "8", "--blocks", "B,C", "--code", "SC-1", "--json")
        self.cli("copy", "receive", o_bc["order_id"], "B", "--from-source", "--json")
        self.cli("copy", "receive", o_bc["order_id"], "C", "--from-source", "--json")
        self.cli("seal", o_bc["order_id"], "--json")

        self.cli("transport", "driver-register", "--driver-id", "DA", "--slots", "CABIN-1", "--json")
        self.cli("transport", "vehicle-register", "--vehicle-id", "V1", "--cabins", "CABIN-1",
                 "--depart-at", "当日16:30", "--window", "当日08:00-10:00", "--json")
        r = self.work / "route-s"
        _, rec = self.cli("transport", "record", "--order", o_b["order_id"], "--driver", "DA", "--bundle", str(r), "--json")
        self.assertEqual(rec["disclosed_blocks"], ["B"])
        # 原路联对同一司机也登记了更宽的那份（验证：出件仍只写自身范围）。
        _, rec_w = self.cli("transport", "record", "--order", o_bc["order_id"], "--driver", "DA",
                            "--bundle", str(self.work / "route-w"), "--json")
        self.assertEqual(rec_w["disclosed_blocks"], ["B", "C"])
        self.assertFalse((r / "replica" / "C.bin").exists())

        # 正常预约指向 B 单，可绑定并只凭原页发车。
        res = self.cli("transport", "reservation-create", "--order", o_b["order_id"], "--driver", "DA",
                       "--vehicle", "V1", "--departure", "DEP-1", "--cabin", "CABIN-1", "--json")[1]
        _, load = self.cli("transport", "load", "--reservation", res["reservation_id"], "--json")
        self.assertTrue(load["on_time"])
        self.assertEqual(load["ticket"]["part_blocks"], ["B"])

        # 另造一份预约，再把它悄悄改指更宽的原件（范围变了）——装车时指印不符即拒绝。
        res2 = self.cli("transport", "reservation-create", "--order", o_b["order_id"], "--driver", "DA",
                        "--vehicle", "V1", "--departure", "DEP-1", "--cabin", "CABIN-1", "--json")[1]
        rsv_path = self.home / "cabinet" / "transport" / "reservations" / f"{res2['reservation_id']}.json"
        rj = json.loads(rsv_path.read_text(encoding="utf-8"))
        rj["order_id"] = o_bc["order_id"]
        rsv_path.write_text(json.dumps(rj, ensure_ascii=False, indent=2), encoding="utf-8")
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "transport", "load", "--reservation", res2["reservation_id"], "--json"],
            env=self.env, text=True, capture_output=True,
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["error"], "E_PART_REBOUND")
        # 原页仍未多出任何材料。
        self.assertFalse((r / "replica" / "C.bin").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
