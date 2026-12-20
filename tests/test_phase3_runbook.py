import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "flash-and-rollback.md"


class Phase3RunbookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = RUNBOOK.read_text() if RUNBOOK.is_file() else ""
        cls.normalized = re.sub(r"\s+", " ", cls.text)

    def _assert_contains(self, *needles):
        for needle in needles:
            with self.subTest(needle=needle):
                normalized_needle = re.sub(r"\s+", " ", needle)
                self.assertIn(normalized_needle, self.normalized)

    def test_runbook_exists(self):
        self.assertTrue(RUNBOOK.is_file(), f"missing {RUNBOOK}")

    def test_explicit_owner_approval_gate(self):
        self._assert_contains(
            "fresh explicit owner approval",
            "per attempt/session",
            "no live upload, reboot, or flash",
            "STOP and ask the owner",
        )

    def test_artifacts_paths_hashes_and_versions(self):
        self._assert_contains(
            "firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN",
            "2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773",
            "75,614,500 bytes",
            "21.333.01.00.264",
            "firmware/build/phase2/manifest.json",
            "firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.00.BIN",
            "e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299",
            "21.333.01.00.00",
            "firmware/rollback/phase3/"
            "B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN",
            "90e9053022e186d6d26396de9087e8e5aac54ae7f3c0380544ac73ad603e949a",
            "70,731,220 bytes",
            "firmware/rollback/phase3/manifest.json",
            ".venv/bin/python scripts/phase3/stage_rollback.py --verify",
            "downgrade",
            "FW_WEBUI",
            "778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697",
            "WEBUI_17.100.09.00.03_CPE",
        )

    def test_webui_local_update_api_facts(self):
        self._assert_contains(
            "/html/update_local.html",
            "POST /api/filemanager/upload",
            "csrf_token=csrf:<token>",
            "cur_path=OU:<filename>",
            "uploadfile",
            "GET /api/monitoring/check-notifications",
            "OnlineUpdateStatus",
            "~3 s",
            "authenticated session",
            "expect reboot",
            "do not close",
            "do not retry repeatedly",
        )
        for status in ("10", "20", "30", "51", "60", "70", "80", "90", "100"):
            with self.subTest(status=status):
                self.assertRegex(
                    self.text,
                    rf"(?m)(?:\b{status}\b)",
                )
        self._assert_contains(
            "download idle",
            "download failed",
            "download progressing",
            "battery low",
            "update progressing",
            "failed",
            "successful",
        )

    def test_ethernet_multicast_fallback(self):
        self._assert_contains(
            "192.168.8.100/24",
            "WPS",
            "Multicast Upgrade Tool",
            "WINE",
            "wired NIC",
            "device discovery",
            "unverified on this unit",
            "no retry loops",
            "both soft routes fail",
            "stop and ask the owner",
            "hardware route",
            "fresh approval",
        )

    def test_rollback_and_post_flash_verification(self):
        self._assert_contains(
            "boot_time",
            "LAN",
            "Wi-Fi",
            "SIM/LTE",
            "NO SERVICE",
            "TCP 23",
            "login prompt",
            "root shell",
            "huawei-b310",
            "kitchen tools",
            "NVRAM",
            "IMEI",
            "serial",
            "MAC",
            "baseline",
            "rollback triggers",
        )

    def test_prohibitions(self):
        self._assert_contains(
            "never restore `nvram.bak`",
            "api/nvramul.cgi",
            "diagd",
            "0x47",
            "no auto-upload",
            "without fresh explicit owner approval",
            "no hardware route without fresh approval",
        )

    def test_approval_request_template(self):
        self._assert_contains(
            "Approval request template",
            "exact upload request summary",
            "rollback path",
            "post-flash checks",
            "stop conditions",
        )

    def test_no_private_key_or_device_identifier_text(self):
        self.assertIsNone(
            re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", self.text)
        )
        self.assertNotRegex(self.text, r"private\.key")
        self.assertNotIn("BEGIN RSA PRIVATE KEY", self.text)
        self.assertNotIn("-----BEGIN", self.text)

    def test_sanitized_no_raw_device_identifiers(self):
        # Tracked runbook must not embed actual serial/IMEI/MAC values; the
        # full identifier scan lives in test_phase0_no_identifiers.py. Guard
        # against accidental long base64/hex key material here.
        self.assertNotRegex(self.text, r"[A-Za-z0-9+/]{120,}={0,2}")


if __name__ == "__main__":
    unittest.main()
