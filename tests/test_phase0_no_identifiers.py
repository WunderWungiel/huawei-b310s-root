import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECRETS_MD = ROOT / "secrets" / "device-secrets.md"


class NoTrackedDeviceIdentifierTests(unittest.TestCase):
    def test_tracked_files_do_not_contain_local_device_identifiers(self):
        if not SECRETS_MD.exists():
            self.skipTest("local secrets/device-secrets.md not present")
        values = []
        for line in SECRETS_MD.read_text().splitlines():
            m = re.match(r"^- (SerialNumber|Imei|MacAddress1):\s*(.+?)\s*$", line)
            if m and m.group(2) and m.group(2) != "None":
                values.append(m.group(2))
        self.assertTrue(values, "no identifiers parsed from secrets/device-secrets.md")
        files = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout.splitlines()
        hits = []
        for rel in files:
            path = ROOT / rel
            if not path.is_file():
                continue
            try:
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            for value in values:
                if value in text:
                    hits.append(rel)
                    break
        self.assertEqual(hits, [], f"tracked files contain device identifiers: {hits}")


class ExpectedIdentifierLoadingTests(unittest.TestCase):
    def test_expected_identifiers_optional_from_env(self):
        sys.path.insert(0, str(ROOT / "scripts" / "phase0"))
        import device_snapshot  # noqa: E402

        base = device_snapshot.load_expected(
            {
                "ROUTER_SERIAL": "SERIAL-FROM-ENV",
                "ROUTER_IMEI": "IMEI-FROM-ENV",
                "ROUTER_MAC": "MAC-FROM-ENV",
            }
        )
        self.assertEqual(base["SerialNumber"], "SERIAL-FROM-ENV")
        self.assertEqual(base["Imei"], "IMEI-FROM-ENV")
        self.assertEqual(base["MacAddress1"], "MAC-FROM-ENV")
        without = device_snapshot.load_expected({})
        self.assertNotIn("SerialNumber", without)
        self.assertNotIn("Imei", without)
        self.assertNotIn("MacAddress1", without)


if __name__ == "__main__":
    unittest.main()
