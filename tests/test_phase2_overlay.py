import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / "scripts" / "phase2" / "overlay" / "b310s-22_21.333.01.00.00"
OVERLAY_SCRIPTS = [
    OVERLAY / "after_copy.sh",
    OVERLAY / "root" / "system" / "etc" / "patchblocked_device.sh",
]
FORBIDDEN_ACTIONS = re.compile(r"AT\^PHYNUM|\bimei\b|nv_write", re.IGNORECASE)


class B310sOverlayTests(unittest.TestCase):
    def test_overlay_files_exist(self):
        files = [
            OVERLAY / "README.md",
            OVERLAY / "after_copy.sh",
            OVERLAY / "root" / "system" / "etc" / "sysctl.conf",
            OVERLAY / "root" / "system" / "etc" / "patchblocked_device.sh",
        ]
        for path in files:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertTrue(path.is_file(), f"missing overlay file: {path}")
        self.assertTrue((OVERLAY / "README.md").read_text().strip())

    def test_sysctl_sets_b310_hostname(self):
        text = (OVERLAY / "root" / "system" / "etc" / "sysctl.conf").read_text()
        self.assertIn("kernel.hostname=huawei-b310", text)

    def test_overlay_scripts_have_no_imei_or_nvram_write_actions(self):
        for script in OVERLAY_SCRIPTS:
            with self.subTest(script=script.name):
                text = script.read_text()
                self.assertIsNone(
                    FORBIDDEN_ACTIONS.search(text),
                    "overlay script must not touch IMEI or NVRAM writes",
                )

    def test_patchblocked_device_is_noop_and_executable(self):
        script = OVERLAY / "root" / "system" / "etc" / "patchblocked_device.sh"
        self.assertTrue(script.stat().st_mode & 0o111)
        for line in script.read_text().splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                self.assertIn(stripped, {":", "true", "exit 0"})

    def test_after_copy_restores_stock_b310_led(self):
        script = OVERLAY / "after_copy.sh"
        self.assertTrue(script.stat().st_mode & 0o111)
        text = script.read_text()
        self.assertIn('mv "$WORKDIR/app/bin/led.orig" "$WORKDIR/app/bin/led"', text)
        self.assertIn('rm -rf "$WORKDIR/app/bin/led_hijack"', text)


if __name__ == "__main__":
    unittest.main()
