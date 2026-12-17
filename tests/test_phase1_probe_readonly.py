import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import probe_readonly  # noqa: E402


class ProbeAllowlistTests(unittest.TestCase):
    def test_allowlist_has_only_read_only_get_paths(self):
        self.assertIn("api/syslog/querylog", probe_readonly.PROBE_PATHS)
        self.assertIn("api/security/acls", probe_readonly.PROBE_PATHS)
        forbidden = (
            "api/device/control",
            "api/filemanager/upload",
            "api/nvramul.cgi",
            "api/sdcard/fileupload",
            "api/user/password",
            "api/user/password_scram",
            "api/device/reboot",
        )
        for path in probe_readonly.PROBE_PATHS:
            self.assertNotIn(path, forbidden)
            self.assertFalse(path.startswith("/"))
            self.assertTrue(path.startswith("api/"))

    def test_response_shape_classifies_stub_and_xml(self):
        stub = b"<html>" + b"x" * 100 + b"update_newPage" + b"</html>"
        self.assertEqual(probe_readonly.response_shape(stub, "text/html"), "html_stub")
        xml = b'<?xml version="1.0" encoding="UTF-8"?><response><x>1</x></response>'
        self.assertEqual(probe_readonly.response_shape(xml, "application/xml"), "xml")
        self.assertEqual(probe_readonly.response_shape(b"", "text/html"), "empty")
        self.assertEqual(probe_readonly.response_shape(b"{}", "application/json"), "json")


if __name__ == "__main__":
    unittest.main()
