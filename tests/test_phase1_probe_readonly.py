import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import probe_readonly  # noqa: E402
import static_audit  # noqa: E402


class ProbeAllowlistTests(unittest.TestCase):
    def test_allowlist_has_only_read_only_get_paths(self):
        self.assertIn("api/syslog/querylog", probe_readonly.PROBE_PATHS)
        self.assertIn("api/security/acls", probe_readonly.PROBE_PATHS)
        self.assertIn("config/deviceinformation/config.xml", probe_readonly.CVE_CONFIG_PATHS)
        self.assertIn("api/cradle/status-info", probe_readonly.TOKEN_GET_PATHS)
        forbidden = (
            "api/device/control",
            "api/filemanager/upload",
            "api/nvramul.cgi",
            "api/sdcard/fileupload",
            "api/user/password",
            "api/user/password_scram",
            "api/device/reboot",
            "api/device/mode",
            "api/diagnosis/ping",
            "api/diagnosis/traceroute",
        )
        for path in (
            probe_readonly.PROBE_PATHS
            + probe_readonly.CVE_CONFIG_PATHS
            + probe_readonly.TOKEN_GET_PATHS
            + probe_readonly.PAGE_PATHS
        ):
            self.assertNotIn(path, forbidden)
            self.assertFalse(path.startswith("/"))
            self.assertTrue(path.startswith(("api/", "config/", "html/")))

    def test_response_shape_classifies_stub_and_xml(self):
        stub = b"<html>" + b"x" * 100 + b"update_newPage" + b"</html>"
        self.assertEqual(probe_readonly.response_shape(stub, "text/html"), "html_stub")
        xml = b'<?xml version="1.0" encoding="UTF-8"?><response><x>1</x></response>'
        self.assertEqual(probe_readonly.response_shape(xml, "application/xml"), "xml")
        self.assertEqual(probe_readonly.response_shape(b"", "text/html"), "empty")
        self.assertEqual(probe_readonly.response_shape(b"{}", "application/json"), "json")

    def test_error_xml_is_not_mistaken_for_api_data(self):
        error_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b"<error>\n<code>125002</code>\n<message></message>\n</error>\n"
        )
        data_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b"<response>\n<x>1</x>\n</response>\n"
        )
        self.assertEqual(probe_readonly.error_code(error_xml, "xml"), "125002")
        self.assertEqual(probe_readonly.error_code(data_xml, "xml"), "")
        self.assertEqual(
            probe_readonly.error_code(b'{"error":"not logged in"}', "json"),
            "json_error",
        )

    def test_probe_does_not_follow_redirects_and_records_location(self):
        class FakeResp:
            status_code = 302
            headers = {"Location": "http://192.168.8.1/api/device/control"}
            content = b""

        class FakeSession:
            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResp()

        session = FakeSession()
        with tempfile.TemporaryDirectory() as tmp:
            result = probe_readonly.probe_once(
                session, "http://192.168.8.1", "api/monitoring/status", "unauth", Path(tmp)
            )
        self.assertEqual(session.calls[0][1].get("allow_redirects"), False)
        self.assertEqual(result["redirect_location"], "http://192.168.8.1/api/device/control")
        self.assertIn("redirect", result["notable"])
        self.assertEqual(result["final_url"], "http://192.168.8.1/api/monitoring/status")


class StaticAuditTests(unittest.TestCase):
    def test_dangerous_symbol_filter(self):
        syms = ["strlen", "osa_system", "system", "popen", "osa_strncat_s", "open"]
        filtered = static_audit.filter_dangerous_symbols(syms)
        self.assertIn("osa_system", filtered)
        self.assertIn("system", filtered)
        self.assertIn("popen", filtered)
        self.assertIn("osa_strncat_s", filtered)
        self.assertNotIn("strlen", filtered)
        self.assertNotIn("open", filtered)

    @unittest.skipUnless(
        (ROOT / "firmware" / "unpacked" / "app" / "bin" / "webserver").exists(),
        "firmware/unpacked not present",
    )
    def test_inventory_includes_libraries_and_full_routes(self):
        import json
        import subprocess

        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "phase1" / "static_audit.py")],
            check=True,
            capture_output=True,
        )
        data = json.loads((ROOT / "recon" / "private" / "phase1" / "static-audit.json").read_text())
        self.assertIn("webserver_sha256", data)
        self.assertIn("libraries", data)
        lib_names = {entry["path"].rsplit("/", 1)[-1] for entry in data["libraries"]}
        self.assertIn("libwebsdk.so", lib_names)
        route_keys = {r["key"] for r in data["routes"]}
        for key in ("input_event", "module-switch", "createdir", "deletefile", "uploadflag"):
            self.assertIn(key, route_keys)


if __name__ == "__main__":
    unittest.main()
