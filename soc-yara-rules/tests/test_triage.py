import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("triage", ROOT / "scripts/triage.py")
triage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triage)
IOCS = json.loads((ROOT / "ioc/indicators.json").read_text())


class TestIOC(unittest.TestCase):
    def test_domain_boundaries(self):
        for value in ("https://api.drgdj.top/path", "API.DRGDJ.TOP.", "x.api.drgdj.top"):
            self.assertTrue(triage.match(IOCS, "domain", value))
        for value in ("notapi.drgdj.top", "api.drgdj.top.example.org", "https://api.drgdj.top@example.org"):
            self.assertFalse(triage.match(IOCS, "domain", value))

    def test_hashes(self):
        for item in IOCS:
            if item["type"] in triage.ALGOS:
                self.assertEqual(len(item["value"]), triage.ALGOS[item["type"]])
                self.assertTrue(triage.match(IOCS, item["type"], item["value"].upper()))
                self.assertFalse(triage.match(IOCS, item["type"], item["value"] + "0"))

    def test_csv(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.csv"
            p.write_text("url,unused\nhttps://api.drgdj.top/path,synthetic\nhttps://example.org,synthetic\n")
            result = triage.correlate(SimpleNamespace(csv=p, column=["domain=url"], delimiter=",", platform="android"), IOCS)
            self.assertEqual(len(result["matches"]), 1)
            self.assertNotIn("synthetic", json.dumps(result))

    def test_yara(self):
        import yara
        files = {str(p.relative_to(ROOT)): str(p) for p in (ROOT / "rules").rglob("*.yar")}
        rules = yara.compile(filepaths=files)
        self.assertIn("Android_TZRat_DEX_markers", [m.rule for m in rules.match(data=b"dex\n035\x00tz-admin\x00tz_config\x00tz_keylog.db")])
        self.assertFalse(rules.match(data=b"dex\n035\x00tz_config"))
        self.assertFalse(rules.match(data=b"plain benign text"))
        self.assertIn("Windows_Defender_tamper_script_review", [m.rule for m in rules.match(data=b"Set-MpPreference DisableRealtimeMonitoring ExclusionPath")])
        self.assertFalse(rules.match(data=b"Set-MpPreference"))

    def test_apk_member_scan(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "test.apk"
            with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("classes.dex", b"dex\n035\x00tz-admin\x00tz_config\x00tz_keylog.db")
            result = triage.scan(SimpleNamespace(file=p, apk=True), IOCS)
            self.assertTrue(any(x.get("rule") == "Android_TZRat_DEX_markers" for x in result["matches"]))


if __name__ == "__main__":
    unittest.main()
