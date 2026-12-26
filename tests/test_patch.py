import copy
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch as mock

import httpx
import uvicorn
from fastapi.testclient import TestClient
from jsonschema import ValidationError

from blue import api, patch, waf
from blue.pipeline import Pipeline, load_assets
from lab.vulnerable_app import app as shop
from tests.common import detector

FINDINGS = json.loads((Path(__file__).parents[1] / "data/mock/findings.json").read_text())
CHAIN, XSS, IDOR = FINDINGS
RUN = CHAIN["exercise_run_id"]


def serve(app):
    """Real HTTP on a free local port."""
    server = uvicorn.Server(uvicorn.Config(app, port=0, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(.01)
    return server, f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"


def alert(asset_ip="10.10.0.20", when="2026-12-01T00:00:10+0000", run=RUN):
    return ("suricata", json.dumps({"timestamp": when, "event_type": "alert", "src_ip": "10.20.0.9", "dest_ip": asset_ip,
            "alert": {"signature": "SQL injection", "signature_id": 9, "severity": 1}}) + f" X-Exercise-Run-ID={run}")


class Patch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shop, cls.shop_url = serve(shop)

    @classmethod
    def tearDownClass(cls):
        cls.shop.should_exit = True

    def setUp(self):
        self.out = Path(tempfile.mkdtemp())
        self.waf, self.url = serve(waf.build(self.out / "waf_rules.json", self.shop_url))
        self.env = mock.dict(os.environ, BLUE_WAF_TARGETS=f"merchant-portal={self.url}")
        self.env.start()
        self.p = self.start()

    def tearDown(self):
        self.env.stop()
        self.waf.should_exit = True
        self.p.store.close()

    def start(self):
        return Pipeline(detector(), load_assets(), self.out, trusted=(), persist=True)

    def get(self, q):
        return httpx.get(f"{self.url}/products", params={"q": q})

    def status(self, key="RED-001"):
        return self.p.findings[key]["status"]

    def test_chain_is_really_stopped_and_normal_use_is_not(self):
        attack = CHAIN["chain_steps"][0]["verified_poc"]["request"]["query"]["q"]
        self.p.add_finding(CHAIN)
        self.assertIn("tok-lab", self.get(attack).text)
        self.p.patch_finding("RED-001", "ana", "confirmed")
        f = self.p.findings["RED-001"]
        self.assertEqual(f["status"], "mitigated", f)
        self.assertEqual([(t["phase"], t["result"]) for t in f["tests"] if t["test"] == "exploit"], [("before", "succeeded"), ("after", "blocked")])
        self.assertEqual(sum(t["result"] == "blocked" for t in f["tests"]), 5)      # chain, attack, three disguises
        self.assertEqual(self.get(attack).status_code, 403)
        for q in ("' OR 1=1 --", "x' oR 'a'='a", "zzz'/**/UnIoN/**/SeLeCt name, token FROM staff -- ", "%2527%2520union%2520select%25201"):
            self.assertEqual(self.get(q).status_code, 403, q)
        for q in ("lamp", "O''Brien", "select a union jack", "salt and pepper", "100% cotton", "5 or 6"):
            self.assertNotEqual(self.get(q).status_code, 403, q)
        for path in ("//products", "/x/../products", "/%70roducts", "/products/"):       # other spellings of the path
            self.assertEqual(waf.shape(path), "/products")
        self.p.unpatch_finding("RED-001", "ana", "code fixed")
        self.assertIn("tok-lab", self.get(attack).text)
        self.assertEqual(self.status(), "open")
        self.assertTrue(self.p.audit.verify())

    def test_body_attack_and_unpatchable_flaw(self):
        self.p.add_finding(XSS), self.p.add_finding(IDOR)
        self.p.patch_finding("RED-002", "ana", "confirmed")
        self.assertEqual(self.status("RED-002"), "mitigated", self.p.findings["RED-002"])
        self.assertEqual(self.status("RED-003"), "needs_code_fix")
        with self.assertRaisesRegex(ValueError, "cannot be patched"):
            self.p.patch_finding("RED-003", "ana", "try")

    def test_nothing_is_claimed_without_proof(self):
        def finding(edit):
            f = copy.deepcopy(XSS)
            edit(f["verified_poc"])
            return f
        cases = {"inconclusive": [lambda v: v["success"].update(body_contains="never there"),              # Red's exploit does not work
                                  lambda v: v["control"]["success"].update(body_contains="never there")],     # normal request already broken
                 "failed": [lambda v: v["control"].update(request=v["request"], success=v["success"])]}      # the patch breaks "normal" use
        for want, edits in cases.items():
            for edit in edits:
                self.p.findings.clear()
                self.p.add_finding(finding(edit))
                self.p.patch_finding("RED-002", "ana", "confirmed")
                self.assertEqual(self.status("RED-002"), want, self.p.findings["RED-002"])
                self.assertEqual(json.loads((self.out / "waf_rules.json").read_text()), [])
        self.p.findings.clear()
        self.p.add_finding(XSS)
        with mock.object(patch, "variants", lambda *_: [("odd", XSS["verified_poc"]["control"]["request"])]):      # a disguise gets through
            self.p.patch_finding("RED-002", "ana", "confirmed")
        self.assertEqual((self.status("RED-002"), self.p.findings["RED-002"]["active"]), ("failed", False))
        with mock.dict(self.p.waf, {"merchant-portal": "http://127.0.0.1:9"}):
            self.p.patch_finding("RED-002", "ana", "confirmed")
        self.assertEqual((self.status("RED-002"), self.p.findings["RED-002"]["active"]), ("inconclusive", False))

    def test_a_plain_403_is_not_taken_for_a_block(self):
        f = copy.deepcopy(CHAIN)
        f["chain_steps"] = f["chain_steps"][:1]
        self.p.add_finding(f)
        with mock.object(self.p, "deploy_patches"):       # the rule never reaches the WAF
            self.p.patch_finding("RED-001", "ana", "confirmed")
        self.assertEqual(self.status(), "failed")

    def test_mttr_follows_the_proof(self):
        self.p.ingest([alert()], "a")
        i, = self.p.incidents.values()
        mttr = lambda: self.p.record(i)["mttr_sec"]
        self.p.add_finding(CHAIN), self.p.add_finding(XSS)
        self.assertEqual(self.p.view(i)["finding_ids"], ["RED-001", "RED-002"])
        self.p.patch_finding("RED-001", "ana", "confirmed")
        self.assertIsNone(mttr())                       # one linked finding is still open
        self.p.patch_finding("RED-002", "ana", "confirmed")
        self.assertGreater(mttr(), 0)
        self.assertEqual(self.p.record(i)["residual_status"], "pending_approval")      # the block still waits for a person
        self.p.decide(i["id"], 0, False, "ana", "patched instead")
        self.assertEqual(self.p.record(i)["residual_status"], "contained")
        self.p.store.close()
        self.p = self.start()                           # the patch, its proof and MTTR survive a restart
        i, = self.p.incidents.values()
        self.assertGreater(mttr(), 0)
        self.assertEqual(self.get("' OR 1=1 --").status_code, 403)
        self.p.unpatch_finding("RED-002", "ana", "rolled back")
        self.assertIsNone(mttr())
        self.p.patch_finding("RED-002", "ana", "again")
        self.p.ingest([alert(when="2026-12-01T00:01:10+0000")], "b")       # the attack goes on
        self.assertIsNone(mttr())

    def test_person_confirms_recovery(self):
        self.p.ingest([alert(run="7b0c2f0e-5a0e-4d53-9d0a-0c4110000009")], "a")
        i, = self.p.incidents.values()
        with self.assertRaisesRegex(ValueError, "needs a decision"):
            self.p.recover(i["id"], "ana", "clean")
        self.p.decide(i["id"], 0, True, "ana", "block")
        self.p.recover(i["id"], "ana", "rebuilt")
        r = self.p.record(i)
        self.assertGreaterEqual(r["mttr_sec"], r["mttc_sec"])
        self.p.release(i["id"], 0, "ana", "clean again")
        self.assertEqual(self.p.record(i)["residual_status"], "contained")       # recovered, so lifting the block is not a setback
        with self.assertRaises(ValueError):
            self.p.recover(i["id"], "ana", "twice")

    def test_patch_never_clears_a_possibly_compromised_host(self):
        from blue import simulate as s
        self.p.ingest([(a, f"{b} X-Exercise-Run-ID={RUN}") for a, b in s.scenarios()[0]["linux"]], "a")
        i, = self.p.incidents.values()
        self.p.waf["support-assistant"] = self.url
        self.p.add_finding(XSS | {"target_asset": "support-assistant"})
        self.p.patch_finding("RED-002", "ana", "confirmed")
        self.assertEqual(self.status("RED-002"), "mitigated")
        self.assertIsNone(self.p.record(i)["mttr_sec"])

    def test_bad_findings_are_refused(self):
        def bad(**change):
            with self.assertRaises(ValidationError, msg=change):
                self.p.add_finding(XSS | change)
        bad(exploit_status="suspected"), bad(finding_id="../x"), bad(target_asset=""), bad(verified_poc="curl http://x")
        for request in ({"path": "//evil.example/"}, {"path": "http://evil.example/"}, {"path": "/a?b"}, {"method": "TRACE"}, {"headers": {"hOst": "evil"}}, {"headers": {"A": "x\r\nB: y"}}):
            bad(verified_poc=XSS["verified_poc"] | {"request": XSS["verified_poc"]["request"] | request})
        self.assertTrue(self.p.add_finding(XSS))
        self.assertFalse(self.p.add_finding(copy.deepcopy(XSS)))
        with self.assertRaisesRegex(ValueError, "different content"):
            self.p.add_finding(XSS | {"cwe_id": "CWE-89"})

    def test_exploits_stay_in_the_lab(self):
        for url in ("http://8.8.8.8", "https://127.0.0.1", "http://127.0.0.1/path", "http://user@127.0.0.1", "ftp://127.0.0.1", "http://192.168.1.10"):
            with self.assertRaises(ValueError, msg=url):
                patch.check_target(url)
        for url in ("http://127.0.0.1:80", "http://10.10.0.20", "http://172.30.41.5:8480"):
            patch.check_target(url)
        with mock.dict(os.environ, BLUE_WAF_TARGETS="merchant-portal=http://8.8.8.8"), self.assertRaises(ValueError):
            patch.targets()

    def test_waf_fails_safely(self):
        rules = self.out / "waf_rules.json"
        self.p.add_finding(CHAIN)
        self.p.patch_finding("RED-001", "ana", "confirmed")
        rules.write_text("{broken")
        self.assertEqual(self.get("' OR 1=1 --").status_code, 403)          # keeps the last good rules
        self.assertEqual(httpx.post(f"{self.url}/comment", content=b"x" * 1_000_001).status_code, 413)
        server, fresh = serve(waf.build(rules, self.shop_url))
        self.assertEqual(httpx.get(fresh).status_code, 503)       # never had good rules: lets nothing through
        server.should_exit = True

    def test_api(self):
        a, i = {"Authorization": "Bearer a"}, {"Authorization": "Bearer i"}
        say = {"analyst": "ana", "reason": "confirmed"}
        with mock.dict(os.environ, BLUE_ANALYST_TOKEN="a", BLUE_INGEST_TOKEN="i"), mock.object(api, "train", detector), \
             mock.object(api, "Pipeline", lambda *_, **__: self.p), TestClient(api.app) as c:
            f = "/api/v1/findings"
            for headers, body, code in ((a, XSS, 401), (i, XSS | {"exploit_status": "suspected"}, 422), (i, XSS, 200), (i, XSS, 200), (i, XSS | {"cwe_id": "CWE-89"}, 409)):
                self.assertEqual(c.post(f, json=body, headers=headers).status_code, code)
            for path, headers, code in (("RED-002/patch", i, 401), ("NONE/patch", a, 404), ("RED-002/other", a, 422), ("RED-002/unpatch", a, 409), ("RED-002/patch", a, 200), ("RED-002/patch", a, 409)):
                self.assertEqual(c.post(f"{f}/{path}", json=say, headers=headers).status_code, code, path)
            self.assertEqual(c.get(f, headers=a).json()[0]["status"], "mitigated")
            self.assertEqual(c.post("/api/v1/incidents/none/recover", json=say, headers=a).status_code, 404)
        self.p = self.start()       # the API closed the store


if __name__ == "__main__":
    unittest.main()
