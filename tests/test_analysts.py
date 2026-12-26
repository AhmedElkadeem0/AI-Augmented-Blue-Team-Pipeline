"""One login per analyst: the name in the audit log is proven by the token."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import analysts, api, simulate as s
from tests.common import detector, pipeline

INGEST = {"BLUE_INGEST_TOKEN": "i"}


class Analysts(unittest.TestCase):
    def setUp(self):
        self.env = Path(tempfile.mkdtemp()) / ".env"
        self.env.write_text("BLUE_INGEST_TOKEN=i\nBLUE_ANALYST_TOKEN=old")      # no newline at the end

    def settings(self):
        return dict(line.split("=", 1) for line in self.env.read_text().splitlines())

    def test_adding_people_stores_no_token(self):
        a, b = analysts.add("Omar  Negm", self.env), analysts.add("Zoë O'Neil", self.env)
        text, people = self.env.read_text(), analysts.load(self.settings())
        self.assertNotIn(a, text)
        self.assertEqual([analysts.who(t, people) for t in (a, b, "old", "", a[:-1])], ["Omar Negm", "Zoë O'Neil", None, None, None])
        self.assertIn("BLUE_ANALYST_TOKEN=old\nBLUE_ANALYST_1=", text)
        for bad in ("omar negm", "", "a:b", "x\ny=1#", "<b>", "Shared login", "re-test", "x" * 61):
            before = self.env.read_text()
            self.assertRaises(ValueError, analysts.add, bad, self.env)
            self.assertEqual(self.env.read_text(), before)

    def test_removing_a_line_removes_the_person(self):
        a, b = analysts.add("Ana", self.env), analysts.add("Bo", self.env)
        self.env.write_text("\n".join(line for line in self.env.read_text().splitlines() if "=Ana:" not in line))
        people = analysts.load(self.settings())
        self.assertEqual((analysts.who(a, people), analysts.who(b, people)), (None, "Bo"))
        analysts.add("Cy", self.env)
        self.assertEqual(sorted(analysts.load(self.settings()).values()), ["Bo", "Cy"])      # numbers are not reused

    def test_a_wrong_setting_stops_the_start(self):
        mark = analysts.digest("t")
        for env in ({}, {"BLUE_ANALYST_TOKEN": "a"}, INGEST, INGEST | {"BLUE_ANALYST_TOKEN": "i"}, INGEST | {"BLUE_ANALYST_1": "Ana:plain-token"}, INGEST | {"BLUE_ANALYST_1": f"re-test:{mark}"},
                    INGEST | {"BLUE_ANALYST_1": f"Ana:{mark}", "BLUE_ANALYST_2": f"Bo:{mark}"}, INGEST | {"BLUE_ANALYST_1": f"Ana:{mark}", "BLUE_ANALYST_2": f"ANA:{analysts.digest('u')}"},
                    INGEST | {"BLUE_ANALYST_1": f"Ana:{analysts.digest('i')}"}):
            with self.assertRaises(RuntimeError, msg=str(env)):
                analysts.load(env)

    def serve(self, env, use):
        p = pipeline()
        p.ingest(s.scenarios()[0]["windows_ad"])
        with patch.dict(os.environ, {k: "" for k in os.environ if k.startswith("BLUE_ANALYST")} | env), patch.object(api, "train", detector), \
             patch.object(api, "Pipeline", lambda *_, **__: p), TestClient(api.app) as c:
            use(c, p)

    def test_the_name_comes_from_the_token_whatever_is_sent(self):
        a, b = analysts.add("Ana", self.env), analysts.add("Bo", self.env)
        as_ = lambda t: {"Authorization": f"Bearer {t}"}

        def use(c, p):
            self.assertEqual(c.get("/api/v1/me", headers=as_(a)).json(), {"name": "Ana", "shared": False})
            for t in ("old", "i", "", analysts.digest(a)):      # shared token, log sender, nothing, and the fingerprint from .env
                self.assertEqual(c.get("/api/v1/incidents", headers=as_(t)).status_code, 401)
            self.assertEqual(c.get("/api/v1/me", headers={"Authorization": a}).status_code, 401)
            i, = p.incidents
            r = c.post(f"/api/v1/incidents/{i}/actions/0/decision", json={"approve": True, "reason": "confirmed", "analyst": "Bo"}, headers=as_(a))
            self.assertEqual(r.json()["actions"][0]["approved_by"], "Ana")
            c.post(f"/api/v1/incidents/{i}/actions/0/release", json={"reason": "clean", "analyst": "Ana"}, headers=as_(b))
            self.assertEqual([e["analyst"] for e in p.audit.read(people=True)["entries"]], ["Bo", "Ana"])
        self.serve(self.settings(), use)

    def test_the_shared_token_is_never_a_person(self):
        def use(c, p):
            h, (i,) = {"Authorization": "Bearer old"}, p.incidents
            self.assertTrue(c.get("/api/v1/me", headers=h).json()["shared"])
            c.post(f"/api/v1/incidents/{i}/actions/0/decision", json={"approve": False, "reason": "known", "analyst": "Ana"}, headers=h)
            self.assertEqual(p.audit.read(people=True)["entries"][0]["analyst"], "Shared login")
        self.serve(self.settings(), use)

    def test_every_analyst_route_needs_a_token(self):
        open_ = {"/health", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}

        def use(c, p):
            for route in api.app.routes:
                if getattr(route, "methods", None) and route.path not in open_:
                    path = route.path.replace("{index}", "0").replace("{what}", "patch").replace("{incident_id}", "x").replace("{finding_id}", "x")
                    for method in route.methods - {"HEAD"}:
                        self.assertEqual(c.request(method, path, json={}).status_code, 401, path)
        self.serve(self.settings(), use)


if __name__ == "__main__":
    unittest.main()
