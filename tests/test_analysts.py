"""One login per analyst: the name in the audit log is proven by the token."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import analysts, api, signin, simulate as s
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
        open_ = {"/health", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc", "/api/v1/login"}

        def use(c, p):
            for route in api.app.routes:
                if getattr(route, "methods", None) and route.path not in open_:
                    path = route.path.replace("{index}", "0").replace("{what}", "patch").replace("{incident_id}", "x").replace("{finding_id}", "x")
                    for method in route.methods - {"HEAD"}:
                        self.assertEqual(c.request(method, path, json={}).status_code, 401, path)
        self.serve(self.settings(), use)

    def test_a_password_opens_a_session_under_that_name(self):
        self.assertEqual(analysts.set_password("Ana Bell", "first password", self.env), "ana.bell")
        analysts.set_password("Ana Bell", "correct horse", self.env)      # replaces the line
        analysts.set_password("Bo", "another secret", self.env)
        text = self.env.read_text()
        self.assertEqual((text.count("BLUE_LOGIN_"), "correct horse" in text, self.env.stat().st_mode & 0o777), (2, False, 0o600))
        for name, password in (("Ana-Bell", "long enough pw"), ("Cy", "short"), ("blue", "long enough pw")):
            self.assertRaises(ValueError, analysts.set_password, name, password, self.env)

        def use(c, p):
            enter = lambda u, w: c.post("/api/v1/login", json={"username": u, "password": w})
            r = enter("ana.bell", "correct horse")
            h = {"Authorization": f"Bearer {r.json()['token']}"}
            self.assertEqual(c.get("/api/v1/me", headers=h).json(), {"name": "Ana Bell", "shared": False})
            self.assertEqual(enter(" Ana  BELL ", "correct horse").status_code, 200)
            self.assertEqual([enter(u, w).status_code for u, w in (("ana.bell", "first password"), ("ana.bell", "another secret"), ("nobody", "correct horse"), ("shared.login", "old"))], [401] * 4)
            self.assertEqual(enter("bo", "x").json(), enter("nobody", "x").json())      # the answer does not tell which names exist
            self.assertEqual(c.get("/api/v1/me", headers={"Authorization": "Bearer old"}).status_code, 401)      # a personal login switches the shared token off
            self.assertEqual(p.audit.read(people=True)["entries"][0]["analyst"], "Ana Bell")
            c.post("/api/v1/logout", headers=h)
            self.assertEqual(c.get("/api/v1/me", headers=h).status_code, 401)
        self.serve(self.settings(), use)

    def test_guessing_is_slowed_down(self):
        now, s_, record = [0], None, signin.protect("correct horse")
        s_ = signin.SignIn(clock=lambda: now[0])
        for n in range(signin.TRIES):
            with self.assertRaises(signin.Refused) as e:
                s_.enter("ana", "wrong", "Ana", record)
            self.assertEqual((e.exception.wait, e.exception.first), (0, n == signin.TRIES - 1))
        for name, known in (("Ana", record), (None, None)):
            with self.assertRaises(signin.Refused) as e:
                s_.enter("ANA", "correct horse", name, known)
            self.assertGreater(e.exception.wait, 0)
        now[0] = signin.WAIT + 1
        token = s_.enter("ana", "correct horse", "Ana", record)
        self.assertEqual(s_.who(token, lambda name: record), "Ana")
        self.assertIsNone(s_.who(token, lambda name: signin.protect("a new password")))      # a new password ends old sessions
        now[0] += signin.HOURS * 3600 + 1
        self.assertIsNone(s_.who(token, lambda name: record))


if __name__ == "__main__":
    unittest.main()
