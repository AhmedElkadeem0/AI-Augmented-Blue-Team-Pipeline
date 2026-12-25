import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import api, simulate as s
from tests.common import detector, pipeline


class Api(unittest.TestCase):
    def test_auth_validation_and_approval(self):
        analyst, ingest = {"Authorization": "Bearer a"}, {"Authorization": "Bearer i"}
        with patch.dict(os.environ, BLUE_ANALYST_TOKEN="a", BLUE_INGEST_TOKEN="i"), patch.object(api, "train", detector), \
             patch.object(api, "Pipeline", lambda *_, **__: pipeline()), TestClient(api.app) as c:
            self.assertTrue(c.get("/health").json()["audit_intact"])
            logs = [{"source": a, "raw": b} for a, b in s.scenarios()[0]["network"]]
            body = {"batch_id": "1", "logs": logs}
            self.assertEqual(c.post("/api/v1/events", json=body).status_code, 401)
            self.assertEqual(c.post("/api/v1/events", json=body, headers=analyst).status_code, 401)
            self.assertEqual(c.get("/api/v1/incidents", headers=ingest).status_code, 401)
            self.assertEqual(c.post("/api/v1/events", json={"logs": []}, headers=ingest).status_code, 422)
            self.assertEqual(c.post("/api/v1/events", json=body, headers=ingest).json()["accepted"], len(logs))
            incident = c.get("/api/v1/incidents", headers=analyst).json()[0]
            url = f"/api/v1/incidents/{incident['incident_id']}/actions"
            ok = {"approve": True, "analyst": "ana", "reason": "confirmed"}
            self.assertEqual(c.post(f"{url}/9/decision", json=ok, headers=analyst).status_code, 404)
            self.assertEqual(c.post(f"{url}/0/decision", json=ok, headers=ingest).status_code, 401)
            self.assertEqual(c.post(f"{url}/0/decision", json=ok, headers=analyst).json()["residual_status"], "contained")
            self.assertEqual(c.post(f"{url}/0/decision", json=ok, headers=analyst).status_code, 409)

    def test_screen_is_served_locked_down_and_holds_no_data(self):
        c = TestClient(api.app)      # not started: the page must not need the pipeline or a token
        for path, kind in (("/", "text/html"), ("/app.js", "javascript"), ("/style.css", "text/css")):
            r = c.get(path)
            self.assertEqual(r.status_code, 200)
            self.assertIn(kind, r.headers["content-type"])
            self.assertIn("default-src 'none'", r.headers["content-security-policy"])
            self.assertNotIn("unsafe", r.headers["content-security-policy"])
        for path in ("/../api.py", "/%2e%2e/api.py", "/nothing"):
            self.assertEqual(c.get(path).status_code, 404)
        script = c.get("/app.js").text
        for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            self.assertNotIn(unsafe, script)

    def test_refuses_to_start_without_tokens(self):
        with patch.dict(os.environ, BLUE_ANALYST_TOKEN="", BLUE_INGEST_TOKEN=""), self.assertRaises(RuntimeError), TestClient(api.app):
            pass
