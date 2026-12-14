import base64
import os
import tempfile
import unittest

tmp_db = os.path.join(tempfile.gettempdir(), "leaklock_flask_fastapi_runtime.duckdb")
os.environ["LEAKLOCK_DUCKDB_PATH"] = tmp_db
os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "AdminPasscode#2026"

from fastapi.testclient import TestClient

from app import app as fastapi_app
from db import reset_db_connection
from flask_app import app as flask_app


class LeakLockFlaskAndFastAPIRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.path.exists(tmp_db):
            os.remove(tmp_db)
        reset_db_connection()
        cls.flask_client = flask_app.test_client()
        cls.fastapi_client = TestClient(fastapi_app)

    def req(self, method: str, path: str, body: dict | None = None, token: str | None = None, backend: str = "flask"):
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if backend == "fastapi":
            resp = self.fastapi_client.request(method, path, json=body, headers=headers)
            return resp.status_code, resp.json()
        resp = self.flask_client.open(path, method=method, json=body, headers=headers)
        return resp.status_code, resp.get_json() or {}

    def test_01_health_and_config_both_frameworks(self):
        for framework in ("flask", "fastapi"):
            st, body = self.req("GET", "/api/health", backend=framework)
            self.assertEqual(st, 200)
            self.assertEqual(body["status"], "ok")

            st, cfg = self.req("GET", "/api/auth/config", backend=framework)
            self.assertEqual(st, 200)
            self.assertGreaterEqual(len(cfg["branches"]), 1)

    def test_02_branch_admin_signup_uniqueness_isolation_and_delete(self):
        # 1. Create Alpha Branch + Admin via Flask
        st, a1 = self.req(
            "POST",
            "/api/auth/admin-signup",
            {
                "username": "admin_alpha",
                "fullName": "Alpha Admin",
                "email": "admin.alpha@leaklock.local",
                "password": "AlphaPassword1!",
                "createBranch": True,
                "branchName": "Alpha Branch",
                "branchCode": "alpha",
                "branchAdminPasscode": "AlphaUnique#888",
            },
            backend="flask",
        )
        self.assertEqual(st, 201, a1)
        alpha_admin_tok = a1["token"]
        alpha_branch_id = a1["user"]["branchId"]

        # 2. Duplicate Server Admin Passcode on another branch must return 409 (FastAPI)
        st, _dup = self.req(
            "POST",
            "/api/auth/admin-signup",
            {
                "username": "admin_beta",
                "fullName": "Beta Admin",
                "email": "admin.beta@leaklock.local",
                "password": "BetaPassword1!",
                "createBranch": True,
                "branchName": "Beta Branch",
                "branchCode": "beta",
                "branchAdminPasscode": "AlphaUnique#888",
            },
            backend="fastapi",
        )
        self.assertEqual(st, 409)

        # 3. Create Beta Branch with its own unique passcode via FastAPI
        st, b1 = self.req(
            "POST",
            "/api/auth/admin-signup",
            {
                "username": "admin_beta",
                "fullName": "Beta Admin",
                "email": "admin.beta@leaklock.local",
                "password": "BetaPassword1!",
                "createBranch": True,
                "branchName": "Beta Branch",
                "branchCode": "beta",
                "branchAdminPasscode": "BetaUnique#999",
            },
            backend="fastapi",
        )
        self.assertEqual(st, 201, b1)
        beta_admin_tok = b1["token"]
        beta_branch_id = b1["user"]["branchId"]

        # 4. Register User A (Flask), User B, User C (FastAPI)
        st, ua = self.req(
            "POST",
            "/api/auth/register",
            {
                "username": "user_a",
                "fullName": "User A",
                "email": "usera@leaklock.local",
                "password": "UserAPass1!",
                "branchId": alpha_branch_id,
            },
            backend="flask",
        )
        self.assertEqual(st, 201)
        ua_tok = ua["token"]

        st, ub = self.req(
            "POST",
            "/api/auth/register",
            {
                "username": "user_b",
                "fullName": "User B",
                "email": "userb@leaklock.local",
                "password": "UserBPass1!",
                "branchId": alpha_branch_id,
            },
            backend="fastapi",
        )
        self.assertEqual(st, 201)
        ub_tok = ub["token"]

        # 5. User A attempts admin route -> 403 on Flask
        st, _ = self.req("GET", "/api/admin/overview", token=ua_tok, backend="flask")
        self.assertEqual(st, 403)

        # 6. User A submits safe DP query on Flask
        qtext = "SELECT AVG(salary) FROM employees WHERE department = 'Department A'"
        st, qres = self.req(
            "POST",
            "/api/queries/submit",
            {"encodedQuery": base64.b64encode(qtext.encode()).decode(), "epsilonCost": 0.5},
            token=ua_tok,
            backend="flask",
        )
        self.assertEqual(st, 200, qres)
        self.assertEqual(qres["status"], "Allowed")

        # 7. User B IDOR prevention on FastAPI
        st, _ = self.req("GET", f"/api/queries/{qres['queryId']}", token=ub_tok, backend="fastapi")
        self.assertEqual(st, 404)

        # 8. Admin branch delete with passcode check via Flask
        st, _ = self.req(
            "DELETE",
            f"/api/admin/branches/{beta_branch_id}",
            {"adminPasscode": "WrongPass"},
            token=alpha_admin_tok,
            backend="flask",
        )
        self.assertEqual(st, 403)

        st, deleted = self.req(
            "DELETE",
            f"/api/admin/branches/{beta_branch_id}",
            {"adminPasscode": "BetaUnique#999"},
            token=alpha_admin_tok,
            backend="flask",
        )
        self.assertEqual(st, 200, deleted)
        self.assertTrue(deleted["ok"])

        st, _ = self.req("GET", "/api/admin/overview", token=beta_admin_tok, backend="fastapi")
        self.assertEqual(st, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
