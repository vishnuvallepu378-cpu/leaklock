import base64
from http.server import ThreadingHTTPServer
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
import server as py_server


class LeakLockPythonRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.mkdtemp(prefix="leaklock-py-test-")
        cls.db_path = os.path.join(cls.tmp_dir, "test_leaklock.db")
        os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "AdminPasscode#2026"
        py_server.set_sqlite_db_path(cls.db_path)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), py_server.LeakLockPythonHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def req(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        url = f"http://127.0.0.1:{self.port}{path}"
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            return err.code, json.loads(raw) if raw else {}

    def test_01_health_and_config(self):
        st, body = self.req("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(body["status"], "ok")

        st, cfg = self.req("GET", "/api/auth/config")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(cfg["branches"]), 1)

    def test_02_branch_admin_signup_uniqueness_and_isolation(self):
        # 1. Create Alpha Branch + Admin via admin-signup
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
        )
        self.assertEqual(st, 201, a1)
        alpha_admin_tok = a1["token"]
        alpha_branch_id = a1["user"]["branchId"]

        # 2. Duplicate Server Admin Passcode on another branch must return 409
        st, dup = self.req(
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
        )
        self.assertEqual(st, 409)

        # 3. Create Beta Branch with its own unique passcode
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
        )
        self.assertEqual(st, 201, b1)
        beta_admin_tok = b1["token"]
        beta_branch_id = b1["user"]["branchId"]

        # 4. Register User A, User B (Alpha) and User C (Beta)
        st, ua = self.req(
            "POST",
            "/api/auth/register",
            {
                "username": "user_a",
                "fullName": "User A",
                "email": "usera@leaklock.local",
                "password": "UserAPass1!",
                "branchId": alpha_branch_id,
                "acceptTerms": True,
            },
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
                "acceptTerms": True,
            },
        )
        self.assertEqual(st, 201)
        ub_tok = ub["token"]

        st, uc = self.req(
            "POST",
            "/api/auth/register",
            {
                "username": "user_c",
                "fullName": "User C",
                "email": "userc@leaklock.local",
                "password": "UserCPass1!",
                "branchId": beta_branch_id,
                "acceptTerms": True,
            },
        )
        self.assertEqual(st, 201)
        uc_tok = uc["token"]

        # 5. Case-insensitive login with email/username & branch check
        st, bad_branch = self.req(
            "POST",
            "/api/auth/login",
            {"identifier": "USER_A", "password": "UserAPass1!", "branchId": beta_branch_id},
        )
        self.assertEqual(st, 401)

        st, ok_login = self.req(
            "POST",
            "/api/auth/login",
            {"identifier": "UserA@LeakLock.local", "password": "UserAPass1!", "branchId": alpha_branch_id},
        )
        self.assertEqual(st, 200)

        # 6. User A attempts admin route -> 403
        st, _ = self.req("GET", "/api/admin/overview", token=ua_tok)
        self.assertEqual(st, 403)

        # 7. User A submits safe DP query (encodedPayload + encodedQuery support)
        qtext = "SELECT AVG(salary) FROM employees WHERE department = 'Department A'"
        st, qres = self.req(
            "POST",
            "/api/queries/submit",
            {"encodedQuery": base64.b64encode(qtext.encode()).decode(), "epsilonCost": 0.5},
            token=ua_tok,
        )
        self.assertEqual(st, 200, qres)
        self.assertEqual(qres["status"], "Allowed")
        self.assertIsNotNone(qres["dpResult"])
        qa_id = qres["queryId"]

        # 8. Small-cohort k-anonymity block
        st, sc = self.req(
            "POST",
            "/api/queries/submit",
            {"queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'", "epsilonCost": 0.4},
            token=ua_tok,
        )
        self.assertEqual(st, 200)
        self.assertEqual(sc["status"], "Blocked")

        # 9. Repeat identical query block
        st, rep = self.req(
            "POST",
            "/api/queries/submit",
            {"queryText": qtext, "epsilonCost": 0.5},
            token=ua_tok,
        )
        self.assertEqual(st, 200)
        self.assertEqual(rep["status"], "Blocked")

        # 10. Differencing attack: Female then Male in Dept A after Dept A overall
        st, f_res = self.req(
            "POST",
            "/api/queries/submit",
            {"queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'", "epsilonCost": 0.5},
            token=ua_tok,
        )
        self.assertEqual(st, 200)
        self.assertEqual(f_res["status"], "Allowed")

        st, m_res = self.req(
            "POST",
            "/api/queries/submit",
            {"queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'", "epsilonCost": 0.5},
            token=ua_tok,
        )
        self.assertEqual(st, 200)
        self.assertEqual(m_res["status"], "Blocked")

        # 11. User-specific data isolation & IDOR block
        st, _ = self.req("GET", f"/api/queries/{qa_id}", token=ub_tok)
        self.assertEqual(st, 404)
        st, ub_hist = self.req("GET", "/api/queries/history", token=ub_tok)
        self.assertEqual(ub_hist["total"], 0)
        st, uc_dash = self.req("GET", "/api/dashboard/summary", token=uc_tok)
        self.assertEqual(uc_dash["kpis"]["totalQueries"], 0)

        # 12. Schema info & Privacy budget
        st, schema = self.req("GET", "/api/queries/schema-info", token=ua_tok)
        self.assertEqual(st, 200)
        self.assertEqual(schema["approvedTable"], "employees")
        st, pb = self.req("GET", "/api/privacy/budget", token=ua_tok)
        self.assertEqual(st, 200)
        self.assertGreater(len(pb["transactions"]), 0)

        # 13. Branch-scoped admin overview & audit verification
        st, ov_alpha = self.req("GET", "/api/admin/overview", token=alpha_admin_tok)
        self.assertEqual(st, 200)
        alpha_emails = {u["email"] for u in ov_alpha["users"]}
        self.assertIn("usera@leaklock.local", alpha_emails)
        self.assertNotIn("userc@leaklock.local", alpha_emails)

        st, ov_beta = self.req("GET", "/api/admin/overview", token=beta_admin_tok)
        self.assertEqual(st, 200)
        beta_emails = {u["email"] for u in ov_beta["users"]}
        self.assertIn("userc@leaklock.local", beta_emails)
        self.assertNotIn("usera@leaklock.local", beta_emails)

        st, audit = self.req("GET", "/api/admin/audit-logs", token=alpha_admin_tok)
        self.assertEqual(st, 200)
        self.assertTrue(audit["verification"]["valid"])

        # 14. Admin database status & test
        st, dbt = self.req("POST", "/api/admin/database/test", {}, token=alpha_admin_tok)
        self.assertEqual(st, 200)
        self.assertTrue(dbt["ok"])

        # 15. Password recovery with branch Server Admin Passcode
        st, rec = self.req(
            "POST",
            "/api/auth/admin-recover-passcode",
            {
                "identifier": "user_a",
                "passcode": "AlphaUnique#888",
                "newPassword": "NewUserAPass2!",
            },
        )
        self.assertEqual(st, 200, rec)
        st, relogin = self.req(
            "POST",
            "/api/auth/login",
            {"identifier": "user_a", "password": "NewUserAPass2!"},
        )
        self.assertEqual(st, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
