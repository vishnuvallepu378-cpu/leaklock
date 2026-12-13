import os
import tempfile
import unittest

from fastapi.testclient import TestClient

tmp_db = os.path.join(tempfile.gettempdir(), "leaklock_fastapi_test.duckdb")
os.environ["LEAKLOCK_DUCKDB_PATH"] = tmp_db
os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "AdminResetPass1!"

from app import app
from db import reset_db_connection


class MultiUserFastAPIIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.path.exists(tmp_db):
            os.remove(tmp_db)
        reset_db_connection()

    def _register(self, client: TestClient, username: str, email: str) -> str:
        res = client.post(
            "/api/auth/register",
            json={
                "username": username,
                "fullName": username.title(),
                "email": email,
                "password": "StrongPass123",
            },
        )
        self.assertEqual(res.status_code, 201)
        return res.json()["token"]

    def test_three_user_isolation_and_persistence(self):
        client_a = TestClient(app)
        client_b = TestClient(app)
        client_c = TestClient(app)
        anon = TestClient(app)

        self.assertEqual(anon.get("/api/dashboard/summary").status_code, 401)

        tok_a = self._register(client_a, "alice_dp", "alice@example.com")
        tok_b = self._register(client_b, "bob_dp", "bob@example.com")
        tok_c = self._register(client_c, "carol_dp", "carol@example.com")

        q_a = client_a.post(
            "/api/queries/submit",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'", "epsilonCost": 0.5},
        )
        self.assertEqual(q_a.status_code, 200)
        qid_a = q_a.json()["queryId"]

        q_b = client_b.post(
            "/api/queries/submit",
            headers={"Authorization": f"Bearer {tok_b}"},
            json={"queryText": "SELECT COUNT(*) FROM employees WHERE department = 'Department B'", "epsilonCost": 0.4},
        )
        self.assertEqual(q_b.status_code, 200)
        qid_b = q_b.json()["queryId"]

        q_c = client_c.post(
            "/api/queries/submit",
            headers={"Authorization": f"Bearer {tok_c}"},
            json={"queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'", "epsilonCost": 0.4},
        )
        self.assertEqual(q_c.status_code, 200)
        self.assertEqual(q_c.json()["status"], "Blocked")

        # IDOR prevention across User A, User B, User C
        self.assertEqual(client_b.get(f"/api/queries/{qid_a}").status_code, 404)
        self.assertEqual(client_c.get(f"/api/queries/{qid_b}").status_code, 404)
        self.assertEqual(len(client_a.get("/api/queries/history").json()["items"]), 1)
        self.assertEqual(len(client_b.get("/api/queries/history").json()["items"]), 1)

        # Logout + Login persistence
        client_a.post("/api/auth/logout")
        self.assertEqual(client_a.get("/api/dashboard/summary").status_code, 401)
        login_res = client_a.post("/api/auth/login", json={"identifier": "alice_dp", "password": "StrongPass123"})
        self.assertEqual(login_res.status_code, 200)
        self.assertEqual(client_a.get(f"/api/queries/{qid_a}").status_code, 200)

    def test_branch_admin_signup_and_user_branch_matching(self):
        admin_client = TestClient(app)
        signup = admin_client.post(
            "/api/auth/admin-signup",
            json={
                "createBranch": True,
                "branchName": "Finance Branch",
                "branchCode": "fin-branch",
                "branchAdminPasscode": "FinBranchKey#99",
                "username": "fin_admin",
                "fullName": "Finance Admin",
                "email": "fin.admin@example.com",
                "password": "AdminPassword99!",
            },
        )
        self.assertEqual(signup.status_code, 201)
        fin_branch_id = signup.json()["user"]["branchId"]

        # Duplicate branch passcode must be rejected
        dup = TestClient(app).post(
            "/api/auth/admin-signup",
            json={
                "createBranch": True,
                "branchName": "Ops Branch",
                "branchCode": "ops-branch",
                "branchAdminPasscode": "FinBranchKey#99",
                "username": "ops_admin",
                "fullName": "Ops Admin",
                "email": "ops.admin@example.com",
                "password": "AdminPassword99!",
            },
        )
        self.assertEqual(dup.status_code, 409)

        # Register user in Finance Branch and verify branch matching on login
        user_client = TestClient(app)
        reg = user_client.post(
            "/api/auth/register",
            json={
                "username": "fin_analyst",
                "fullName": "Finance Analyst",
                "email": "fin.analyst@example.com",
                "password": "UserPass123!",
                "branchId": fin_branch_id,
            },
        )
        self.assertEqual(reg.status_code, 201)
        self.assertEqual(reg.json()["user"]["branchId"], fin_branch_id)

        mismatch = TestClient(app).post(
            "/api/auth/login",
            json={"identifier": "fin_analyst", "password": "UserPass123!", "branchCode": "main"},
        )
        self.assertEqual(mismatch.status_code, 401)

        ov = admin_client.get("/api/admin/overview")
        self.assertEqual(ov.status_code, 200)
        self.assertEqual(ov.json()["branch"]["code"], "fin-branch")

        db_test = admin_client.post("/api/admin/database/test")
        self.assertEqual(db_test.status_code, 200)
        self.assertTrue(db_test.json()["ok"])

        audit_res = admin_client.get("/api/admin/audit-logs")
        self.assertEqual(audit_res.status_code, 200)
        self.assertTrue(audit_res.json()["verification"]["valid"])


if __name__ == "__main__":
    unittest.main()
