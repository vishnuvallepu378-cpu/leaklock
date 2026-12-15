import csv
import io
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.authentication import require_branch_admin, require_super_admin
from app.database import get_db
from app.models import Branch, LeakageAlert, QueryLog
from app.services.audit_service import append_audit_log, verify_audit_chain

router = APIRouter(prefix="/reports", tags=["Reports"])


def _minimal_pdf(title: str, lines: list[str]) -> bytes:
    def _esc(s: str) -> str:
        cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in s)
        return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    ops = ["BT", "/F1 13 Tf", "48 760 Td", f"({_esc(title)}) Tj", "/F1 9.5 Tf", "0 -20 Td"]
    for line in lines[:42]:
        ops.append(f"({_esc(line)}) Tj")
        ops.append("0 -15 Td")
    ops.append("ET")
    stream = "\n".join(ops).encode("utf-8")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("utf-8") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("utf-8"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("utf-8"))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("utf-8"))
    return bytes(out)


@router.get("/branch")
def branch_report(
    format: str = Query(default="json"),
    ctx: dict = Depends(require_branch_admin),
    db: Session = Depends(get_db),
):
    branch = ctx["branch"]
    queries = db.query(QueryLog).filter(QueryLog.branch_id == branch.id).order_by(QueryLog.id.desc()).limit(200).all()
    alerts_count = db.query(func.count(LeakageAlert.id)).filter(LeakageAlert.branch_id == branch.id).scalar() or 0
    chain = verify_audit_chain(db)

    append_audit_log(db, "BRANCH_REPORT_EXPORTED", {"format": format}, branch_id=branch.id, user_id=ctx["user"].id)

    fmt = format.lower()
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["QueryID", "Dataset", "Operation", "Attribute", "Status", "Similarity", "RiskScore", "EpsilonCost", "Timestamp"])
        for q in queries:
            writer.writerow([q.id, q.dataset_name, q.operation_type, q.target_attribute, q.status, q.similarity_score, q.risk_score, q.epsilon_cost, q.created_at.isoformat()])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="leaklock-{branch.branch_code}-report.csv"'},
        )

    if fmt == "pdf":
        blocked = sum(1 for q in queries if q.status == "Blocked")
        pdf = _minimal_pdf(
            f"LeakLock Branch Report - {branch.name} ({branch.branch_code})",
            [
                f"Database: {branch.db_name} | Threshold: {branch.leakage_threshold}",
                f"Queries Evaluated: {len(queries)} | Blocked: {blocked}",
                f"Leakage Alerts Logged: {alerts_count}",
                f"SHA-256 Audit Integrity: {'VERIFIED' if chain['valid'] else 'ALERT'} ({chain['verified_records']} records)",
                "Alignment: UN SDG 16 (Target 16.10) & SDG 9",
            ],
        )
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="leaklock-{branch.branch_code}-report.pdf"'},
        )

    return {
        "branch": {"id": branch.id, "name": branch.name, "branch_code": branch.branch_code},
        "total_queries": len(queries),
        "blocked_queries": sum(1 for q in queries if q.status == "Blocked"),
        "alerts_count": alerts_count,
        "audit_chain": chain,
    }


@router.get("/admin")
def master_admin_report(
    format: str = Query(default="json"),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branches = db.query(Branch).filter(Branch.deleted_at.is_(None)).order_by(Branch.id.asc()).all()
    rows = []
    for b in branches:
        total_q = db.query(func.count(QueryLog.id)).filter(QueryLog.branch_id == b.id).scalar() or 0
        blocked_q = db.query(func.count(QueryLog.id)).filter(QueryLog.branch_id == b.id, QueryLog.status == "Blocked").scalar() or 0
        alerts_q = db.query(func.count(LeakageAlert.id)).filter(LeakageAlert.branch_id == b.id).scalar() or 0
        rows.append(
            {
                "id": b.id,
                "name": b.name,
                "branch_code": b.branch_code,
                "db_name": b.db_name,
                "is_active": b.is_active,
                "total_queries": total_q,
                "blocked_queries": blocked_q,
                "alerts": alerts_q,
            }
        )

    chain = verify_audit_chain(db)
    append_audit_log(db, "MASTER_ADMIN_REPORT_EXPORTED", {"format": format}, user_id=ctx["user"].id)

    fmt = format.lower()
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["BranchID", "Name", "Code", "Database", "Active", "TotalQueries", "BlockedQueries", "Alerts"])
        for r in rows:
            writer.writerow([r["id"], r["name"], r["branch_code"], r["db_name"], r["is_active"], r["total_queries"], r["blocked_queries"], r["alerts"]])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="leaklock-master-report.csv"'},
        )

    if fmt == "pdf":
        pdf = _minimal_pdf(
            "LeakLock Super Admin Multi-Branch Governance Report",
            [
                f"Total Active/Inactive Branches: {len(rows)}",
                f"SHA-256 Audit Ledger: {'VERIFIED' if chain['valid'] else 'ALERT'} ({chain['verified_records']} records)",
                "--- Branch Breakdown ---",
                *[
                    f"#{r['id']} {r['name']} ({r['branch_code']}) | DB: {r['db_name']} | Queries: {r['total_queries']} ({r['blocked_queries']} blocked)"
                    for r in rows
                ],
            ],
        )
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="leaklock-master-report.pdf"'},
        )

    return {"branches": rows, "audit_chain": chain}
