import json
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.authentication import ensure_branch_db_access, require_branch_admin_with_db
from app.database import get_db
from app.models import BranchDataset
from app.schemas import CsvUploadRequest, TableCreateRequest
from app.services.audit_service import append_audit_log
from app.services.branch_database import (
    create_branch_table,
    fetch_table_records,
    import_csv_into_branch,
    list_branch_tables,
)

router = APIRouter(prefix="/database", tags=["Branch Database Manager"])


@router.get("/tables")
def get_tables(ctx: dict = Depends(ensure_branch_db_access)):
    tables = list_branch_tables(ctx["branch"])
    return {"branch_id": ctx["branch"].id, "db_name": ctx["branch"].db_name, "tables": tables}


@router.post("/tables", status_code=201)
def create_table(
    payload: TableCreateRequest,
    ctx: dict = Depends(require_branch_admin_with_db),
    db: Session = Depends(get_db),
):
    cols = [{"name": c.name, "type": c.type} for c in payload.columns]
    try:
        create_branch_table(ctx["branch"], payload.table_name, cols)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ds = BranchDataset(
        branch_id=ctx["branch"].id,
        table_name=payload.table_name.strip().lower(),
        display_name=payload.display_name or payload.table_name,
        row_count=0,
        columns_json=json.dumps(cols),
        uploaded_by=ctx["user"].id,
    )
    db.add(ds)
    db.commit()
    append_audit_log(
        db,
        "BRANCH_TABLE_CREATED",
        {"table_name": ds.table_name},
        branch_id=ctx["branch"].id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "table_name": ds.table_name}


@router.post("/upload", status_code=201)
def upload_csv_dataset(
    payload: CsvUploadRequest,
    ctx: dict = Depends(require_branch_admin_with_db),
    db: Session = Depends(get_db),
):
    try:
        imported = import_csv_into_branch(ctx["branch"], payload.table_name, payload.csv_content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ds = (
        db.query(BranchDataset)
        .filter(BranchDataset.branch_id == ctx["branch"].id, BranchDataset.table_name == imported["table_name"])
        .first()
    )
    if not ds:
        ds = BranchDataset(
            branch_id=ctx["branch"].id,
            table_name=imported["table_name"],
            display_name=payload.display_name or imported["table_name"],
            row_count=imported["row_count"],
            columns_json=json.dumps(imported["columns"]),
            uploaded_by=ctx["user"].id,
        )
        db.add(ds)
    else:
        ds.row_count = imported["row_count"]
        ds.columns_json = json.dumps(imported["columns"])
    db.commit()

    append_audit_log(
        db,
        "BRANCH_DATASET_UPLOADED",
        {"table_name": imported["table_name"], "row_count": imported["row_count"]},
        branch_id=ctx["branch"].id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, **imported}


@router.get("/tables/{table_name}")
def browse_table_records(
    table_name: str,
    search: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=5, le=50),
    ctx: dict = Depends(ensure_branch_db_access),
):
    try:
        return fetch_table_records(ctx["branch"], table_name, search=search, page=page, page_size=page_size)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
