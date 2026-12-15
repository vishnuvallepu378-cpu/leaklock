from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    email: str
    password: str
    branch_code: Optional[str] = None


class GoogleAuthRequest(BaseModel):
    id_token: str


class BranchCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    branch_code: str = Field(..., min_length=2, max_length=40)
    admin_full_name: Optional[str] = None
    admin_email: Optional[str] = None
    admin_password: Optional[str] = None
    leakage_threshold: float = Field(default=75.0, ge=10.0, le=100.0)
    epsilon_budget: float = Field(default=5.0, ge=1.0, le=50.0)


class BranchUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    is_active: Optional[bool] = None
    leakage_threshold: Optional[float] = Field(default=None, ge=10.0, le=100.0)
    assign_admin_user_id: Optional[int] = None


class ColumnDef(BaseModel):
    name: str
    type: str = "TEXT"


class TableCreateRequest(BaseModel):
    table_name: str
    display_name: Optional[str] = None
    columns: List[ColumnDef]


class CsvUploadRequest(BaseModel):
    table_name: str
    display_name: Optional[str] = None
    csv_content: str


class QueryExecuteRequest(BaseModel):
    query_text: str = Field(..., min_length=10, max_length=400)
    epsilon_cost: float = Field(default=0.5, ge=0.1, le=2.0)


class UserProfile(BaseModel):
    id: int
    full_name: str
    email: str
    role: str
    branch_id: int
    branch_name: str
    branch_code: str
    is_active: bool
    details: Optional[Dict[str, Any]] = None
