import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Ban,
  Building2,
  Check,
  CheckCircle2,
  Clock,
  Database,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  History,
  KeyRound,
  Lock,
  Pencil,
  Search,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserCog,
  Users,
  X,
} from 'lucide-react';
import { apiFetch, downloadBinaryFile, encodeJsonBody } from '../api/client.js';
import { SuperAdminAdminsTab } from './SuperAdminAdminsTab.jsx';
import {
  ActionReasonModal,
  AdminDetailModal,
  BranchDetailModal,
  CreateAdminModal,
  DeleteAdminModal,
  EditAdminModal,
} from './SuperAdminModals.jsx';

export function AdminDashboard({
  currentUser,
  activeBranchId,
  onSelectBranch,
  onBranchesChanged,
  onBudgetChanged,
  onOpenFullHistory,
}) {
  const [tab, setTab] = useState('users');
  const [overview, setOverview] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [verification, setVerification] = useState(null);

  const [envPasscodeActive, setEnvPasscodeActive] = useState(false);
  const [dbPasscodeSet, setDbPasscodeSet] = useState(false);
  const [passcodeUpdatedAt, setPasscodeUpdatedAt] = useState(null);
  const [newServerPasscode, setNewServerPasscode] = useState('');
  const [showServerPasscode, setShowServerPasscode] = useState(false);

  const [branches, setBranches] = useState([]);
  const [branchSearch, setBranchSearch] = useState('');
  const [branchStatusFilter, setBranchStatusFilter] = useState('ALL');
  const [dbStatus, setDbStatus] = useState(null);
  const [dbFileNameInput, setDbFileNameInput] = useState('leaklock.db');
  const [newBranchName, setNewBranchName] = useState('');
  const [newBranchCode, setNewBranchCode] = useState('');
  const [newBranchPasscode, setNewBranchPasscode] = useState('');
  const [newBranchThreshold, setNewBranchThreshold] = useState('75');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const [passcodeModalUser, setPasscodeModalUser] = useState(null);
  const [targetUserPasscode, setTargetUserPasscode] = useState('');
  const [showTargetPasscode, setShowTargetPasscode] = useState(false);
  const [editBranchModal, setEditBranchModal] = useState(null);
  const [editBranchName, setEditBranchName] = useState('');
  const [editBranchActive, setEditBranchActive] = useState(true);
  const [editBranchThreshold, setEditBranchThreshold] = useState('75');
  const [editBranchAdminEmail, setEditBranchAdminEmail] = useState('');
  const [deleteBranchModal, setDeleteBranchModal] = useState(null);
  const [deleteBranchPasscode, setDeleteBranchPasscode] = useState('');
  const [deleteBranchConfirmCode, setDeleteBranchConfirmCode] = useState('');
  const [deleteBranchReason, setDeleteBranchReason] = useState('');
  const [showDeleteBranchPasscode, setShowDeleteBranchPasscode] = useState(false);

  const [admins, setAdmins] = useState([]);
  const [showCreateAdminModal, setShowCreateAdminModal] = useState(false);
  const [editAdminModal, setEditAdminModal] = useState(null);
  const [adminDetailModal, setAdminDetailModal] = useState(null);
  const [deleteAdminModal, setDeleteAdminModal] = useState(null);
  const [deleteAdminError, setDeleteAdminError] = useState(null);
  const [branchDetailModal, setBranchDetailModal] = useState(null);
  const [reasonActionModal, setReasonActionModal] = useState(null);
  const [savingAction, setSavingAction] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, audit, setting, brRes, dbRes] = await Promise.all([
        apiFetch('/api/admin/overview'),
        apiFetch('/api/admin/audit-logs'),
        apiFetch('/api/admin/settings/admin-passcode'),
        apiFetch('/api/admin/branches'),
        apiFetch('/api/admin/database'),
      ]);
      setOverview(ov);
      setAuditLogs(audit.logs || []);
      setVerification(audit.verification || null);
      setEnvPasscodeActive(setting.envPasscodeActive);
      setDbPasscodeSet(setting.dbPasscodeSet);
      setPasscodeUpdatedAt(setting.updatedAt);
      setBranches(brRes.branches || []);
      setDbStatus(dbRes.status || null);
      if (dbRes.status?.fileName && dbRes.status.fileName !== ':memory:') {
        setDbFileNameInput(dbRes.status.fileName);
      }
      if (ov?.isSuperAdmin) {
        try {
          const adminsRes = await apiFetch('/api/admin/admins');
          setAdmins(adminsRes.admins || []);
        } catch {
          setAdmins([]);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Admin Console.');
    } finally {
      setLoading(false);
    }
  }, [activeBranchId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleRoleChange(user, role) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/users/${user.id}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      setNotice(`Updated role for ${user.email} to ${role}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update role.');
    }
  }

  async function handleToggleActive(user) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/users/${user.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ isActive: !user.isActive }),
      });
      setNotice(`${user.email} ${user.isActive ? 'deactivated' : 'activated'}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update user status.');
    }
  }

  async function handleUnblockUserAccount(user) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/users/${user.id}/unblock`, {
        method: 'PATCH',
        body: JSON.stringify({ reason: 'Restored by Super Administrator' }),
      });
      setNotice(res.message || `${user.email} unblocked.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unblock account.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleGrantEpsilon(user) {
    setError(null);
    setNotice(null);
    const nextBudget = Math.min(50, Number((user.totalEpsilon + 2.0).toFixed(1)));
    try {
      await apiFetch(`/api/admin/users/${user.id}/budget`, {
        method: 'PATCH',
        body: JSON.stringify({ totalEpsilon: nextBudget }),
      });
      setNotice(`Expanded privacy budget for ${user.email} to ${nextBudget.toFixed(1)} ε.`);
      await loadAll();
      onBudgetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update privacy budget.');
    }
  }

  async function handleSetUserPasscode(e) {
    e.preventDefault();
    if (!passcodeModalUser) return;
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(
        `/api/admin/users/${passcodeModalUser.id}/passcode`,
        {
          method: 'POST',
          body: JSON.stringify({ newPasscode: targetUserPasscode }),
        }
      );
      setNotice(res.message);
      setPasscodeModalUser(null);
      setTargetUserPasscode('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to set user passcode.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleDismissResetRequest(reqId) {
    setError(null);
    try {
      await apiFetch(`/api/admin/passcode-requests/${reqId}/dismiss`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to dismiss reset request.');
    }
  }

  async function handleSaveServerAdminPasscode(e) {
    e.preventDefault();
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch('/api/admin/settings/admin-passcode', {
        method: 'POST',
        body: encodeJsonBody({ newPasscode: newServerPasscode }),
      });
      setEnvPasscodeActive(res.envPasscodeActive);
      setDbPasscodeSet(res.dbPasscodeSet);
      setNewServerPasscode('');
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update Server Admin Passcode.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleResetServerAdminPasscode() {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch('/api/admin/settings/admin-passcode/reset', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setEnvPasscodeActive(res.envPasscodeActive);
      setDbPasscodeSet(res.dbPasscodeSet);
      setNewServerPasscode('');
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset Server Admin Passcode.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleTestDbConnection() {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(
        '/api/admin/database/test',
        { method: 'POST', body: JSON.stringify({}) }
      );
      setDbStatus(res.status);
      setNotice(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Database connection check failed.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleConnectDatabase(e) {
    e.preventDefault();
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(
        '/api/admin/database/connect',
        { method: 'POST', body: JSON.stringify({ fileName: dbFileNameInput }) }
      );
      setDbStatus(res.status);
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to connect database target.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleCreateBranch(e) {
    e.preventDefault();
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(
        '/api/admin/branches',
        {
          method: 'POST',
          body: encodeJsonBody({
            name: newBranchName,
            code: newBranchCode,
            serverAdminPasscode: newBranchPasscode,
            leakageThreshold: Number(newBranchThreshold || 75),
          }),
        }
      );
      setNotice(`Branch "${res.branch.name}" (${res.branch.code}) provisioned with isolated DB ${res.branch.dbConnectionName}.`);
      setNewBranchName('');
      setNewBranchCode('');
      setNewBranchPasscode('');
      setNewBranchThreshold('75');
      await loadAll();
      onBranchesChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create branch.');
    } finally {
      setSavingAction(false);
    }
  }

  function openEditBranch(b) {
    setError(null);
    setEditBranchModal(b);
    setEditBranchName(b.name);
    setEditBranchActive(Boolean(b.isActive));
    setEditBranchThreshold(String(b.leakageThreshold ?? 75));
    setEditBranchAdminEmail('');
  }

  async function handleUpdateBranch(e) {
    e.preventDefault();
    if (!editBranchModal) return;
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const payload = {
        name: editBranchName,
        isActive: editBranchActive,
        leakageThreshold: Number(editBranchThreshold || 75),
      };
      if (editBranchAdminEmail.trim()) {
        payload.assignAdminEmail = editBranchAdminEmail.trim();
      }
      const res = await apiFetch(`/api/admin/branches/${editBranchModal.id}`, {
        method: 'PUT',
        body: encodeJsonBody(payload),
      });
      setNotice(`Branch "${res.branch.name}" updated cleanly.`);
      setEditBranchModal(null);
      await loadAll();
      onBranchesChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update branch.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleCreateAdmin(payload) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch('/api/admin/admins', {
        method: 'POST',
        body: encodeJsonBody(payload),
      });
      setNotice(res.message || 'Administrator created.');
      setShowCreateAdminModal(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create administrator.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleUpdateAdmin(payload) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const { id, ...rest } = payload;
      const res = await apiFetch(`/api/admin/admins/${id}`, {
        method: 'PUT',
        body: encodeJsonBody(rest),
      });
      setNotice(res.message || 'Administrator updated.');
      setEditAdminModal(null);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update administrator.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleViewAdmin(admin) {
    setSavingAction(true);
    setError(null);
    try {
      const detail = await apiFetch(`/api/admin/admins/${admin.id}`);
      setAdminDetailModal(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load administrator telemetry.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleResetAdminPassword(adminId, newPassword, reason) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/admins/${adminId}/reset-password`, {
        method: 'POST',
        body: encodeJsonBody({ newPassword, reason }),
      });
      setNotice(res.message);
      const detail = await apiFetch(`/api/admin/admins/${adminId}`);
      setAdminDetailModal(detail);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset administrator password.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleRevokeAdminSessions(adminId) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/admins/${adminId}/revoke-sessions`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Revoked by Super Administrator' }),
      });
      setNotice(res.message);
      const detail = await apiFetch(`/api/admin/admins/${adminId}`);
      setAdminDetailModal(detail);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke administrator sessions.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleUnblockAdmin(admin) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/admins/${admin.id}/unblock`, {
        method: 'PATCH',
        body: JSON.stringify({ reason: 'Restored by Super Administrator' }),
      });
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unblock administrator.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleViewBranch(branch) {
    setSavingAction(true);
    setError(null);
    try {
      const detail = await apiFetch(`/api/admin/branches/${branch.id}`);
      setBranchDetailModal(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load branch infrastructure details.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleToggleBranchDbAccess(branchId, enabled) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/branches/${branchId}/db-access`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      });
      setNotice(res.message);
      const detail = await apiFetch(`/api/admin/branches/${branchId}`);
      setBranchDetailModal(detail);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to change branch database access.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleRotateBranchCredentials(branchId) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/branches/${branchId}/rotate-credentials`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setNotice(res.message);
      const detail = await apiFetch(`/api/admin/branches/${branchId}`);
      setBranchDetailModal(detail);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to rotate branch credentials.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleUnblockBranch(branch) {
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/branches/${branch.id}/unblock`, {
        method: 'PATCH',
        body: JSON.stringify({ reason: 'Restored by Super Administrator' }),
      });
      setNotice(res.message);
      await loadAll();
      onBranchesChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unblock branch.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleConfirmReasonAction({ reason, durationHours }) {
    if (!reasonActionModal) return;
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const payload = reasonActionModal.includeDuration ? { reason, durationHours } : { reason };
      const res = await apiFetch(reasonActionModal.endpoint, {
        method: reasonActionModal.method || 'PATCH',
        body: JSON.stringify(payload),
      });
      setNotice(res.message);
      const refreshBranchId = reasonActionModal.refreshBranchDetailId;
      setReasonActionModal(null);
      if (refreshBranchId) {
        const detail = await apiFetch(`/api/admin/branches/${refreshBranchId}`);
        setBranchDetailModal(detail);
      }
      await loadAll();
      onBranchesChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Governance action failed.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleConfirmDeleteAdmin({ adminId, confirmText, reason, reassignToAdminId }) {
    setSavingAction(true);
    setDeleteAdminError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/admins/${adminId}`, {
        method: 'DELETE',
        body: JSON.stringify({ confirmText, reason, reassignToAdminId }),
      });
      setNotice(res.message);
      setDeleteAdminModal(null);
      await loadAll();
    } catch (err) {
      setDeleteAdminError(err instanceof Error ? err.message : 'Unable to delete administrator.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleDeleteBranch(e) {
    if (e) e.preventDefault();
    if (!deleteBranchModal) return;
    setSavingAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch(`/api/admin/branches/${deleteBranchModal.id}`, {
        method: 'DELETE',
        body: encodeJsonBody({
          adminPasscode: deleteBranchPasscode,
          confirmBranchCode: deleteBranchConfirmCode,
          reason: deleteBranchReason,
        }),
      });
      setNotice(res.message || `Branch "${deleteBranchModal.name}" deleted.`);
      if ((activeBranchId ?? currentUser.branchId) === deleteBranchModal.id) {
        onSelectBranch?.(currentUser.branchId);
      }
      setDeleteBranchModal(null);
      setDeleteBranchPasscode('');
      setDeleteBranchConfirmCode('');
      setDeleteBranchReason('');
      await loadAll();
      onBranchesChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete branch.');
    } finally {
      setSavingAction(false);
    }
  }

  async function handleDeleteQuery(id) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/admin/queries/${id}/delete`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setNotice(`Query #${id} removed from active query history.`);
      await loadAll();
      onBudgetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete query record.');
    }
  }

  async function handleVerifyAuditChain() {
    setError(null);
    try {
      const res = await apiFetch(
        '/api/admin/audit-logs/verify',
        { method: 'POST', body: JSON.stringify({}) }
      );
      setVerification(res.verification);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to verify SHA-256 chain.');
    }
  }

  async function handleExportReport() {
    try {
      const report = await apiFetch('/api/admin/report');
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `leaklock-audit-report-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export compliance report.');
    }
  }

  async function handleDownloadFile(url, fallbackName) {
    setError(null);
    try {
      await downloadBinaryFile(url, fallbackName);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to download report.');
    }
  }

  if (loading && !overview) {
    return <div className="py-12 text-center text-xs text-slate-500">Loading Admin Console...</div>;
  }

  const kpis = overview?.kpis;
  const master = overview?.masterOverview;
  const isSuperAdmin = Boolean(overview?.isSuperAdmin);
  const pendingReqs = overview?.passcodeRequests ?? [];

  const filteredBranches = branches.filter((b) => {
    const q = branchSearch.trim().toLowerCase();
    const matchesText =
      !q ||
      b.name.toLowerCase().includes(q) ||
      b.code.toLowerCase().includes(q) ||
      String(b.dbConnectionName || '').toLowerCase().includes(q);
    const matchesStatus =
      branchStatusFilter === 'ALL' ||
      (branchStatusFilter === 'ACTIVE' && b.isActive) ||
      (branchStatusFilter === 'INACTIVE' && !b.isActive);
    return matchesText && matchesStatus;
  });

  return (
    <div className="space-y-6">
      {isSuperAdmin && master && (
        <div className="rounded-xl border border-slate-200 bg-[#0B1528] p-5 text-white shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-white">
                Super Admin Multi-Branch Governance
              </h2>
              <p className="text-xs text-slate-400">
                Cross-branch isolation metrics across {master.totalDatabases} dedicated branch database(s)
              </p>
            </div>
            <span className="font-mono text-xs text-blue-300">
              {master.activeBranches} Active · {master.inactiveBranches} Inactive
            </span>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6 text-xs">
            <div>
              <p className="text-slate-400">Total Branches</p>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums">{master.totalBranches}</p>
            </div>
            <div>
              <p className="text-slate-400">Active / Inactive</p>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums">
                {master.activeBranches} / {master.inactiveBranches}
              </p>
            </div>
            <div>
              <p className="text-slate-400">Branch Databases</p>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums">{master.totalDatabases}</p>
            </div>
            <div>
              <p className="text-slate-400">Registered Users</p>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums">{master.totalUsers}</p>
            </div>
            <div>
              <p className="text-slate-400">Total Queries</p>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums">{master.totalQueries}</p>
            </div>
            <div>
              <p className="text-slate-400">Blocked / Incidents</p>
              <p className="mt-1 font-mono text-xl font-semibold text-rose-300 tabular-nums">
                {master.blockedQueries} / {master.detectedLeakageIncidents}
              </p>
            </div>
          </div>
          {overview?.branch && overview.branch.id !== currentUser.branchId && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-blue-500/40 bg-blue-950/60 px-3 py-2 text-xs text-blue-100">
              <span>
                Currently Accessing Branch: <strong className="text-white">{overview.branch.name}</strong> ({overview.branch.code})
                {!overview.branch.isActive && ' · BLOCKED'}
              </span>
              <button
                type="button"
                onClick={() => onSelectBranch?.(currentUser.branchId)}
                className="rounded-md bg-white/10 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-white/20"
              >
                Return to {currentUser.branchName}
              </button>
            </div>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Branch Active Analysts</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.activeUsers ?? 0} / {kpis?.totalUsers ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Branch Total Queries</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {kpis?.totalQueries ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Branch Leakage Blocks</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-rose-700 tabular-nums">
            {kpis?.blockedQueries ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Branch Epsilon Consumed</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {(kpis?.totalEpsilonConsumed ?? 0).toFixed(2)} ε
          </p>
        </div>
      </div>

      {overview?.evaluation && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-slate-100 pb-3">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                SDG 16 & SDG 9 Evaluation Indicators
              </h3>
              <p className="text-xs text-slate-500">
                SDG 16 (Target 16.10) information protection and SDG 9 cryptographic system reliability computed from live query telemetry.
              </p>
            </div>
            <span className="text-xs text-slate-500">
              {overview.evaluation.dataProtectionEffectiveness?.encryptionStandard || 'AES-256-GCM + SHA-256'}
            </span>
          </div>
          <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4 text-xs">
            <div>
              <p className="text-slate-500">Leakage Detection Activity</p>
              <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                {overview.evaluation.leakageDetection?.leakageProbesBlocked ?? 0} blocked
                <span className="ml-1 text-xs font-normal text-slate-500">
                  / {overview.evaluation.leakageDetection?.totalEvaluated ?? 0} evaluated
                </span>
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">
                {overview.evaluation.leakageDetection?.leakageAlertsLogged ?? 0} security alerts logged
              </p>
            </div>
            <div>
              <p className="text-slate-500">Unauthorized Disclosure Reduction</p>
              <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                {overview.evaluation.disclosureReduction?.unauthorizedDisclosureReductionPct !== null
                  ? `${overview.evaluation.disclosureReduction.unauthorizedDisclosureReductionPct}%`
                  : 'No risk probes yet'}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">
                {overview.evaluation.disclosureReduction?.highRiskProbesBlocked ?? 0} of{' '}
                {overview.evaluation.disclosureReduction?.highRiskProbesDetected ?? 0} risk probes stopped · 0 raw records exposed
              </p>
            </div>
            <div>
              <p className="text-slate-500">Query Monitoring Efficiency</p>
              <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                {(overview.evaluation.queryMonitoringEfficiency?.monitoredEvents ?? 0) > 0
                  ? `${overview.evaluation.queryMonitoringEfficiency.avgExecutionMs} ms avg`
                  : 'No events yet'}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">
                Max {overview.evaluation.queryMonitoringEfficiency?.maxExecutionMs ?? 0} ms across{' '}
                {overview.evaluation.queryMonitoringEfficiency?.monitoredEvents ?? 0} monitored queries
              </p>
            </div>
            <div>
              <p className="text-slate-500">Effectiveness of Data Protection</p>
              <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                {overview.evaluation.dataProtectionEffectiveness?.auditChainValid
                  ? 'Audit Chain Verified'
                  : 'Verification Alert'}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500">
                {overview.evaluation.dataProtectionEffectiveness?.dpProtectedReleases ?? 0} DP releases ·{' '}
                {overview.evaluation.dataProtectionEffectiveness?.verifiedAuditRecords ?? 0} hash-chained records
              </p>
            </div>
          </div>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
          <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setTab('users')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'users'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            User & Budget Control
            {pendingReqs.length > 0 && (
              <span className="ml-1 font-mono text-[11px] font-semibold text-amber-400">
                ({pendingReqs.length})
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setTab('queries')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'queries'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <History className="h-3.5 w-3.5" />
            Query Metadata Monitor
          </button>
          <button
            type="button"
            onClick={() => setTab('audit')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'audit'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            SHA-256 Audit Ledger
          </button>
          <button
            type="button"
            onClick={() => setTab('branches-db')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
              tab === 'branches-db'
                ? 'bg-[#0B1528] text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <Database className="h-3.5 w-3.5" />
            Branches & Database
          </button>
          {isSuperAdmin && (
            <button
              type="button"
              onClick={() => setTab('admins')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                tab === 'admins'
                  ? 'bg-[#0B1528] text-white'
                  : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              <UserCog className="h-3.5 w-3.5" />
              Branch Administrators
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleDownloadFile('/api/reports/branch?format=csv', 'leaklock-branch-report.csv')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="h-3.5 w-3.5" />
            Branch CSV
          </button>
          <button
            type="button"
            onClick={() => handleDownloadFile('/api/reports/branch?format=pdf', 'leaklock-branch-report.pdf')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <FileText className="h-3.5 w-3.5" />
            Branch PDF
          </button>
          {isSuperAdmin && (
            <>
              <button
                type="button"
                onClick={() => handleDownloadFile('/api/reports/admin?format=csv', 'leaklock-master-report.csv')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Download className="h-3.5 w-3.5" />
                Master CSV
              </button>
              <button
                type="button"
                onClick={() => handleDownloadFile('/api/reports/admin?format=pdf', 'leaklock-master-report.pdf')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <FileText className="h-3.5 w-3.5" />
                Master PDF
              </button>
            </>
          )}
          <button
            type="button"
            onClick={handleExportReport}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="h-3.5 w-3.5" />
            JSON Audit
          </button>
        </div>
      </div>

      {tab === 'users' && overview && (
        <div className="space-y-6">
          {pendingReqs.length > 0 && (
            <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-5 shadow-sm space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Pending Passcode Reset Requests ({pendingReqs.length})
                </h3>
              </div>
              <div className="divide-y divide-amber-200/70">
                {pendingReqs.map((req) => (
                  <div
                    key={req.id}
                    className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs"
                  >
                    <div>
                      <p className="font-medium text-slate-900">
                        {req.userName} ({req.userEmail}) · {req.role}
                      </p>
                      <p className="text-slate-600">
                        {req.reason || 'No note provided'} ·{' '}
                        {new Date(req.createdAt).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setPasscodeModalUser({
                            id: req.userId,
                            email: req.userEmail,
                            name: req.userName,
                          })
                        }
                        className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                      >
                        Set Passcode
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDismissResetRequest(req.id)}
                        className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        Dismiss
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">User</th>
                    <th className="px-4 py-3">Role</th>
                    <th className="px-4 py-3">Budget (Used / Total)</th>
                    <th className="px-4 py-3">Queries · Blocked</th>
                    <th className="px-4 py-3 text-right">Governance Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {overview.users.map((u) => {
                    const accountStatus = u.accountStatus || (u.isActive ? 'Active' : 'Blocked');
                    const isSelf = u.id === currentUser.id;
                    const isFellowAdmin =
                      u.role === 'Super Admin' || u.role === 'Admin' || u.role === 'Branch Admin';
                    const lockedFromBranchAdmin =
                      !isSuperAdmin &&
                      (Boolean(u.blockedBySuperAdmin) ||
                        u.branchId === 1 ||
                        (isFellowAdmin && !isSelf));

                    return (
                      <tr key={u.id} className="hover:bg-slate-50/70">
                        <td className="px-4 py-3">
                          <p className="font-medium text-slate-900">{u.fullName}</p>
                          <p className="text-[11px] text-slate-500">
                            {u.username ? `@${u.username} · ` : ''}
                            {u.email} ·{' '}
                            <span
                              className={
                                accountStatus === 'Active' && u.isActive
                                  ? 'text-emerald-700 font-medium'
                                  : accountStatus === 'Suspended'
                                    ? 'text-amber-700 font-medium'
                                    : 'text-rose-700 font-medium'
                              }
                            >
                              {u.isActive && accountStatus === 'Active' ? 'Active' : accountStatus}
                            </span>
                            {u.blockedBySuperAdmin && ' · Blocked by Main Admin'}
                          </p>
                        </td>
                        <td className="px-4 py-3">
                          <select
                            value={u.role}
                            disabled={isSelf || lockedFromBranchAdmin || Boolean(u.blockedBySuperAdmin)}
                            onChange={(e) => handleRoleChange(u, e.target.value)}
                            className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 disabled:bg-slate-50 disabled:text-slate-400"
                          >
                            <option value="User">User</option>
                            <option value="Branch User">Branch User</option>
                            <option value="Branch Admin">Branch Admin</option>
                            <option value="Admin">Admin</option>
                            {isSuperAdmin && <option value="Super Admin">Super Admin</option>}
                          </select>
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                          {(u.usedEpsilon ?? 0).toFixed(2)} / {(u.totalEpsilon ?? 5).toFixed(1)} ε
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                          {u.queryCount} · {u.blockedCount}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={lockedFromBranchAdmin || !u.isActive || savingAction}
                              onClick={() => handleGrantEpsilon(u)}
                              className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                            >
                              +2.0 ε
                            </button>
                            <button
                              type="button"
                              disabled={lockedFromBranchAdmin || !u.isActive || savingAction}
                              onClick={() =>
                                setPasscodeModalUser({
                                  id: u.id,
                                  email: u.email,
                                  name: u.fullName,
                                })
                              }
                              className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                            >
                              <KeyRound className="h-3 w-3" />
                              Set Passcode
                            </button>
                            {!isSelf && isSuperAdmin && (
                              accountStatus === 'Active' && u.isActive ? (
                                <>
                                  <button
                                    type="button"
                                    disabled={savingAction}
                                    onClick={() =>
                                      setReasonActionModal({
                                        title: 'Block Account Access',
                                        subtitle: `${u.fullName} (${u.email})`,
                                        description:
                                          'Immediately blocks sign-in, Google Sign-In, passcode recovery, and all active sessions until unblocked by the Main Administrator.',
                                        confirmLabel: 'Block Account',
                                        tone: 'rose',
                                        includeDuration: false,
                                        endpoint: `/api/admin/users/${u.id}/block`,
                                      })
                                    }
                                    className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                                  >
                                    <Ban className="h-3 w-3" />
                                    Block
                                  </button>
                                  <button
                                    type="button"
                                    disabled={savingAction}
                                    onClick={() =>
                                      setReasonActionModal({
                                        title: 'Suspend Account Access',
                                        subtitle: `${u.fullName} (${u.email})`,
                                        description:
                                          'Revokes existing sessions and suspends account access for the specified window.',
                                        confirmLabel: 'Suspend Account',
                                        tone: 'amber',
                                        includeDuration: true,
                                        endpoint: `/api/admin/users/${u.id}/suspend`,
                                      })
                                    }
                                    className="inline-flex items-center gap-1 rounded-md border border-amber-200 px-2.5 py-1 text-xs font-medium text-amber-800 hover:bg-amber-50 disabled:opacity-50"
                                  >
                                    <Clock className="h-3 w-3" />
                                    Suspend
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  disabled={savingAction}
                                  onClick={() => handleUnblockUserAccount(u)}
                                  className="inline-flex items-center gap-1 rounded-md border border-emerald-200 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50 disabled:opacity-50"
                                >
                                  <UserCheck className="h-3 w-3" />
                                  Unblock
                                </button>
                              )
                            )}
                            {!isSelf && !isSuperAdmin && (
                              <button
                                type="button"
                                disabled={lockedFromBranchAdmin || savingAction}
                                onClick={() => handleToggleActive(u)}
                                title={
                                  lockedFromBranchAdmin
                                    ? 'Restricted to Main Administrator'
                                    : undefined
                                }
                                className={`rounded-md border px-2.5 py-1 text-xs font-medium disabled:opacity-50 ${
                                  u.isActive
                                    ? 'border-rose-200 text-rose-700 hover:bg-rose-50'
                                    : 'border-emerald-200 text-emerald-700 hover:bg-emerald-50'
                                }`}
                              >
                                {u.isActive ? 'Deactivate' : 'Activate'}
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-700 shrink-0">
                  <Lock className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Server Admin Passcode — {overview?.branch?.name || currentUser.branchName} ({overview?.branch?.code || currentUser.branchCode})
                  </h3>
                  <p className="text-xs text-slate-500">
                    Unique to this branch for Admin Sign Up and account passcode recovery.{' '}
                    {dbPasscodeSet
                      ? `Branch passcode active${passcodeUpdatedAt ? ` (updated ${new Date(passcodeUpdatedAt).toLocaleString()})` : ''}.`
                      : envPasscodeActive
                        ? 'Environment fallback passcode active.'
                        : 'No Server Admin Passcode currently configured.'}
                  </p>
                </div>
              </div>
            </div>

            <form
              onSubmit={handleSaveServerAdminPasscode}
              className="flex flex-col gap-3 sm:flex-row sm:items-center"
            >
              <div className="relative flex-1 max-w-sm">
                <input
                  type={showServerPasscode ? 'text' : 'password'}
                  required
                  minLength={8}
                  value={newServerPasscode}
                  onChange={(e) => setNewServerPasscode(e.target.value)}
                  placeholder="Enter new Server Admin Passcode (min 8 chars)"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowServerPasscode((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                >
                  {showServerPasscode ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              </div>
              <button
                type="submit"
                disabled={savingAction}
                className="rounded-lg bg-[#0B1528] px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Rotate Server Admin Passcode
              </button>
              {dbPasscodeSet && (
                <button
                  type="button"
                  disabled={savingAction}
                  onClick={handleResetServerAdminPasscode}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                >
                  Reset to Server Default
                </button>
              )}
            </form>
          </div>
        </div>
      )}

      {tab === 'queries' && overview && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500">
              Latest 40 system-wide analytical evaluations (sensitive DP outputs remain private).
            </p>
            <button
              type="button"
              onClick={onOpenFullHistory}
              className="text-xs font-medium text-blue-600 hover:text-blue-700"
            >
              Open Full Query History →
            </button>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">ID · Operation</th>
                    <th className="px-4 py-3">Analyst</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Risk · Sim</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {overview.recentActivity.map((act) => (
                    <tr key={act.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-mono text-slate-900">
                          #{act.id} · {act.operationType}({act.targetAttribute})
                        </p>
                        <p className="text-[11px] text-slate-500">
                          {new Date(act.createdAt).toLocaleString()}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-slate-700">{act.userEmail}</td>
                      <td className="px-4 py-3">
                        <span
                          className={`font-medium ${
                            act.status === 'Allowed' ? 'text-emerald-700' : 'text-rose-700'
                          }`}
                        >
                          {act.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {act.riskScore} ({act.riskLevel}) · {Math.round(act.similarityScore * 100)}%
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => handleDeleteQuery(act.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'audit' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <div>
              <p className="text-xs font-semibold text-slate-900">
                Hash Chain Verification:{' '}
                <span className={verification?.valid ? 'text-emerald-700' : 'text-rose-700'}>
                  {verification?.valid
                    ? `Verified (${verification.verifiedRecords}/${verification.totalRecords} records)`
                    : verification?.failureReason || verification?.reason || 'Tampering detected'}
                </span>
              </p>
              <p className="text-[11px] text-slate-500">
                AES-256-GCM encrypted metadata envelopes linked with sequential SHA-256 digests.
              </p>
            </div>
            <button
              type="button"
              onClick={handleVerifyAuditChain}
              className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
            >
              Verify Hash Chain
            </button>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-3">ID · Action</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Envelope & Digest</th>
                    <th className="px-4 py-3">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-mono font-medium text-slate-900">
                          #{log.id} · {log.action}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-slate-700">{log.userEmail || 'system'}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-500">
                        <div>{log.encryptedEnvelopePreview}</div>
                        <div>sha256:{log.currentHash.slice(0, 16)}…</div>
                      </td>
                      <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'branches-db' && (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-700 shrink-0">
                  <Database className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Database Connection Option
                  </h3>
                  <p className="text-xs text-slate-500">
                    {dbStatus?.engine || 'Python SQLite WAL'} · Active File:{' '}
                    <span className="font-mono text-slate-800">{dbStatus?.fileName || 'leaklock.db'}</span> ·{' '}
                    {dbStatus?.branchCount ?? branches.length} branch(es) · {dbStatus?.userCount ?? 0} user(s)
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={savingAction}
                onClick={handleTestDbConnection}
                className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
              >
                Test Connection
              </button>
            </div>

            <form
              onSubmit={handleConnectDatabase}
              className="flex flex-col gap-3 sm:flex-row sm:items-center"
            >
              <input
                type="text"
                required
                value={dbFileNameInput}
                onChange={(e) => setDbFileNameInput(e.target.value)}
                placeholder="leaklock.db"
                className="flex-1 max-w-sm rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={savingAction}
                className="rounded-lg bg-[#0B1528] px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Connect Database File
              </button>
            </form>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-700 shrink-0">
                  <Building2 className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Multi-Branch Isolation & Provisioning
                  </h3>
                  <p className="text-xs text-slate-500">
                    Each branch receives an isolated physical database, read-only query credentials, leakage threshold, and distinct Server Admin Passcode.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                  <input
                    type="text"
                    value={branchSearch}
                    onChange={(e) => setBranchSearch(e.target.value)}
                    placeholder="Filter branches..."
                    className="w-44 rounded-lg border border-slate-300 pl-8 pr-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                  />
                </div>
                <select
                  value={branchStatusFilter}
                  onChange={(e) => setBranchStatusFilter(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  <option value="ALL">All Status</option>
                  <option value="ACTIVE">Active</option>
                  <option value="INACTIVE">Inactive</option>
                </select>
              </div>
            </div>

            {isSuperAdmin && (
              <form onSubmit={handleCreateBranch} className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <input
                  type="text"
                  required
                  value={newBranchName}
                  onChange={(e) => setNewBranchName(e.target.value)}
                  placeholder="Branch Name (e.g. Bengaluru Branch)"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <input
                  type="text"
                  value={newBranchCode}
                  onChange={(e) => setNewBranchCode(e.target.value)}
                  placeholder="Branch Code (e.g. blr-branch)"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newBranchPasscode}
                  onChange={(e) => setNewBranchPasscode(e.target.value)}
                  placeholder="Unique Server Admin Passcode"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                />
                <div className="flex gap-2">
                  <input
                    type="number"
                    min={10}
                    max={100}
                    step={1}
                    value={newBranchThreshold}
                    onChange={(e) => setNewBranchThreshold(e.target.value)}
                    title="Leakage Alert Threshold (10-100)"
                    placeholder="Threshold"
                    className="w-24 rounded-lg border border-slate-300 px-2.5 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={savingAction}
                    className="flex-1 rounded-lg bg-[#2563EB] px-3 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60 whitespace-nowrap"
                  >
                    Create Branch
                  </button>
                </div>
              </form>
            )}

            <div className="overflow-x-auto rounded-lg border border-slate-200">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Branch</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Isolated DB & User</th>
                    <th className="px-4 py-2.5">Users · Datasets</th>
                    <th className="px-4 py-2.5">Queries · Blocked</th>
                    <th className="px-4 py-2.5">Threshold</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredBranches.map((b) => {
                    const isMain = b.id === 1 || b.code === 'main';
                    const isCurrent = b.id === currentUser.branchId;
                    const branchStatus = b.status || (b.isActive ? 'Active' : 'Blocked');
                    return (
                      <tr key={b.id} className="hover:bg-slate-50/70">
                        <td className="px-4 py-2.5">
                          <p className="font-medium text-slate-900">
                            {b.name} <span className="font-mono text-slate-500">({b.code})</span>
                          </p>
                          <p className="text-[11px] text-slate-500">
                            {b.adminEmails || b.primaryAdminEmail
                              ? `Admin(s): ${b.adminEmails || b.primaryAdminEmail}`
                              : 'No branch admin assigned'}
                          </p>
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`font-medium ${
                              branchStatus === 'Active'
                                ? 'text-emerald-700'
                                : branchStatus === 'Suspended'
                                  ? 'text-amber-700'
                                  : 'text-rose-700'
                            }`}
                          >
                            {branchStatus}
                          </span>
                          <p className="text-[11px] text-slate-500">
                            {b.dbAccessEnabled === false ? 'DB Disabled' : 'DB Enabled'}
                            {b.apiCredentialsRevoked ? ' · Creds Revoked' : ''}
                          </p>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600">
                          <div>{b.dbConnectionName}</div>
                          <div className="text-slate-400">{b.dbUser || `ll_branch_${b.id}_ro`}</div>
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums text-slate-700">
                          {b.userCount} · {b.datasetCount ?? 0}
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums text-slate-700">
                          {b.totalQueries ?? 0} · {b.blockedQueries ?? 0}
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums text-slate-700">
                          {b.leakageThreshold ?? 75} / 100
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                            {isSuperAdmin && (
                              <button
                                type="button"
                                disabled={savingAction}
                                onClick={() => handleViewBranch(b)}
                                className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                              >
                                <Eye className="h-3 w-3" />
                                View
                              </button>
                            )}
                            {isSuperAdmin && (
                              (activeBranchId ?? currentUser.branchId) === b.id ? (
                                <span className="inline-flex items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2 py-1 text-[11px] font-medium text-blue-700">
                                  <Check className="h-3 w-3" />
                                  Accessing
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  disabled={savingAction}
                                  onClick={() => {
                                    onSelectBranch?.(b.id);
                                    setNotice(`Switched active branch access to "${b.name}" (${b.code}).`);
                                  }}
                                  className="inline-flex items-center gap-1 rounded-md border border-blue-200 bg-blue-50/70 px-2 py-1 text-xs font-medium text-blue-700 hover:bg-blue-100 disabled:opacity-60"
                                >
                                  <ExternalLink className="h-3 w-3" />
                                  Access
                                </button>
                              )
                            )}
                            {isSuperAdmin && (
                              <button
                                type="button"
                                disabled={savingAction}
                                onClick={() => openEditBranch(b)}
                                className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                              >
                                <Pencil className="h-3 w-3" />
                                Edit
                              </button>
                            )}
                            {isMain ? (
                              <span className="text-[11px] text-slate-400 px-1">Default</span>
                            ) : isCurrent ? (
                              <span className="text-[11px] text-slate-400 px-1">Current</span>
                            ) : isSuperAdmin ? (
                              <>
                                {branchStatus === 'Active' ? (
                                  <>
                                    <button
                                      type="button"
                                      disabled={savingAction}
                                      onClick={() =>
                                        setReasonActionModal({
                                          title: 'Block Branch Access',
                                          subtitle: `${b.name} (${b.code})`,
                                          description:
                                            'All users in this branch lose access immediately, API requests are rejected, and application DB access is disabled while data stays safely stored.',
                                          confirmLabel: 'Block Branch',
                                          tone: 'rose',
                                          includeDuration: false,
                                          endpoint: `/api/admin/branches/${b.id}/block`,
                                        })
                                      }
                                      className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
                                    >
                                      <Ban className="h-3 w-3" />
                                      Block
                                    </button>
                                    <button
                                      type="button"
                                      disabled={savingAction}
                                      onClick={() =>
                                        setReasonActionModal({
                                          title: 'Temporarily Suspend Branch',
                                          subtitle: `${b.name} (${b.code})`,
                                          description:
                                            'Suspends all user sessions and disables branch database access until the suspension window ends or you restore the branch.',
                                          confirmLabel: 'Suspend Branch',
                                          tone: 'amber',
                                          includeDuration: true,
                                          endpoint: `/api/admin/branches/${b.id}/suspend`,
                                        })
                                      }
                                      className="inline-flex items-center gap-1 rounded-md border border-amber-200 px-2 py-1 text-xs font-medium text-amber-800 hover:bg-amber-50 disabled:opacity-60"
                                    >
                                      <Clock className="h-3 w-3" />
                                      Suspend
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={savingAction}
                                    onClick={() => handleUnblockBranch(b)}
                                    className="inline-flex items-center gap-1 rounded-md border border-emerald-200 px-2 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50 disabled:opacity-60"
                                  >
                                    <CheckCircle2 className="h-3 w-3" />
                                    Unblock
                                  </button>
                                )}
                                <button
                                  type="button"
                                  disabled={savingAction}
                                  onClick={() => {
                                    setError(null);
                                    setDeleteBranchPasscode('');
                                    setDeleteBranchConfirmCode('');
                                    setDeleteBranchReason('');
                                    setShowDeleteBranchPasscode(false);
                                    setDeleteBranchModal(b);
                                  }}
                                  className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                  Delete
                                </button>
                              </>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'admins' && isSuperAdmin && (
        <SuperAdminAdminsTab
          admins={admins}
          branches={branches}
          currentUserId={currentUser.id}
          savingAction={savingAction}
          onOpenCreateAdmin={() => setShowCreateAdminModal(true)}
          onViewAdmin={handleViewAdmin}
          onEditAdmin={(admin) => setEditAdminModal(admin)}
          onBlockAdmin={(admin) =>
            setReasonActionModal({
              title: 'Block Branch Administrator',
              subtitle: `${admin.fullName} (${admin.email})`,
              description:
                'Revokes all active sessions and JWT refresh tokens immediately, prevents login, and rejects protected API calls while keeping the branch database intact.',
              confirmLabel: 'Block Administrator',
              tone: 'rose',
              includeDuration: false,
              endpoint: `/api/admin/admins/${admin.id}/block`,
            })
          }
          onSuspendAdmin={(admin) =>
            setReasonActionModal({
              title: 'Temporarily Suspend Administrator',
              subtitle: `${admin.fullName} (${admin.email})`,
              description:
                'Revokes existing sessions and suspends administrator access for the specified window.',
              confirmLabel: 'Suspend Administrator',
              tone: 'amber',
              includeDuration: true,
              endpoint: `/api/admin/admins/${admin.id}/suspend`,
            })
          }
          onUnblockAdmin={handleUnblockAdmin}
          onDeleteAdmin={(admin) => {
            setDeleteAdminError(null);
            setDeleteAdminModal(admin);
          }}
        />
      )}

      {passcodeModalUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900">
                  Set User Passcode
                </h3>
                <p className="text-xs text-slate-500">
                  {passcodeModalUser.name} ({passcodeModalUser.email})
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPasscodeModalUser(null)}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSetUserPasscode} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  New Account Passcode
                </label>
                <div className="relative">
                  <input
                    type={showTargetPasscode ? 'text' : 'password'}
                    required
                    value={targetUserPasscode}
                    onChange={(e) => setTargetUserPasscode(e.target.value)}
                    placeholder="Minimum 8 chars (A-Z, a-z, 0-9)"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowTargetPasscode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  >
                    {showTargetPasscode ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setPasscodeModalUser(null)}
                  className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingAction}
                  className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
                >
                  {savingAction ? 'Updating...' : 'Save Passcode'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {deleteBranchModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900">
                  Super Admin Authorization — Permanently Delete Branch
                </h3>
                <p className="text-xs text-slate-500">
                  {deleteBranchModal.name} ({deleteBranchModal.code}) · {deleteBranchModal.dbConnectionName}
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setDeleteBranchModal(null);
                  setDeleteBranchPasscode('');
                  setDeleteBranchConfirmCode('');
                  setDeleteBranchReason('');
                  setError(null);
                }}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800 space-y-1">
              <p className="font-semibold">Destructive Database Lifecycle Warning</p>
              <p>
                LeakLock will revoke all branch credentials, create and SHA-256 verify a full JSON backup of{' '}
                {deleteBranchModal.dbConnectionName}, delete the branch database and user, deactivate{' '}
                {deleteBranchModal.userCount ?? 0} account(s), and preserve immutable SHA-256 audit records.
              </p>
            </div>

            {error && (
              <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleDeleteBranch} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Type <span className="font-mono text-rose-700">{deleteBranchModal.code}</span> to confirm deletion
                </label>
                <input
                  type="text"
                  required
                  value={deleteBranchConfirmCode}
                  onChange={(e) => setDeleteBranchConfirmCode(e.target.value)}
                  placeholder={deleteBranchModal.code}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-rose-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Main Admin Login Passcode or Server Passcode
                </label>
                <div className="relative">
                  <input
                    type={showDeleteBranchPasscode ? 'text' : 'password'}
                    required
                    autoComplete="off"
                    value={deleteBranchPasscode}
                    onChange={(e) => setDeleteBranchPasscode(e.target.value)}
                    placeholder="Enter passcode to authorize deletion"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-xs text-slate-900 focus:border-rose-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowDeleteBranchPasscode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  >
                    {showDeleteBranchPasscode ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Audit Reason</label>
                <input
                  type="text"
                  required
                  value={deleteBranchReason}
                  onChange={(e) => setDeleteBranchReason(e.target.value)}
                  placeholder="Compliance / decommissioning reason..."
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-rose-500 focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => {
                    setDeleteBranchModal(null);
                    setDeleteBranchPasscode('');
                    setDeleteBranchConfirmCode('');
                    setDeleteBranchReason('');
                  }}
                  className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingAction}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700 disabled:opacity-60"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {savingAction ? 'Backing up & Deleting...' : 'Backup & Delete Branch'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {editBranchModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900">
                  Edit Branch Governance
                </h3>
                <p className="text-xs text-slate-500">
                  {editBranchModal.name} ({editBranchModal.code}) · {editBranchModal.dbConnectionName}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditBranchModal(null)}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleUpdateBranch} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Branch Name</label>
                <input
                  type="text"
                  required
                  value={editBranchName}
                  onChange={(e) => setEditBranchName(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Leakage Alert Threshold (10 – 100)
                </label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  step={1}
                  required
                  value={editBranchThreshold}
                  onChange={(e) => setEditBranchThreshold(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                />
              </div>

              {editBranchModal.id !== 1 && editBranchModal.id !== currentUser.branchId && (
                <label className="flex items-center justify-between rounded-lg border border-slate-200 px-3 py-2 text-xs">
                  <span className="font-medium text-slate-700">Branch Active Status</span>
                  <input
                    type="checkbox"
                    checked={editBranchActive}
                    onChange={(e) => setEditBranchActive(e.target.checked)}
                    className="h-4 w-4 accent-blue-600"
                  />
                </label>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Assign Branch Admin by Email (optional)
                </label>
                <input
                  type="email"
                  value={editBranchAdminEmail}
                  onChange={(e) => setEditBranchAdminEmail(e.target.value)}
                  placeholder="existing.user@org.com"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setEditBranchModal(null)}
                  className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingAction}
                  className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
                >
                  {savingAction ? 'Saving...' : 'Save Branch Settings'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {showCreateAdminModal && (
        <CreateAdminModal
          branches={branches}
          savingAction={savingAction}
          onClose={() => setShowCreateAdminModal(false)}
          onSubmit={handleCreateAdmin}
        />
      )}

      {editAdminModal && (
        <EditAdminModal
          admin={editAdminModal}
          branches={branches}
          savingAction={savingAction}
          onClose={() => setEditAdminModal(null)}
          onSubmit={handleUpdateAdmin}
        />
      )}

      {adminDetailModal && (
        <AdminDetailModal
          detail={adminDetailModal}
          savingAction={savingAction}
          onClose={() => setAdminDetailModal(null)}
          onRevokeSessions={handleRevokeAdminSessions}
          onResetPassword={handleResetAdminPassword}
        />
      )}

      {deleteAdminModal && (
        <DeleteAdminModal
          admin={deleteAdminModal}
          candidateAdmins={admins}
          error={deleteAdminError}
          savingAction={savingAction}
          onClose={() => setDeleteAdminModal(null)}
          onConfirm={handleConfirmDeleteAdmin}
        />
      )}

      {branchDetailModal && (
        <BranchDetailModal
          detail={branchDetailModal}
          savingAction={savingAction}
          onClose={() => setBranchDetailModal(null)}
          onToggleDbAccess={handleToggleBranchDbAccess}
          onRotateCredentials={handleRotateBranchCredentials}
          onRevokeCredentials={(branchId) =>
            setReasonActionModal({
              title: 'Revoke Branch API & Database Credentials',
              subtitle: `${branchDetailModal.branch.name} (${branchDetailModal.branch.code})`,
              description:
                'Clears stored encrypted branch database credentials, increments the API key version, and terminates all active sessions for this branch.',
              confirmLabel: 'Revoke Credentials',
              tone: 'rose',
              includeDuration: false,
              method: 'POST',
              endpoint: `/api/admin/branches/${branchId}/revoke-credentials`,
              refreshBranchDetailId: branchId,
            })
          }
        />
      )}

      {reasonActionModal && (
        <ActionReasonModal
          title={reasonActionModal.title}
          subtitle={reasonActionModal.subtitle}
          description={reasonActionModal.description}
          confirmLabel={reasonActionModal.confirmLabel}
          tone={reasonActionModal.tone}
          includeDuration={reasonActionModal.includeDuration}
          savingAction={savingAction}
          onClose={() => setReasonActionModal(null)}
          onConfirm={handleConfirmReasonAction}
        />
      )}
    </div>
  );
}
