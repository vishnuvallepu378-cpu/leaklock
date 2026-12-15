import { useState } from 'react';
import {
  AlertCircle,
  Ban,
  Clock,
  Database,
  KeyRound,
  LogOut,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';

export function CreateAdminModal({ branches, savingAction, onClose, onSubmit }) {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [branchId, setBranchId] = useState(String(branches[0]?.id || 1));
  const [role, setRole] = useState('Branch Admin');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">Create Branch Administrator</h3>
            <p className="text-xs text-slate-500">Provision a dedicated administrator account assigned to a branch.</p>
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSubmit({ fullName, email, username, password, branchId: Number(branchId), role });
          }}
          className="space-y-3"
        >
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="e.g. Priya Sharma"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@branch.org"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Username (optional)</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="priya_admin"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Assigned Branch</label>
              <select
                value={branchId}
                onChange={(e) => setBranchId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                {branches.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name} ({b.code})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Role</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                <option value="Branch Admin">Branch Admin</option>
                <option value="Admin">Admin</option>
                <option value="Super Admin">Super Admin</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Initial Password</label>
            <input
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Min 8 chars (A-Z, a-z, 0-9)"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingAction}
              className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
            >
              {savingAction ? 'Creating...' : 'Create Administrator'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function EditAdminModal({ admin, branches, savingAction, onClose, onSubmit }) {
  const [fullName, setFullName] = useState(admin.fullName || '');
  const [email, setEmail] = useState(admin.email || '');
  const [username, setUsername] = useState(admin.username || '');
  const [branchId, setBranchId] = useState(String(admin.branchId || 1));
  const [role, setRole] = useState(admin.role || 'Branch Admin');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">Edit Administrator Details</h3>
            <p className="text-xs text-slate-500">{admin.email}</p>
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSubmit({ id: admin.id, fullName, email, username, branchId: Number(branchId), role });
          }}
          className="space-y-3"
        >
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Assigned Branch</label>
              <select
                value={branchId}
                onChange={(e) => setBranchId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                {branches.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name} ({b.code})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Role</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                <option value="Branch Admin">Branch Admin</option>
                <option value="Admin">Admin</option>
                <option value="Super Admin">Super Admin</option>
              </select>
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingAction}
              className="rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
            >
              {savingAction ? 'Saving...' : 'Save Changes'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function AdminDetailModal({ detail, savingAction, onClose, onRevokeSessions, onResetPassword }) {
  const [newPassword, setNewPassword] = useState('');
  const [resetReason, setResetReason] = useState('');
  const admin = detail.admin;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-5">
        <div className="flex items-start justify-between border-b border-slate-100 pb-3">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">
              Administrator Profile & Security Telemetry
            </h3>
            <p className="text-xs text-slate-500">
              {admin.fullName} ({admin.email}) · {admin.role} · {admin.branchName} ({admin.branchCode})
            </p>
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Account Status</p>
            <p className="mt-1 font-semibold text-slate-900">{admin.accountStatus}</p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Auth Provider</p>
            <p className="mt-1 font-mono font-semibold text-slate-900">{admin.authProvider}</p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Active Sessions</p>
            <p className="mt-1 font-mono font-semibold text-slate-900">
              {(detail.sessions || []).filter((s) => s.active).length}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Branch DB</p>
            <p className="mt-1 font-mono text-[11px] font-semibold text-slate-900 truncate">{admin.dbConnectionName}</p>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-xs font-semibold text-slate-900">Reset Administrator Password</h4>
            <button
              type="button"
              disabled={savingAction}
              onClick={() => onRevokeSessions(admin.id)}
              className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
            >
              <LogOut className="h-3 w-3" />
              Revoke All Sessions & Refresh Tokens
            </button>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onResetPassword(admin.id, newPassword, resetReason);
              setNewPassword('');
              setResetReason('');
            }}
            className="grid grid-cols-1 gap-2 sm:grid-cols-3"
          >
            <input
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="New Password (A-Z, a-z, 0-9)"
              className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
            <input
              type="text"
              value={resetReason}
              onChange={(e) => setResetReason(e.target.value)}
              placeholder="Reason (audit log)"
              className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={savingAction}
              className="inline-flex items-center justify-center gap-1 rounded-lg bg-[#0B1528] px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              <KeyRound className="h-3 w-3" />
              Reset Password
            </button>
          </form>
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-slate-900">Login Sessions & Refresh Tokens</h4>
          <div className="max-h-40 overflow-y-auto rounded-lg border border-slate-200">
            <table className="w-full text-left text-[11px]">
              <thead className="bg-slate-50 text-slate-500">
                <tr>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">IP Address</th>
                  <th className="px-3 py-2">Created</th>
                  <th className="px-3 py-2">Expires / Revoked</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(detail.sessions || []).length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-3 py-3 text-center text-slate-500">
                      No login sessions recorded yet.
                    </td>
                  </tr>
                ) : (
                  detail.sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="px-3 py-2 font-medium">
                        <span className={s.active ? 'text-emerald-700' : 'text-slate-500'}>
                          {s.active ? 'Active' : s.revokedAt ? 'Revoked' : 'Expired'}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-700">{s.ipAddress || 'unknown'}</td>
                      <td className="px-3 py-2 text-slate-600">{new Date(s.createdAt).toLocaleString()}</td>
                      <td className="px-3 py-2 text-slate-600">
                        {s.revokedAt ? `Revoked ${new Date(s.revokedAt).toLocaleString()}` : new Date(s.expiresAt).toLocaleString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-slate-900">Administrator Login & Audit Activity</h4>
          <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-200">
            <table className="w-full text-left text-[11px]">
              <thead className="bg-slate-50 text-slate-500">
                <tr>
                  <th className="px-3 py-2">Action</th>
                  <th className="px-3 py-2">Outcome / Reason</th>
                  <th className="px-3 py-2">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(detail.activityHistory || []).length === 0 ? (
                  <tr>
                    <td colSpan={3} className="px-3 py-3 text-center text-slate-500">
                      No audit activity recorded for this administrator.
                    </td>
                  </tr>
                ) : (
                  detail.activityHistory.map((log) => (
                    <tr key={log.id}>
                      <td className="px-3 py-2 font-mono font-medium text-slate-900">{log.action}</td>
                      <td className="px-3 py-2 text-slate-600">
                        {log.summary?.reason || log.outcome || 'Logged'}
                      </td>
                      <td className="px-3 py-2 text-slate-500">{new Date(log.timestamp).toLocaleString()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ActionReasonModal({
  title,
  subtitle,
  description,
  confirmLabel,
  tone = 'amber',
  includeDuration = false,
  savingAction,
  onClose,
  onConfirm,
}) {
  const [reason, setReason] = useState('');
  const [durationHours, setDurationHours] = useState('24');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">{title}</h3>
            <p className="text-xs text-slate-500">{subtitle}</p>
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs leading-relaxed text-slate-600">{description}</p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onConfirm({ reason, durationHours: Number(durationHours || 24) });
          }}
          className="space-y-3"
        >
          {includeDuration && (
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Suspension Duration (Hours)</label>
              <input
                type="number"
                min={1}
                max={8760}
                required
                value={durationHours}
                onChange={(e) => setDurationHours(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
          )}
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Audit Reason</label>
            <input
              type="text"
              required
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Enter compliance or security reason..."
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingAction}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white disabled:opacity-60 ${
                tone === 'rose' ? 'bg-rose-600 hover:bg-rose-700' : 'bg-amber-600 hover:bg-amber-700'
              }`}
            >
              {includeDuration ? <Clock className="h-3.5 w-3.5" /> : <Ban className="h-3.5 w-3.5" />}
              {savingAction ? 'Applying...' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function DeleteAdminModal({ admin, candidateAdmins, error, savingAction, onClose, onConfirm }) {
  const [confirmText, setConfirmText] = useState('');
  const [reason, setReason] = useState('');
  const [reassignToAdminId, setReassignToAdminId] = useState('');

  const sameBranchOtherAdmins = candidateAdmins.filter(
    (a) => a.branchId === admin.branchId && a.id !== admin.id && a.accountStatus === 'Active'
  );
  const needsReassignment = admin.branchId !== 1 && sameBranchOtherAdmins.length === 0;
  const availableReplacements = candidateAdmins.filter((a) => a.id !== admin.id && a.accountStatus === 'Active');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-4">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">
              Permanently Delete Administrator
            </h3>
            <p className="text-xs text-slate-500">
              {admin.fullName} ({admin.email}) · {admin.branchName}
            </p>
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800 space-y-1">
          <p className="font-semibold flex items-center gap-1.5">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            Irreversible Login Removal
          </p>
          <p>
            All active sessions and refresh tokens will be revoked, login credentials removed, and central SHA-256 audit records preserved.
          </p>
        </div>

        {error && (
          <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
            <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onConfirm({
              adminId: admin.id,
              confirmText,
              reason,
              reassignToAdminId: reassignToAdminId ? Number(reassignToAdminId) : null,
            });
          }}
          className="space-y-3"
        >
          {needsReassignment && (
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Transfer Branch Ownership (Required — sole active admin of {admin.branchName})
              </label>
              <select
                required
                value={reassignToAdminId}
                onChange={(e) => setReassignToAdminId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                <option value="">Select replacement administrator...</option>
                {availableReplacements.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.fullName} ({a.email} · {a.branchName})
                  </option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Type <span className="font-mono text-rose-700">{admin.email}</span> to confirm
            </label>
            <input
              type="text"
              required
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              placeholder={admin.email}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-rose-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Audit Reason</label>
            <input
              type="text"
              required
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Reason for permanent removal..."
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-rose-500 focus:outline-none"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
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
              {savingAction ? 'Deleting...' : 'Confirm Delete Admin'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function BranchDetailModal({
  detail,
  savingAction,
  onClose,
  onToggleDbAccess,
  onRevokeCredentials,
  onRotateCredentials,
}) {
  const b = detail.branch;
  const isMain = b.id === 1 || b.code === 'main';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-200 bg-white p-6 shadow-xl space-y-5">
        <div className="flex items-start justify-between border-b border-slate-100 pb-3">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">
              Branch Infrastructure & Security Status — {b.name} ({b.code})
            </h3>
            <p className="text-xs text-slate-500">
              Database: {b.dbConnectionName} · Read-Only User: {b.dbUser} · API Key v{b.apiKeyVersion}
            </p>
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Branch Status</p>
            <p className="mt-1 font-semibold text-slate-900">{b.status}</p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Database Access</p>
            <p className={`mt-1 font-semibold ${b.dbAccessEnabled ? 'text-emerald-700' : 'text-rose-700'}`}>
              {b.dbAccessEnabled ? 'Enabled' : 'Disabled'}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">API / DB Credentials</p>
            <p className={`mt-1 font-semibold ${b.apiCredentialsRevoked ? 'text-rose-700' : 'text-emerald-700'}`}>
              {b.apiCredentialsRevoked ? 'Revoked' : 'Active'}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <p className="text-slate-500">Leakage Threshold</p>
            <p className="mt-1 font-mono font-semibold text-slate-900">{b.leakageThreshold} / 100</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
          <button
            type="button"
            disabled={savingAction}
            onClick={() => onToggleDbAccess(b.id, !b.dbAccessEnabled)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium disabled:opacity-60 ${
              b.dbAccessEnabled
                ? 'border-amber-200 bg-white text-amber-800 hover:bg-amber-50'
                : 'border-emerald-200 bg-white text-emerald-700 hover:bg-emerald-50'
            }`}
          >
            <Database className="h-3.5 w-3.5" />
            {b.dbAccessEnabled ? 'Disable Database Access' : 'Enable Database Access'}
          </button>

          {!isMain && (
            b.apiCredentialsRevoked ? (
              <button
                type="button"
                disabled={savingAction}
                onClick={() => onRotateCredentials(b.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-white px-3 py-1.5 text-xs font-medium text-emerald-700 hover:bg-emerald-50 disabled:opacity-60"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Rotate & Restore API Credentials
              </button>
            ) : (
              <button
                type="button"
                disabled={savingAction}
                onClick={() => onRevokeCredentials(b.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
              >
                <KeyRound className="h-3.5 w-3.5" />
                Revoke Branch API Credentials
              </button>
            )
          )}
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-slate-900">Branch Administrators ({detail.admins?.length || 0})</h4>
          <div className="rounded-lg border border-slate-200 divide-y divide-slate-100 text-xs">
            {(detail.admins || []).length === 0 ? (
              <p className="p-3 text-slate-500">No administrators assigned to this branch.</p>
            ) : (
              detail.admins.map((a) => (
                <div key={a.id} className="flex items-center justify-between px-3 py-2">
                  <span>
                    <strong className="text-slate-900">{a.fullName}</strong> ({a.email})
                  </span>
                  <span className="font-mono text-[11px] text-slate-600">
                    {a.role} · {a.accountStatus}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-slate-900">Recent Branch Query Activity</h4>
          <div className="max-h-40 overflow-y-auto rounded-lg border border-slate-200">
            <table className="w-full text-left text-[11px]">
              <thead className="bg-slate-50 text-slate-500">
                <tr>
                  <th className="px-3 py-2">Operation</th>
                  <th className="px-3 py-2">Analyst</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(detail.recentQueries || []).length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-3 py-3 text-center text-slate-500">
                      No recent queries recorded for this branch.
                    </td>
                  </tr>
                ) : (
                  detail.recentQueries.map((q) => (
                    <tr key={q.id}>
                      <td className="px-3 py-2 font-mono text-slate-900">
                        {q.operationType}({q.targetAttribute})
                      </td>
                      <td className="px-3 py-2 text-slate-700">{q.userEmail}</td>
                      <td className="px-3 py-2 font-medium">{q.status}</td>
                      <td className="px-3 py-2 font-mono text-slate-600">{q.riskScore}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {(detail.backups || []).length > 0 && (
          <div className="space-y-2">
            <h4 className="text-xs font-semibold text-slate-900">Verified Branch Backups</h4>
            <div className="rounded-lg border border-slate-200 divide-y divide-slate-100 text-[11px] font-mono">
              {detail.backups.map((bk) => (
                <div key={bk.id} className="px-3 py-2 flex items-center justify-between gap-2">
                  <span className="truncate">{bk.backupPath} ({bk.rowCount} rows)</span>
                  <span className="text-emerald-700">sha256:{bk.checksumSha256.slice(0, 12)}…</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
