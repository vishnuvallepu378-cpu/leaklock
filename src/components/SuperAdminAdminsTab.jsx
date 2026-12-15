import { useState } from 'react';
import {
  Ban,
  Clock,
  Eye,
  KeyRound,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  Trash2,
  UserCheck,
} from 'lucide-react';

export function SuperAdminAdminsTab({
  admins,
  branches,
  currentUserId,
  savingAction,
  onOpenCreateAdmin,
  onViewAdmin,
  onEditAdmin,
  onBlockAdmin,
  onUnblockAdmin,
  onSuspendAdmin,
  onDeleteAdmin,
}) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const filtered = (admins || []).filter((a) => {
    const q = search.trim().toLowerCase();
    const matchesQuery =
      !q ||
      a.fullName.toLowerCase().includes(q) ||
      a.email.toLowerCase().includes(q) ||
      String(a.branchName || '').toLowerCase().includes(q) ||
      String(a.branchCode || '').toLowerCase().includes(q);
    const matchesStatus =
      statusFilter === 'ALL' ||
      String(a.accountStatus || (a.isActive ? 'Active' : 'Blocked')).toUpperCase() === statusFilter;
    return matchesQuery && matchesStatus;
  });

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Centralized Branch Administrator Directory
            </h3>
            <p className="text-xs text-slate-500">
              Manage branch administrator accounts, sessions, passwords, temporary suspensions, blocks, and ownership transfers.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search admins or branch..."
                className="w-48 rounded-lg border border-slate-300 pl-8 pr-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
            >
              <option value="ALL">All Status</option>
              <option value="ACTIVE">Active</option>
              <option value="BLOCKED">Blocked</option>
              <option value="SUSPENDED">Suspended</option>
            </select>
            <button
              type="button"
              onClick={onOpenCreateAdmin}
              disabled={savingAction || !branches?.length}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
            >
              <Plus className="h-3.5 w-3.5" />
              New Branch Admin
            </button>
          </div>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-200">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Administrator</th>
                <th className="px-4 py-2.5">Role & Branch</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Sessions · Last Login</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No branch administrators match the current filter.
                  </td>
                </tr>
              ) : (
                filtered.map((admin) => {
                  const status = admin.accountStatus || (admin.isActive ? 'Active' : 'Blocked');
                  const isSelf = admin.id === currentUserId;
                  return (
                    <tr key={admin.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-2.5">
                        <p className="font-medium text-slate-900">
                          {admin.fullName}{' '}
                          {isSelf && <span className="font-mono text-[10px] text-blue-600">(You)</span>}
                        </p>
                        <p className="text-[11px] text-slate-500">
                          @{admin.username} · {admin.email}
                        </p>
                      </td>
                      <td className="px-4 py-2.5">
                        <p className="font-medium text-slate-800">{admin.role}</p>
                        <p className="font-mono text-[11px] text-slate-500">
                          {admin.branchName} ({admin.branchCode})
                        </p>
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`font-medium ${
                            status === 'Active'
                              ? 'text-emerald-700'
                              : status === 'Suspended'
                                ? 'text-amber-700'
                                : 'text-rose-700'
                          }`}
                        >
                          {status}
                        </span>
                        {admin.suspendedUntil && status === 'Suspended' && (
                          <p className="text-[11px] text-slate-500">
                            Until {new Date(admin.suspendedUntil).toLocaleString()}
                          </p>
                        )}
                        {admin.statusReason && status !== 'Active' && (
                          <p className="max-w-[200px] truncate text-[11px] text-slate-500" title={admin.statusReason}>
                            {admin.statusReason}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600">
                        <div>{admin.activeSessions ?? 0} active session(s)</div>
                        <div className="text-slate-400">
                          {admin.lastLoginAt ? new Date(admin.lastLoginAt).toLocaleString() : 'Never signed in'}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={savingAction}
                            onClick={() => onViewAdmin(admin)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                          >
                            <Eye className="h-3 w-3" />
                            View
                          </button>
                          <button
                            type="button"
                            disabled={savingAction}
                            onClick={() => onEditAdmin(admin)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                          >
                            <Pencil className="h-3 w-3" />
                            Edit
                          </button>
                          {!isSelf && (
                            <>
                              {status === 'Active' ? (
                                <>
                                  <button
                                    type="button"
                                    disabled={savingAction}
                                    onClick={() => onBlockAdmin(admin)}
                                    className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
                                  >
                                    <Ban className="h-3 w-3" />
                                    Block
                                  </button>
                                  <button
                                    type="button"
                                    disabled={savingAction}
                                    onClick={() => onSuspendAdmin(admin)}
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
                                  onClick={() => onUnblockAdmin(admin)}
                                  className="inline-flex items-center gap-1 rounded-md border border-emerald-200 px-2 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50 disabled:opacity-60"
                                >
                                  <UserCheck className="h-3 w-3" />
                                  Unblock
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={savingAction}
                                onClick={() => onDeleteAdmin(admin)}
                                className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
                              >
                                <Trash2 className="h-3 w-3" />
                                Delete
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600 flex items-center gap-2">
        <ShieldAlert className="h-4 w-4 shrink-0 text-slate-500" />
        <span>
          Blocking or suspending an administrator revokes active sessions and JWT refresh tokens immediately while keeping branch databases untouched. Click <KeyRound className="inline h-3 w-3 mx-0.5" /> <strong>View</strong> to reset passwords, inspect login/activity history, or revoke sessions individually.
        </span>
      </div>
    </div>
  );
}
