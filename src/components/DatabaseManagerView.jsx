import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Database,
  FileSpreadsheet,
  Plus,
  Search,
  Table2,
  Upload,
} from 'lucide-react';
import { apiFetch, isAdminRole } from '../api/client.js';

export function DatabaseManagerView({ user }) {
  const canManageSchema = isAdminRole(user.role);
  const [dbInfo, setDbInfo] = useState(null);
  const [tables, setTables] = useState([]);
  const [selectedTable, setSelectedTable] = useState('employees');
  const [tableData, setTableData] = useState(null);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);

  const [uploadTableName, setUploadTableName] = useState('');
  const [uploadDisplayName, setUploadDisplayName] = useState('');
  const [csvContent, setCsvContent] = useState('');

  const [newTableName, setNewTableName] = useState('');
  const [newColumns, setNewColumns] = useState([
    { name: 'category', type: 'TEXT' },
    { name: 'amount', type: 'REAL' },
  ]);

  const [loading, setLoading] = useState(true);
  const [loadingRows, setLoadingRows] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const loadMetadata = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [infoRes, tablesRes] = await Promise.all([
        apiFetch('/api/branch/database-info'),
        apiFetch('/api/database/tables'),
      ]);
      setDbInfo(infoRes);
      const list = tablesRes.tables || [];
      setTables(list);
      if (list.length > 0 && !list.some((t) => t.tableName === selectedTable)) {
        setSelectedTable(list[0].tableName);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load branch database info.');
    } finally {
      setLoading(false);
    }
  }, [selectedTable]);

  const loadTableRecords = useCallback(async () => {
    if (!selectedTable) return;
    setLoadingRows(true);
    try {
      const params = new URLSearchParams({
        page: String(page),
        pageSize: '12',
      });
      if (search.trim()) params.set('search', search.trim());
      const res = await apiFetch(
        `/api/database/tables/${encodeURIComponent(selectedTable)}?${params.toString()}`
      );
      setTableData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to read table records.');
    } finally {
      setLoadingRows(false);
    }
  }, [page, search, selectedTable]);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata]);

  useEffect(() => {
    void loadTableRecords();
  }, [loadTableRecords]);

  function handleCsvFilePick(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!uploadTableName) {
      const base = file.name
        .replace(/\.csv$/i, '')
        .toLowerCase()
        .replace(/[^a-z0-9_]+/g, '_')
        .replace(/^_+|_+$/g, '')
        .slice(0, 32);
      setUploadTableName(base || 'branch_dataset');
    }
    if (!uploadDisplayName) {
      setUploadDisplayName(file.name.replace(/\.csv$/i, ''));
    }
    const reader = new FileReader();
    reader.onload = () => setCsvContent(String(reader.result || ''));
    reader.readAsText(file);
  }

  async function handleUploadCsv(e) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch('/api/database/upload', {
        method: 'POST',
        body: JSON.stringify({
          tableName: uploadTableName,
          displayName: uploadDisplayName || uploadTableName,
          csvContent,
        }),
      });
      setNotice(`Imported ${res.rowCount} rows into isolated branch table "${res.tableName}".`);
      setUploadTableName('');
      setUploadDisplayName('');
      setCsvContent('');
      setSelectedTable(res.tableName);
      setPage(1);
      await loadMetadata();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSV upload failed.');
    } finally {
      setSaving(false);
    }
  }

  async function handleCreateTable(e) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch('/api/database/tables', {
        method: 'POST',
        body: JSON.stringify({
          tableName: newTableName,
          columns: newColumns,
        }),
      });
      setNotice(`Created isolated branch table "${res.tableName}".`);
      setNewTableName('');
      setSelectedTable(res.tableName);
      setPage(1);
      await loadMetadata();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create table.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Isolated Branch Database</p>
          <p className="mt-1.5 font-mono text-sm font-semibold text-slate-900 truncate">
            {dbInfo?.databaseName || `leaklock_branch_${user.branchId}.db`}
          </p>
          <p className="mt-1 text-[11px] text-emerald-700">
            {dbInfo?.connected ? 'Connected · Branch-Scoped' : 'Checking connection...'}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Read-Only Query Account</p>
          <p className="mt-1.5 font-mono text-sm font-semibold text-slate-900 truncate">
            {dbInfo?.databaseUser || `ll_branch_${user.branchId}_ro`}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">Cross-branch queries blocked</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Branch Tables</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {tables.length}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs text-slate-500">Leakage Alert Threshold</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {dbInfo?.leakageThreshold ?? 75} / 100
          </p>
        </div>
      </div>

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

      {canManageSchema && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
          <form
            onSubmit={handleUploadCsv}
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4"
          >
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-100 text-slate-700">
                <FileSpreadsheet className="h-4 w-4" />
              </div>
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Import CSV Dataset
                </h2>
                <p className="text-xs text-slate-500">
                  Upload CSV data directly into this branch&apos;s isolated database for DP querying.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                type="text"
                required
                value={uploadTableName}
                onChange={(e) => setUploadTableName(e.target.value)}
                placeholder="Table name (e.g. patient_visits)"
                className="rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="text"
                value={uploadDisplayName}
                onChange={(e) => setUploadDisplayName(e.target.value)}
                placeholder="Display title (optional)"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <input
                type="file"
                accept=".csv,text/csv"
                onChange={handleCsvFilePick}
                className="block w-full text-xs text-slate-600 file:mr-3 file:rounded-lg file:border file:border-slate-200 file:bg-slate-50 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700 hover:file:bg-slate-100"
              />
            </div>

            <textarea
              rows={4}
              required
              value={csvContent}
              onChange={(e) => setCsvContent(e.target.value)}
              placeholder={'region,plan_tier,claim_amount\nNorth,Gold,14200\nSouth,Silver,9800'}
              className="w-full rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />

            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60"
            >
              <Upload className="h-3.5 w-3.5" />
              {saving ? 'Importing...' : 'Import CSV Dataset'}
            </button>
          </form>

          <form
            onSubmit={handleCreateTable}
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4"
          >
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-100 text-slate-700">
                <Database className="h-4 w-4" />
              </div>
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Create Structured Table
                </h2>
                <p className="text-xs text-slate-500">
                  Provision a schema-validated table inside {dbInfo?.databaseName || 'branch DB'}.
                </p>
              </div>
            </div>

            <input
              type="text"
              required
              value={newTableName}
              onChange={(e) => setNewTableName(e.target.value)}
              placeholder="New table identifier (e.g. branch_expenses)"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />

            <div className="space-y-2 max-h-40 overflow-y-auto">
              {newColumns.map((col, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <input
                    type="text"
                    required
                    value={col.name}
                    onChange={(e) => {
                      const next = [...newColumns];
                      next[idx] = { ...next[idx], name: e.target.value };
                      setNewColumns(next);
                    }}
                    placeholder="column_name"
                    className="flex-1 rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                  />
                  <select
                    value={col.type}
                    onChange={(e) => {
                      const next = [...newColumns];
                      next[idx] = { ...next[idx], type: e.target.value };
                      setNewColumns(next);
                    }}
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                  >
                    <option value="TEXT">TEXT</option>
                    <option value="INTEGER">INTEGER</option>
                    <option value="REAL">REAL</option>
                  </select>
                  {newColumns.length > 1 && (
                    <button
                      type="button"
                      onClick={() => setNewColumns(newColumns.filter((_, i) => i !== idx))}
                      className="rounded-md border border-slate-200 px-2 py-1 text-xs text-slate-600 hover:bg-slate-50"
                    >
                      Remove
                    </button>
                  )}
                </div>
              ))}
            </div>

            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => setNewColumns([...newColumns, { name: '', type: 'TEXT' }])}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Column
              </button>
              <button
                type="submit"
                disabled={saving}
                className="rounded-lg bg-[#0B1528] px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Create Table
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-3">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Branch Tables ({tables.length})
          </h3>
          {loading ? (
            <p className="text-xs text-slate-500">Loading tables...</p>
          ) : (
            <div className="space-y-1.5">
              {tables.map((t) => {
                const active = t.tableName === selectedTable;
                return (
                  <button
                    key={t.tableName}
                    type="button"
                    onClick={() => {
                      setSelectedTable(t.tableName);
                      setPage(1);
                      setSearch('');
                    }}
                    className={`flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left text-xs transition-colors ${
                      active
                        ? 'border-blue-500 bg-blue-50/70 text-slate-900 font-medium'
                        : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <span className="flex items-center gap-2 truncate font-mono">
                      <Table2 className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                      {t.tableName}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                      {t.rowCount} rows
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {tableData?.columns && (
            <div className="pt-3 border-t border-slate-100">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-2">
                Schema — {tableData.tableName}
              </p>
              <div className="space-y-1">
                {tableData.columns.map((c) => (
                  <div key={c.name} className="flex items-center justify-between text-xs font-mono">
                    <span className="text-slate-800">{c.name}</span>
                    <span className="text-slate-500">{c.type}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-8 rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Record Inspector — <span className="font-mono">{selectedTable}</span>
              </h3>
              <p className="text-xs text-slate-500">
                {tableData?.total ?? 0} matching record(s) in isolated branch storage
              </p>
            </div>
            <div className="relative w-64">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search table records..."
                className="w-full rounded-lg border border-slate-300 pl-8 pr-3 py-1.5 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-200">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                <tr>
                  {(tableData?.columns || []).map((c) => (
                    <th key={c.name} className="px-3 py-2 whitespace-nowrap font-mono">
                      {c.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {loadingRows ? (
                  <tr>
                    <td colSpan={Math.max(1, tableData?.columns?.length || 1)} className="px-4 py-8 text-center text-slate-500">
                      Loading records...
                    </td>
                  </tr>
                ) : (tableData?.rows || []).length === 0 ? (
                  <tr>
                    <td colSpan={Math.max(1, tableData?.columns?.length || 1)} className="px-4 py-8 text-center text-slate-500">
                      No matching records found.
                    </td>
                  </tr>
                ) : (
                  tableData.rows.map((row, idx) => (
                    <tr key={row.id ?? idx} className="hover:bg-slate-50/70">
                      {tableData.columns.map((c) => (
                        <td key={c.name} className="px-3 py-2 whitespace-nowrap font-mono text-slate-700 tabular-nums">
                          {row[c.name] === null || row[c.name] === undefined ? '—' : String(row[c.name])}
                        </td>
                      ))}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {tableData && tableData.totalPages > 1 && (
            <div className="flex items-center justify-between text-xs text-slate-600">
              <span className="font-mono">
                Page {tableData.page} of {tableData.totalPages}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 hover:bg-slate-50 disabled:opacity-50"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  Prev
                </button>
                <button
                  type="button"
                  disabled={page >= tableData.totalPages}
                  onClick={() => setPage((p) => p + 1)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 hover:bg-slate-50 disabled:opacity-50"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
