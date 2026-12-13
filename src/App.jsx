import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, X } from 'lucide-react';
import { apiFetch, setAuthToken } from './api/client.js';
import { AuthViews } from './components/AuthViews.jsx';
import { Sidebar } from './components/Sidebar.jsx';
import { TopBar } from './components/TopBar.jsx';
import { UserDashboard } from './components/UserDashboard.jsx';
import { QueryWorkspace } from './components/QueryWorkspace.jsx';
import { QueryHistory } from './components/QueryHistory.jsx';
import { PrivacyBudgetView } from './components/PrivacyBudgetView.jsx';
import { AlertsView } from './components/AlertsView.jsx';
import { ProfileView } from './components/ProfileView.jsx';
import { AdminDashboard } from './components/AdminDashboard.jsx';

export default function App() {
  const [user, setUser] = useState(null);
  const [activeTab, setActiveTab] = useState('dashboard');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [summary, setSummary] = useState(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [verificationNotice, setVerificationNotice] = useState(null);

  const loadSummary = useCallback(async () => {
    setSummaryLoading(true);
    try {
      const data = await apiFetch('/api/dashboard/summary');
      setSummary(data);
    } catch {
      // Handled silently during tab transitions
    } finally {
      setSummaryLoading(false);
    }
  }, []);

  useEffect(() => {
    if (user) {
      void loadSummary();
    }
  }, [user, loadSummary]);

  const handleAuthenticated = useCallback((nextUser, token, notice) => {
    setAuthToken(token);
    setUser(nextUser);
    setActiveTab('dashboard');
    setVerificationNotice(notice || null);
  }, []);

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session regardless
    }
    setAuthToken(null);
    setUser(null);
    setSummary(null);
    setVerificationNotice(null);
  }

  if (!user) {
    return <AuthViews onAuthenticated={handleAuthenticated} />;
  }

  const remainingEpsilon = summary?.kpis.remainingEpsilon ?? 5.0;
  const totalEpsilon = summary?.kpis.totalEpsilon ?? 5.0;
  const unreadAlerts = summary?.kpis.unreadAlertCount ?? 0;

  return (
    <div className="flex min-h-screen bg-[#F4F6FA] text-slate-900">
      <Sidebar
        user={user}
        activeTab={activeTab}
        unreadAlerts={unreadAlerts}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
        onSelectTab={setActiveTab}
        onLogout={handleLogout}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          activeTab={activeTab}
          remainingEpsilon={remainingEpsilon}
          totalEpsilon={totalEpsilon}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onNewQuery={() => setActiveTab('query')}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">
          {verificationNotice && (
            <div className="mb-5 flex items-center justify-between gap-3 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-900">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />
                <span className="font-mono">{verificationNotice}</span>
              </div>
              <button
                type="button"
                onClick={() => setVerificationNotice(null)}
                className="text-emerald-700 hover:text-emerald-900"
                aria-label="Dismiss notice"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          {activeTab === 'dashboard' && (
            <UserDashboard
              summary={summary}
              loading={summaryLoading}
              onRefresh={loadSummary}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === 'query' && (
            <QueryWorkspace
              remainingEpsilon={remainingEpsilon}
              totalEpsilon={totalEpsilon}
              onQueryExecuted={loadSummary}
            />
          )}

          {activeTab === 'history' && (
            <QueryHistory user={user} onDataChanged={loadSummary} />
          )}

          {activeTab === 'privacy' && <PrivacyBudgetView />}

          {activeTab === 'alerts' && <AlertsView onAlertsUpdated={loadSummary} />}

          {activeTab === 'profile' && (
            <ProfileView
              user={user}
              onUserUpdated={(updated) => setUser(updated)}
              onNavigateAdmin={() => setActiveTab('admin')}
            />
          )}

          {activeTab === 'admin' && user.role === 'Admin' && (
            <AdminDashboard
              currentUser={user}
              onBudgetChanged={loadSummary}
              onOpenFullHistory={() => setActiveTab('history')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
