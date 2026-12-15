import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, encodeJsonBody, setAuthToken } from '../api/client.js';
import emblemImg from '../assets/images/leak_lock_emblem_1797061078198.jpg';

export function AuthViews({ onAuthenticated, initialError = null }) {
  const [mode, setMode] = useState('login');
  const [forgotTab, setForgotTab] = useState('request');
  const [config, setConfig] = useState(null);
  const [configError, setConfigError] = useState(null);

  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [passcode, setPasscode] = useState('');
  const [selectedBranchId, setSelectedBranchId] = useState('');
  const [adminBranchMode, setAdminBranchMode] = useState('new');
  const [newBranchName, setNewBranchName] = useState('');
  const [newBranchCode, setNewBranchCode] = useState('');
  const [showPasscode, setShowPasscode] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [acceptTerms, setAcceptTerms] = useState(true);
  const [resetReason, setResetReason] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(initialError);
  const [successMsg, setSuccessMsg] = useState(null);

  const googleBtnRef = useRef(null);

  useEffect(() => {
    if (initialError) {
      setError(initialError);
      setMode('login');
    }
  }, [initialError]);

  useEffect(() => {
    let active = true;
    apiFetch('/api/auth/config')
      .then((cfg) => {
        if (!active) return;
        setConfig(cfg);
        setConfigError(null);
      })
      .catch((err) => {
        if (!active) return;
        setConfigError(err instanceof Error ? err.message : 'Unable to reach authentication server.');
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const clientId = config?.googleClientId;
    if (!clientId || (mode !== 'login' && mode !== 'register') || !googleBtnRef.current) {
      return;
    }

    let cancelled = false;
    const renderGoogle = () => {
      if (cancelled || !window.google?.accounts?.id || !googleBtnRef.current) return;
      googleBtnRef.current.innerHTML = '';
      window.google.accounts.id.initialize({
        client_id: clientId,
        callback: async (response) => {
          if (!response.credential) return;
          setError(null);
          setSubmitting(true);
          try {
            const res = await apiFetch('/api/auth/google', {
              method: 'POST',
              body: JSON.stringify({ idToken: response.credential }),
            });
            setAuthToken(res.token);
            onAuthenticated(res.user, res.token);
          } catch (err) {
            setError(err instanceof Error ? err.message : 'Google Sign-In failed.');
          } finally {
            setSubmitting(false);
          }
        },
      });
      window.google.accounts.id.renderButton(googleBtnRef.current, {
        theme: 'outline',
        size: 'large',
        width: 340,
        text: mode === 'register' ? 'signup_with' : 'signin_with',
      });
    };

    if (window.google?.accounts?.id) {
      renderGoogle();
      return () => {
        cancelled = true;
      };
    }

    const scriptId = 'google-gsi-client';
    let script = document.getElementById(scriptId);
    if (!script) {
      script = document.createElement('script');
      script.id = scriptId;
      script.src = 'https://accounts.google.com/gsi/client';
      script.async = true;
      script.defer = true;
      document.head.appendChild(script);
    }
    const onLoad = () => renderGoogle();
    script.addEventListener('load', onLoad);
    return () => {
      cancelled = true;
      script?.removeEventListener('load', onLoad);
    };
  }, [config?.googleClientId, mode, onAuthenticated]);

  function switchMode(next) {
    setMode(next);
    setError(null);
    setSuccessMsg(null);
    if (next === 'login') {
      setSelectedBranchId('');
    } else if (config?.branches && config.branches.length > 0 && !selectedBranchId) {
      setSelectedBranchId(String(config.branches[0].id));
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setSubmitting(true);

    try {
      if (mode === 'login') {
        const res = await apiFetch('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            email,
            password,
            rememberMe,
            branchId: selectedBranchId ? Number(selectedBranchId) : undefined,
          }),
        });
        setAuthToken(res.token);
        onAuthenticated(res.user, res.token);
        return;
      }

      if (mode === 'register') {
        const res = await apiFetch('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            username,
            fullName,
            email,
            password,
            acceptTerms,
            branchId: selectedBranchId ? Number(selectedBranchId) : undefined,
          }),
        });
        setAuthToken(res.token);
        const notice = res.verificationToken
          ? `Account created in ${res.user.branchName}. Email verification code: ${res.verificationToken}`
          : null;
        onAuthenticated(res.user, res.token, notice);
        return;
      }

      if (mode === 'bootstrap') {
        const payload =
          adminBranchMode === 'new'
            ? {
                createBranch: true,
                branchName: newBranchName,
                branchCode: newBranchCode,
                branchAdminPasscode: passcode,
                username: username.trim() || undefined,
                fullName,
                email,
                password,
              }
            : {
                createBranch: false,
                branchId: selectedBranchId ? Number(selectedBranchId) : undefined,
                passcode,
                username: username.trim() || undefined,
                fullName,
                email,
                password,
              };
        const res = await apiFetch('/api/auth/admin-signup', {
          method: 'POST',
          body: encodeJsonBody(payload),
        });
        setAuthToken(res.token);
        onAuthenticated(res.user, res.token);
        return;
      }

      if (mode === 'forgot') {
        if (forgotTab === 'request') {
          const res = await apiFetch('/api/auth/request-passcode-reset', {
            method: 'POST',
            body: JSON.stringify({ identifier: email, email, reason: resetReason }),
          });
          setSuccessMsg(res.message);
          setResetReason('');
        } else {
          const res = await apiFetch('/api/auth/admin-recover-passcode', {
            method: 'POST',
            body: encodeJsonBody({ identifier: email, email, passcode, newPassword: password }),
          });
          setSuccessMsg(res.message);
          setPassword('');
          setPasscode('');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication request failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#F4F6FA] flex flex-col lg:flex-row">
      <div className="lg:w-[44%] bg-[#0B1528] text-slate-100 p-8 sm:p-12 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <div className="h-11 w-11 overflow-hidden rounded-xl border border-slate-700 bg-slate-900 flex items-center justify-center shrink-0">
              <img
                src={emblemImg}
                alt="Leak Lock"
                className="h-full w-full object-cover"
                onError={(e) => {
                  e.currentTarget.style.display = 'none';
                }}
              />
              <Lock className="h-5 w-5 text-blue-400" />
            </div>
            <div>
              <h1 className="font-display text-xl font-bold tracking-tight text-white">Leak Lock</h1>
              <p className="text-xs text-slate-400">
                Protecting Data. Controlling Information Leakage.
              </p>
            </div>
          </div>

          <div className="mt-10 max-w-md space-y-5">
            <h2 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-white leading-snug text-balance">
              Cumulative information leakage detection and cryptographic privacy control.
            </h2>
            <p className="text-sm leading-relaxed text-slate-300">
              A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control
              in Repeated Query Systems. Every aggregate request passes SQL firewalling, cohort
              k-anonymity verification, similarity scoring, and calibrated Laplace differential privacy.
            </p>

            <div className="grid gap-3 pt-4 border-t border-slate-800/80 text-xs text-slate-300">
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="h-4 w-4 text-blue-400 shrink-0 mt-0.5" />
                <span>
                  <strong className="font-medium text-white">SDG 16 (Target 16.10):</strong>{' '}
                  Protects confidential information and fundamental freedoms by detecting repeated
                  queries and reducing unauthorized data disclosure.
                </span>
              </div>
              <div className="flex items-start gap-2.5">
                <KeyRound className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>
                  <strong className="font-medium text-white">SDG 9 Infrastructure:</strong>{' '}
                  Strengthens reliable digital systems using AES-256-GCM encrypted envelopes,
                  SHA-256 hash-chained audit logs, and atomic epsilon budgets.
                </span>
              </div>
            </div>
          </div>
        </div>

        <p className="mt-8 text-xs text-slate-400">
          UN SDG 16 (Target 16.10) · UN SDG 9 · Cryptographic & Differential Privacy Governance
        </p>
      </div>

      <div className="flex-1 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 sm:p-8 shadow-sm">
          <div className="flex rounded-lg border border-slate-200 bg-slate-50 p-1 text-xs font-medium">
            <button
              type="button"
              onClick={() => switchMode('login')}
              className={`flex-1 rounded-md py-2 transition-colors ${
                mode === 'login' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => switchMode('register')}
              className={`flex-1 rounded-md py-2 transition-colors ${
                mode === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              User Sign Up
            </button>
            <button
              type="button"
              onClick={() => switchMode('bootstrap')}
              className={`flex-1 rounded-md py-2 transition-colors ${
                mode === 'bootstrap'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Admin Sign Up
            </button>
          </div>

          {configError && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{configError}</span>
            </div>
          )}

          {error && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          {mode === 'forgot' && (
            <div className="mt-5">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-lg font-semibold text-slate-900">
                  Passcode Recovery
                </h2>
                <button
                  type="button"
                  onClick={() => switchMode('login')}
                  className="text-xs font-medium text-blue-600 hover:text-blue-700"
                >
                  Back to Sign In
                </button>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                Only an Administrator can change account passcodes. Submit a reset request or set
                a User / Admin passcode using the Server Admin Passcode.
              </p>

              <div className="mt-4 flex gap-2 border-b border-slate-200 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    setForgotTab('request');
                    setError(null);
                    setSuccessMsg(null);
                  }}
                  className={`pb-2 border-b-2 transition-colors ${
                    forgotTab === 'request'
                      ? 'border-blue-600 text-blue-600'
                      : 'border-transparent text-slate-500 hover:text-slate-800'
                  }`}
                >
                  Request Admin Reset
                </button>
                {config?.adminPasscodeConfigured && (
                  <button
                    type="button"
                    onClick={() => {
                      setForgotTab('admin-recover');
                      setError(null);
                      setSuccessMsg(null);
                    }}
                    className={`pb-2 border-b-2 transition-colors ${
                      forgotTab === 'admin-recover'
                        ? 'border-blue-600 text-blue-600'
                        : 'border-transparent text-slate-500 hover:text-slate-800'
                    }`}
                  >
                    Set User / Admin Passcode
                  </button>
                )}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {mode === 'bootstrap' && (
              <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                <div className="flex gap-2 text-xs font-medium">
                  <button
                    type="button"
                    onClick={() => setAdminBranchMode('new')}
                    className={`flex-1 rounded-md py-1.5 border transition-colors ${
                      adminBranchMode === 'new'
                        ? 'border-blue-600 bg-white text-blue-700 shadow-xs'
                        : 'border-transparent text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Create New Branch
                  </button>
                  <button
                    type="button"
                    onClick={() => setAdminBranchMode('existing')}
                    className={`flex-1 rounded-md py-1.5 border transition-colors ${
                      adminBranchMode === 'existing'
                        ? 'border-blue-600 bg-white text-blue-700 shadow-xs'
                        : 'border-transparent text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Join Existing Branch
                  </button>
                </div>

                {adminBranchMode === 'new' ? (
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">
                        New Branch Name
                      </label>
                      <input
                        type="text"
                        required
                        value={newBranchName}
                        onChange={(e) => setNewBranchName(e.target.value)}
                        placeholder="Hyderabad Branch"
                        className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">
                        Branch Code
                      </label>
                      <input
                        type="text"
                        value={newBranchCode}
                        onChange={(e) => setNewBranchCode(e.target.value)}
                        placeholder="hyd-branch"
                        className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                      />
                    </div>
                  </div>
                ) : (
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Target Branch
                    </label>
                    <select
                      value={selectedBranchId || String(config?.branches?.[0]?.id || '')}
                      onChange={(e) => setSelectedBranchId(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none"
                    >
                      {(config?.branches || []).map((b) => (
                        <option key={b.id} value={b.id}>
                          {b.name} ({b.code})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>
            )}

            {(mode === 'login' || mode === 'register') && (config?.branches?.length ?? 0) > 0 && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  {mode === 'login' ? 'Branch (Optional Match)' : 'Select Branch'}
                </label>
                <select
                  required={mode === 'register'}
                  value={mode === 'login' ? selectedBranchId : selectedBranchId || String(config?.branches?.[0]?.id || '')}
                  onChange={(e) => setSelectedBranchId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                >
                  {mode === 'login' && <option value="">Auto-detect my registered branch</option>}
                  {(config?.branches || []).map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.name} ({b.code})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {(mode === 'register' || mode === 'bootstrap') && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Dr. Aanya Sharma"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            {(mode === 'register' || mode === 'bootstrap') && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Username {mode === 'bootstrap' ? '(Optional)' : ''}
                </label>
                <input
                  type="text"
                  required={mode === 'register'}
                  minLength={3}
                  maxLength={32}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="aanya_sharma"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                {mode === 'forgot'
                  ? 'Account Email or Username'
                  : mode === 'login'
                    ? 'Email or Username'
                    : 'Email Address'}
              </label>
              <input
                type={mode === 'login' || mode === 'forgot' ? 'text' : 'email'}
                name={mode === 'login' || mode === 'forgot' ? 'username' : 'email'}
                autoComplete={mode === 'login' ? 'username' : mode === 'forgot' ? 'username' : 'email'}
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder={
                  mode === 'login' || mode === 'forgot'
                    ? 'analyst@organization.org or username'
                    : 'analyst@organization.org'
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              />
            </div>

            {mode === 'forgot' && forgotTab === 'request' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Reason / Verification Note (Optional)
                </label>
                <textarea
                  rows={2}
                  value={resetReason}
                  onChange={(e) => setResetReason(e.target.value)}
                  placeholder="Device change or locked out after session expiry"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </div>
            )}

            {((mode !== 'forgot') || (mode === 'forgot' && forgotTab === 'admin-recover')) && (
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block text-xs font-medium text-slate-700">
                    {mode === 'forgot'
                      ? 'New Account Passcode'
                      : mode === 'bootstrap'
                        ? 'Admin Account Login Passcode'
                        : 'Account Passcode'}
                  </label>
                  {mode === 'login' && (
                    <button
                      type="button"
                      onClick={() => switchMode('forgot')}
                      className="text-xs font-medium text-blue-600 hover:text-blue-700"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    name="password"
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      mode === 'bootstrap'
                        ? 'Used on Sign In (minimum 8 chars)'
                        : 'Minimum 8 chars (A-Z, a-z, 0-9)'
                    }
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                    aria-label={showPassword ? 'Hide passcode' : 'Show passcode'}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            {((mode === 'bootstrap' && (adminBranchMode === 'new' || config?.adminPasscodeConfigured)) ||
              (mode === 'forgot' && forgotTab === 'admin-recover')) && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  {mode === 'bootstrap' && adminBranchMode === 'new'
                    ? 'Unique Branch Server Admin Passcode'
                    : 'Branch Server Admin Passcode'}
                </label>
                <div className="relative">
                  <input
                    type={showPasscode ? 'text' : 'password'}
                    name="branchAdminPasscode"
                    autoComplete="off"
                    data-lpignore="true"
                    required
                    minLength={8}
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder={
                      mode === 'bootstrap' && adminBranchMode === 'new'
                        ? 'Unique branch security key (not your login passcode)'
                        : 'Enter branch Server Admin Passcode'
                    }
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 pr-9 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPasscode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                    aria-label={showPasscode ? 'Hide server passcode' : 'Show server passcode'}
                  >
                    {showPasscode ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                {mode === 'bootstrap' && adminBranchMode === 'new' && (
                  <p className="mt-1 text-[11px] text-slate-500">
                    Used to authorize Admin operations and passcode recovery for this branch. Sign in later with your Admin Account Login Passcode above.
                  </p>
                )}
              </div>
            )}

            {mode === 'login' && (
              <label className="flex items-center gap-2 text-xs text-slate-600">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                Keep session active for 30 days
              </label>
            )}

            {mode === 'register' && (
              <label className="flex items-start gap-2 text-xs text-slate-600">
                <input
                  type="checkbox"
                  checked={acceptTerms}
                  onChange={(e) => setAcceptTerms(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span>
                  I accept the Privacy Governance Policy and cumulative query auditing terms.
                </span>
              </label>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-[#2563EB] px-4 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-blue-700 disabled:opacity-60"
            >
              {submitting
                ? 'Processing...'
                : mode === 'login'
                  ? 'Sign In to Workspace'
                  : mode === 'register'
                    ? 'Create Branch User Account'
                    : mode === 'bootstrap'
                      ? adminBranchMode === 'new'
                        ? 'Create Branch & Admin Account'
                        : 'Create Admin Account'
                      : forgotTab === 'request'
                        ? 'Submit Reset Request'
                        : 'Update User / Admin Passcode'}
            </button>
          </form>

          {config?.googleClientId && (mode === 'login' || mode === 'register') && (
            <div className="mt-5 pt-5 border-t border-slate-200">
              <p className="text-center text-xs text-slate-500 mb-3">Or continue with Google</p>
              <div ref={googleBtnRef} className="flex justify-center" />
            </div>
          )}

          {config?.database && (
            <p className="mt-4 text-center text-[11px] text-slate-400">
              Database: {config.database.engine} ({config.database.fileName}) · {config.database.branchCount} branch(es)
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
