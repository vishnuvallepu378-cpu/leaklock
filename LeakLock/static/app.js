const TOKEN_KEY = 'leaklock_fastapi_jwt';
const REFRESH_KEY = 'leaklock_fastapi_refresh';
const BRANCH_KEY = 'leaklock_fastapi_branch_id';

export function getToken() {
  return sessionStorage.getItem(TOKEN_KEY) || '';
}

export function setToken(token, refreshToken = null) {
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
    if (refreshToken) sessionStorage.setItem(REFRESH_KEY, refreshToken);
  } else {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(REFRESH_KEY);
    sessionStorage.removeItem(BRANCH_KEY);
  }
}

export function getRefreshToken() {
  return sessionStorage.getItem(REFRESH_KEY) || '';
}

export function getSelectedBranchId() {
  return sessionStorage.getItem(BRANCH_KEY) || '';
}

export function setSelectedBranchId(branchId) {
  if (branchId) sessionStorage.setItem(BRANCH_KEY, String(branchId));
  else sessionStorage.removeItem(BRANCH_KEY);
}

export async function apiRequest(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  const token = getToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const selectedBranch = getSelectedBranchId();
  if (selectedBranch && !headers.has('X-LeakLock-Branch-Id')) {
    headers.set('X-LeakLock-Branch-Id', selectedBranch);
  }
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg = Array.isArray(data.detail)
      ? data.detail.map((d) => d.msg || String(d)).join('; ')
      : data.detail || `Request failed (${res.status})`;
    if (
      token &&
      path !== '/auth/login' &&
      path !== '/auth/refresh' &&
      (res.status === 401 || (res.status === 403 && /blocked|suspended|removed|revoked/i.test(errMsg)))
    ) {
      setToken(null);
      window.location.href = `/static/login.html?locked=${encodeURIComponent(errMsg)}`;
    }
    throw new Error(errMsg);
  }
  return data;
}

export async function requireSession(redirect = '/static/login.html') {
  if (!getToken()) {
    window.location.href = redirect;
    return null;
  }
  try {
    return await apiRequest('/auth/me');
  } catch {
    const rt = getRefreshToken();
    if (rt) {
      try {
        const refreshed = await apiRequest('/auth/refresh', {
          method: 'POST',
          body: JSON.stringify({ refresh_token: rt }),
        });
        setToken(refreshed.access_token, refreshed.refresh_token);
        return await apiRequest('/auth/me');
      } catch {
        // fall through to sign out
      }
    }
    setToken(null);
    window.location.href = redirect;
    return null;
  }
}

export async function signOut() {
  try {
    await apiRequest('/auth/logout', { method: 'POST' });
  } catch {
    // ignore
  }
  setToken(null);
  window.location.href = '/static/login.html';
}

export function createCell(text) {
  const td = document.createElement('td');
  td.textContent = text === null || text === undefined ? '-' : String(text);
  return td;
}
