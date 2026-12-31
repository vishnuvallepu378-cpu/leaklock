let memoryAuthToken = null;
let activeTargetBranchId = null;

export function setAuthToken(token) {
  memoryAuthToken = token ? token.trim() : null;
}

export function getAuthToken() {
  return memoryAuthToken;
}

export function setTargetBranchId(branchId) {
  activeTargetBranchId = branchId != null && Number.isInteger(Number(branchId)) ? Number(branchId) : null;
}

export function getTargetBranchId() {
  return activeTargetBranchId;
}

export function toBase64Utf8(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function encodeJsonBody(payload) {
  return JSON.stringify({
    encodedPayload: toBase64Utf8(JSON.stringify(payload)),
  });
}

export function formatDpValue(value, unit) {
  if (unit === 'INR') {
    return `₹${Number(value).toLocaleString('en-IN')}`;
  }
  return `${Number(value).toLocaleString('en-US')}${unit ? ` ${unit}` : ''}`;
}

export class ApiError extends Error {
  constructor(message, status, payload) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

export async function apiFetch(path, options = {}) {
  const apiBaseUrl =
    (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL) ||
    '';
  const isGitHubPages =
    typeof window !== 'undefined' &&
    window.location.hostname.endsWith('.github.io');

  if (isGitHubPages && !apiBaseUrl) {
    throw new ApiError(
      'The Leak Lock backend API is not available on this GitHub Pages host. Deploy the Node server and set VITE_API_BASE_URL.',
      404,
      null
    );
  }

  const requestUrl = apiBaseUrl
    ? `${apiBaseUrl.replace(/\/$/, '')}${path}`
    : path;

  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryAuthToken) {
    headers.set('Authorization', `Bearer ${memoryAuthToken}`);
  }
  if (activeTargetBranchId != null && !headers.has('X-LeakLock-Branch-Id')) {
    headers.set('X-LeakLock-Branch-Id', String(activeTargetBranchId));
  }

  const res = await fetch(requestUrl, {
    ...options,
    headers,
    credentials: apiBaseUrl ? 'include' : 'same-origin',
  });

  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    if (res.status === 403 && !data) {
      const method = (options.method || 'GET').toUpperCase();
      const cleanPath = path.split('?')[0];
      throw new ApiError(
        `Gateway blocked ${method} ${cleanPath} (403). Reload the preview page and sign in again.`,
        res.status,
        null
      );
    }

    const msg =
      (data && typeof data.error === 'string' && data.error) ||
      (data && typeof data.blockReason === 'string' && data.blockReason) ||
      `Request failed (${res.status}).`;
    if (memoryAuthToken && (res.status === 401 || data?.lockedOut === true)) {
      setAuthToken(null);
      setTargetBranchId(null);
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('leaklock:session-ended', { detail: { message: msg } }));
      }
    }
    throw new ApiError(msg, res.status, data);
  }

  return data ?? {};
}

export function isAdminRole(role) {
  return role === 'Admin' || role === 'Super Admin' || role === 'Branch Admin';
}

export function isSuperAdminUser(user) {
  if (!user) return false;
  return (
    user.role === 'Super Admin' ||
    (isAdminRole(user.role) && (user.branchId === 1 || user.branchCode === 'main'))
  );
}

export async function downloadBinaryFile(path, fallbackFilename) {
  const headers = new Headers();
  if (memoryAuthToken) {
    headers.set('Authorization', `Bearer ${memoryAuthToken}`);
  }
  if (activeTargetBranchId != null) {
    headers.set('X-LeakLock-Branch-Id', String(activeTargetBranchId));
  }
  const res = await fetch(path, { headers, credentials: 'same-origin' });
  if (!res.ok) {
    let msg = `Download failed (${res.status}).`;
    let errData = null;
    try {
      errData = await res.json();
      if (errData?.error) msg = errData.error;
    } catch {
      // ignore non-json
    }
    if (memoryAuthToken && (res.status === 401 || errData?.lockedOut === true)) {
      setAuthToken(null);
      setTargetBranchId(null);
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('leaklock:session-ended', { detail: { message: msg } }));
      }
    }
    throw new ApiError(msg, res.status, errData);
  }
  const blob = await res.blob();
  const disp = res.headers.get('Content-Disposition') || '';
  const match = /filename="?([^";]+)"?/i.exec(disp);
  const filename = match?.[1] || fallbackFilename;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

