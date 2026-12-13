let memoryAuthToken = null;

export function setAuthToken(token) {
  memoryAuthToken = token ? token.trim() : null;
}

export function getAuthToken() {
  return memoryAuthToken;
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
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryAuthToken) {
    headers.set('Authorization', `Bearer ${memoryAuthToken}`);
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'same-origin',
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
    throw new ApiError(msg, res.status, data);
  }

  return data ?? {};
}
