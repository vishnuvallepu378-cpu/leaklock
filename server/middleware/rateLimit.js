const buckets = new Map();

export function createRateLimiter({ windowMs = 60_000, max = 60, message = 'Too many requests. Please wait and try again.' } = {}) {
  return (req, res, next) => {
    const key = `${req.ip || 'unknown'}:${req.baseUrl || ''}${req.path || ''}`;
    const now = Date.now();
    const entry = buckets.get(key);
    if (!entry || now - entry.windowStart >= windowMs) {
      buckets.set(key, { windowStart: now, count: 1 });
      next();
      return;
    }
    entry.count += 1;
    if (entry.count > max) {
      res.status(429).json({ error: message });
      return;
    }
    next();
  };
}
