export function parseUtc(iso) {
  if (!iso) return null;
  if (!/[zZ]|[+-]\d\d:?\d\d$/.test(iso)) iso += 'Z';   // server stores naive UTC
  const d = new Date(iso);
  return isNaN(d) ? null : d;
}

export function fullDate(iso, hour24) {
  const d = parseUtc(iso);
  if (!d) return 'Never';
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: !hour24 });
}

export function ago(iso, now = Date.now()) {
  const d = parseUtc(iso);
  if (!d) return 'never';
  const s = Math.max(0, (now - d.getTime()) / 1000);
  if (s < 45) return 'just now';
  const units = [['y', 31536000], ['mo', 2592000], ['d', 86400], ['h', 3600], ['m', 60]];
  for (const [u, n] of units) if (s >= n) return `${Math.floor(s / n)}${u} ago`;
  return 'just now';
}
