import { api, setUnauthorizedHandler, setCsrfToken } from './api.js';

/* ── Session ── */
export const session = $state({
  ready: false,
  user: null,            // { username, is_admin, telegram_bot_configured }
  registrationsOpen: true,
  setupRequired: false
});

export async function boot() {
  try {
    const r = await fetch('/api/config/registrations-enabled');
    const config = await r.json();
    session.registrationsOpen = config.enabled;
    session.setupRequired = !!config.setup_required;
  } catch { /* keep default */ }
  try {
    const me = await api.get('/api/user');
    setCsrfToken(me.csrf_token);
    const { csrf_token, ...user } = me;
    session.user = user;
    if (user.theme && ['light', 'dark', 'system'].includes(user.theme)) {
      prefs.theme = user.theme;
      write('hubrise-theme', user.theme);
    }
    if (typeof user.hour24 === 'boolean') {
      prefs.hour24 = user.hour24;
      write('use24HourTime', String(user.hour24));
    }
    applyTheme();
  } catch { session.user = null; }
  session.ready = true;
}

export async function signIn(username, password) {
  await api.post('/api/login', { username, password });
  const me = await api.get('/api/user');
  setCsrfToken(me.csrf_token);
  const { csrf_token, ...user } = me;
  session.user = user;
  session.setupRequired = false;
  if (user.theme && ['light', 'dark', 'system'].includes(user.theme)) {
    prefs.theme = user.theme;
    write('hubrise-theme', user.theme);
  }
  if (typeof user.hour24 === 'boolean') {
    prefs.hour24 = user.hour24;
    write('use24HourTime', String(user.hour24));
  }
  applyTheme();
}
export async function signOut() {
  try { await api.post('/api/logout'); } catch { /* ignore */ }
  setCsrfToken('');
  session.user = null;
}
setUnauthorizedHandler(() => { setCsrfToken(''); session.user = null; });

/* ── Preferences ── */
const read = (k, d) => { try { return localStorage.getItem(k) ?? d; } catch { return d; } };
const write = (k, v) => { try { localStorage.setItem(k, v); } catch { /* ignore */ } };

export const prefs = $state({
  theme: read('hubrise-theme', 'system'),      // light | dark | system
  hour24: read('use24HourTime', 'false') === 'true'
});

const mq = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)') : null;
export function applyTheme() {
  const dark = prefs.theme === 'dark' || (prefs.theme === 'system' && mq?.matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}
mq?.addEventListener?.('change', applyTheme);

export function setTheme(t) { prefs.theme = t; write('hubrise-theme', t); applyTheme(); persist({ theme: t }); }
export function cycleTheme() { setTheme({ light: 'dark', dark: 'system', system: 'light' }[prefs.theme] || 'system'); }
export function setHour24(v) { prefs.hour24 = v; write('use24HourTime', String(v)); persist({ hour24: v }); }

function persist(payload) {
  if (!session.user) return;
  api.put('/api/me/preferences', payload).catch(() => { /* local preference still applies */ });
}

/* ── Toasts ── */
export const toasts = $state([]);
let toastId = 0;
export function toast(message, kind = 'info', ms = 4500) {
  const id = ++toastId;
  toasts.push({ id, message, kind });
  setTimeout(() => dismissToast(id), ms);
}
export function dismissToast(id) {
  const i = toasts.findIndex((t) => t.id === id);
  if (i >= 0) toasts.splice(i, 1);
}

/* ── Dialog (replaces confirm()/prompt()) ── */
export const dialog = $state({ open: false, title: '', message: '', confirmLabel: 'Confirm', danger: false, input: null, value: '', _resolve: null });
const dialogQueue = [];

function openDialog(item) {
  Object.assign(dialog, {
    open: true,
    title: item.title,
    message: item.message,
    confirmLabel: item.confirmLabel,
    danger: item.danger,
    input: item.input,
    value: '',
    _resolve: item.resolve
  });
}

export function ask({ title, message = '', confirmLabel = 'Confirm', danger = false, input = null }) {
  return new Promise((resolve) => {
    const item = { title, message, confirmLabel, danger, input, resolve };
    if (dialog.open) dialogQueue.push(item);
    else openDialog(item);
  });
}

export function answer(ok) {
  const r = dialog._resolve;
  const value = dialog.value;
  const hadInput = dialog.input;
  dialog.open = false;
  dialog._resolve = null;
  const next = dialogQueue.shift();
  if (next) queueMicrotask(() => openDialog(next));
  r?.(ok ? (hadInput ? value : true) : (hadInput ? null : false));
}

