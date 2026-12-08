// Apply the saved theme before first paint to avoid a flash. Kept external so the
// production CSP can use script-src 'self' without unsafe-inline.
try {
  var theme = localStorage.getItem('hubrise-theme') || 'system';
  var dark = theme === 'dark' || (theme === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
} catch (e) { /* localStorage may be unavailable */ }
