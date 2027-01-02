// Apply the saved theme before first paint so the page never flashes the wrong mode.
// A file of its own (not inline in index.html) so the Content-Security-Policy in _headers needs no 'unsafe-inline' for scripts.
(function () {
  try {
    var t = localStorage.getItem('theme') || 'system';
    var dark = t === 'dark' || (t === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    if (!dark) document.documentElement.classList.add('light');
  } catch (e) { /* storage blocked: stay dark */ }
})();
