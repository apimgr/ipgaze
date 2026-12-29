// The health page remains readable and stable when JavaScript is unavailable.
function mountHealthCountdown() {
  const indicator = document.getElementById('healthz-auto-refresh');
  if (!indicator) { return; }

  let seconds = Number.parseInt(indicator.dataset.autoRefreshSeconds, 10);
  if (!Number.isFinite(seconds) || seconds < 0) { seconds = 30; }
  const template = indicator.dataset.autoRefreshTemplate || '';
  const render = function() {
    indicator.textContent = template.replace('{seconds}', String(seconds));
  };
  render();
  indicator.hidden = false;
  const timer = window.setInterval(function() {
    seconds -= 1;
    if (seconds <= 0) {
      window.clearInterval(timer);
      render();
      window.location.reload();
      return;
    }
    render();
  }, 1000);
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mountHealthCountdown, { once: true });
} else {
  mountHealthCountdown();
}
