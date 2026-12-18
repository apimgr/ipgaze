// The health page remains readable and stable when JavaScript is unavailable.
function mountHealthCountdown() {
  const value = document.getElementById('healthz-countdown');
  const indicator = document.getElementById('healthz-auto-refresh');
  if (!value || !indicator) { return; }

  let seconds = Number.parseInt(value.textContent, 10);
  if (!Number.isFinite(seconds) || seconds < 0) { seconds = 30; }
  indicator.hidden = false;
  const timer = window.setInterval(function() {
    seconds -= 1;
    if (seconds <= 0) {
      window.clearInterval(timer);
      value.textContent = '0';
      window.location.reload();
      return;
    }
    value.textContent = String(seconds);
  }, 1000);
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mountHealthCountdown, { once: true });
} else {
  mountHealthCountdown();
}
