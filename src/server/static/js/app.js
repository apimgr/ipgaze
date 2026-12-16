/**
 * ipgaze — client-side enhancements
 * Per AI.md PART 16: ONE file, no frameworks, no bundlers, CSS-first.
 * All handlers bound via data-action delegation — inline onclick is blocked by CSP.
 */

// The server renders the page; this watchdog recovers only when the initial
// document never reaches its first paint.
const BOOT_RECOVERY_KEY = 'ipgaze_recovered';
const BOOT_WATCHDOG = window.setTimeout(recoverBoot, 10000);

function appURL(path) {
  const root = document.documentElement.dataset.baseurlPath || '';
  path = String(path || '');
  if (/^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(path) || !root || root === '/' || path === root || path.indexOf(root + '/') === 0) {
    return path || '/';
  }
  return root + '/' + path.replace(/^\/+/, '');
}

function markFirstRenderComplete() {
  window.clearTimeout(BOOT_WATCHDOG);
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', function() {
    window.requestAnimationFrame(function() {
      window.requestAnimationFrame(markFirstRenderComplete);
    });
  }, { once: true });
} else {
  window.requestAnimationFrame(function() {
    window.requestAnimationFrame(markFirstRenderComplete);
  });
}

async function recoverBoot() {
  try {
    if (window.sessionStorage.getItem(BOOT_RECOVERY_KEY)) {
      showBootRecoveryError();
      return;
    }
    window.sessionStorage.setItem(BOOT_RECOVERY_KEY, '1');

    const cleanup = [];
    if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
      cleanup.push(navigator.serviceWorker.getRegistrations().then(function(registrations) {
        return Promise.allSettled(registrations.map(function(registration) {
          return registration.unregister();
        }));
      }));
    }
    if (window.caches && window.caches.keys) {
      cleanup.push(window.caches.keys().then(function(names) {
        return Promise.allSettled(names.map(function(name) {
          return window.caches.delete(name);
        }));
      }));
    }
    const reloadTimeout = window.setTimeout(function() {
      window.location.reload();
    }, 3000);
    await Promise.allSettled(cleanup);
    window.clearTimeout(reloadTimeout);
    window.location.reload();
  } catch (err) {
    showBootRecoveryError();
  }
}

function showBootRecoveryError() {
  const strings = window.OFFLINE_STRINGS || {
    title: 'Offline',
    heading: 'You are offline',
    message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
    reload: 'Reload'
  };
  const offline = navigator.onLine === false;
  const titleText = offline ? strings.title : (strings.unavailable_title || 'Site unavailable');
  const headingText = offline ? strings.heading : (strings.unavailable_heading || 'This page could not be loaded');
  const unavailableMessage = strings.unavailable_message || 'The site did not respond. It may be restarting; this page tries again automatically.';
  const messageText = offline ? strings.message : unavailableMessage;
  document.title = titleText;
  const body = document.body;
  if (!body) { return; }
  let main = document.querySelector('#main-content');
  if (!main) {
    main = document.createElement('main');
    main.id = 'main-content';
    main.className = 'site-main';
    main.setAttribute('role', 'main');
    const footer = body.querySelector('.site-footer');
    body.insertBefore(main, footer || null);
  }
  main.replaceChildren();
  const content = document.createElement('div');
  content.className = 'container container-sm stack';
  const heading = document.createElement('h1');
  heading.className = 'page-title';
  const message = document.createElement('p');
  const reload = document.createElement('a');
  reload.className = 'btn btn-primary';
  heading.textContent = headingText;
  message.textContent = messageText;
  reload.href = appURL('/');
  reload.textContent = strings.reload;
  content.appendChild(heading);
  content.appendChild(message);
  content.appendChild(reload);
  main.appendChild(content);
}

// ============================================================================
// CSRF cookie helper — localStorage is never load-bearing
// ============================================================================

// getCookie reads the CSRF cookie value; returns "" if absent.
function getCookie(name) {
  const match = document.cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
  return match ? decodeURIComponent(match[1]) : '';
}

// ============================================================================
// CSRF — double-submit cookie pattern per AI.md PART 16
// Reads the csrf_token cookie and attaches it to all state-changing requests.
// ============================================================================

function getCSRFToken() {
  return getCookie('csrf_token');
}

// apiFetch wraps fetch, injecting X-CSRF-Token on POST/PUT/PATCH/DELETE.
async function apiFetch(url, opts) {
  opts = opts || {};
  opts.headers = opts.headers || {};
  const method = (opts.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    const token = getCSRFToken();
    if (token) { opts.headers['X-CSRF-Token'] = token; }
  }
  return fetch(typeof url === 'string' ? appURL(url) : url, opts);
}

// apiGet performs a GET request; no CSRF token needed for reads.
async function apiGet(endpoint) {
  try {
    const response = await fetch(appURL(endpoint));
    const data = await response.json();
    if (!response.ok || !data.ok) { throw new Error(data.error || 'HTTP ' + response.status); }
    return data;
  } catch (err) {
    showToast(i18nStr('i18nErrorPrefix', 'Error: ') + err.message, 'error');
    throw err;
  }
}

// apiPost performs a POST with CSRF token header and JSON body.
async function apiPost(endpoint, body) {
  try {
    const response = await apiFetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await response.json();
    if (!response.ok || !data.ok) { throw new Error(data.error || 'HTTP ' + response.status); }
    return data;
  } catch (err) {
    showToast(i18nStr('i18nErrorPrefix', 'Error: ') + err.message, 'error');
    throw err;
  }
}

// ============================================================================
// i18n bridge — JS has no {{t}} template access, so server-rendered strings
// are read from data-i18n-* attributes on #toast-container (populated by
// base.tmpl via {{t .Lang "key"}}) rather than hardcoded as literal English.
// ============================================================================

// i18nStr reads a translated string from #toast-container's dataset;
// falls back to the given English string if the attribute is missing.
function i18nStr(key, fallback) {
  const container = document.getElementById('toast-container');
  return (container && container.dataset[key]) || fallback;
}

// ============================================================================
// Theme — stored in the `theme` cookie so the server renders class on <html>
// without init JS and without FOUC. localStorage is never used for theme.
// Three-way cycle: dark → light → auto → dark
// ============================================================================

// initThemeToggleForms is progressive enhancement only: the toggle is a real
// form submit that already works with zero JS (POST /server/preferences), so
// this only intercepts the submit to switch in place without a page reload.
function initThemeToggleForms() {
  const themes = ['dark', 'light', 'auto'];
  const nextTheme = function(current) {
    return themes[(themes.indexOf(current) + 1) % themes.length];
  };

  document.querySelectorAll('.theme-toggle-form').forEach(function(form) {
    form.addEventListener('submit', async function(event) {
      event.preventDefault();
      const match = document.documentElement.className.match(/\btheme-(dark|light|auto)\b/);
      const current = match ? match[1] : 'dark';
      const next = nextTheme(current);
      form.elements.theme.value = next;

      try {
        const response = await fetch(form.action, {
          method: 'POST',
          body: new URLSearchParams(new FormData(form)),
          headers: { 'X-CSRF-Token': form.elements.csrf_token.value },
          credentials: 'same-origin',
          redirect: 'follow'
        });
        if (!response.ok || !response.redirected) {
          throw new Error(String(response.status));
        }
        const redirectURL = new URL(response.url, window.location.href);
        if (redirectURL.searchParams.get('consent_required') === '1') {
          throw new Error('preference consent is required');
        }

        document.documentElement.classList.remove(...themes.map(function(theme) {
          return 'theme-' + theme;
        }));
        document.documentElement.classList.add('theme-' + next);
        form.elements.theme.value = nextTheme(next);

        const button = form.querySelector('.theme-button');
        if (button) {
          const label = button.getAttribute('data-theme-label-' + next);
          if (label) button.setAttribute('aria-label', label);
        }
      } catch (error) {
        form.submit();
      } finally {
        setBusy(form, false);
      }
    });
  });
}

// ============================================================================
// Toast notifications
// ============================================================================

// Toast queue — AI.md PART 16 "Toast Behavior Rules": max 5 visible at
// once, older toasts queue until space is available (newest still renders
// on top within the visible set once its turn comes).
let toastQueue = [];
let toastIdSeq = 0;
const TOAST_MAX_VISIBLE = 5;

// showToast enqueues a notification and returns its ID for programmatic
// control (dismissToast). Durations come from the toast region's
// server-rendered configuration; errors never auto-dismiss.
function showToast(message, type) {
  type = type || 'info';
  if (!['success', 'error', 'warning', 'info'].includes(type)) { type = 'info'; }
  const container = getToastContainer();
  const configuredSeconds = Number(type === 'warning'
    ? (container.dataset.toastWarningDuration === undefined ? 5 : container.dataset.toastWarningDuration)
    : (container.dataset.toastDuration === undefined ? 3 : container.dataset.toastDuration));
  const duration = type === 'error' || !Number.isFinite(configuredSeconds) || configuredSeconds <= 0
    ? 0
    : configuredSeconds * 1000;
  const id = 'toast-' + (++toastIdSeq);
  toastQueue.push({ id: id, message: message, type: type, duration: duration });
  processToastQueue();
  return id;
}

function getToastContainer() {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.setAttribute('role', 'region');
    container.setAttribute('aria-label', i18nStr('i18nToastRegionLabel', 'Notifications'));
    container.setAttribute('aria-live', 'polite');
    document.body.appendChild(container);
  }
  return container;
}

// processToastQueue renders queued toasts while under the max-visible limit.
function processToastQueue() {
  const container = getToastContainer();
  while (container.children.length < TOAST_MAX_VISIBLE && toastQueue.length > 0) {
    renderToast(container, toastQueue.shift());
  }
}

function renderToast(container, item) {
  const toast = document.createElement('div');
  toast.id = item.id;
  toast.className = 'toast toast-' + item.type;
  toast.setAttribute('role', 'alert');
  const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
  const icon = document.createElement('span');
  icon.className = 'toast-icon';
  icon.setAttribute('aria-hidden', 'true');
  icon.textContent = icons[item.type] || 'ℹ️';
  const msg = document.createElement('span');
  msg.className = 'toast-message';
  msg.textContent = item.message;
  const closeBtn = document.createElement('button');
  closeBtn.className = 'toast-close';
  closeBtn.setAttribute('aria-label', i18nStr('i18nToastClose', 'Close notification'));
  closeBtn.textContent = '×';
  closeBtn.addEventListener('click', function(event) {
    event.stopPropagation();
    removeToast(toast);
  });
  toast.addEventListener('click', function() { removeToast(toast); });
  toast.appendChild(icon);
  toast.appendChild(msg);
  toast.appendChild(closeBtn);
  container.appendChild(toast);
  if (item.duration > 0) {
    const progress = document.createElement('div');
    progress.className = 'toast-progress';
    toast.appendChild(progress);
    let remaining = item.duration;
    let startedAt = Date.now();
    let timer = setTimeout(function() { removeToast(toast); }, remaining);
    // Pause on hover, resume with the remaining time on mouseleave —
    // hovering pauses the countdown, it does not cancel it.
    toast.addEventListener('mouseenter', function() {
      clearTimeout(timer);
      remaining -= Date.now() - startedAt;
    });
    toast.addEventListener('mouseleave', function() {
      if (remaining <= 0) { removeToast(toast); return; }
      startedAt = Date.now();
      timer = setTimeout(function() { removeToast(toast); }, remaining);
    });
  }
}

// removeToast removes the toast and promotes the next queued toast.
function removeToast(toast) {
  if (!toast || !toast.isConnected) { return; }
  toast.remove();
  processToastQueue();
}

// dismissToast removes a specific toast (visible or still queued) by the ID
// returned from showToast.
function dismissToast(id) {
  toastQueue = toastQueue.filter(function(item) { return item.id !== id; });
  const el = document.getElementById(id);
  if (el) { removeToast(el); }
}

// dismissAllToasts clears the queue and removes all visible toasts immediately.
function dismissAllToasts() {
  toastQueue = [];
  const container = document.getElementById('toast-container');
  if (!container) { return; }
  Array.from(container.children).forEach(function(el) { el.remove(); });
}

// Escape dismisses the topmost (last-added) visible toast.
document.addEventListener('keydown', function(e) {
  if (e.key !== 'Escape') { return; }
  const container = document.getElementById('toast-container');
  if (!container || !container.lastElementChild) { return; }
  removeToast(container.lastElementChild);
});

// ============================================================================
// Modal helpers — native <dialog> element; never alert()/confirm()/prompt()
// ============================================================================

function openModal(id) {
  const el = document.getElementById(id);
  if (el && el.showModal) { el.showModal(); }
}

function closeModal(id) {
  if (id) {
    const el = document.getElementById(id);
    if (el) { el.close(); }
  } else {
    document.querySelectorAll('dialog[open]').forEach(function(d) { d.close(); });
  }
}

// Backdrop click closes the dialog (AI.md PART 16 "Modal Behavior"). Escape
// key close and focus trap are handled natively by <dialog>/showModal().
// A click lands on the <dialog> element itself only when it hits the
// ::backdrop area — clicks inside the dialog's content hit a child element.
document.addEventListener('click', function(e) {
  if (e.target.tagName === 'DIALOG' && e.target.hasAttribute('open')) {
    e.target.close();
  }
});

// ============================================================================
// Copy buttons use a dedicated JavaScript hook alongside their visual class.
// In-button feedback: icon/text swap for 2s
// ============================================================================

function initCopyButtons() {
  const copiedLabel = i18nStr('i18nCopied', 'Copied!');
  document.querySelectorAll('[data-js-copy]').forEach(function(btn) {
    btn.setAttribute('aria-live', 'polite');
    if (!btn.dataset.copiedLabel) { btn.dataset.copiedLabel = copiedLabel; }
  });
  document.addEventListener('click', function(e) {
    const btn = e.target.closest('[data-js-copy]');
    if (!btn) { return; }
    e.preventDefault();
    const previous = btn.previousElementSibling;
    let text = '';
    if (btn.hasAttribute('data-copy')) {
      text = btn.dataset.copy;
    } else if (previous && previous.matches('.copy-value')) {
      text = previous.textContent;
    } else if (previous) {
      const value = previous.querySelector('.copy-value');
      text = value ? value.textContent : '';
    }
    if (!text) { return; }
    const doFeedback = function() {
      const icon = btn.querySelector('.copy-icon');
      const label = btn.querySelector('.copy-text');
      const copied = btn.dataset.copiedLabel || copiedLabel;
      const restore = [];
      if (icon) { restore.push([icon, icon.textContent]); icon.textContent = '✓'; }
      if (label) { restore.push([label, label.textContent]); label.textContent = copied; }
      if (!icon && !label) { restore.push([btn, btn.textContent]); btn.textContent = '✓ ' + copied; }
      btn.classList.add('is-copied');
      setTimeout(function() {
        restore.forEach(function(pair) { pair[0].textContent = pair[1]; });
        btn.classList.remove('is-copied');
      }, 2000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(doFeedback).catch(function() { fallbackCopy(text, doFeedback); });
    } else {
      fallbackCopy(text, doFeedback);
    }
  });
}

function fallbackCopy(text, onSuccess) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let copied = false;
  try {
    copied = document.execCommand('copy');
  } catch (_) {
    copied = false;
  }
  document.body.removeChild(ta);
  if (copied && onSuccess) {
    onSuccess();
  } else if (!copied) {
    showToast(i18nStr('i18nCopyFailed', 'Copy failed'), 'error');
  }
}

// ============================================================================
// Landing page (index.tmpl) interactive widget
// Host and JSON payload are read from data attributes on <body> so this
// stays a static, non-templated part of the one app.js file (AI.md PART 16
// "ONE file only"). initWidget() no-ops on any other page (elements absent).
// ============================================================================

var landingWidgetState = { commandBox: null, commandCopy: null, widgetContainer: null, widgetBox: null, widgetSelect: null, portInput: null, portInputGroup: null, path: '', ipQuery: '', portQuery: '' };

function landingDisplayValue(value, notAvailable) {
  return value === undefined || value === null || value === '' ? notAvailable : value;
}

function landingSetCommandStr(host, notAvailable) {
  var s = landingWidgetState;
  var compositePath = '' + s.path + s.portQuery + s.ipQuery;
  var url = host + '/' + compositePath;
  var command = "curl -q -LSsf -4 '" + url.replace(/'/g, "'\\''") + "'";
  s.commandBox.textContent = command;
  if (s.commandCopy) { s.commandCopy.dataset.copy = command; }
  return url;
}

function landingChangeInput(input, host, data, jsonObj, notAvailable) {
  var s = landingWidgetState;
  s.path = input;
  s.portQuery = '';
  s.portInputGroup.hidden = true;
  switch (s.path) {
  case 'json':
    s.widgetBox.innerText = jsonObj;
    break;
  case 'country-iso':
    s.widgetBox.innerText = landingDisplayValue(data.country_iso, notAvailable);
    break;
  case 'port': {
    s.portInputGroup.hidden = false;
    s.widgetBox.innerText = '{}';
    landingUpdatePort(s.portInput.value, host, notAvailable);
    break;
  }
  case 'ip':
    s.widgetBox.innerText = landingDisplayValue(data.ip, notAvailable);
    s.path = '';
    break;
  default:
    s.widgetBox.innerText = landingDisplayValue(data[s.path], notAvailable);
  }
  landingSetCommandStr(host, notAvailable);

}

function landingNavigate(host, notAvailable) {
  window.location = landingSetCommandStr(host, notAvailable);
}

function landingUpdatePort(value, host, notAvailable) {
  landingWidgetState.portQuery = '/' + value;
  landingSetCommandStr(host, notAvailable);
}

function landingUpdateIP(value, host, data, jsonObj, notAvailable) {
  landingWidgetState.ipQuery = '?ip=' + encodeURIComponent(value);
  landingSetCommandStr(host, notAvailable);
  landingChangeInput(landingWidgetState.widgetSelect.value, host, data, jsonObj, notAvailable);
}

function initWidget() {
  var s = landingWidgetState;
  var widget = document.querySelector('[data-js-landing-widget]');
  if (!widget) { return; }
  s.commandBox = document.getElementById('command');
  s.commandCopy = document.querySelector('[data-copy-command]');
  s.widgetContainer = document.getElementById('output');
  s.widgetBox = s.widgetContainer && s.widgetContainer.querySelector('pre > code');
  s.portInput = widget.querySelector('#portInput');
  s.portInputGroup = widget.querySelector('#portInputGroup');
  s.widgetSelect = widget.querySelector('#widget-select');
  var jsonTemplate = widget.querySelector('[data-js-widget-json]');
  var unavailableText = widget.querySelector('[data-js-widget-unavailable]');
  if (!s.commandBox || !s.widgetContainer || !s.widgetBox || !s.portInput || !s.portInputGroup || !s.widgetSelect || !jsonTemplate || !unavailableText) { return; }

  document.querySelectorAll('[data-js-controls]').forEach(function(control) { control.hidden = false; });
  s.widgetContainer.hidden = false;
  var ipInput = widget.querySelector('#ipInput');
  if (ipInput) { ipInput.hidden = false; }
  var lookupForm = widget.querySelector('#widgetLookupForm');

  var host = widget.dataset.baseUrl || '';
  var jsonObj = jsonTemplate.content.textContent || '{}';
  var data = JSON.parse(jsonObj);
  var notAvailable = unavailableText.textContent;

  s.widgetSelect.addEventListener('change', function() { landingChangeInput(s.widgetSelect.value, host, data, jsonObj, notAvailable); });
  s.portInput.addEventListener('change', function() { landingUpdatePort(s.portInput.value, host, notAvailable); });
  if (lookupForm) { lookupForm.addEventListener('submit', function(event) { event.preventDefault(); landingNavigate(host, notAvailable); }); }
  if (ipInput) { ipInput.addEventListener('input', function() { landingUpdateIP(ipInput.value, host, data, jsonObj, notAvailable); }); }
  landingChangeInput(s.widgetSelect.value, host, data, jsonObj, notAvailable);
}

// ============================================================================
// ============================================================================
// Announcement site-banner dismissal — JS enhancement; no-JS uses form POST
// ============================================================================

function initSiteBannerDismiss() {
  document.addEventListener('submit', function(e) {
    const form = e.target.closest('.site-banner-dismiss');
    if (!form) { return; }
    e.preventDefault();
    const banner = form.closest('.site-banner');
    if (!banner) { return; }
    fetch(form.action, {
      method: 'POST',
      body: new URLSearchParams(new FormData(form)),
      headers: { 'X-CSRF-Token': form.elements.csrf_token.value },
      credentials: 'same-origin'
    }).then(function(response) {
      if (!response.ok || response.status !== 204) { throw new Error(String(response.status)); }
      banner.remove();
    }).catch(function() {
      form.submit();
    });
  });
}

// ============================================================================
// Offline indicator
// ============================================================================

function showOfflineIndicator() {
  const el = document.querySelector('[data-js-offline-indicator]');
  if (!el) { return; }
  el.textContent = '⚠️ ' + i18nStr('i18nOfflineIndicator', 'You are offline');
  el.hidden = false;
}

function hideOfflineIndicator() {
  const el = document.querySelector('[data-js-offline-indicator]');
  if (!el) { return; }
  el.hidden = true;
  el.textContent = '';
}

window.addEventListener('offline', showOfflineIndicator);
window.addEventListener('online', hideOfflineIndicator);

// ============================================================================
// PWA: beforeinstallprompt capture for custom install button
// ============================================================================

var deferredInstallPrompt = null;
var installAction = document.querySelector('[data-install-action]');
if (installAction) {
  window.addEventListener('beforeinstallprompt', function(event) {
    event.preventDefault();
    deferredInstallPrompt = event;
    installAction.hidden = false;
  });
  window.addEventListener('appinstalled', function() {
    deferredInstallPrompt = null;
    installAction.hidden = true;
  });
  installAction.addEventListener('click', function() {
    if (!deferredInstallPrompt) { return; }
    deferredInstallPrompt.prompt();
    deferredInstallPrompt = null;
    installAction.hidden = true;
  });
}

// ============================================================================
// Preserve server-rendered button content while showing loading feedback.
const submitButtonContents = new WeakMap();

function setBusy(form, busy, submitter) {
  Array.from(form.elements).filter(function(control) {
    return control.type === 'submit';
  }).forEach(function(button) {
    if (busy) {
      if (button.dataset.idleText === undefined) {
        button.dataset.idleText = button.tagName === 'INPUT' ? button.value : button.textContent;
      }
      if (button.tagName !== 'INPUT' && !submitButtonContents.has(button)) {
        submitButtonContents.set(button, Array.from(button.childNodes));
      }
      if (button.tagName === 'INPUT' && button === submitter) {
        const name = button.name;
        button.dataset.idleName = name;
        button.dataset.submitterNameStored = 'true';
        if (name) {
          const value = document.createElement('input');
          value.type = 'hidden';
          value.name = name;
          value.value = button.value;
          value.dataset.submitterRestore = 'true';
          form.appendChild(value);
          button.removeAttribute('name');
        }
      }
      button.style.setProperty('--btn-hold-width', button.offsetWidth + 'px');
      button.setAttribute('aria-busy', 'true');
      button.setAttribute('aria-disabled', 'true');
      if (button.dataset.loadingText) {
        if (button.tagName === 'INPUT') { button.value = button.dataset.loadingText; }
        else { button.textContent = button.dataset.loadingText; }
      }
    } else {
      button.removeAttribute('aria-busy');
      button.removeAttribute('aria-disabled');
      if (button.dataset.idleText !== undefined) {
        if (button.tagName === 'INPUT') {
          button.value = button.dataset.idleText;
        } else {
          const content = submitButtonContents.get(button);
          if (content) {
            button.replaceChildren(...content);
            submitButtonContents.delete(button);
          } else {
            button.textContent = button.dataset.idleText;
          }
        }
      }
      if (button.dataset.submitterNameStored) {
        button.name = button.dataset.idleName;
        delete button.dataset.idleName;
        delete button.dataset.submitterNameStored;
      }
      button.style.removeProperty('--btn-hold-width');
    }
  });
  if (!busy) {
    form.querySelectorAll('input[data-submitter-restore="true"]').forEach(function(control) {
      control.remove();
    });
  }
  if (busy) { form.dataset.submitting = 'true'; }
  else { delete form.dataset.submitting; }
}

document.addEventListener('submit', function(event) {
  const form = event.target;
  if (form.method === 'dialog') { return; }
  if (form.dataset.submitting) { event.preventDefault(); return; }
  setBusy(form, true, event.submitter);
}, true);

window.addEventListener('pageshow', function(event) {
  if (!event.persisted) { return; }
  document.querySelectorAll('form[data-submitting]').forEach(function(form) {
    setBusy(form, false);
  });
});

// ============================================================================
// data-action event delegation — all behaviors bound here; no inline onclick
// ============================================================================

document.addEventListener('DOMContentLoaded', function() {
  initCopyButtons();
  initThemeToggleForms();
  initSiteBannerDismiss();
  initDocumentationAssets();
  initMapTile();

  document.addEventListener('click', function(e) {
    const btn = e.target.closest('[data-action]');
    if (!btn) { return; }
    switch (btn.dataset.action) {
    case 'cookie-preferences':
      e.preventDefault();
      openModal('cookie-preferences-modal');
      break;
    case 'back':
      e.preventDefault();
      history.back();
      break;
    case 'print':
      e.preventDefault();
      window.print();
      break;
    }
  });

  document.querySelectorAll('[data-confirm-dialog]').forEach(function(el) {
    el.addEventListener('click', function() {
      openModal(el.dataset.confirmDialog);
    });
  });

  initHealthzCountdown();
  initIndeterminateCheckboxes();
  initWidget();
});

function initMapTile() {
  const preview = document.querySelector('.map-preview[data-map-status="loading"]');
  const tile = preview && preview.querySelector('[data-js-map-tile]');
  if (!preview || !tile) { return; }

  const setLoaded = () => { preview.dataset.mapStatus = 'loaded'; };
  const setUnavailable = () => {
    preview.dataset.mapStatus = 'unavailable';
    tile.hidden = true;
  };

  tile.addEventListener('load', setLoaded, { once: true });
  tile.addEventListener('error', setUnavailable, { once: true });
  if (tile.complete) {
    if (tile.naturalWidth > 0) { setLoaded(); } else { setUnavailable(); }
  }
}

function initDocumentationAssets() {
  const graphiql = document.getElementById('graphiql');
  const swagger = document.getElementById('swagger-ui');
  if (graphiql) {
    loadScriptsInOrder([
      graphiql.dataset.scriptReact,
      graphiql.dataset.scriptReactDom,
      graphiql.dataset.scriptGraphiql,
      graphiql.dataset.scriptPage
    ]);
  } else if (swagger) {
    loadScriptsInOrder([
      swagger.dataset.scriptSwagger,
      swagger.dataset.scriptPreset,
      swagger.dataset.scriptPage
    ]);
  }
}

function loadScriptsInOrder(urls) {
  const queue = urls.filter(Boolean);
  function loadNext() {
    const url = queue.shift();
    if (!url) { return; }
    const script = document.createElement('script');
    script.src = url;
    script.async = false;
    script.onload = loadNext;
    script.onerror = loadNext;
    document.head.appendChild(script);
  }
  loadNext();
}

function initIndeterminateCheckboxes() {
  document.querySelectorAll('input[type="checkbox"][data-indeterminate]').forEach(function(checkbox) {
    checkbox.indeterminate = true;
  });
}

// initHealthzCountdown enables the optional health page refresh enhancement.
// The page remains readable and stable when JavaScript is unavailable.
function initHealthzCountdown() {
  var el = document.getElementById('healthz-countdown');
  if (!el) { return; }
  var indicator = document.getElementById('healthz-auto-refresh');
  if (indicator) { indicator.hidden = false; }
  var seconds = parseInt(el.textContent, 10);
  if (isNaN(seconds)) { seconds = 30; }
  var timer = setInterval(function() {
    seconds -= 1;
    if (seconds <= 0) {
      clearInterval(timer);
      el.textContent = '0';
      window.location.reload();
      return;
    }
    el.textContent = String(seconds);
  }, 1000);
}

// ============================================================================
// Utility functions
// ============================================================================

function formatDistance(km) {
  if (km < 1) { return (km * 1000).toFixed(0) + ' m'; }
  return km.toFixed(2) + ' km';
}

function formatCoordinates(lat, lon) {
  const latDir = lat >= 0 ? 'N' : 'S';
  const lonDir = lon >= 0 ? 'E' : 'W';
  return Math.abs(lat).toFixed(4) + '° ' + latDir + ', ' + Math.abs(lon).toFixed(4) + '° ' + lonDir;
}

// ============================================================================
// PWA: SW update notification with dedicated banner (not just a toast)
// ============================================================================

function showUpdateNotification(worker, registration) {
  let banner = document.getElementById('sw-update-banner');
  if (banner) { return; }
  banner = document.createElement('div');
  banner.id = 'sw-update-banner';
  banner.className = 'site-banner site-banner-info';
  banner.setAttribute('role', 'status');
  const bIcon = document.createElement('span');
  bIcon.className = 'site-banner-icon';
  bIcon.setAttribute('aria-hidden', 'true');
  bIcon.textContent = '🔄';
  const bText = document.createElement('span');
  bText.className = 'site-banner-text';
  bText.textContent = i18nStr('i18nUpdateAvailable', 'A new version is available.');
  const bNow = document.createElement('button');
  bNow.className = 'btn btn-primary site-banner-action';
  bNow.id = 'sw-update-now';
  bNow.textContent = i18nStr('i18nUpdateNow', 'Update Now');
  const bLater = document.createElement('button');
  bLater.className = 'btn site-banner-action';
  bLater.id = 'sw-update-later';
  bLater.textContent = i18nStr('i18nUpdateLater', 'Later');
  banner.appendChild(bIcon);
  banner.appendChild(bText);
  banner.appendChild(bNow);
  banner.appendChild(bLater);
  const dock = document.querySelector('.banner-dock');
  if (!dock) { return; }
  dock.appendChild(banner);
  bNow.addEventListener('click', function() {
    applyServiceWorkerUpdate(worker, registration);
  });
  bLater.addEventListener('click', function() {
    banner.remove();
  });
}

let serviceWorkerUpdateAccepted = false;
let serviceWorkerReloadStarted = false;

function reloadForServiceWorkerUpdate() {
  if (serviceWorkerReloadStarted) { return; }
  serviceWorkerReloadStarted = true;
  window.location.reload();
}

function applyServiceWorkerUpdate(worker, registration) {
  serviceWorkerUpdateAccepted = true;
  const waitingWorker = registration.waiting || worker;
  if (!waitingWorker || waitingWorker.state === 'activated') {
    reloadForServiceWorkerUpdate();
    return;
  }
  waitingWorker.postMessage({ type: 'SKIP_WAITING' });
  window.setTimeout(reloadForServiceWorkerUpdate, 5000);
}

// ============================================================================
// PWA Service Worker registration
// ============================================================================

if ('serviceWorker' in navigator) {
  if ('caches' in window && typeof Response === 'function') {
    var offlineRoot = document.documentElement;
    var appScript = document.currentScript;
    var appVersion = appScript ? new URL(appScript.src, window.location.href).searchParams.get('v') : '';
    var offlineStringsCache = 'ipgaze-offline-strings-' + (appVersion || 'current');
    window.OFFLINE_STRINGS = {
      lang: offlineRoot.lang || 'en',
      dir: offlineRoot.dir || 'ltr',
      title: offlineRoot.dataset.offlineTitle || 'Offline',
      heading: offlineRoot.dataset.offlineTitle || 'You are offline',
      message: offlineRoot.dataset.offlineMessage || 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
      unavailable_title: offlineRoot.dataset.offlineUnavailableTitle || 'Site unavailable',
      unavailable_heading: offlineRoot.dataset.offlineUnavailableHeading || 'This page could not be loaded',
      unavailable_message: offlineRoot.dataset.offlineUnavailableMessage || 'The site did not respond. It may be restarting; this page tries again automatically.',
      reload: offlineRoot.dataset.offlineTryAgain || 'Reload'
    };
    caches.open(offlineStringsCache).then(function(cache) {
      return cache.put(appURL('/offline-strings.json'), new Response(JSON.stringify(window.OFFLINE_STRINGS), {
        headers: { 'Content-Type': 'application/json' }
      }));
    }).catch(function() {});
  }

  // Register once, before update acceptance can occur. A controller change
  // reloads only after the user accepts the update and only once.
  navigator.serviceWorker.addEventListener('controllerchange', function() {
    if (serviceWorkerUpdateAccepted) {
      reloadForServiceWorkerUpdate();
    }
  });

  window.addEventListener('load', function() {
    const basePath = document.documentElement.dataset.baseurlPath || '';
    const scope = !basePath || basePath === '/' ? '/' : basePath + '/';
    navigator.serviceWorker.register(appURL('/sw.js'), { scope: scope }).then(function(reg) {
      if (reg.waiting && navigator.serviceWorker.controller) {
        showUpdateNotification(reg.waiting, reg);
      }
      reg.addEventListener('updatefound', function() {
        const w = reg.installing;
        if (!w) { return; }
        w.addEventListener('statechange', function() {
          if (w.state === 'installed' && navigator.serviceWorker.controller) {
            showUpdateNotification(w, reg);
          }
        });
      });
      setInterval(function() { reg.update(); }, 3600000);
    }).catch(function(err) {
      console.warn('Service worker registration failed:', err);
    });
  });
}
