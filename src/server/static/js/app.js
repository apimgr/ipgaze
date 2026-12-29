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

async function fetchWithTimeout(input, init) {
  const controller = new AbortController();
  const timeout = window.setTimeout(function() { controller.abort(); }, 30000);
  try {
    const response = await fetch(input, { ...init, signal: controller.signal });
    observeBuildResponse(response);
    await response.clone().arrayBuffer();
    return response;
  } finally {
    window.clearTimeout(timeout);
  }
}

const APP_BUILD_STAMP = (function() {
  const script = document.currentScript;
  return script ? new URL(script.src, window.location.href).searchParams.get('v') || '' : '';
})();
let buildReloadRequested = false;

function showBuildUpdateNotification() {
  const dock = document.getElementById('banner-dock');
  if (!dock || dock.querySelector('[data-update-banner]')) { return; }
  const banner = document.createElement('div');
  banner.className = 'site-banner site-banner-info';
  banner.setAttribute('data-update-banner', '');
  const label = document.createElement('span');
  label.className = 'site-banner-text';
  label.textContent = dock.dataset.updateAvailable;
  const reloadButton = document.createElement('button');
  reloadButton.type = 'button';
  reloadButton.className = 'btn btn-primary btn-sm';
  reloadButton.textContent = dock.dataset.updateNow;
  reloadButton.addEventListener('click', function() {
    window.sessionStorage.setItem(BOOT_RECOVERY_KEY, '1');
    reloadOnce();
  });
  banner.append(label, reloadButton);
  dock.appendChild(banner);
}

function observeBuildResponse(response) {
  const build = response.headers.get('X-Build');
  if (!build || !APP_BUILD_STAMP || build === APP_BUILD_STAMP || buildReloadRequested) { return; }
  buildReloadRequested = true;
  window.setTimeout(function() {
    const dirtyForm = document.querySelector('form[data-build-dirty="true"]');
    if (dirtyForm) {
      showBuildUpdateNotification();
      return;
    }
    if (window.sessionStorage.getItem(BOOT_RECOVERY_KEY)) {
      showBootRecoveryError();
      return;
    }
    window.sessionStorage.setItem(BOOT_RECOVERY_KEY, '1');
    reloadOnce();
  }, 0);
}

function markBuildDirty(event) {
  const control = event.target;
  if (!control.matches('input:not([type="hidden"]), select, textarea')) { return; }
  const form = control.closest('form');
  if (form) { form.dataset.buildDirty = 'true'; }
}

document.addEventListener('input', markBuildDirty);
document.addEventListener('change', markBuildDirty);

function markFirstRenderComplete() {
  window.clearTimeout(BOOT_WATCHDOG);
}

function focusMainContentOnPageLoad() {
  if (document.querySelector('[autofocus]')) { return; }
  const main = document.getElementById('main-content');
  if (main && document.activeElement === document.body) {
    main.focus({ preventScroll: true });
    mainPageLoadFocusPending = true;
  }
}

let mainPageLoadFocusPending = false;
document.addEventListener('keydown', function(event) {
  if (!mainPageLoadFocusPending || event.key !== 'Tab' || document.activeElement?.id !== 'main-content') { return; }
  mainPageLoadFocusPending = false;
  const skipLinks = document.querySelectorAll('.skip-link[href="#main-content"], .skip-link[href="#navigation"]');
  const target = skipLinks[event.shiftKey ? 1 : 0];
  if (!target) { return; }
  event.preventDefault();
  target.focus();
}, true);

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', function() {
    focusMainContentOnPageLoad();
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
  const root = document.documentElement;
  const strings = window.OFFLINE_STRINGS || {
    title: root.dataset.offlineTitle || 'Offline',
    heading: root.dataset.offlineTitle || 'You are offline',
    message: root.dataset.offlineMessage || 'This page could not be loaded. Check your connection and try again.',
    reload: root.dataset.offlineTryAgain || 'Reload'
  };
  document.title = strings.title;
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
  heading.textContent = strings.heading;
  message.textContent = strings.message;
  reload.href = appURL('/');
  reload.textContent = strings.reload;
  content.appendChild(heading);
  content.appendChild(message);
  content.appendChild(reload);
  main.appendChild(content);
}

// ============================================================================
// i18n bridge — JS has no {{t}} template access, so server-rendered strings
// are read from data-i18n-* attributes on #toast-container (populated by
// base.tmpl via {{t .Lang "key"}}) rather than hardcoded as literal English.
// ============================================================================

// i18nStr reads a server-rendered translation from #toast-container's dataset.
function i18nStr(key) {
  const container = document.getElementById('toast-container');
  return (container && container.dataset[key]) || '';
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
        const response = await fetchWithTimeout(form.action, {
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
    container.setAttribute('aria-label', i18nStr('i18nToastRegionLabel'));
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
  const urgent = item.type === 'warning' || item.type === 'error';
  toast.setAttribute('role', urgent ? 'alert' : 'status');
  toast.setAttribute('aria-live', urgent ? 'assertive' : 'polite');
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
  closeBtn.setAttribute('aria-label', i18nStr('i18nToastClose'));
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
  const copiedLabel = i18nStr('i18nCopied');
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
    showToast(i18nStr('i18nCopyFailed'), 'error');
  }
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
    fetchWithTimeout(form.action, {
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
  el.textContent = '⚠️ ' + i18nStr('i18nOfflineIndicator');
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

  initIndeterminateCheckboxes();
});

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

// ============================================================================
// PWA: SW update notification with dedicated banner (not just a toast)
// ============================================================================

function isInstalledApp() {
  return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
}

function showUpdateNotification(registration) {
  if (!isInstalledApp()) {
    if (registration.waiting) { registration.waiting.postMessage({ type: 'SKIP_WAITING' }); }
    return;
  }
  const dock = document.getElementById('banner-dock');
  if (!dock || dock.querySelector('[data-update-banner]')) { return; }
  const banner = document.createElement('div');
  banner.className = 'site-banner site-banner-info';
  banner.setAttribute('data-update-banner', '');
  const label = document.createElement('span');
  label.className = 'site-banner-text';
  label.textContent = dock.dataset.updateAvailable;
  const updateButton = document.createElement('button');
  updateButton.type = 'button';
  updateButton.className = 'btn btn-primary btn-sm';
  updateButton.textContent = dock.dataset.updateNow;
  updateButton.addEventListener('click', updateApp);
  const laterButton = document.createElement('button');
  laterButton.type = 'button';
  laterButton.className = 'btn btn-secondary btn-sm';
  laterButton.textContent = dock.dataset.updateLater;
  laterButton.addEventListener('click', function() { banner.remove(); });
  banner.append(label, updateButton, laterButton);
  dock.appendChild(banner);
}

let updateAccepted = false;
let reloading = false;

function reloadOnce() {
  if (reloading) { return; }
  reloading = true;
  window.location.reload();
}

function updateApp() {
  updateAccepted = true;
  navigator.serviceWorker.ready.then(function(registration) {
    if (registration.waiting) {
      registration.waiting.postMessage({ type: 'SKIP_WAITING' });
      window.setTimeout(reloadOnce, 5000);
    } else {
      reloadOnce();
    }
  });
}

async function removeServiceWorkers() {
  try {
    const basePath = document.documentElement.dataset.baseurlPath || '';
    const scope = !basePath || basePath === '/' ? '/' : basePath + '/';
    const scopeURL = new URL(scope, window.location.origin).href;
    const registrations = await navigator.serviceWorker.getRegistrations();
    await Promise.all(registrations.filter(function(registration) {
      return registration.scope === scopeURL;
    }).map(function(registration) {
      return registration.unregister();
    }));
    const names = await caches.keys();
    await Promise.all(names.filter(function(name) {
      return name.startsWith('ipgaze-');
    }).map(function(name) {
      return caches.delete(name);
    }));
  } catch (error) {
    return;
  }
}

// ============================================================================
// PWA Service Worker registration
// ============================================================================

if ('serviceWorker' in navigator) {
  var postOfflineVariant = function(registration) {
    if (navigator.onLine === false) { return; }
    var meta = document.querySelector('meta[name="offline-variant"]');
    var variant = meta ? meta.content : '';
    var worker = navigator.serviceWorker.controller || (registration && registration.active);
    if (worker && variant) {
      worker.postMessage({ type: 'OFFLINE_VARIANT', variant: variant });
    }
  };

  if ('caches' in window && typeof Response === 'function') {
    var offlineRoot = document.documentElement;
    var appScript = document.currentScript;
    var appVersion = appScript ? new URL(appScript.src, window.location.href).searchParams.get('v') : '';
    var offlineStringsCache = 'ipgaze-offline-strings-' + (appVersion || 'current');
    window.OFFLINE_STRINGS = {
      lang: offlineRoot.lang || 'en',
      dir: offlineRoot.dir || 'ltr',
      title: offlineRoot.dataset.offlineTitle,
      heading: offlineRoot.dataset.offlineTitle,
      message: offlineRoot.dataset.offlineMessage,
      unavailable_title: offlineRoot.dataset.offlineUnavailableTitle,
      unavailable_heading: offlineRoot.dataset.offlineUnavailableHeading,
      unavailable_message: offlineRoot.dataset.offlineUnavailableMessage,
      reload: offlineRoot.dataset.offlineTryAgain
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
    if (updateAccepted) {
      reloadOnce();
    }
  });

  window.addEventListener('load', function() {
    const basePath = document.documentElement.dataset.baseurlPath || '';
    const scope = !basePath || basePath === '/' ? '/' : basePath + '/';
    const workerRequired = document.querySelector('meta[name="service-worker"][content="required"]') !== null;
    if (!isInstalledApp() && !workerRequired) {
      removeServiceWorkers();
      return;
    }
    navigator.serviceWorker.register(appURL('/sw.js'), {
      scope: scope,
      updateViaCache: 'none'
    }).then(function(reg) {
      postOfflineVariant(reg);
      window.addEventListener('online', function() {
        postOfflineVariant(reg);
      });
      if (reg.waiting && navigator.serviceWorker.controller) {
        updateApp();
      }
      var checkForUpdate = function() {
        reg.update().catch(function() {});
      };
      checkForUpdate();
      document.addEventListener('visibilitychange', function() {
        if (document.visibilityState === 'visible') { checkForUpdate(); }
      });
      window.addEventListener('online', checkForUpdate);
      reg.addEventListener('updatefound', function() {
        const w = reg.installing;
        if (!w) { return; }
        w.addEventListener('statechange', function() {
          if (w.state === 'installed' && navigator.serviceWorker.controller) {
            showUpdateNotification(reg);
          }
        });
      });
      setInterval(checkForUpdate, 60 * 60 * 1000);
    }).catch(function(err) {
      console.warn('Service worker registration failed:', err);
    });
  });
}
