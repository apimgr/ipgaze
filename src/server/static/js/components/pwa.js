/**
 * PWA lifecycle and network recovery enhancements.
 * The server-rendered site remains usable without this file.
 */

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
  syncBannerDockReservation(dock);
}

function syncBannerDockReservation(dock) {
  document.body.classList.toggle('has-banner-dock', dock.children.length > 0);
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
document.addEventListener('app:fetch-response', function(event) {
  observeBuildResponse(event.detail);
});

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
if (navigator.onLine === false) { showOfflineIndicator(); }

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
  laterButton.addEventListener('click', function() {
    banner.remove();
    syncBannerDockReservation(dock);
  });
  banner.append(label, updateButton, laterButton);
  dock.appendChild(banner);
  syncBannerDockReservation(dock);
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

  var offlineRoot = document.documentElement;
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

  function storeOfflineStrings() {
    if (!('caches' in window) || typeof Response !== 'function') { return; }
    var offlineStringsCache = 'ipgaze-offline-strings-' + (APP_BUILD_STAMP || 'current');
    caches.open(offlineStringsCache).then(function(cache) {
      return cache.put(appURL('/offline-strings.json'), new Response(JSON.stringify(window.OFFLINE_STRINGS), {
        headers: { 'Content-Type': 'application/json' }
      }));
    }).catch(function() {});
  }

  navigator.serviceWorker.addEventListener('controllerchange', function() {
    if (updateAccepted) { reloadOnce(); }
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
      storeOfflineStrings();
      postOfflineVariant(reg);
      window.addEventListener('online', function() { postOfflineVariant(reg); });
      if (reg.waiting && navigator.serviceWorker.controller) { updateApp(); }
      var checkForUpdate = function() { reg.update().catch(function() {}); };
      checkForUpdate();
      document.addEventListener('visibilitychange', function() {
        if (document.visibilityState === 'visible') { checkForUpdate(); }
      });
      window.addEventListener('online', checkForUpdate);
      reg.addEventListener('updatefound', function() {
        const w = reg.installing;
        if (!w) { return; }
        w.addEventListener('statechange', function() {
          if (w.state === 'installed' && navigator.serviceWorker.controller) { showUpdateNotification(reg); }
        });
      });
      setInterval(checkForUpdate, 60 * 60 * 1000);
    }).catch(function(err) {
      console.warn('Service worker registration failed:', err);
    });
  });
}
