// Homepage-only lookup preview and map fallback enhancements.
function mountHomepageWidget() {
  const widget = document.querySelector('[data-js-landing-widget]');
  if (!widget) { return; }

  const commandBox = document.getElementById('command');
  const commandCopy = document.querySelector('[data-copy-command]');
  const output = document.getElementById('output');
  const outputValue = output && output.querySelector('pre > code');
  const portInput = widget.querySelector('#portInput');
  const portInputGroup = widget.querySelector('#portInputGroup');
  const select = widget.querySelector('#widget-select');
  const jsonTemplate = widget.querySelector('[data-js-widget-json]');
  const unavailableText = widget.querySelector('[data-js-widget-unavailable]');
  if (!commandBox || !output || !outputValue || !portInput || !portInputGroup || !select || !jsonTemplate || !unavailableText) { return; }

  const controls = document.querySelectorAll('[data-js-controls]');
  controls.forEach(function(control) { control.hidden = false; });
  output.hidden = false;

  const ipInput = widget.querySelector('#ipInput');
  if (ipInput) { ipInput.hidden = false; }
  const lookupForm = widget.querySelector('#widgetLookupForm');
  const host = widget.dataset.baseUrl || '';
  const jsonText = jsonTemplate.content.textContent || '{}';
  let data;
  try {
    data = JSON.parse(jsonText);
  } catch (_) {
    return;
  }
  const unavailable = unavailableText.textContent;
  let path = '';
  let ipQuery = '';
  let portQuery = '';

  function displayValue(value) {
    return value === undefined || value === null || value === '' ? unavailable : value;
  }

  function setCommand() {
    const url = host + '/' + path + portQuery + ipQuery;
    const command = "curl -q -LSsf -4 '" + url.replace(/'/g, "'\\''") + "'";
    commandBox.textContent = command;
    if (commandCopy) { commandCopy.dataset.copy = command; }
    return url;
  }

  function updateOutput() {
    portQuery = '';
    portInputGroup.hidden = true;
    switch (select.value) {
    case 'json':
      outputValue.textContent = jsonText;
      break;
    case 'country-iso':
      outputValue.textContent = displayValue(data.country_iso);
      break;
    case 'port':
      portInputGroup.hidden = false;
      outputValue.textContent = '{}';
      portQuery = '/' + portInput.value;
      break;
    case 'ip':
      outputValue.textContent = displayValue(data.ip);
      path = '';
      break;
    default:
      outputValue.textContent = displayValue(data[select.value]);
    }
    setCommand();
  }

  select.addEventListener('change', function() {
    path = select.value === 'ip' ? '' : select.value;
    updateOutput();
  });
  portInput.addEventListener('change', function() {
    portQuery = '/' + portInput.value;
    setCommand();
  });
  if (lookupForm) {
    lookupForm.addEventListener('submit', function(event) {
      event.preventDefault();
      window.location = setCommand();
    });
  }
  if (ipInput) {
    ipInput.addEventListener('input', function() {
      ipQuery = '?ip=' + encodeURIComponent(ipInput.value);
      setCommand();
      updateOutput();
    });
  }
  path = select.value === 'ip' ? '' : select.value;
  updateOutput();
}

function mountHomepageMapFallback() {
  const preview = document.querySelector('.map-preview[data-map-status="loading"]');
  const tile = preview && preview.querySelector('[data-js-map-tile]');
  if (!preview || !tile) { return; }

  const setLoaded = function() { preview.dataset.mapStatus = 'loaded'; };
  const setUnavailable = function() {
    preview.dataset.mapStatus = 'unavailable';
    tile.hidden = true;
  };

  tile.addEventListener('load', setLoaded, { once: true });
  tile.addEventListener('error', setUnavailable, { once: true });
  if (tile.complete) {
    if (tile.naturalWidth > 0) { setLoaded(); } else { setUnavailable(); }
  }
}

function mountHomepage() {
  if (!document.querySelector('[data-js-landing-widget], [data-js-map-tile]')) { return; }
  mountHomepageWidget();
  mountHomepageMapFallback();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mountHomepage, { once: true });
} else {
  mountHomepage();
}
