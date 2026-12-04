// Initialize Swagger UI only on its documentation page.
function mountSwagger() {
  const el = document.getElementById('swagger-ui');
  if (!el || typeof SwaggerUIBundle === 'undefined') { return; }
  const normalizeAccessibility = function() {
    el.querySelectorAll('h1').forEach(function(heading) {
      const replacement = document.createElement('h2');
      replacement.className = heading.className;
      replacement.id = heading.id;
      replacement.textContent = heading.textContent;
      heading.replaceWith(replacement);
    });
    const servers = el.querySelector('#servers');
    if (servers) {
      const visibleLabel = el.querySelector('.servers-title');
      const associatedLabel = Array.from(servers.labels || []).map(function(label) {
        return label.textContent.trim();
      }).filter(Boolean).join(' ');
      const label = visibleLabel?.textContent.trim() || associatedLabel;
      servers.setAttribute('aria-label', [el.dataset.serversLabel, label].filter(Boolean).join(': '));
    }
    el.querySelectorAll('.opblock-summary-control').forEach(function(control) {
      const summary = control.closest('.opblock-summary');
      const operationName = summary ? [
        summary.querySelector('.opblock-summary-method')?.textContent,
        summary.querySelector('.opblock-summary-path')?.textContent,
        summary.querySelector('.opblock-summary-description')?.textContent
      ].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim() : '';
      const expanded = control.getAttribute('aria-expanded') === 'true';
      const action = expanded ? el.dataset.collapseLabel : el.dataset.expandLabel;
      if (operationName) {
        control.setAttribute('aria-label', [operationName, action].filter(Boolean).join(' '));
      }
      control.querySelectorAll('button, [role="button"]').forEach(function(button) {
        const visibleText = button.textContent.trim().replace(/\s+/g, ' ');
        const expanded = button.getAttribute('aria-expanded') === 'true';
        const action = expanded ? el.dataset.collapseLabel : el.dataset.expandLabel;
        button.setAttribute('aria-label', [visibleText, action, operationName].filter(Boolean).join(' '));
      });
    });
  };
  const observer = new MutationObserver(normalizeAccessibility);
  observer.observe(el, { childList: true, subtree: true, attributes: true, attributeFilter: ['aria-expanded'] });
  SwaggerUIBundle({
    url: el.dataset.specUrl,
    dom_id: '#swagger-ui',
    deepLinking: true,
    onComplete: normalizeAccessibility,
    presets: [
      SwaggerUIBundle.presets.apis,
      SwaggerUIBundle.SwaggerUIStandalonePreset
    ]
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mountSwagger, { once: true });
} else {
  mountSwagger();
}
