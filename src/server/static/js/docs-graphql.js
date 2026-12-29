// Mount the pinned GraphiQL application on its documentation page.
function mountGraphiQL() {
  const container = document.getElementById('graphiql');
  if (!container || !window.React || !window.ReactDOM || !window.GraphiQL) { return; }
  container.setAttribute('dir', 'ltr');
  const GraphiQL = window.GraphiQL.GraphiQL || window.GraphiQL.default || window.GraphiQL;
  const controlLabel = container.dataset.controlLabel;

  const endpoint = container.dataset.endpoint || appURL('/api/v1/server/graphql');
  const query = `query {
  health {
    status
    version
  }
  v1Ip
}`;
  const fetcher = function(params) {
    return fetchWithTimeout(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(params)
    }).then(function(response) {
      return response.json();
    });
  };
  const root = window.ReactDOM.createRoot(container);
  const labelControls = function() {
    const compact = container.getBoundingClientRect().width < 768;
    container.querySelectorAll('*').forEach(function(panel) {
      if (panel.style.left === '-1000px') {
        panel.dataset.graphiqlOffscreenPanel = 'true';
        panel.style.visibility = 'hidden';
        panel.style.left = '0px';
      } else if (panel.dataset.graphiqlOffscreenPanel === 'true' && panel.style.position !== 'absolute') {
        panel.style.removeProperty('visibility');
        delete panel.dataset.graphiqlOffscreenPanel;
      }
    });
    container.querySelectorAll('.graphiql-editors > div').forEach(function(panel) {
      if (compact && panel.style.minWidth === '200px') {
        panel.dataset.graphiqlOriginalMinWidth = panel.style.minWidth;
        panel.style.minWidth = '0px';
      } else if (!compact && panel.dataset.graphiqlOriginalMinWidth) {
        panel.style.minWidth = panel.dataset.graphiqlOriginalMinWidth;
        delete panel.dataset.graphiqlOriginalMinWidth;
      }
    });
    container.querySelectorAll('.CodeMirror-scroll').forEach(function(region) {
      region.setAttribute('tabindex', '0');
      region.setAttribute('aria-label', container.dataset.editorLabel);
      region.setAttribute('role', 'region');
    });
    let index = 0;
    container.querySelectorAll('input, select, textarea').forEach(function(control) {
      if (control.labels?.length || control.getAttribute('aria-label') || control.getAttribute('aria-labelledby')) { return; }
      index += 1;
      const hint = control.getAttribute('placeholder') || control.getAttribute('title');
      control.setAttribute('aria-label', hint || controlLabel.replace('{number}', String(index)));
    });
  };
  new MutationObserver(labelControls).observe(container, {
    attributes: true,
    attributeFilter: ['style'],
    childList: true,
    subtree: true
  });
  window.addEventListener('resize', labelControls);
  const render = function() {
    const theme = document.documentElement.classList.contains('theme-light') ? 'light' :
      document.documentElement.classList.contains('theme-auto') ? 'system' : 'dark';
    root.render(window.React.createElement(GraphiQL, {
      defaultQuery: query,
      fetcher: fetcher,
      forcedTheme: theme
    }));
    requestAnimationFrame(function() {
      labelControls();
      window.setTimeout(labelControls, 0);
    });
  };

  render();
  new MutationObserver(render).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['class']
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mountGraphiQL, { once: true });
} else {
  mountGraphiQL();
}
