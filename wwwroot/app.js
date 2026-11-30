// Must match SampleRepository / SampleRequirementId in scalpel.config.json so the
// server can answer from its pre-generated sample report.
const SAMPLE_REQUEST = {
  requirementIds: ['REQ-123'],
  repositories: ['https://github.com/ShaheryarKhan728/EnterpriseScalpel'],
  format: 'html',
  requirementPattern: '(?i)REQ-\\d+',
  pmPlatform: 'clickup'
};

const statusEl = document.getElementById('status');
const loaderEl = document.getElementById('loaderContainer');
const form = document.getElementById('reportForm');
const allActionButtons = () => document.querySelectorAll('#generate, .js-sample-report, #impactSubmit, #impactSample, #routesSubmit, #routesSample');

function setStatus(type, message) {
  statusEl.classList.remove('loading', 'success', 'error');
  if (type) statusEl.classList.add(type);
  statusEl.textContent = message || '';
}

// One busy state for every action: full-screen loader + all action buttons disabled.
function setBusy(busy, title = 'Generating Report...', subtitle = 'Analyzing your repository') {
  if (busy) {
    loaderEl.querySelector('.loader-text').textContent = title;
    loaderEl.querySelector('.loader-subtext').textContent = subtitle;
  }
  loaderEl.classList.toggle('active', busy);
  loaderEl.setAttribute('aria-hidden', busy ? 'false' : 'true');
  document.body.setAttribute('aria-busy', busy ? 'true' : 'false');
  allActionButtons().forEach(b => { b.disabled = busy; });
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function filenameFor(res, format, fallbackBase) {
  const disposition = res.headers.get('content-disposition');
  const fromHeader = disposition ? (disposition.split('filename=')[1] || '') : '';
  const cleaned = fromHeader.replace(/[^a-zA-Z0-9._-]/g, '');
  return cleaned || `${fallbackBase}.${format}`;
}

// fixedBase (optional) always names the file, e.g. so the sample doesn't overwrite a real report.
async function generateReport(body, fallbackBase, fixedBase) {
  setBusy(true);
  setStatus('loading', 'Generating report…');
  try {
    const res = await fetch('/api/generate-report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });

    if (!res.ok) {
      const text = await res.text();
      setStatus('error', 'Error: ' + text.substring(0, 200));
      statusEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
      return;
    }

    const format = (body.format || 'json').toLowerCase();
    const blob = await res.blob();
    const filename = fixedBase ? `${fixedBase}.${format}` : filenameFor(res, format, fallbackBase);
    downloadBlob(blob, filename);
    setStatus('success', 'Downloaded ' + filename);
  } catch (err) {
    setStatus('error', 'Error: ' + err.message);
    statusEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
  } finally {
    setBusy(false);
  }
}

// Every "Generate a sample report" button (hero, below the use cases, and in the form).
document.querySelectorAll('.js-sample-report').forEach(btn => {
  btn.addEventListener('click', e => {
    e.preventDefault();
    generateReport(SAMPLE_REQUEST, 'traceability-report-sample', 'traceability-report-sample');
  });
});

// ---------------------------------------------------------------------------
// "What will my change affect?"
// ---------------------------------------------------------------------------
const impactForm = document.getElementById('impactForm');
const impactResults = document.getElementById('impactResults');
const SAMPLE_IMPACT_TARGET = 'ReportService.cs';

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // textContent: repo data is never parsed as HTML
  return node;
}

function requirementChip(req) {
  const safeUrl = req.url && /^https?:\/\//i.test(req.url) ? req.url : null;
  const chip = el(safeUrl ? 'a' : 'span', 'req-chip', req.id);
  if (safeUrl) {
    chip.href = safeUrl;
    chip.target = '_blank';
    chip.rel = 'noopener noreferrer';
    chip.title = 'Open ' + req.id + ' in your PM tool';
  }
  return chip;
}

function renderImpact(data) {
  impactResults.replaceChildren();

  const count = data.requirements.length;
  impactResults.appendChild(el('p', 'impact-summary', count === 0
    ? 'No requirements found for these files or methods.'
    : `Retest ${count} requirement${count === 1 ? '' : 's'}:`));

  if (count > 0) {
    const chips = el('div', 'req-chips');
    data.requirements.forEach(r => chips.appendChild(requirementChip(r)));
    impactResults.appendChild(chips);

    const detail = el('div', 'impact-detail');
    detail.appendChild(el('h3', null, 'Where they come from'));
    const list = el('ul');
    data.targets.forEach(t => t.matches.forEach(m => {
      const item = el('li');
      item.appendChild(el('code', null, m.method ? `${m.file} :: ${m.method}` : m.file));
      item.appendChild(document.createTextNode(' : ' + m.requirements.join(', ')));
      list.appendChild(item);
    }));
    detail.appendChild(list);
    impactResults.appendChild(detail);
  }

  if (data.unmatched.length > 0) {
    impactResults.appendChild(el('p', 'impact-unmatched',
      'Not found: ' + data.unmatched.join(', ') +
      '. Check the spelling, or no commit with a requirement ID has changed it yet.'));
  }
}

async function runImpact(body) {
  setBusy(true, 'Checking impact...', 'Finding requirements that touched your changes');
  impactResults.replaceChildren(el('p', 'impact-detail', 'Checking…'));
  try {
    const res = await fetch('/api/impact', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (!res.ok) {
      const text = await res.text();
      impactResults.replaceChildren(el('p', 'impact-error', 'Error: ' + text.substring(0, 200)));
      return;
    }
    renderImpact(await res.json());
  } catch (err) {
    impactResults.replaceChildren(el('p', 'impact-error', 'Error: ' + err.message));
  } finally {
    setBusy(false);
    impactResults.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
}

const splitList = raw => raw ? raw.split(/[,\n]+/).map(s => s.trim()).filter(Boolean) : [];

impactForm.addEventListener('submit', e => {
  e.preventDefault();
  runImpact({
    repositories: splitList(document.getElementById('impactRepos').value.trim()),
    targets: splitList(document.getElementById('impactTargets').value.trim())
  });
});

document.getElementById('impactSample').addEventListener('click', () => {
  document.getElementById('impactRepos').value = SAMPLE_REQUEST.repositories[0];
  document.getElementById('impactTargets').value = SAMPLE_IMPACT_TARGET;
  runImpact({ repositories: SAMPLE_REQUEST.repositories, targets: [SAMPLE_IMPACT_TARGET] });
});

// ---------------------------------------------------------------------------
// "Which endpoints does each service expose?" (API dependency map, phase 1)
// ---------------------------------------------------------------------------
const routesForm = document.getElementById('routesForm');
const routesResults = document.getElementById('routesResults');
let lastRoutesResult = null;

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function endpointRow(e) {
  const row = el('tr');
  row.dataset.search = `${e.httpMethod} ${e.route} ${e.handler} ${e.file}`.toLowerCase();

  const methodCell = el('td');
  methodCell.appendChild(el('span', `method-pill method-${e.httpMethod}`, e.httpMethod));
  row.appendChild(methodCell);
  row.appendChild(el('td', 'route', e.route));

  // Handler on top, source file:line underneath, so the route column gets the width it needs
  const handlerCell = el('td', 'handler');
  const handler = el('div', null, e.handler + ' ');
  handler.appendChild(el('span', 'kind-tag', `(${e.kind})`));
  handlerCell.appendChild(handler);
  handlerCell.appendChild(el('div', 'source', `${e.file}:${e.line}`));
  row.appendChild(handlerCell);
  return row;
}

function serviceGroup(service) {
  const details = el('details', 'service-group');
  details.open = true;
  const summary = el('summary');
  summary.appendChild(el('span', 'service-name', service.service));
  const stats = el('span', 'service-stats', plural(service.endpoints.length, 'endpoint'));
  summary.appendChild(stats);
  details.appendChild(summary);

  if (service.endpoints.length === 0) {
    details.appendChild(el('p', 'routes-empty', 'No HTTP endpoints found in this repository.'));
    return details;
  }

  const table = el('table', 'endpoints-table');
  const head = el('thead');
  const headRow = el('tr');
  ['Method', 'Route', 'Handler / source'].forEach(h => {
    const th = el('th', null, h);
    th.scope = 'col';
    headRow.appendChild(th);
  });
  head.appendChild(headRow);
  table.appendChild(head);

  const body = el('tbody');
  service.endpoints.forEach(e => body.appendChild(endpointRow(e)));
  table.appendChild(body);
  details.appendChild(table);
  details.appendChild(el('p', 'routes-empty no-match', 'No endpoints match the filter.'));
  details.querySelector('.no-match').hidden = true;
  return details;
}

// Filters rows in every service; services with no visible rows show a short note.
function applyRoutesFilter(text) {
  const q = text.trim().toLowerCase();
  let visible = 0;
  routesResults.querySelectorAll('details.service-group').forEach(group => {
    const rows = group.querySelectorAll('tbody tr');
    let groupVisible = 0;
    rows.forEach(row => {
      const show = q === '' || row.dataset.search.includes(q);
      row.hidden = !show;
      if (show) groupVisible++;
    });
    visible += groupVisible;
    const note = group.querySelector('.no-match');
    if (note) note.hidden = rows.length === 0 || groupVisible > 0;
    const stats = group.querySelector('.service-stats');
    if (stats && rows.length > 0) {
      stats.textContent = q === '' ? plural(rows.length, 'endpoint') : `${groupVisible} of ${plural(rows.length, 'endpoint')}`;
    }
  });
  const counter = document.getElementById('routesFilterCount');
  if (counter) counter.textContent = q === '' ? '' : `${visible} shown`;
}

function renderRoutes(data) {
  lastRoutesResult = data;
  routesResults.replaceChildren();

  const total = data.services.reduce((n, s) => n + s.endpoints.length, 0);
  routesResults.appendChild(el('p', 'routes-summary',
    `${plural(total, 'endpoint')} across ${plural(data.services.length, 'service')}` +
    (data.warnings.length ? ` · ${plural(data.warnings.length, 'route')} could not be resolved` : '')));

  if (data.services.length === 0) {
    routesResults.appendChild(el('p', 'impact-detail', 'No repositories could be read. Check the URLs and try again.'));
    return;
  }

  const toolbar = el('div', 'routes-toolbar');
  const label = el('label', 'visually-hidden', 'Filter endpoints');
  label.htmlFor = 'routesFilter';
  const filter = el('input');
  filter.type = 'search';
  filter.id = 'routesFilter';
  filter.placeholder = 'Filter by route, method or handler…';
  filter.addEventListener('input', () => applyRoutesFilter(filter.value));
  const counter = el('span', 'service-stats');
  counter.id = 'routesFilterCount';
  counter.setAttribute('aria-live', 'polite');

  const expand = el('button', 'btn-small', 'Expand all');
  expand.type = 'button';
  expand.addEventListener('click', () => routesResults.querySelectorAll('details.service-group').forEach(d => { d.open = true; }));
  const collapse = el('button', 'btn-small', 'Collapse all');
  collapse.type = 'button';
  collapse.addEventListener('click', () => routesResults.querySelectorAll('details.service-group').forEach(d => { d.open = false; }));
  const download = el('button', 'btn-small', 'Download JSON');
  download.type = 'button';
  download.addEventListener('click', () => {
    downloadBlob(new Blob([JSON.stringify(lastRoutesResult, null, 2)], { type: 'application/json' }), 'api-endpoints.json');
  });

  [label, filter, counter, expand, collapse, download].forEach(n => toolbar.appendChild(n));
  routesResults.appendChild(toolbar);

  data.services.forEach(s => routesResults.appendChild(serviceGroup(s)));

  if (data.warnings.length > 0) {
    const box = el('div', 'routes-warnings');
    box.appendChild(el('h3', null, `Could not be resolved (${data.warnings.length})`));
    box.appendChild(el('p', null, 'These look like endpoints, but their route comes from a value that is only known at runtime (configuration, a database, …). Check them by hand.'));
    const list = el('ul');
    data.warnings.forEach(w => {
      const item = el('li');
      item.appendChild(el('code', null, `${w.service} · ${w.file}:${w.line}`));
      item.appendChild(document.createTextNode(' ' + w.message));
      list.appendChild(item);
    });
    box.appendChild(list);
    routesResults.appendChild(box);
  }
}

async function runRoutes(repositories) {
  setBusy(true, 'Mapping endpoints...', 'Reading controllers and minimal APIs');
  routesResults.replaceChildren(el('p', 'impact-detail', 'Reading service source code…'));
  try {
    const res = await fetch('/api/routes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repositories })
    });
    if (!res.ok) {
      const text = await res.text();
      routesResults.replaceChildren(el('p', 'impact-error', 'Error: ' + text.substring(0, 200)));
      return;
    }
    renderRoutes(await res.json());
  } catch (err) {
    routesResults.replaceChildren(el('p', 'impact-error', 'Error: ' + err.message));
  } finally {
    setBusy(false);
    routesResults.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
}

routesForm.addEventListener('submit', e => {
  e.preventDefault();
  runRoutes(splitList(document.getElementById('routesRepos').value.trim()));
});

document.getElementById('routesSample').addEventListener('click', () => {
  document.getElementById('routesRepos').value = SAMPLE_REQUEST.repositories[0];
  runRoutes(SAMPLE_REQUEST.repositories);
});

// Handle the form's submit event (not the button click) so the browser never
// performs a real form submission that reloads the page mid-request.
form.addEventListener('submit', e => {
  e.preventDefault();

  const split = raw => raw ? raw.split(/[,\n]+/).map(s => s.trim()).filter(Boolean) : [];
  const body = {
    requirementIds: split(document.getElementById('reqs').value.trim()),
    repositories: split(document.getElementById('repos').value.trim()),
    format: document.getElementById('format').value,
    requirementPattern: document.getElementById('pattern').value.trim() || null,
    pmPlatform: document.getElementById('pmPlatform').value || null
  };

  generateReport(body, 'traceability-report');
});

// ---------------------------------------------------------------------------
// Section menu: highlight the section currently in view
// ---------------------------------------------------------------------------
(function () {
  const links = [...document.querySelectorAll('.site-nav-links a')];
  const sections = links
    .map(a => document.querySelector(a.getAttribute('href')))
    .filter(Boolean);
  if (!('IntersectionObserver' in window) || sections.length === 0) return;

  function setCurrent(id) {
    links.forEach(a => {
      const current = a.getAttribute('href') === '#' + id;
      if (current) {
        a.setAttribute('aria-current', 'true');
        // Keep the active item visible in the horizontally scrolling phone menu. Only the menu row
        // is scrolled (not the page), so a smooth scroll started by a menu click is never interrupted.
        const row = a.closest('.site-nav-links');
        if (row && row.scrollWidth > row.clientWidth) {
          const left = a.offsetLeft - row.offsetLeft;
          if (left < row.scrollLeft || left + a.offsetWidth > row.scrollLeft + row.clientWidth) {
            row.scrollLeft = Math.max(0, left - 16);
          }
        }
      } else {
        a.removeAttribute('aria-current');
      }
    });
  }

  const visible = new Map();
  const observer = new IntersectionObserver(entries => {
    entries.forEach(entry => visible.set(entry.target.id, entry.isIntersecting ? entry.intersectionRatio : 0));
    // The topmost section that is meaningfully on screen wins
    const current = sections.find(s => (visible.get(s.id) || 0) > 0);
    if (current) setCurrent(current.id);
    else links.forEach(a => a.removeAttribute('aria-current'));
  }, { rootMargin: '-72px 0px -45% 0px', threshold: [0, 0.01] });

  sections.forEach(s => observer.observe(s));
})();
