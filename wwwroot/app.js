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

  renderConsumers(data.consumers || []);
}

/** Endpoints in the changed code and the services that call them (from the API map). */
function renderConsumers(consumers) {
  if (consumers.length === 0) return;

  const box = el('div', 'impact-consumers');
  const callerCount = consumers.reduce((n, c) => n + c.callers.length, 0);
  box.appendChild(el('h3', null, callerCount > 0
    ? `Called from other services (${plural(callerCount, 'call site')})`
    : 'Endpoints in this code'));
  box.appendChild(el('p', 'impact-detail', callerCount > 0
    ? 'Your change touches these HTTP endpoints. Retest the callers too.'
    : 'Your change touches these HTTP endpoints. None of the analysed services call them; add the repositories of the services that might.'));

  const list = el('ul', 'consumer-list');
  consumers.forEach(c => {
    const item = el('li');
    const head = el('div', 'consumer-endpoint');
    const [method, ...route] = c.endpoint.split(' ');
    head.appendChild(el('span', `method-pill method-${method}`, method));
    head.appendChild(el('code', null, ' ' + route.join(' ')));
    head.appendChild(el('span', 'kind-tag', ` in ${c.node} · ${c.handler} (${c.file}:${c.line})`));
    item.appendChild(head);

    if (c.callers.length === 0) {
      item.appendChild(el('div', 'impact-detail', 'No calls found from the analysed services.'));
    } else {
      const callers = el('ul', 'consumer-callers');
      c.callers.forEach(caller => {
        const li = el('li');
        li.appendChild(el('strong', null, caller.from));
        li.appendChild(document.createTextNode(` · ${caller.caller} `));
        li.appendChild(el('span', 'source', `(${caller.file}:${caller.line})`));
        li.appendChild(el('span', `confidence confidence-${caller.confidence}`, caller.confidence === 'exact' ? 'Exact' : 'Probable'));
        callers.appendChild(li);
      });
      item.appendChild(callers);
    }
    list.appendChild(item);
  });
  box.appendChild(list);
  impactResults.appendChild(box);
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
// API map: endpoints each service exposes (phase 1) and the HTTP calls it makes (phase 2)
// ---------------------------------------------------------------------------
const routesForm = document.getElementById('routesForm');
const routesResults = document.getElementById('routesResults');
let lastRoutesResult = null;

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

const RESOLUTION_LABELS = {
  resolved: 'Resolved',
  partial: 'Target unknown',
  unresolved: 'Unresolved'
};

function tableWithHeader(className, headers) {
  const table = el('table', className);
  const head = el('thead');
  const headRow = el('tr');
  headers.forEach(h => {
    const th = el('th', null, h);
    th.scope = 'col';
    headRow.appendChild(th);
  });
  head.appendChild(headRow);
  table.appendChild(head);
  return table;
}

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

function callRow(c) {
  const row = el('tr');
  row.dataset.search = `${c.httpMethod} ${c.path || ''} ${c.baseAddress || ''} ${c.client} ${c.caller} ${c.file} ${c.resolution}`.toLowerCase();

  const methodCell = el('td');
  methodCell.appendChild(el('span', `method-pill method-${c.httpMethod}`, c.httpMethod));
  row.appendChild(methodCell);

  const pathCell = el('td', 'route');
  if (c.path) {
    pathCell.textContent = c.path;
  } else {
    pathCell.appendChild(el('span', 'unknown-value', 'URL not known'));
  }
  pathCell.appendChild(el('div', `resolution resolution-${c.resolution}`, RESOLUTION_LABELS[c.resolution] || c.resolution));
  row.appendChild(pathCell);

  // Target: base address, plus where it came from (or why it is unknown)
  const targetCell = el('td', 'target');
  if (c.baseAddress) {
    targetCell.appendChild(el('div', 'target-address', c.baseAddress));
  } else {
    targetCell.appendChild(el('div', 'unknown-value', 'Target unknown'));
  }
  // The heading already says the target is unknown, so drop the 'unknown:' prefix from the reason
  const reason = c.baseAddressSource.replace(/^unknown:\s*/i, '');
  targetCell.appendChild(el('div', 'source', reason.charAt(0).toUpperCase() + reason.slice(1)));
  if (c.note) targetCell.appendChild(el('div', 'call-note', c.note));
  row.appendChild(targetCell);

  const callerCell = el('td', 'handler');
  const caller = el('div', null, c.caller + ' ');
  caller.appendChild(el('span', 'kind-tag', `(${c.kind === 'refit' ? 'Refit' : c.client})`));
  callerCell.appendChild(caller);
  callerCell.appendChild(el('div', 'source', `${c.file}:${c.line}`));
  row.appendChild(callerCell);
  return row;
}

function callStats(calls) {
  const count = r => calls.filter(c => c.resolution === r).length;
  const parts = [plural(calls.length, 'call')];
  const resolved = count('resolved'), partial = count('partial'), unresolved = count('unresolved');
  if (calls.length > 0) parts.push(`${resolved} resolved`);
  if (partial > 0) parts.push(`${partial} target unknown`);
  if (unresolved > 0) parts.push(`${unresolved} unresolved`);
  return parts.join(' · ');
}

/** One collapsible section per service, for either endpoints or calls. */
function serviceGroup(service, kind) {
  const items = kind === 'calls' ? service.calls : service.endpoints;
  const noun = kind === 'calls' ? 'call' : 'endpoint';

  const details = el('details', 'service-group');
  details.open = true;
  details.dataset.noun = noun;
  const summary = el('summary');
  summary.appendChild(el('span', 'service-name', service.service));
  const stats = el('span', 'service-stats', kind === 'calls' ? callStats(items) : plural(items.length, 'endpoint'));
  stats.dataset.full = stats.textContent;
  summary.appendChild(stats);
  details.appendChild(summary);

  if (items.length === 0) {
    details.appendChild(el('p', 'routes-empty', kind === 'calls'
      ? 'No outgoing HTTP calls found in this repository.'
      : 'No HTTP endpoints found in this repository.'));
    return details;
  }

  const table = kind === 'calls'
    ? tableWithHeader('endpoints-table calls-table', ['Method', 'Path', 'Target', 'Caller / source'])
    : tableWithHeader('endpoints-table', ['Method', 'Route', 'Handler / source']);
  const body = el('tbody');
  items.forEach(item => body.appendChild(kind === 'calls' ? callRow(item) : endpointRow(item)));
  table.appendChild(body);
  details.appendChild(table);

  const note = el('p', 'routes-empty no-match', `No ${noun}s match the filter.`);
  note.hidden = true;
  details.appendChild(note);
  return details;
}

// Filters the rows of the visible tab; services with no visible rows show a short note.
function applyRoutesFilter(text) {
  const q = text.trim().toLowerCase();
  let visible = 0;
  routesResults.querySelectorAll('.api-panel:not([hidden]) details.service-group').forEach(group => {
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
      stats.textContent = q === '' ? stats.dataset.full : `${groupVisible} of ${plural(rows.length, group.dataset.noun)}`;
    }
  });
  const counter = document.getElementById('routesFilterCount');
  if (counter) counter.textContent = q === '' ? '' : `${visible} shown`;
}

function routeWarningsBox(warnings) {
  const box = el('div', 'routes-warnings');
  box.appendChild(el('h3', null, `Could not be resolved (${warnings.length})`));
  box.appendChild(el('p', null, 'These look like endpoints, but their route comes from a value that is only known at runtime (configuration, a database, …). Check them by hand.'));
  const list = el('ul');
  warnings.forEach(w => {
    const item = el('li');
    item.appendChild(el('code', null, `${w.service} · ${w.file}:${w.line}`));
    item.appendChild(document.createTextNode(' ' + w.message));
    list.appendChild(item);
  });
  box.appendChild(list);
  return box;
}

/** Accessible tabs: arrow keys move between tabs, only the selected tab is in the Tab order. */
function buildTabs(definitions, onChange) {
  const tablist = el('div', 'api-tabs');
  tablist.setAttribute('role', 'tablist');
  tablist.setAttribute('aria-label', 'API map views');
  const tabs = [];
  const panels = [];

  definitions.forEach((def, i) => {
    const tab = el('button', 'api-tab', def.label);
    tab.type = 'button';
    tab.id = `apiTab-${def.id}`;
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', `apiPanel-${def.id}`);
    tablist.appendChild(tab);
    tabs.push(tab);

    const panel = el('div', 'api-panel');
    panel.id = `apiPanel-${def.id}`;
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', tab.id);
    panel.tabIndex = 0;
    def.render(panel);
    panels.push(panel);
  });

  function select(index, focus) {
    tabs.forEach((t, i) => {
      const selected = i === index;
      t.setAttribute('aria-selected', selected ? 'true' : 'false');
      t.tabIndex = selected ? 0 : -1;
      panels[i].hidden = !selected;
    });
    if (focus) tabs[index].focus();
    onChange();
  }

  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => select(i, false));
    tab.addEventListener('keydown', e => {
      const last = tabs.length - 1;
      const next = e.key === 'ArrowRight' ? (i === last ? 0 : i + 1)
        : e.key === 'ArrowLeft' ? (i === 0 ? last : i - 1)
        : e.key === 'Home' ? 0 : e.key === 'End' ? last : -1;
      if (next >= 0) {
        e.preventDefault();
        select(next, true);
      }
    });
  });

  select(0, false);
  return { tablist, panels };
}

// ---------------------------------------------------------------------------
// Dependencies (phase 3): graph diagram, links table and calls that could not be connected
// ---------------------------------------------------------------------------
const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs, text) {
  const node = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs || {}).forEach(([k, v]) => node.setAttribute(k, v));
  if (text !== undefined) node.textContent = text;
  return node;
}

/**
 * Layered layout: callers on the left, the services they call to the right. A node's column is the
 * length of the longest chain of callers leading to it (cycles are cut).
 */
function layoutGraph(nodes, edges) {
  const incoming = new Map(nodes.map(n => [n.id, []]));
  edges.forEach(e => incoming.get(e.to)?.push(e.from));
  const column = new Map();
  function depth(id, seen) {
    if (column.has(id)) return column.get(id);
    if (seen.has(id)) return 0; // cycle
    seen.add(id);
    const d = Math.max(0, ...(incoming.get(id) || []).map(p => depth(p, seen) + 1));
    seen.delete(id);
    column.set(id, d);
    return d;
  }
  nodes.forEach(n => depth(n.id, new Set()));
  const columns = [];
  nodes.forEach(n => { (columns[column.get(n.id)] ||= []).push(n); });
  columns.forEach(c => c.sort((a, b) => a.label.localeCompare(b.label)));
  return columns.filter(Boolean);
}

function buildGraphSvg(graph, onNodeClick) {
  const connected = new Set(graph.edges.flatMap(e => [e.from, e.to]));
  const nodes = graph.nodes.filter(n => connected.has(n.id));
  const columns = layoutGraph(nodes, graph.edges);

  const W = 210, H = 48, GAP_X = 120, GAP_Y = 26, PAD = 16;
  const tallest = Math.max(...columns.map(c => c.length));
  const width = PAD * 2 + columns.length * W + (columns.length - 1) * GAP_X;
  const height = PAD * 2 + tallest * H + (tallest - 1) * GAP_Y;
  const pos = new Map();
  columns.forEach((col, ci) => {
    const offset = (tallest - col.length) * (H + GAP_Y) / 2;
    col.forEach((n, ri) => pos.set(n.id, { x: PAD + ci * (W + GAP_X), y: PAD + offset + ri * (H + GAP_Y) }));
  });

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`, class: 'dep-graph', role: 'img',
    // Scale down to fit wide screens, but not below a readable size (then the box scrolls)
    style: `width: 100%; max-width: ${width}px; min-width: ${Math.min(width, 560)}px;`,
    'aria-label': `Dependency graph: ${plural(nodes.length, 'service')}, ${plural(graph.edges.length, 'link')}. The table below lists the same links.`
  });
  const defs = svgEl('defs');
  [['exact', '#34d399'], ['probable', '#fbbf24']].forEach(([id, color]) => {
    const marker = svgEl('marker', { id: `arrow-${id}`, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
    marker.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: color }));
    defs.appendChild(marker);
  });
  svg.appendChild(defs);

  const maxCalls = Math.max(...graph.edges.map(e => e.calls));
  graph.edges.forEach(e => {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b) return;
    const kind = e.exact > 0 ? 'exact' : 'probable';
    const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
    // Backward links (callee in an earlier column) curve around the outside
    const bend = x2 > x1 ? (x2 - x1) / 2 : 80;
    const d = x2 > x1
      ? `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`
      : `M ${x1} ${y1} C ${x1 + bend} ${y1 - 60}, ${x2 - bend} ${y2 - 60}, ${x2} ${y2}`;
    const path = svgEl('path', {
      d, class: `dep-edge dep-edge-${kind}`, 'marker-end': `url(#arrow-${kind})`,
      'stroke-width': (1.5 + 2.5 * (e.calls / maxCalls)).toFixed(1)
    });
    path.appendChild(svgEl('title', {}, `${e.calls} call(s): ${e.exact} exact, ${e.probable} probable\n${e.routes.join('\n')}`));
    svg.appendChild(path);
  });

  nodes.forEach(n => {
    const p = pos.get(n.id);
    const group = svgEl('g', { class: 'dep-node', transform: `translate(${p.x} ${p.y})`, tabindex: 0, role: 'button',
      'aria-label': `Show the links of ${n.label}` });
    group.appendChild(svgEl('rect', { width: W, height: H, rx: 10 }));
    const name = n.project || n.service;
    group.appendChild(svgEl('text', { x: 12, y: 20, class: 'dep-node-name' }, name.length > 26 ? name.slice(0, 25) + '…' : name));
    group.appendChild(svgEl('text', { x: 12, y: 37, class: 'dep-node-meta' },
      (n.project ? n.service + ' · ' : '') + `${n.endpoints} endpoints · ${n.calls} calls`));
    group.appendChild(svgEl('title', {}, n.label));
    const activate = () => onNodeClick(n);
    group.addEventListener('click', activate);
    group.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); activate(); } });
    svg.appendChild(group);
  });

  return { svg, isolated: graph.nodes.filter(n => !connected.has(n.id)) };
}

function dependencyRow(d, labels) {
  const row = el('tr');
  row.dataset.search = `${labels(d.from)} ${labels(d.to)} ${d.call.httpMethod} ${d.call.path} ${d.endpoint.route} ${d.call.caller} ${d.call.file} ${d.endpoint.handler} ${d.confidence}`.toLowerCase();

  const methodCell = el('td');
  methodCell.appendChild(el('span', `method-pill method-${d.endpoint.httpMethod}`, d.endpoint.httpMethod));
  row.appendChild(methodCell);

  const routeCell = el('td', 'route', d.endpoint.route);
  routeCell.appendChild(el('div', 'source', `${d.endpoint.handler} (${d.endpoint.file}:${d.endpoint.line})`));
  row.appendChild(routeCell);

  const confidenceCell = el('td', 'target');
  confidenceCell.appendChild(el('div', `confidence confidence-${d.confidence}`, d.confidence === 'exact' ? 'Exact' : 'Probable'));
  confidenceCell.appendChild(el('div', 'call-note', d.reason));
  row.appendChild(confidenceCell);

  const callerCell = el('td', 'handler');
  callerCell.appendChild(el('div', null, d.call.caller));
  callerCell.appendChild(el('div', 'source', `${d.call.file}:${d.call.line}`));
  row.appendChild(callerCell);
  return row;
}

function renderDependencies(panel, graph) {
  const labelOf = new Map(graph.nodes.map(n => [n.id, n.label]));
  const labels = id => labelOf.get(id) || id;
  const filterBox = () => document.getElementById('routesFilter');

  if (graph.edges.length === 0) {
    panel.appendChild(el('p', 'routes-empty', graph.dependencies.length > 0
      ? 'Calls were matched, but only within the same service. Add the repositories of the services they call to see links between them.'
      : 'No calls between the analysed services were found. Add every service that calls or is called to see their links.'));
  } else {
    panel.appendChild(el('p', 'panel-intro',
      'Who calls whom. Solid arrows have at least one exact match (the base address names the service); dashed arrows are matched on the path only. Click a service to filter the links below.'));
    const { svg, isolated } = buildGraphSvg(graph, node => {
      const f = filterBox();
      f.value = node.project || node.service;
      f.dispatchEvent(new Event('input'));
      panel.querySelector('.dep-groups')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    const scroller = el('div', 'dep-graph-scroll');
    scroller.appendChild(svg);
    panel.appendChild(scroller);
    if (isolated.length > 0) {
      panel.appendChild(el('p', 'panel-intro', `Not connected to the others: ${isolated.map(n => n.label).join(', ')}.`));
    }
  }

  const groups = el('div', 'dep-groups');
  graph.edges.forEach(edge => {
    const details = el('details', 'service-group');
    details.open = true;
    details.dataset.noun = 'call';
    const summary = el('summary');
    summary.appendChild(el('span', 'service-name', `${labels(edge.from)} → ${labels(edge.to)}`));
    const stats = el('span', 'service-stats', `${plural(edge.calls, 'call')} · ${edge.exact} exact · ${edge.probable} probable`);
    stats.dataset.full = stats.textContent;
    summary.appendChild(stats);
    details.appendChild(summary);

    const table = tableWithHeader('endpoints-table calls-table', ['Method', 'Endpoint', 'Match', 'Caller / source']);
    const body = el('tbody');
    graph.dependencies.filter(d => d.from === edge.from && d.to === edge.to).forEach(d => body.appendChild(dependencyRow(d, labels)));
    table.appendChild(body);
    details.appendChild(table);
    const note = el('p', 'routes-empty no-match', 'No calls match the filter.');
    note.hidden = true;
    details.appendChild(note);
    groups.appendChild(details);
  });
  panel.appendChild(groups);

  if (graph.unmatched.length > 0) {
    const box = el('div', 'routes-warnings');
    box.appendChild(el('h3', null, `Calls not connected to an analysed endpoint (${graph.unmatched.length})`));
    const titles = {
      unresolved: 'URL only known at runtime',
      'no-endpoint': 'No matching endpoint in the analysed services',
      external: 'External APIs'
    };
    ['no-endpoint', 'external', 'unresolved'].forEach(category => {
      const items = graph.unmatched.filter(u => u.category === category);
      if (items.length === 0) return;
      box.appendChild(el('p', null, `${titles[category]} (${items.length})`));
      const list = el('ul');
      items.forEach(u => {
        const item = el('li');
        item.appendChild(el('code', null, `${labels(u.from)} · ${u.call.httpMethod} ${u.call.path || '(URL unknown)'} · ${u.call.file}:${u.call.line}`));
        item.appendChild(document.createTextNode(' ' + u.reason));
        list.appendChild(item);
      });
      box.appendChild(list);
    });
    panel.appendChild(box);
  }
}

function renderApiMap(data) {
  lastRoutesResult = data;
  routesResults.replaceChildren();

  const endpointCount = data.services.reduce((n, s) => n + s.endpoints.length, 0);
  const callCount = data.services.reduce((n, s) => n + s.calls.length, 0);
  routesResults.appendChild(el('p', 'routes-summary',
    `${plural(endpointCount, 'endpoint')} and ${plural(callCount, 'outgoing call')} across ${plural(data.services.length, 'service')}` +
    (data.graph ? ` · ${plural(data.graph.edges.length, 'dependency link')}` : '') +
    (data.warnings.length ? ` · ${plural(data.warnings.length, 'route')} could not be resolved` : '')));

  if (data.services.length === 0) {
    routesResults.appendChild(el('p', 'impact-detail', 'No repositories could be read. Check the URLs and try again.'));
    return;
  }

  const toolbar = el('div', 'routes-toolbar');
  const label = el('label', 'visually-hidden', 'Filter');
  label.htmlFor = 'routesFilter';
  const filter = el('input');
  filter.type = 'search';
  filter.id = 'routesFilter';
  filter.placeholder = 'Filter by path, method, handler or caller…';
  filter.addEventListener('input', () => applyRoutesFilter(filter.value));
  const counter = el('span', 'service-stats');
  counter.id = 'routesFilterCount';
  counter.setAttribute('aria-live', 'polite');

  const visibleGroups = () => routesResults.querySelectorAll('.api-panel:not([hidden]) details.service-group');
  const expand = el('button', 'btn-small', 'Expand all');
  expand.type = 'button';
  expand.addEventListener('click', () => visibleGroups().forEach(d => { d.open = true; }));
  const collapse = el('button', 'btn-small', 'Collapse all');
  collapse.type = 'button';
  collapse.addEventListener('click', () => visibleGroups().forEach(d => { d.open = false; }));
  const download = el('button', 'btn-small', 'Download JSON');
  download.type = 'button';
  download.addEventListener('click', () => {
    downloadBlob(new Blob([JSON.stringify(lastRoutesResult, null, 2)], { type: 'application/json' }), 'api-map.json');
  });

  const graph = data.graph || { nodes: [], edges: [], dependencies: [], unmatched: [] };
  const { tablist, panels } = buildTabs([
    {
      id: 'dependencies',
      label: `Dependencies (${graph.edges.length})`,
      render: panel => renderDependencies(panel, graph)
    },
    {
      id: 'endpoints',
      label: `Endpoints (${endpointCount})`,
      render: panel => {
        data.services.forEach(s => panel.appendChild(serviceGroup(s, 'endpoints')));
        if (data.warnings.length > 0) panel.appendChild(routeWarningsBox(data.warnings));
      }
    },
    {
      id: 'calls',
      label: `Outgoing calls (${callCount})`,
      render: panel => {
        panel.appendChild(el('p', 'panel-intro',
          'HTTP calls made with HttpClient, typed and named clients, and Refit. "Target unknown" means the path is known but not which service it goes to; "Unresolved" means the URL is only known at runtime.'));
        data.services.forEach(s => panel.appendChild(serviceGroup(s, 'calls')));
      }
    }
  ], () => applyRoutesFilter(filter.value));

  [label, filter, counter, expand, collapse, download].forEach(n => toolbar.appendChild(n));
  routesResults.appendChild(tablist);
  routesResults.appendChild(toolbar);
  panels.forEach(p => routesResults.appendChild(p));
}

async function runRoutes(repositories) {
  setBusy(true, 'Mapping APIs...', 'Reading endpoints and outgoing HTTP calls');
  routesResults.replaceChildren(el('p', 'impact-detail', 'Reading service source code…'));
  try {
    const res = await fetch('/api/api-map', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repositories })
    });
    if (!res.ok) {
      const text = await res.text();
      routesResults.replaceChildren(el('p', 'impact-error', 'Error: ' + text.substring(0, 200)));
      return;
    }
    renderApiMap(await res.json());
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
  if (sections.length === 0) return;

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

  // The current section is the last one whose top has passed a reading line about a third of the way
  // down the screen (below the sticky menu). Near the bottom of the page, the last section wins.
  const nav = document.querySelector('.site-nav');
  let ticking = false;
  function update() {
    ticking = false;
    const line = (nav ? nav.getBoundingClientRect().bottom : 0) + window.innerHeight * 0.3;
    const atBottom = Math.ceil(window.scrollY + window.innerHeight) >= document.documentElement.scrollHeight - 2;
    let current = null;
    sections.forEach(section => { if (section.getBoundingClientRect().top <= line) current = section; });
    if (atBottom && sections.length > 0 && sections[sections.length - 1].getBoundingClientRect().top < window.innerHeight) {
      current = sections[sections.length - 1];
    }
    if (current) setCurrent(current.id);
    else links.forEach(a => a.removeAttribute('aria-current'));
  }
  function schedule() {
    if (!ticking) {
      ticking = true;
      requestAnimationFrame(update);
    }
  }
  window.addEventListener('scroll', schedule, { passive: true });
  window.addEventListener('resize', schedule);
  update();
})();
