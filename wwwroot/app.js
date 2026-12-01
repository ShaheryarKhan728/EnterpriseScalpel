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
    // Rows switched off by "Show endpoints not called..." are not part of the count
    const rows = [...group.querySelectorAll('tbody tr')]
      .filter(r => !(r.classList.contains('unused-row') && r.closest('.hide-unused')));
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

// ---------------------------------------------------------------------------
// Network map: force-directed layout, tangling highlighted, hover/click/drag/zoom/pan/full screen
// ---------------------------------------------------------------------------
const REPO_COLORS = ['#38bdf8', '#a78bfa', '#f472b6', '#34d399', '#fbbf24', '#fb923c', '#60a5fa', '#2dd4bf', '#e879f9', '#a3e635'];

/** Positions nodes with a simple physics simulation: linked nodes attract, all nodes repel. Deterministic. */
function forceLayout(nodes, links) {
  const n = nodes.length;
  const pos = nodes.map((_, i) => {
    const angle = (2 * Math.PI * i) / Math.max(n, 1);
    const radius = 60 + n * 18;
    return { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius };
  });
  const index = new Map(nodes.map((node, i) => [node.id, i]));
  const pairs = links.map(l => [index.get(l.from), index.get(l.to)]).filter(([a, b]) => a !== undefined && b !== undefined && a !== b);
  const LENGTH = 190, REPULSION = 90000, SPRING = 0.035, GRAVITY = 0.012, STEPS = 450;

  for (let step = 0; step < STEPS; step++) {
    const cooling = 1 - step / STEPS;
    const force = pos.map(() => ({ x: 0, y: 0 }));
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = pos[i].x - pos[j].x, dy = pos[i].y - pos[j].y;
        if (dx === 0 && dy === 0) { dx = 0.1 * (i + 1); dy = 0.1 * (j + 1); }
        const d2 = Math.max(dx * dx + dy * dy, 100);
        const f = REPULSION / d2, d = Math.sqrt(d2);
        force[i].x += (dx / d) * f; force[i].y += (dy / d) * f;
        force[j].x -= (dx / d) * f; force[j].y -= (dy / d) * f;
      }
    }
    pairs.forEach(([a, b]) => {
      const dx = pos[b].x - pos[a].x, dy = pos[b].y - pos[a].y;
      const d = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
      const f = (d - LENGTH) * SPRING;
      force[a].x += (dx / d) * f; force[a].y += (dy / d) * f;
      force[b].x -= (dx / d) * f; force[b].y -= (dy / d) * f;
    });
    pos.forEach((p, i) => {
      force[i].x -= p.x * GRAVITY; force[i].y -= p.y * GRAVITY;
      const len = Math.hypot(force[i].x, force[i].y);
      const max = 30 * cooling + 1;
      const scale = len > max ? max / len : 1;
      p.x += force[i].x * scale; p.y += force[i].y * scale;
    });
  }
  return new Map(nodes.map((node, i) => [node.id, pos[i]]));
}

function buildNetworkMap(graph, onNodeClick) {
  const connected = new Set(graph.edges.flatMap(e => [e.from, e.to]));
  const nodes = graph.nodes.filter(n => connected.has(n.id));
  const coupling = new Map((graph.coupling || []).map(c => [c.node, c]));
  const twoWay = new Set((graph.twoWay || []).flatMap(p => [`${p.a}|${p.b}`, `${p.b}|${p.a}`]));
  const inCycle = new Set();
  (graph.cycles || []).forEach(cycle => cycle.forEach((node, i) => inCycle.add(`${node}|${cycle[(i + 1) % cycle.length]}`)));
  const services = [...new Set(nodes.map(n => n.service))].sort();
  const colorOf = service => REPO_COLORS[services.indexOf(service) % REPO_COLORS.length];
  const radiusOf = id => 16 + Math.min(coupling.get(id)?.calledBy || 0, 6) * 5;

  const pos = forceLayout(nodes, graph.edges);
  const wrapper = el('div', 'net-map');
  const svg = svgEl('svg', {
    class: 'net-svg', role: 'img', preserveAspectRatio: 'xMidYMid meet',
    'aria-label': `Network map: ${plural(nodes.length, 'service')}, ${plural(graph.edges.length, 'link')}, ` +
      `${(graph.twoWay || []).length} two-way ${(graph.twoWay || []).length === 1 ? 'dependency' : 'dependencies'}, ` +
      `${plural((graph.cycles || []).length, 'cycle')}. The Tangling panel and the tables below list the same information.`
  });

  const defs = svgEl('defs');
  [['exact', '#34d399'], ['probable', '#fbbf24'], ['twoway', '#f87171'], ['cycle', '#fb923c']].forEach(([id, color]) => {
    const marker = svgEl('marker', { id: `net-arrow-${id}`, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
    marker.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: color }));
    defs.appendChild(marker);
  });
  svg.appendChild(defs);
  const viewport = svgEl('g', { class: 'net-viewport' });
  const edgeLayer = svgEl('g');
  const nodeLayer = svgEl('g');
  viewport.appendChild(edgeLayer);
  viewport.appendChild(nodeLayer);
  svg.appendChild(viewport);

  // Edges: a two-way pair is drawn once with arrows at both ends
  const maxCalls = Math.max(...graph.edges.map(e => e.calls), 1);
  const drawn = new Set();
  const edgeEls = [];
  graph.edges.forEach(e => {
    const key = `${e.from}|${e.to}`;
    const isTwoWay = twoWay.has(key);
    if (isTwoWay && drawn.has(`${e.to}|${e.from}`)) return;
    drawn.add(key);
    const reverse = isTwoWay ? graph.edges.find(x => x.from === e.to && x.to === e.from) : null;
    const kind = isTwoWay ? 'twoway' : inCycle.has(key) ? 'cycle' : e.exact > 0 ? 'exact' : 'probable';
    const calls = e.calls + (reverse ? reverse.calls : 0);
    const line = svgEl('line', {
      class: `net-edge net-edge-${kind}${e.exact === 0 && (!reverse || reverse.exact === 0) ? ' net-edge-dashed' : ''}`,
      'stroke-width': (1.6 + 3 * (calls / maxCalls)).toFixed(1),
      'marker-end': `url(#net-arrow-${kind})`
    });
    if (isTwoWay) line.setAttribute('marker-start', `url(#net-arrow-${kind})`);
    const routes = [...e.routes, ...(reverse ? reverse.routes.map(r => '(back) ' + r) : [])];
    line.appendChild(svgEl('title', {}, `${isTwoWay ? 'Two-way dependency' : inCycle.has(key) ? 'Part of a cycle' : 'Dependency'} · ${calls} call(s)\n${routes.join('\n')}`));
    edgeLayer.appendChild(line);
    edgeEls.push({ line, from: e.from, to: e.to });
  });

  const nodeEls = new Map();
  nodes.forEach(n => {
    const c = coupling.get(n.id) || { calledBy: 0, calls: 0 };
    const r = radiusOf(n.id);
    const group = svgEl('g', { class: 'net-node', tabindex: 0, role: 'button',
      'aria-label': `${n.label}: called by ${c.calledBy}, calls ${c.calls}. Press Enter to show its links.` });
    group.appendChild(svgEl('circle', { r, fill: colorOf(n.service) }));
    const name = n.project || n.service;
    const labelText = name.length > 24 ? name.slice(0, 23) + '…' : name;
    const metaText = `called by ${c.calledBy} · calls ${c.calls}`;
    // Dark backing under the label so lines pass behind the text instead of through it
    const labelWidth = Math.max(labelText.length * 7.6, metaText.length * 5.8) + 14;
    group.appendChild(svgEl('rect', { class: 'net-label-bg', x: -labelWidth / 2, y: r + 3, width: labelWidth, height: 32, rx: 6 }));
    group.appendChild(svgEl('text', { class: 'net-label', y: r + 16, 'text-anchor': 'middle' }, labelText));
    group.appendChild(svgEl('text', { class: 'net-meta', y: r + 30, 'text-anchor': 'middle' }, metaText));
    group.appendChild(svgEl('title', {}, n.label));
    nodeLayer.appendChild(group);
    nodeEls.set(n.id, { group, r });
  });

  function place() {
    nodeEls.forEach(({ group }, id) => { const p = pos.get(id); group.setAttribute('transform', `translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`); });
    edgeEls.forEach(({ line, from, to }) => {
      const a = pos.get(from), b = pos.get(to);
      const ra = nodeEls.get(from).r + 3, rb = nodeEls.get(to).r + 5;
      const d = Math.max(Math.hypot(b.x - a.x, b.y - a.y), 1);
      const ux = (b.x - a.x) / d, uy = (b.y - a.y) / d;
      line.setAttribute('x1', (a.x + ux * ra).toFixed(1)); line.setAttribute('y1', (a.y + uy * ra).toFixed(1));
      line.setAttribute('x2', (b.x - ux * rb).toFixed(1)); line.setAttribute('y2', (b.y - uy * rb).toFixed(1));
    });
  }
  place();

  // View box: fit everything, then zoom/pan by changing it
  const fit = () => {
    const xs = nodes.map(n => pos.get(n.id).x), ys = nodes.map(n => pos.get(n.id).y);
    const pad = 90;
    const minX = Math.min(...xs) - pad, maxX = Math.max(...xs) + pad, minY = Math.min(...ys) - pad, maxY = Math.max(...ys) + pad + 30;
    return { x: minX, y: minY, w: Math.max(maxX - minX, 300), h: Math.max(maxY - minY, 240) };
  };
  let view = fit();
  const applyView = () => svg.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
  applyView();
  const toSvg = (clientX, clientY) => {
    const pt = svg.createSVGPoint(); pt.x = clientX; pt.y = clientY;
    return pt.matrixTransform(svg.getScreenCTM().inverse());
  };
  const zoom = (factor, cx, cy) => {
    const center = cx === undefined ? { x: view.x + view.w / 2, y: view.y + view.h / 2 } : toSvg(cx, cy);
    const w = Math.min(Math.max(view.w * factor, 150), 8000), h = view.h * (w / view.w);
    view = { x: center.x - (center.x - view.x) * (w / view.w), y: center.y - (center.y - view.y) * (h / view.h), w, h };
    applyView();
  };

  // Highlight: a node, its neighbours and the links between them; everything else fades
  let pinned = null;
  function highlight(id) {
    if (!id) {
      svg.classList.remove('net-focus');
      nodeEls.forEach(({ group }) => group.classList.remove('lit', 'pinned'));
      edgeEls.forEach(({ line }) => line.classList.remove('lit'));
      return;
    }
    const neighbours = new Set([id]);
    edgeEls.forEach(({ line, from, to }) => {
      const lit = from === id || to === id;
      line.classList.toggle('lit', lit);
      if (lit) { neighbours.add(from); neighbours.add(to); }
    });
    nodeEls.forEach(({ group }, nid) => { group.classList.toggle('lit', neighbours.has(nid)); group.classList.toggle('pinned', nid === pinned); });
    svg.classList.add('net-focus');
  }

  // Pointer: drag a node, or pan by dragging the background; a press without movement is a click
  let drag = null;
  svg.addEventListener('pointerdown', ev => {
    const nodeGroup = ev.target.closest('.net-node');
    const id = nodeGroup ? [...nodeEls.entries()].find(([, v]) => v.group === nodeGroup)?.[0] : null;
    drag = { id, start: toSvg(ev.clientX, ev.clientY), view: { ...view }, origin: id ? { ...pos.get(id) } : null, moved: false, x: ev.clientX, y: ev.clientY };
    svg.setPointerCapture(ev.pointerId);
  });
  svg.addEventListener('pointermove', ev => {
    if (!drag) {
      const nodeGroup = ev.target.closest('.net-node');
      if (!pinned) highlight(nodeGroup ? [...nodeEls.entries()].find(([, v]) => v.group === nodeGroup)?.[0] : null);
      return;
    }
    if (Math.hypot(ev.clientX - drag.x, ev.clientY - drag.y) > 4) drag.moved = true;
    if (!drag.moved) return;
    if (drag.id) {
      const p = toSvg(ev.clientX, ev.clientY);
      pos.set(drag.id, { x: drag.origin.x + (p.x - drag.start.x), y: drag.origin.y + (p.y - drag.start.y) });
      place();
    } else {
      const scale = view.w / svg.getBoundingClientRect().width;
      view = { ...drag.view, x: drag.view.x - (ev.clientX - drag.x) * scale, y: drag.view.y - (ev.clientY - drag.y) * scale };
      applyView();
    }
  });
  svg.addEventListener('pointerup', ev => {
    if (drag && !drag.moved) {
      if (drag.id) {
        pinned = pinned === drag.id ? null : drag.id;
        highlight(pinned || drag.id);
        if (pinned) onNodeClick(nodes.find(n => n.id === pinned));
      } else {
        pinned = null;
        highlight(null);
      }
    }
    drag = null;
  });
  svg.addEventListener('pointerleave', () => { if (!pinned && !drag) highlight(null); });
  svg.addEventListener('wheel', ev => { ev.preventDefault(); zoom(ev.deltaY > 0 ? 1.12 : 1 / 1.12, ev.clientX, ev.clientY); }, { passive: false });

  // Keyboard: focus highlights, Enter/Space pins and filters, Escape clears
  nodeEls.forEach(({ group }, id) => {
    group.addEventListener('focus', () => { if (!pinned) highlight(id); });
    group.addEventListener('blur', () => { if (!pinned) highlight(null); });
    group.addEventListener('keydown', ev => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        pinned = id;
        highlight(id);
        onNodeClick(nodes.find(n => n.id === id));
      } else if (ev.key === 'Escape') {
        pinned = null;
        highlight(null);
      }
    });
  });

  // Toolbar
  const tools = el('div', 'net-tools');
  const tool = (label, title, action) => {
    const b = el('button', 'btn-small', label);
    b.type = 'button';
    b.title = title;
    b.setAttribute('aria-label', title);
    b.addEventListener('click', action);
    tools.appendChild(b);
    return b;
  };
  tool('+', 'Zoom in', () => zoom(1 / 1.25));
  tool('−', 'Zoom out', () => zoom(1.25));
  tool('Reset', 'Reset the view', () => { view = fit(); applyView(); pinned = null; highlight(null); });
  const fullscreen = tool('Full screen', 'Show the map full screen', () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else wrapper.requestFullscreen?.();
  });
  document.addEventListener('fullscreenchange', () => {
    fullscreen.textContent = document.fullscreenElement === wrapper ? 'Exit full screen' : 'Full screen';
  });

  // Legend
  const legend = el('div', 'net-legend');
  services.forEach(s => {
    const item = el('span', 'net-legend-item');
    const dot = el('span', 'net-legend-dot');
    dot.style.background = colorOf(s);
    item.appendChild(dot);
    item.appendChild(document.createTextNode(s));
    legend.appendChild(item);
  });
  [['net-key-exact', 'exact'], ['net-key-probable', 'probable (dashed)'], ['net-key-twoway', 'two-way'], ['net-key-cycle', 'in a cycle']].forEach(([cls, text]) => {
    const item = el('span', 'net-legend-item');
    item.appendChild(el('span', `net-legend-line ${cls}`));
    item.appendChild(document.createTextNode(text));
    legend.appendChild(item);
  });
  const sizeNote = el('span', 'net-legend-item', 'Bigger circle = called by more services');
  legend.appendChild(sizeNote);

  wrapper.appendChild(tools);
  wrapper.appendChild(svg);
  wrapper.appendChild(legend);
  return wrapper;
}

/** Two-way dependencies, cycles and the most coupled services, as text. */
function tanglingPanel(graph, labels) {
  const box = el('div', 'tangling');
  box.appendChild(el('h3', null, 'Tangling'));
  const twoWay = graph.twoWay || [], cycles = graph.cycles || [], coupling = graph.coupling || [];

  if (twoWay.length === 0 && cycles.length === 0) {
    box.appendChild(el('p', 'panel-intro', 'No two-way dependencies or cycles between the analysed services.'));
  }
  if (twoWay.length > 0) {
    box.appendChild(el('p', 'tangling-title tangling-twoway', `Two-way dependencies (${twoWay.length})`));
    const list = el('ul');
    twoWay.forEach(p => list.appendChild(el('li', null, `${labels(p.a)} ⇄ ${labels(p.b)}`)));
    box.appendChild(list);
  }
  if (cycles.length > 0) {
    box.appendChild(el('p', 'tangling-title tangling-cycle', `Cycles (${cycles.length})`));
    const list = el('ul');
    cycles.forEach(c => list.appendChild(el('li', null, [...c, c[0]].map(labels).join(' → '))));
    box.appendChild(list);
  }
  if (coupling.length > 0) {
    box.appendChild(el('p', 'tangling-title', 'Most coupled'));
    const table = tableWithHeader('coupling-table', ['Service', 'Called by', 'Calls']);
    const body = el('tbody');
    coupling.slice(0, 8).forEach(c => {
      const row = el('tr');
      row.appendChild(el('td', null, labels(c.node)));
      row.appendChild(el('td', null, String(c.calledBy)));
      row.appendChild(el('td', null, String(c.calls)));
      body.appendChild(row);
    });
    table.appendChild(body);
    box.appendChild(table);
    box.appendChild(el('p', 'panel-intro', '"Called by" is the risk of changing a service; "Calls" is how many services it needs to work.'));
  }
  return box;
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
    const filterTo = (node, scroll) => {
      const f = filterBox();
      f.value = node.project || node.service;
      f.dispatchEvent(new Event('input'));
      if (scroll) panel.querySelector('.dep-groups')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    };

    // View switch: Map (network, shows tangling) or Layered (callers left, callees right)
    let preferred = 'map';
    try { preferred = localStorage.getItem('traceMatrix.depView') || 'map'; } catch { /* storage unavailable */ }
    const switcher = el('div', 'view-switch');
    switcher.setAttribute('role', 'group');
    switcher.setAttribute('aria-label', 'Diagram view');
    const views = { map: el('div', 'dep-view'), layered: el('div', 'dep-view') };

    views.map.appendChild(el('p', 'panel-intro',
      'Each circle is a service; lines join services that call each other. Hover or focus a service to spotlight its links, click it to pin the highlight and filter the links below. Drag circles, zoom with the wheel or the buttons, drag the background to pan.'));
    views.map.appendChild(buildNetworkMap(graph, node => filterTo(node, false)));
    views.map.appendChild(tanglingPanel(graph, labels));

    views.layered.appendChild(el('p', 'panel-intro',
      'Who calls whom. Solid arrows have at least one exact match (the base address names the service); dashed arrows are matched on the path only. Click a service to filter the links below.'));
    const { svg, isolated } = buildGraphSvg(graph, node => filterTo(node, true));
    const scroller = el('div', 'dep-graph-scroll');
    scroller.appendChild(svg);
    views.layered.appendChild(scroller);

    const buttons = {};
    function show(name) {
      Object.entries(views).forEach(([key, view]) => { view.hidden = key !== name; });
      Object.entries(buttons).forEach(([key, b]) => b.setAttribute('aria-pressed', key === name ? 'true' : 'false'));
      try { localStorage.setItem('traceMatrix.depView', name); } catch { /* storage unavailable */ }
    }
    [['map', 'Map'], ['layered', 'Layered']].forEach(([key, text]) => {
      const b = el('button', 'btn-small view-switch-btn', text);
      b.type = 'button';
      b.addEventListener('click', () => show(key));
      buttons[key] = b;
      switcher.appendChild(b);
    });

    panel.appendChild(switcher);
    panel.appendChild(views.map);
    panel.appendChild(views.layered);
    show(views[preferred] ? preferred : 'map');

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

// ---------------------------------------------------------------------------
// Endpoint usage: for each endpoint, which services call it (diagram + list)
// ---------------------------------------------------------------------------

/**
 * Groups matched calls by the endpoint they reach. Returns one entry per endpoint of the analysed
 * services: its provider node, and its consumers (calling node, call count, exact or probable, call sites).
 */
function buildEndpointUsage(data, graph) {
  const nodeIds = new Set(graph.nodes.map(n => n.id));
  const providerOf = e => (e.project && nodeIds.has(`${e.service}/${e.project}`) ? `${e.service}/${e.project}` : e.service);
  const keyOf = e => `${providerOf(e)}|${e.httpMethod}|${e.route}|${e.file}|${e.line}`;

  const usage = new Map();
  data.services.forEach(s => s.endpoints.forEach(e => {
    usage.set(keyOf(e), { endpoint: e, provider: providerOf(e), consumers: new Map() });
  }));
  graph.dependencies.forEach(d => {
    const entry = usage.get(keyOf(d.endpoint));
    if (!entry) return;
    if (!entry.consumers.has(d.from)) entry.consumers.set(d.from, { node: d.from, calls: [], exact: 0, probable: 0 });
    const consumer = entry.consumers.get(d.from);
    consumer.calls.push(d.call);
    if (d.confidence === 'exact') consumer.exact++; else consumer.probable++;
  });

  return [...usage.values()].map(u => {
    const consumers = [...u.consumers.values()].sort((a, b) => b.calls.length - a.calls.length || a.node.localeCompare(b.node));
    // "external": callers in other services (calls from the same service are listed but not counted as usage)
    return { ...u, consumers, external: consumers.filter(c => c.node !== u.provider) };
  });
}

function buildUsageDiagram(used, labels, onPick) {
  const consumers = [...new Set(used.flatMap(u => u.external.map(c => c.node)))].sort((a, b) => labels(a).localeCompare(labels(b)));
  const providers = [...new Set(used.map(u => u.provider))].sort((a, b) => labels(a).localeCompare(labels(b)));

  const LEFT_W = 200, NODE_H = 40, NODE_GAP = 16, GAP_X = 170, ROW_H = 30, HEAD_H = 34, GROUP_GAP = 18, RIGHT_W = 360, PAD = 16;
  const rows = new Map();
  let y = PAD;
  const groups = providers.map(p => {
    const endpoints = used.filter(u => u.provider === p);
    const top = y;
    y += HEAD_H;
    endpoints.forEach(u => { rows.set(u, y); y += ROW_H; });
    y += GROUP_GAP;
    return { provider: p, top, height: HEAD_H + endpoints.length * ROW_H, endpoints };
  });
  const rightHeight = y;
  const leftHeight = PAD * 2 + consumers.length * NODE_H + (consumers.length - 1) * NODE_GAP;
  const height = Math.max(rightHeight, leftHeight);
  const leftTop = (height - leftHeight) / 2 + PAD;
  const consumerY = new Map(consumers.map((c, i) => [c, leftTop + i * (NODE_H + NODE_GAP)]));
  const width = PAD * 2 + LEFT_W + GAP_X + RIGHT_W;
  const RX = PAD + LEFT_W + GAP_X;

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`, class: 'usage-svg', role: 'img',
    style: `width: 100%; max-width: ${width}px; min-width: ${Math.min(width, 560)}px;`,
    'aria-label': `Endpoint usage: ${plural(used.length, 'endpoint')} called by ${plural(consumers.length, 'service')}. The list view shows the same information.`
  });
  const defs = svgEl('defs');
  [['exact', '#34d399'], ['probable', '#fbbf24']].forEach(([id, color]) => {
    const marker = svgEl('marker', { id: `use-arrow-${id}`, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto' });
    marker.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: color }));
    defs.appendChild(marker);
  });
  svg.appendChild(defs);

  const lines = [];
  const edgeLayer = svgEl('g');
  svg.appendChild(edgeLayer);
  const maxCalls = Math.max(...used.flatMap(u => u.external.map(c => c.calls.length)), 1);
  used.forEach(u => u.external.forEach(c => {
    const x1 = PAD + LEFT_W, y1 = consumerY.get(c.node) + NODE_H / 2, x2 = RX - 4, y2 = rows.get(u) + ROW_H / 2;
    const kind = c.exact > 0 ? 'exact' : 'probable';
    const path = svgEl('path', {
      d: `M ${x1} ${y1} C ${x1 + GAP_X / 2} ${y1}, ${x2 - GAP_X / 2} ${y2}, ${x2} ${y2}`,
      class: `use-edge use-edge-${kind}`, 'marker-end': `url(#use-arrow-${kind})`,
      'stroke-width': (1.4 + 2 * (c.calls.length / maxCalls)).toFixed(1)
    });
    path.appendChild(svgEl('title', {}, `${labels(c.node)} → ${u.endpoint.httpMethod} ${u.endpoint.route}\n${plural(c.calls.length, 'call')} (${c.exact} exact, ${c.probable} probable)`));
    edgeLayer.appendChild(path);
    lines.push({ path, consumer: c.node, usage: u });
  }));

  const consumerEls = new Map();
  consumers.forEach(c => {
    const g = svgEl('g', { class: 'use-node', transform: `translate(${PAD} ${consumerY.get(c)})`, tabindex: 0, role: 'button',
      'aria-label': `${labels(c)}: show the endpoints it calls` });
    g.appendChild(svgEl('rect', { width: LEFT_W, height: NODE_H, rx: 10 }));
    const name = labels(c);
    g.appendChild(svgEl('text', { x: 12, y: 25, class: 'use-node-name' }, name.length > 24 ? name.slice(0, 23) + '…' : name));
    g.appendChild(svgEl('title', {}, name));
    svg.appendChild(g);
    consumerEls.set(c, g);
  });

  const rowEls = new Map();
  groups.forEach(group => {
    const box = svgEl('g', { class: 'use-group' });
    box.appendChild(svgEl('rect', { x: RX, y: group.top, width: RIGHT_W, height: group.height, rx: 10, class: 'use-group-box' }));
    const title = labels(group.provider);
    box.appendChild(svgEl('text', { x: RX + 12, y: group.top + 22, class: 'use-group-title' }, title.length > 40 ? title.slice(0, 39) + '…' : title));
    svg.appendChild(box);
    group.endpoints.forEach(u => {
      const top = rows.get(u);
      const g = svgEl('g', { class: 'use-row', transform: `translate(${RX} ${top})`, tabindex: 0, role: 'button',
        'aria-label': `${u.endpoint.httpMethod} ${u.endpoint.route}: called by ${plural(u.external.length, 'service')}` });
      g.appendChild(svgEl('rect', { x: 4, y: 2, width: RIGHT_W - 8, height: ROW_H - 4, rx: 6, class: 'use-row-bg' }));
      g.appendChild(svgEl('text', { x: 14, y: ROW_H / 2 + 4, class: `use-method use-method-${u.endpoint.httpMethod}` }, u.endpoint.httpMethod));
      const route = u.endpoint.route;
      g.appendChild(svgEl('text', { x: 74, y: ROW_H / 2 + 4, class: 'use-route' }, route.length > 34 ? route.slice(0, 33) + '…' : route));
      g.appendChild(svgEl('text', { x: RIGHT_W - 14, y: ROW_H / 2 + 4, class: 'use-count', 'text-anchor': 'end' }, `×${u.external.length}`));
      g.appendChild(svgEl('title', {}, `${u.endpoint.httpMethod} ${route}\nCalled by: ${u.external.map(c => labels(c.node)).join(', ')}`));
      svg.appendChild(g);
      rowEls.set(u, g);
    });
  });

  // Spotlight: an endpoint and its callers, or a service and the endpoints it calls
  let pinned = null;
  function spotlight(target) {
    if (!target) {
      svg.classList.remove('use-focus');
      [...consumerEls.values(), ...rowEls.values()].forEach(e => e.classList.remove('lit'));
      lines.forEach(l => l.path.classList.remove('lit'));
      return;
    }
    const isConsumer = typeof target === 'string';
    const litLines = lines.filter(l => isConsumer ? l.consumer === target : l.usage === target);
    lines.forEach(l => l.path.classList.toggle('lit', litLines.includes(l)));
    consumerEls.forEach((e, c) => e.classList.toggle('lit', isConsumer ? c === target : litLines.some(l => l.consumer === c)));
    rowEls.forEach((e, u) => e.classList.toggle('lit', isConsumer ? litLines.some(l => l.usage === u) : u === target));
    svg.classList.add('use-focus');
  }
  const bind = (element, target, filterText) => {
    element.addEventListener('mouseenter', () => { if (!pinned) spotlight(target); });
    element.addEventListener('mouseleave', () => { if (!pinned) spotlight(null); });
    element.addEventListener('focus', () => { if (!pinned) spotlight(target); });
    element.addEventListener('blur', () => { if (!pinned) spotlight(null); });
    const pick = () => {
      pinned = pinned === target ? null : target;
      spotlight(pinned);
      onPick(pinned ? filterText : '');
    };
    element.addEventListener('click', pick);
    element.addEventListener('keydown', ev => {
      if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); pick(); }
      if (ev.key === 'Escape') { pinned = null; spotlight(null); onPick(''); }
    });
  };
  consumerEls.forEach((e, c) => bind(e, c, labels(c)));
  rowEls.forEach((e, u) => bind(e, u, u.endpoint.route));

  const scroller = el('div', 'usage-scroll');
  scroller.appendChild(svg);
  return scroller;
}

function usageGroup(provider, entries, labels) {
  const details = el('details', 'service-group');
  details.open = true;
  details.dataset.noun = 'endpoint';
  const summary = el('summary');
  summary.appendChild(el('span', 'service-name', labels(provider)));
  const used = entries.filter(u => u.external.length > 0).length;
  const stats = el('span', 'service-stats', `${plural(entries.length, 'endpoint')} · ${used} called by other services`);
  stats.dataset.full = stats.textContent;
  summary.appendChild(stats);
  details.appendChild(summary);

  const table = tableWithHeader('endpoints-table usage-table', ['Method', 'Endpoint', 'Called by', 'Call sites']);
  const body = el('tbody');
  entries.forEach(u => {
    const row = el('tr');
    if (u.external.length === 0) row.classList.add('unused-row');
    row.dataset.search = `${u.endpoint.httpMethod} ${u.endpoint.route} ${u.endpoint.handler} ${u.consumers.map(c => labels(c.node)).join(' ')} ${u.consumers.flatMap(c => c.calls.map(k => k.caller + ' ' + k.file)).join(' ')}`.toLowerCase();

    const methodCell = el('td');
    methodCell.appendChild(el('span', `method-pill method-${u.endpoint.httpMethod}`, u.endpoint.httpMethod));
    row.appendChild(methodCell);

    const routeCell = el('td', 'route', u.endpoint.route);
    routeCell.appendChild(el('div', 'source', `${u.endpoint.handler} (${u.endpoint.file}:${u.endpoint.line})`));
    row.appendChild(routeCell);

    const byCell = el('td', 'consumers-cell');
    if (u.consumers.length === 0) {
      byCell.appendChild(el('span', 'unknown-value', 'Not called by any analysed service'));
    } else {
      u.consumers.forEach(c => {
        const chip = el('span', `consumer-chip ${c.node === u.provider ? 'consumer-self' : ''} ${c.exact > 0 ? 'consumer-exact' : 'consumer-probable'}`);
        chip.appendChild(el('strong', null, labels(c.node)));
        chip.appendChild(document.createTextNode(` ×${c.calls.length}${c.node === u.provider ? ' (same service)' : ''}`));
        chip.title = `${c.exact} exact, ${c.probable} probable`;
        byCell.appendChild(chip);
      });
    }
    row.appendChild(byCell);

    const sitesCell = el('td', 'handler');
    u.consumers.forEach(c => c.calls.forEach(k => {
      const site = el('div', 'call-site');
      site.appendChild(el('div', null, k.caller));
      site.appendChild(el('div', 'source', `${labels(c.node)} · ${k.file}:${k.line}`));
      sitesCell.appendChild(site);
    }));
    row.appendChild(sitesCell);
    body.appendChild(row);
  });
  table.appendChild(body);
  details.appendChild(table);
  const note = el('p', 'routes-empty no-match', 'No endpoints match the filter.');
  note.hidden = true;
  details.appendChild(note);
  return details;
}

function renderEndpointUsage(panel, data, graph) {
  const labelOf = new Map(graph.nodes.map(n => [n.id, n.label]));
  const labels = id => labelOf.get(id) || id;
  const usage = buildEndpointUsage(data, graph);
  const used = usage.filter(u => u.external.length > 0)
    .sort((a, b) => b.external.length - a.external.length || a.endpoint.route.localeCompare(b.endpoint.route));
  const unusedCount = usage.length - used.length;

  panel.appendChild(el('p', 'panel-intro',
    `Which services call each endpoint. ${plural(used.length, 'endpoint')} ${used.length === 1 ? 'is' : 'are'} called by other services` +
    (unusedCount > 0 ? `; ${unusedCount} ${unusedCount === 1 ? 'is' : 'are'} not called by any analysed service.` : '.')));

  if (used.length === 0) {
    panel.appendChild(el('p', 'routes-empty', 'No endpoint is called by another analysed service. Add the repositories of the calling services.'));
  }

  // Diagram | List switch, remembered like the dependency view
  let preferred = 'diagram';
  try { preferred = localStorage.getItem('traceMatrix.usageView') || 'diagram'; } catch { /* storage unavailable */ }
  const switcher = el('div', 'view-switch');
  switcher.setAttribute('role', 'group');
  switcher.setAttribute('aria-label', 'Endpoint usage view');
  const views = { diagram: el('div', 'dep-view'), list: el('div', 'dep-view') };
  const buttons = {};
  const filterBox = () => document.getElementById('routesFilter');

  if (used.length > 0) {
    views.diagram.appendChild(el('p', 'panel-intro',
      'Calling services on the left, endpoints grouped by the service that owns them on the right. Hover or focus an endpoint to see who calls it, or a service to see what it calls; click to pin and filter the list.'));
    views.diagram.appendChild(buildUsageDiagram(used, labels, text => {
      const f = filterBox();
      f.value = text;
      f.dispatchEvent(new Event('input'));
    }));
  }

  // List: one section per provider, most-called endpoints first; endpoints nobody calls are optional
  const toggleWrap = el('label', 'usage-toggle');
  const toggle = el('input');
  toggle.type = 'checkbox';
  toggleWrap.appendChild(toggle);
  toggleWrap.appendChild(document.createTextNode(` Show endpoints not called by any analysed service (${unusedCount})`));
  views.list.appendChild(toggleWrap);
  const providers = [...new Set(usage.map(u => u.provider))].sort((a, b) => labels(a).localeCompare(labels(b)));
  const listGroups = el('div', 'usage-groups');
  providers.forEach(p => {
    const entries = usage.filter(u => u.provider === p)
      .sort((a, b) => b.external.length - a.external.length || a.endpoint.route.localeCompare(b.endpoint.route));
    listGroups.appendChild(usageGroup(p, entries, labels));
  });
  views.list.appendChild(listGroups);
  const applyUnused = () => {
    listGroups.classList.toggle('hide-unused', !toggle.checked);
    // Sections whose endpoints are all unused disappear with them
    listGroups.querySelectorAll('details.service-group').forEach(d => {
      d.hidden = !toggle.checked && d.querySelectorAll('tbody tr:not(.unused-row)').length === 0;
    });
  };
  toggle.addEventListener('change', applyUnused);
  applyUnused();

  function show(name) {
    Object.entries(views).forEach(([key, view]) => { view.hidden = key !== name; });
    Object.entries(buttons).forEach(([key, b]) => b.setAttribute('aria-pressed', key === name ? 'true' : 'false'));
    try { localStorage.setItem('traceMatrix.usageView', name); } catch { /* storage unavailable */ }
  }
  [['diagram', 'Diagram'], ['list', 'List']].forEach(([key, text]) => {
    const b = el('button', 'btn-small view-switch-btn', text);
    b.type = 'button';
    b.addEventListener('click', () => show(key));
    buttons[key] = b;
    switcher.appendChild(b);
  });
  panel.appendChild(switcher);
  panel.appendChild(views.diagram);
  panel.appendChild(views.list);
  show(used.length === 0 ? 'list' : (views[preferred] ? preferred : 'diagram'));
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
      id: 'usage',
      label: `Endpoint usage (${new Set(graph.dependencies.filter(d => d.from !== d.to).map(d => `${d.to}|${d.endpoint.httpMethod}|${d.endpoint.route}|${d.endpoint.file}|${d.endpoint.line}`)).size})`,
      render: panel => renderEndpointUsage(panel, data, graph)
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
