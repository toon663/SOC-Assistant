/* Read-only display enhancement. Legacy rendering remains the fallback. */
(function (root) {
  'use strict';
  const STATES = new Set(['complete', 'partial', 'abstained', 'pending', 'not_recorded', 'skipped_benign']);
  const DELAYS = [1000, 3000, 7000, 15000, 30000];
  const CAVEATS = [
    'A conditional hypothesis, rather than observed compromise.',
    'A heuristic ranking, not a probability or severity measure.',
    'Host protections may prevent the step.'
  ];
  const savedCards = new WeakMap();
  const savedDetails = new WeakMap();
  function usable(value) {
    return !!value && value.enabled === true && STATES.has(value.state) &&
      ['test', 'demo', 'production'].includes(value.environment) && value.probability === null &&
      (value.risk_score === null || (typeof value.risk_score === 'number' && Number.isFinite(value.risk_score) && value.risk_score >= 0 && value.risk_score <= 100));
  }
  function model(value) {
    if (!usable(value)) return null;
    const scored = ['complete', 'partial'].includes(value.state) && value.risk_score !== null;
    const labels = {pending: 'Forecast pending', not_recorded: 'No forecast recorded', skipped_benign: 'Not forecast: benign', abstained: 'No forecast'};
    return {label: scored ? `${Math.round(value.risk_score)}/100` : (labels[value.state] || 'Not scored'),
      bar: scored ? value.risk_score : null,
      impact: value.state === 'abstained' && value.risk_score !== null ? `Impact only: ${Math.round(value.risk_score)}/100` : null,
      badge: value.state, marker: value.environment === 'production' ? null : `shadow / ${value.environment}`};
  }
  function node(doc, tag, cls, text) {
    const value = doc.createElement(tag);
    if (cls) value.className = cls;
    if (text !== undefined) value.textContent = String(text);
    return value;
  }
  function scoreBlock(doc, value) {
    const view = model(value), box = node(doc, 'div', 'prognostic-score');
    box.append(node(doc, 'strong', 'prognostic-number', view.label));
    box.append(node(doc, 'span', 'prognostic-badge', view.badge.replaceAll('_', ' ')));
    if (view.marker) box.append(node(doc, 'span', 'prognostic-marker', view.marker));
    if (view.impact) box.append(node(doc, 'small', 'prognostic-impact', view.impact));
    if (value.state === 'abstained') box.append(node(doc, 'small', 'prognostic-reason', value.reason || 'Reason unavailable'));
    if (view.bar !== null) {
      const bar = node(doc, 'div', 'prognostic-bar');
      const fill = node(doc, 'span');
      fill.style.width = `${view.bar}%`;
      fill.style.backgroundColor = view.bar >= 65 ? 'var(--red)' : (view.bar >= 35 ? 'var(--gold)' : 'var(--green)');
      bar.append(fill); box.append(bar);
    }
    return box;
  }
  const DIAGNOSIS_HEADINGS = ['Assessment', 'Why this score', 'Observed findings', 'Possible progression', 'Uncertainty and limits', 'What to verify'];
  function diagnosisSections(summary) {
    if (typeof summary !== 'string' || !summary.startsWith('Assessment: ')) return null;
    const parts = summary.split(/\n\n(?=Assessment: |Why this score: |Observed findings: |Possible progression: |Uncertainty and limits: |What to verify: )/);
    if (parts.length !== DIAGNOSIS_HEADINGS.length) return null;
    const sections = parts.map((part, i) => part.startsWith(DIAGNOSIS_HEADINGS[i] + ': ') ?
      {heading: DIAGNOSIS_HEADINGS[i], text: part.slice(DIAGNOSIS_HEADINGS[i].length + 2)} : null);
    return sections.every(Boolean) ? sections : null;
  }
  function paintCard(row, value) {
    let saved = savedCards.get(row);
    if (!usable(value)) {
      if (saved) {
        saved.box.remove(); saved.anchor.replaceWith(...saved.nodes); savedCards.delete(row);
      }
      return;
    }
    if (!saved) {
      const score = row.querySelector('.risk-score'), bar = row.querySelector('.risk-bar');
      if (!score || !bar) return;
      const anchor = row.ownerDocument.createComment('prognostic display');
      score.before(anchor); score.remove(); bar.remove();
      saved = {anchor, nodes: [score, bar], box: null}; savedCards.set(row, saved);
    }
    if (saved.box) saved.box.remove();
    saved.box = scoreBlock(row.ownerDocument, value); saved.anchor.after(saved.box);
  }
  function explanationBox(doc, value) {
    const box = node(doc, 'section', 'detail-section prognostic-explanation');
    box.setAttribute('aria-label', 'Standalone Prognostic explanation');
    box.append(node(doc, 'h3', '', 'Incident risk diagnosis'));
    box.append(node(doc, 'p', 'prognostic-state', `${model(value).label} · ${value.reason || value.state}`));
    if (value.numeric_assessment_status) box.append(node(doc, 'p', 'incident-meta', `Numeric assessment: ${value.numeric_assessment_status}`));
    const explanation = value.explanation;
    if (explanation && ['deterministic', 'llm_selected'].includes(value.explanation_status)) {
      const sections = diagnosisSections(explanation.summary);
      box.append(node(doc, 'p', 'prognostic-source', sections ? `Assessment source: deterministic; path explanation source: ${value.explanation_status}` : `Explanation source: ${value.explanation_status}`));
      if (sections) sections.forEach(section => {
        const row = node(doc, 'div', 'prognostic-diagnosis-row');
        row.append(node(doc, 'h4', '', section.heading), node(doc, 'p', 'prognostic-prose', section.text)); box.append(row);
      });
      const text = (sections ? [explanation.text] : [explanation.summary, explanation.text]).filter(x => typeof x === 'string' && x).join('\n\n');
      if (text.length > 650) {
        const details = node(doc, 'details', 'prognostic-long-text');
        details.append(node(doc, 'summary', '', 'Show full explanation'), node(doc, 'p', 'prognostic-prose', text)); box.append(details);
      } else if (text || !sections) box.append(node(doc, 'p', 'prognostic-prose', text || 'No explanation recorded.'));
    } else box.append(node(doc, 'p', '', value.state === 'abstained' ? 'No path forecast was made.' : 'No explanation recorded.'));
    const caveats = node(doc, 'ul', 'prognostic-caveats');
    CAVEATS.forEach(text => caveats.append(node(doc, 'li', '', text))); box.append(caveats);
    const path = value.selected_path;
    const techniques = path ? [path.starting_technique, ...(path.steps || []).map(step => step.technique_id)] : [];
    box.append(node(doc, 'p', '', `Selected path: ${techniques.filter(Boolean).join(' → ') || 'None'}`));
    const index = value.likelihood_index;
    box.append(node(doc, 'p', '', `Likelihood index (ranking value, not a probability or severity): ${typeof index === 'number' && Number.isFinite(index) ? index : 'Not available'}`));
    const entities = value.blast_radius?.potentially_reachable_entities;
    box.append(node(doc, 'p', '', 'Possibly reachable, not compromised: ' + (Array.isArray(entities) ? (entities.map(item => item.entity_id).join(', ') || 'None identified') : 'Unknown')));
    if (value.issues?.length) {
      box.append(node(doc, 'h4', '', 'Issues'));
      const list = node(doc, 'ul', 'prognostic-issues');
      value.issues.forEach(issue => list.append(node(doc, 'li', '', `${issue.code}: ${issue.detail || ''}`))); box.append(list);
    }
    return box;
  }
  function paintDetail(content, value, legacyScore) {
    const panel = content.closest('.drawer-panel'), scroll = panel?.scrollTop;
    let saved = savedDetails.get(content);
    // openDrawer may have rebuilt the legacy subtree since the previous paint.
    if (saved && !content.contains(saved.anchor)) {savedDetails.delete(content); saved = null;}
    if (!usable(value)) {
      if (saved) {saved.box.remove(); saved.legacy.remove(); saved.score.remove(); saved.anchor.replaceWith(saved.original); savedDetails.delete(content);}
      if (panel) panel.scrollTop = scroll;
      return;
    }
    if (!saved) {
      const original = content.querySelector('.drawer-status strong');
      if (!original) return;
      const anchor = content.ownerDocument.createComment('prognostic detail');
      original.before(anchor); original.remove();
      saved = {anchor, original, score: null, legacy: null, box: null}; savedDetails.set(content, saved);
    }
    for (const key of ['score', 'legacy', 'box']) if (saved[key]) saved[key].remove();
    const doc = content.ownerDocument;
    saved.score = scoreBlock(doc, value); saved.anchor.after(saved.score);
    saved.legacy = node(doc, 'p', 'prognostic-legacy', `Legacy score (not used for forecasting): ${Math.round(legacyScore)}/100`);
    content.querySelector('.drawer-status').after(saved.legacy);
    saved.box = explanationBox(doc, value);
    // The gate's inputs and event listeners are never replaced by polling.
    const gate = content.querySelector('#decision-reviewer')?.closest('.detail-section');
    const next = gate || content.querySelector('.drawer-actions');
    if (next) next.before(saved.box); else content.append(saved.box);
    if (panel) panel.scrollTop = scroll;
  }
  function signature(incident) {
    return JSON.stringify([incident.risk_analysis, incident.events, incident.anomaly_score]);
  }
  function createController({fetch: request = root.fetch.bind(root), changed = () => {}, detailChanged = () => {}, setTimer = root.setTimeout.bind(root), clearTimer = root.clearTimeout.bind(root)} = {}) {
    const cache = new Map(), signatures = new Map();
    let incidents = [], batchTimer, batchGeneration = 0, detailTimer, detailGeneration = 0, openId = null;
    const active = new Set();
    async function json(url) {
      const abort = new AbortController(); active.add(abort);
      const timer = setTimer(() => abort.abort(), 2000);
      try {
        const response = await request(url, {signal: abort.signal, cache: 'no-store'});
        if (!response.ok) throw new Error('Forecast display unavailable');
        return await response.json();
      } finally {clearTimer(timer); active.delete(abort);}
    }
    async function batch(generation, attempt) {
      let pending = false;
      for (let start = 0; start < incidents.length; start += 50) {
        const slice = incidents.slice(start, start + 50), versions = slice.map(signature);
        let frame = null;
        try {frame = await json('/prognostic/summaries?' + slice.map(i => 'ids=' + encodeURIComponent(i.incident_id)).join('&'));} catch { /* Exact legacy fallback, no text/error logging. */ }
        if (generation !== batchGeneration) return;
        slice.forEach((incident, n) => {
          if (signatures.get(incident.incident_id) !== versions[n]) return;
          const value = frame?.enabled === true ? frame.items?.[incident.incident_id] : null;
          cache.set(incident.incident_id, usable(value) ? value : null);
          pending ||= value?.state === 'pending' && usable(value);
        });
        changed();
      }
      if (pending && attempt < DELAYS.length && generation === batchGeneration) batchTimer = setTimer(() => batch(generation, attempt + 1), DELAYS[attempt]);
    }
    async function detail(generation, attempt) {
      const id = openId, version = signatures.get(id);
      let value = null;
      try {value = await json('/incidents/' + encodeURIComponent(id) + '/prognostic');} catch { /* No sensitive error logging. */ }
      if (generation !== detailGeneration || openId !== id || version !== signatures.get(id)) return;
      const valid = usable(value) ? value : null;
      // An unavailable detail must also remove any cached standalone card score.
      cache.set(id, valid); changed(); detailChanged(id, valid);
      if (valid?.state === 'pending' && attempt < DELAYS.length) detailTimer = setTimer(() => detail(generation, attempt + 1), DELAYS[attempt]);
    }
    function sync(values, force = false) {
      const different = values.length !== signatures.size || values.some(i => signatures.get(i.incident_id) !== signature(i));
      incidents = values;
      for (const id of [...signatures.keys()]) if (!values.some(i => i.incident_id === id)) {signatures.delete(id); cache.delete(id);}
      for (const i of values) {
        const key = signature(i);
        if (signatures.get(i.incident_id) !== key) {cache.delete(i.incident_id); signatures.set(i.incident_id, key);}
      }
      changed();
      if (different || force) {clearTimer(batchTimer); batch(++batchGeneration, 0);}
      if (different && openId) {clearTimer(detailTimer); detail(++detailGeneration, 0);}
    }
    return {sync, get: id => cache.get(id) || null,
      open(id) {clearTimer(detailTimer); openId = id; detail(++detailGeneration, 0);},
      close() {clearTimer(detailTimer); openId = null; detailGeneration++;},
      stop() {clearTimer(batchTimer); clearTimer(detailTimer); batchGeneration++; detailGeneration++; active.forEach(a => a.abort());}
    };
  }
  const api = {model, usable, paintCard, paintDetail, explanationBox, diagnosisSections, createController, CAVEATS, DELAYS};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.PrognosticUI = api;
})(typeof window === 'undefined' ? globalThis : window);
