const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const UI = require('../../frontend/prognostic.js');
const dto = (state = 'complete', score = 72) => ({enabled: true, state, environment: 'test', risk_score: score, probability: null, reason: 'synthetic_reason', explanation_status: 'deterministic'});
const flush = () => new Promise(resolve => setImmediate(resolve));

test('diagnosis headings become visible sections and hostile prose stays text', () => {
  const headings=['Assessment','Why this score','Observed findings','Possible progression','Uncertainty and limits','What to verify'];
  const summary=headings.map(heading=>`${heading}: <img src=x onerror=alert(1)>`).join('\n\n');
  const sections=UI.diagnosisSections(summary);
  assert.deepEqual(sections.map(s=>s.heading),headings);
  assert.equal(sections[0].text,'<img src=x onerror=alert(1)>');
  const source=fs.readFileSync(path.join(__dirname,'../../frontend/prognostic.js'),'utf8');
  assert.match(source,/node\(doc, 'p', 'prognostic-prose', section\.text\)/);
});
test('older stored explanations keep the original prose rendering path', () => {
  for(const text of [null,'Legacy rule explanation','Assessment: incomplete report']) assert.equal(UI.diagnosisSections(text),null);
});

test('all scored and non-scored states; zero is a score and null never is', () => {
  assert.equal(UI.model(dto()).label, '72/100');
  assert.equal(UI.model(dto('partial', 0)).bar, 0);
  for (const state of ['complete', 'partial']) {
    assert.equal(UI.model(dto(state, null)).label, 'Not scored');
    assert.equal(UI.model(dto(state, null)).bar, null);
  }
  const abstain = UI.model(dto('abstained', 72));
  assert.equal(abstain.label, 'No forecast'); assert.equal(abstain.impact, 'Impact only: 72/100'); assert.equal(abstain.bar, null);
  assert.equal(UI.model(dto('abstained', null)).impact, null);
  for (const [state, text] of [['pending','Forecast pending'], ['not_recorded','No forecast recorded'], ['skipped_benign','Not forecast: benign']]) assert.equal(UI.model(dto(state, null)).label, text);
});
test('off, unavailable, network failure frame and malformed numbers select legacy fallback', () => {
  for (const value of [null, {}, {...dto(), enabled: false}, dto('disabled'), dto('unavailable'), dto('complete', '72'), dto('complete', NaN), {...dto(), probability: .5}]) assert.equal(UI.model(value), null);
});
test('production marker is absent; test and demo are visibly marked', () => {
  assert.equal(UI.model(dto()).marker, 'shadow / test');
  assert.equal(UI.model({...dto(), environment:'production'}).marker, null);
  assert.equal(UI.model({...dto(), environment:'demo'}).marker, 'shadow / demo');
});
test('new renderer accepts no HTML sink and includes all caveats', () => {
  const source = fs.readFileSync(path.join(__dirname,'../../frontend/prognostic.js'),'utf8');
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|eval\(/);
  assert.match(source, /textContent/); assert.equal(UI.CAVEATS.length, 3);
});
test('summary requests are capped at 50, mode off never paints a standalone state', async () => {
  const requests = [], items = Array.from({length:101}, (_,i)=>({incident_id:`fixture-${i}`}));
  const c = UI.createController({fetch: async url => {requests.push(url); return {ok:true,json:async()=>({enabled:false,items:{}})};}});
  c.sync(items); await flush();
  assert.deepEqual(requests.map(url => new URL(url,'http://fixture').searchParams.getAll('ids').length),[50,50,1]);
  assert.equal(c.get('fixture-1'), null); c.stop();
});
test('pending polling is bounded and unchanged incident refresh does not restart it', async () => {
  let calls = 0; const timers = new Map(); let counter=0;
  const c = UI.createController({fetch:async()=>{calls++;return {ok:true,json:async()=>({enabled:true,items:{one:dto('pending',null)}})};}, setTimer:(f,ms)=>{const id=++counter;timers.set(id,{f,ms});return id;},clearTimer:id=>timers.delete(id)});
  const items=[{incident_id:'one'}]; c.sync(items); await flush();
  while(timers.size) {const [id,{f}]=timers.entries().next().value;timers.delete(id);f();await flush();}
  assert.equal(calls,6); c.sync(items); await flush(); assert.equal(calls,6); c.stop();
});
test('unavailable detail discards a previously scored card and emits fallback', async () => {
  let detail;
  const c = UI.createController({fetch:async url=>({ok:true,json:async()=>url.startsWith('/prognostic/')?{enabled:true,items:{one:dto()}}:dto('unavailable',null)}),detailChanged:(_id,v)=>{detail=v;}});
  c.sync([{incident_id:'one'}]); await flush(); assert.equal(c.get('one').risk_score,72);
  c.open('one'); await flush(); assert.equal(c.get('one'),null); assert.equal(detail,null); c.stop();
});
test('network and HTTP errors select fallback without leaking exception contents', async () => {
  for (const request of [async()=>{throw Error('private value');},async()=>({ok:false})]) {
    let detail='unset'; const c=UI.createController({fetch:request,detailChanged:(_id,v)=>detail=v});
    c.sync([{incident_id:'one'}]);c.open('one');await flush();assert.equal(c.get('one'),null);assert.equal(detail,null);c.stop();
  }
});
test('stale responses cannot attach to a changed incident revision', async () => {
  let resolve;
  const c=UI.createController({fetch:()=>new Promise(r=>resolve=r)});
  c.sync([{incident_id:'one',anomaly_score:1}]); const first=resolve;
  c.sync([{incident_id:'one',anomaly_score:2}]);
  first({ok:true,json:async()=>({enabled:true,items:{one:dto()}})}); await flush();assert.equal(c.get('one'),null);c.stop();
});
test('closing drawer suppresses a late detail update', async () => {
  let resolve; let changes=0;
  const c=UI.createController({fetch:()=>new Promise(r=>resolve=r),detailChanged:()=>changes++});
  c.open('one');c.close();resolve({ok:true,json:async()=>dto()});await flush();assert.equal(changes,0);c.stop();
});
test('legacy scoring and metrics still use the existing forecast path', () => {
  const source=fs.readFileSync(path.join(__dirname,'../../frontend/app.js'),'utf8');
  assert.match(source,/return Number\(incident\.forecast\?\.forecast_score \?\? incident\.risk_analysis\?\.risk_score \?\? 0\)/);
  assert.match(source,/incidents\.filter\(\(item\) => riskScore\(item\) >= 65/);
});
