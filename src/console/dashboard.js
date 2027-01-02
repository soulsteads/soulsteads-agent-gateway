'use strict';

const dashboardModes = [
  {key:'auto', label:'Automatic', icon:'check'},
  {key:'approval', label:'Human approval', icon:'stamp'},
  {key:'deny', label:'Blocked', icon:'lock'}
];
let dashboardAgent = '';
let dashboardFilter = '';
let dashboardLimit = 8;
let dashboardExpanded = null;

function dashboardNode(tag, css, text) {
  const el = document.createElement(tag);
  if (css) el.className = css;
  if (text !== undefined) el.textContent = text;
  return el;
}
function resetDashboard() {
  dashboardAgent = dashboardFilter = '';
  dashboardLimit = 8;
  dashboardExpanded = null;
  $('dashboard-content').replaceChildren();
}
function dashboardGlyph(name) {
  const el = dashboardNode('span', 'db-icon');
  el.setAttribute('aria-hidden','true');
  el.append(icon(name));
  return el;
}
function dashboardNavigate(section, agent) {
  const target = document.querySelector('[data-section="' + section + '"]');
  if (!target || target.hidden) return;
  if (agent && section === 'routes') {
    $('effective-agent').value = agent;
    $('effective-agent').dispatchEvent(new Event('change'));
  }
  target.click();
}
function dashboardLink(label, section, agent) {
  const link = dashboardNode('button','db-link',label);
  link.type = 'button';
  link.append(dashboardGlyph('arrow'));
  link.addEventListener('click', () => dashboardNavigate(section,agent));
  return link;
}
function dashboardDecision(agent,route) {
  if (agent.suspended || !route.domain_allowed) return 'deny';
  return agent.modes[route.name];
}
function dashboardMetric(label,value,glyph,note) {
  const card = dashboardNode('div','db-metric');
  const title = dashboardNode('div','db-metric-heading');
  title.append(dashboardNode('span','',label), dashboardGlyph(glyph));
  card.append(title,dashboardNode('strong','db-value',String(value)),dashboardNode('span','db-note',note));
  return card;
}
function dashboardRing(counts,total) {
  const ns='http://www.w3.org/2000/svg';
  const svg=document.createElementNS(ns,'svg');
  svg.setAttribute('viewBox','0 0 100 100');
  svg.setAttribute('aria-hidden','true');
  function arc(mode,length,offset) {
    const c=document.createElementNS(ns,'circle');
    for (const [k,v] of Object.entries({cx:50,cy:50,r:39,fill:'none',pathLength:100,'stroke-width':10,transform:'rotate(-90 50 50)'})) c.setAttribute(k,v);
    c.setAttribute('class','db-stroke-'+mode);
    if (length !== null) {
      c.setAttribute('stroke-dasharray',length+' '+(100-length));
      c.setAttribute('stroke-dashoffset',-offset);
    }
    svg.append(c);
  }
  arc('track',null,0);
  let offset=0;
  for (const {key} of dashboardModes) {
    const percent=total ? 100*counts[key]/total : 0;
    if (percent) arc(key,percent===100?100:Math.max(0.01,percent-Math.min(percent*0.1,1.4)),offset);
    offset+=percent;
  }
  const ring=dashboardNode('div','db-ring');
  ring.setAttribute('aria-hidden','true');
  const center=dashboardNode('div','db-ring-label');
  center.append(dashboardNode('strong','',String(total)),dashboardNode('span','','assignments'));
  ring.append(svg,center);
  return ring;
}
function dashboardPanel(title, key) {
  const panel=dashboardNode('section','db-panel'+(key?' '+key:''));
  panel.append(dashboardNode('h3','',title));
  return panel;
}
function dashboardRedraw(focusSelector) {
  if (!data || !session) return;
  renderDashboard(data);
  if (focusSelector) $('dashboard-content').querySelector(focusSelector)?.focus();
}
function dashboardConnectionGrantText(agent, operation) {
  if (connectedGrantInventory === undefined) return 'Loading saved connection grants…';
  if (connectedGrantInventory === null) return 'Saved connection grants unavailable';
  const count = connectedGrantInventory.filter(item => item.operation === operation && item.grants.includes(agent)).length;
  return count ? `${count} saved connection grant${count === 1 ? '' : 's'}` : 'No saved connection grants';
}
function updateDashboardConnectionGrants() {
  if (session?.role !== 'owner') return;
  for (const field of $('dashboard-content').querySelectorAll('[data-connection-operation]')) {
    field.textContent = dashboardConnectionGrantText(field.dataset.workload, field.dataset.connectionOperation);
  }
}
function dashboardDetails(agent,route,mode) {
  const dl=dashboardNode('dl','db-detail');
  function field(term,value) {dl.append(dashboardNode('dt','',term),dashboardNode('dd','',value));}
  field('Destination',route.destination);
  field('Workload policy',agent.suspended ? 'Workload suspended' : !route.domain_allowed ? 'Destination blocked' : mode === 'deny' ? 'Operation denied' : route.connection_operation ? 'Route policy permits this operation' : 'Operation permitted');
  if (route.connection_operation) {
    if (session?.role === 'owner') {
      const status = dashboardNode('span','',dashboardConnectionGrantText(agent.name,route.connection_operation));
      status.dataset.workload=agent.name;
      status.dataset.connectionOperation=route.connection_operation;
      const action = dashboardLink('Manage in Connections','connections');
      dl.append(dashboardNode('dt','','Connection access'), dashboardNode('dd',''));
      dl.lastChild.append(status, dashboardNode('div','', 'Saved grants require a matching key and an available connection.'), action);
    } else {
      field('Connection access','Requires a separate connected-account grant.');
    }
  }
  if (route.posting) {
    field('Posting policy',postingPolicy(route.posting));
    if (mode==='auto') field('Other messages',route.posting.listed_only ? 'Blocked' : 'Require operator approval');
  }
  if (route.wallet) field('Stripe Checkout',checkoutPolicy(route.wallet));
  if (mode==='approval') field('Required approval',route.consequential?'Two distinct operators':'One operator');
  if (route.pii_scan) field('Local PII scan',route.pii_scan);
  if (agent.reviewed_routes.includes(route.name)) field('Model review',route.local_only ? 'Local only' : 'Required before dispatch');
  if (route.consequential) field('Daily limits',route.consequential.operation_daily_limit+' for this operation · '+route.consequential.account_daily_limit+' for '+route.consequential.account);
  if (route.has_credentials) field('Authentication',route.vault_autofill ? 'Bitwarden · requires owner-enabled autofill' : 'Provider credential managed by gateway');
  if (route.request_contract || route.response_contract) field('Contract',[route.request_contract&&'Request validated',route.response_contract&&'Response constrained'].filter(Boolean).join(' · '));
  if (route.request_plugins.length || route.response_plugins.length) field('Plugins',[...new Set([...route.request_plugins,...route.response_plugins])].join(', '));
  return dl;
}
function dashboardWorkloadSetup(inventory) {
  if (!['owner', 'operator'].includes(session?.role)) return null;
  const destinations = permittedDestinations(inventory.routes);
  const allowedRoutes = new Map(inventory.agents.map(agent => [agent.name, issuableWorkloadRoutes(agent, destinations)]));
  const hasUsableKey = inventory.keys.some(key => !key.suspended &&
    key.routes.some(route => allowedRoutes.get(key.agent)?.includes(route)));
  if (hasUsableKey) return null;
  const eligible = inventory.agents.filter(agent => agent.has_key_capacity === true && allowedRoutes.get(agent.name).length)
    .map(agent => agent.name);
  if (!eligible.length) return null;

  const setup = dashboardNode('section', 'db-get-started');
  const intro = dashboardNode('div');
  intro.append(dashboardNode('h3', '', 'Connect a workload'),
    dashboardNode('p', '', 'Review allowed operations and issue a scoped workload key.'));
  setup.append(intro, button('Review workload access', () => {
    const picker = $('agent');
    if (!eligible.includes(picker.value)) {
      picker.value = eligible[0];
      renderScopes();
    }
    dashboardNavigate('keys');
  }));
  return setup;
}
function renderDashboard(inventory) {
  const root=$('dashboard-content');
  const agents=inventory.agents, routes=inventory.routes;
  const routesByName=new Map(routes.map(r=>[r.name,r]));
  const counts={auto:0,approval:0,deny:0}; let total=0;
  for (const agent of agents) for (const name of Object.keys(agent.modes)) {
    const r=routesByName.get(name);
    if (r) {counts[dashboardDecision(agent,r)]++;total++;}
  }
  const header=dashboardNode('header','db-header');
  const context=dashboardNode('div','db-context');
  const heading=dashboardNode('h2','','Policy dashboard');
  context.append(heading,dashboardNode('p','','Inspect workload access, destinations, and approval requirements.'));
  const revision=dashboardNode('span','db-revision');
  revision.append(dashboardGlyph('shield'),document.createTextNode('Policy revision '+inventory.policy_revision));
  header.append(context,revision);
  const metrics=dashboardNode('div','db-metrics');
  const suspended=agents.filter(a=>a.suspended).length;
  metrics.append(dashboardMetric('Workloads',agents.length,'users',suspended ? suspended+' suspended' : 'Configured identities'));
  metrics.append(dashboardMetric('Operations',routes.length,'routes','Named gateway routes'));
  const domains=new Set(routes.map(r=>new URL(r.destination).host));
  metrics.append(dashboardMetric('Destinations',domains.size,'link','Configured upstream hosts'));
  const hasQueue=session?.role!=='viewer';
  if (hasQueue) {
    const pending=inventory.approvals.filter(a=>!a.approved&&!a.stale_policy).length;
    const metric=dashboardMetric('Awaiting approval',pending,'stamp','Current requests');
    const action=dashboardLink('Open queue','approvals');
    metric.lastChild.replaceWith(action);
    metrics.append(metric);
  }
  const distribution=dashboardPanel('Access decisions','db-distribution');
  distribution.append(dashboardNode('p','db-panel-sub','Effective mode for each workload–operation assignment.'));
  const chart=dashboardNode('div','db-chart');
  const legend=dashboardNode('dl','db-legend');
  for(const mode of dashboardModes) {
    const term=dashboardNode('dt','db-legend-label');
    term.append(dashboardNode('span','db-dot db-dot-'+mode.key),document.createTextNode(mode.label));
    legend.append(term,dashboardNode('dd','',String(counts[mode.key])));
  }
  chart.append(dashboardRing(counts,total),legend);distribution.append(chart);
  const layers=dashboardPanel('Protection coverage','db-protections');
  layers.append(dashboardNode('p','db-panel-sub','Controls configured on named operations.'));
  function coverage(glyph,title,count) {
    const row=dashboardNode('div','db-coverage');
    const mark=dashboardNode('span','db-coverage-icon'); mark.append(dashboardGlyph(glyph));
    const meter=dashboardNode('progress','db-progress');meter.max=routes.length||1;meter.value=count;meter.setAttribute('aria-label',title);
    const info=dashboardNode('div','db-coverage-info');
    const line=dashboardNode('div','db-coverage-label');line.append(dashboardNode('span','',title),dashboardNode('strong','',count+' / '+routes.length));
    info.append(line,meter);row.append(mark,info);layers.append(row);
  }
  coverage('shield','Response contracts',routes.filter(r=>r.response_contract).length);
  coverage('cpu','Automatic model review',routes.filter(r=>agents.some(a=>a.reviewed_routes.includes(r.name)&&dashboardDecision(a,r)==='auto')).length);
  coverage('key','Gateway credentials',routes.filter(r=>r.has_credentials).length);
  const panels=dashboardNode('div','db-panels');panels.append(distribution,layers);
  const explorer=dashboardPanel('Rule explorer','db-explorer');
  const filterBar=dashboardNode('div','db-filters');
  const pick=dashboardNode('select');pick.id='db-agent';
  for (const agent of agents) pick.add(new Option(agent.name,agent.name));
  if (agents.some(a=>a.name===dashboardAgent)) pick.value=dashboardAgent;
  dashboardAgent=pick.value;
  const filter=dashboardNode('select');filter.id='db-mode';
  filter.add(new Option('All decisions',''));
  for(const m of dashboardModes) filter.add(new Option(m.label,m.key));
  filter.value=dashboardFilter;
  for(const [el,label] of [[pick,'Workload'],[filter,'Decision']]) {
    const wrapper=dashboardNode('label','db-filter',label); wrapper.append(el);filterBar.append(wrapper);
  }
  pick.addEventListener('change',()=>{dashboardAgent=pick.value;dashboardExpanded=null;dashboardLimit=8;dashboardRedraw('#db-agent');});
  filter.addEventListener('change',()=>{dashboardFilter=filter.value;dashboardExpanded=null;dashboardLimit=8;dashboardRedraw('#db-mode');});
  explorer.append(filterBar);
  const agent=agents.find(a=>a.name===dashboardAgent);
  const selected=routes.filter(r=>agent && Object.hasOwn(agent.modes,r.name) && (!dashboardFilter || dashboardDecision(agent,r)===dashboardFilter));
  if (selected.length) {
    const labels=dashboardNode('div','db-columns');labels.setAttribute('aria-hidden','true');
    for(const text of ['Operation','Destination','Decision']) labels.append(dashboardNode('span','',text));
    const items=dashboardNode('div','db-rows');
    for(const r of selected.slice(0,dashboardLimit)) {
      const decision=dashboardDecision(agent,r);
      const mode=dashboardModes.find(m=>m.key===decision);
      const detail=dashboardNode('details','db-operation');
      const summary=dashboardNode('summary','db-rule');
      const op=dashboardNode('span','db-op-name');
      op.append(dashboardNode('span','db-method',r.method),dashboardNode('strong','',r.name));
      const host=dashboardNode('span','db-host',new URL(r.destination).host);
      const tag=dashboardNode('span','db-badge db-badge-'+mode.key);
      tag.append(dashboardGlyph(mode.icon),document.createTextNode(mode.label));
      const tail=dashboardNode('span','db-outcome');tail.append(tag,dashboardGlyph('chevron'));
      summary.append(op,host,tail);detail.append(summary,dashboardDetails(agent,r,decision));
      detail.open=dashboardExpanded===r.name;
      summary.addEventListener('click',()=>{dashboardExpanded=detail.open?null:r.name;});
      items.append(detail);
    }
    explorer.append(labels,items);
    if (selected.length>dashboardLimit) {
      const more=dashboardNode('button','secondary','Show more operations');more.type='button';more.id='db-more';
      more.addEventListener('click',()=>{
        const firstNew = dashboardLimit;
        dashboardLimit += 8;
        dashboardRedraw();
        $('dashboard-content').querySelectorAll('.db-rows .db-rule')[firstNew]?.focus();
      });explorer.append(more);
    }
  } else explorer.append(dashboardNode('p','db-empty',agents.length?'No assigned operations match this decision.':'Configure a workload with at least one named operation to see its rules.'));
  const setup = dashboardWorkloadSetup(inventory);
  const content = setup ? [header, setup] : [header];
  root.replaceChildren(...content, metrics, panels, explorer);
}
