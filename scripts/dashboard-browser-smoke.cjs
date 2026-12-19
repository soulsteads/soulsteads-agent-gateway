#!/usr/bin/env node
'use strict';
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const {mkdtemp,mkdir,writeFile,rm} = require('node:fs/promises');
const net = require('node:net');
const {tmpdir} = require('node:os');
const path = require('node:path');
const {chromium} = require('playwright');
const axe = require('axe-core');

async function port() {
  const server=net.createServer();
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const result=server.address().port;
  await new Promise(resolve=>server.close(resolve));
  return result;
}
function config() {
  const read = url=>({method:'GET',url,data_policy:{response:{status:['ready','pending']}}});
  const change = url=>({method:'POST',url,approval:'required',data_policy:{request:{environment:['production']},response:{accepted:[true]}}});
  const routes={
    'build-status':read('https://builds.example.com/v1/status'),
    'check-release':read('https://reports.example.com/v1/status'),
    'promote-release':{...change('https://releases.example.com/v1/promotions'),consequential:{account:'production',operation_daily_limit:4,account_daily_limit:12}},
    'read-incidents':read('https://status.example.com/v1/incidents'),
    'rotate-deploy-key':change('https://builds.example.com/v1/keys'),
    'service-health':read('https://status.example.com/v1/health')
  };
  const credentials={service:{host:'builds.example.com',auth:{kind:'bitwarden',record:'service',socket:'/run/gateway-demo/bitwarden.sock',inject:{kind:'bearer'}}}};
  routes['build-status'].credential=routes['rotate-deploy-key'].credential='service';
  return {routes,credentials,domains:{deny:['reports.example.com']},
    agents:{'release-agent':Object.keys(routes),'status-monitor':['build-status','read-incidents','service-health'],'support-agent':['read-incidents','service-health','check-release']},
    agent_limits:Object.fromEntries(['release-agent','status-monitor','support-agent'].map(name=>[name,{max_keys:1}])),
    agent_modes:{'release-agent':{'rotate-deploy-key':'deny'},'support-agent':{'check-release':'deny','read-incidents':'approval'}},
    decision_model:{endpoint:'http://127.0.0.1:1/v1/chat/completions',model:'fixture'},
    agent_reviews:{'release-agent':{'check-release':{deny_on:['confidential']},'service-health':{deny_on:['confidential']}}}};
}
async function audit(page) {
  const result=await page.evaluate(async()=>window.axe.run(document));
  assert.deepEqual(result.violations.map(item=>[item.id,item.nodes.map(n=>n.target)]),[]);
}
async function main() {
  const [exe,out]=process.argv.slice(2);
  if (!exe||!out) throw Error('Usage: dashboard-browser-smoke.cjs BINARY OUTPUT_DIRECTORY');
  const dir=await mkdtemp(path.join(tmpdir(),'gateway-dashboard-'));
  let child,browser;
  try {
    const cfg=path.join(dir,'config.json');await writeFile(cfg,JSON.stringify(config()));
    const [http,agent]=await Promise.all([port(),port()]);
    const base='http://127.0.0.1:'+http;
    const setupKey=randomBytes(32).toString('hex');
    child=spawn(path.resolve(exe),[cfg],{stdio:['ignore','ignore','inherit'],env:{...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('GATEWAY_'))),GATEWAY_ADMIN_KEY:setupKey,GATEWAY_ADMIN_BIND:'127.0.0.1:'+http,GATEWAY_AGENT_BIND:'127.0.0.1:'+agent,GATEWAY_OPERATOR_DB:path.join(dir,'state.sqlite')}});
    for(let i=0;i<100;i++){
      if(child.exitCode!==null)throw Error('Gateway did not start');
      try{if((await fetch(base+'/healthz')).ok)break;}catch{}
      await new Promise(resolve=>setTimeout(resolve,50));
    }
    browser=await chromium.launch({headless:true,executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE||undefined,chromiumSandbox:true});
    const page=await browser.newPage({viewport:{width:1440,height:1024}});
    const errors=[];page.on('pageerror',err=>errors.push(err.message));
    await page.addInitScript({content:axe.source});await page.goto(base+'/console');
    await page.locator('#auth-panel').getByLabel('Bootstrap key').fill(setupKey);
    await page.locator('#auth-panel').getByLabel('Username',{exact:true}).fill('release-owner');
    await page.locator('#auth-panel').getByLabel('Password',{exact:true}).fill('fixture-browser-setup-only-2026');
    const setupResponse=page.waitForResponse(response=>response.url()===base+'/v1/auth/setup');
    await page.getByRole('button',{name:'Create owner'}).click();
    const owner=await setupResponse;
    assert.equal(owner.status(),201);
    const {token}=await owner.json();
    const request=(route,method,body,as=token)=>fetch(base+route,{
      method,headers:{Authorization:'Bearer '+as,'Content-Type':'application/json'},
      body:JSON.stringify(body)
    });
    await page.getByRole('heading',{name:'Policy dashboard'}).waitFor();
    const dashboard=page.locator('#dashboard');
    assert.equal(await dashboard.locator('.db-value').first().innerText(),'3');
    assert.equal(await dashboard.locator('.db-ring-label strong').innerText(),'12');
    assert.equal(await dashboard.locator('.db-rows details').count(),6);
    assert.equal(await dashboard.getByRole('progressbar',{name:'Gateway credentials'}).getAttribute('value'),'2');
    await dashboard.locator('#db-mode').selectOption('deny');
    assert.equal(await dashboard.locator('.db-rows details').count(),2);
    await dashboard.getByText('rotate-deploy-key',{exact:true}).click();
    await dashboard.getByText('Operation denied',{exact:true}).waitFor();
    await dashboard.locator('#db-agent').selectOption('status-monitor');
    await dashboard.getByText('No assigned operations match this decision.').waitFor();
    await dashboard.locator('#db-agent').selectOption('release-agent');
    await dashboard.locator('#db-mode').selectOption('');
    await dashboard.getByText('promote-release',{exact:true}).click();
    await dashboard.getByText('Two distinct operators',{exact:true}).waitFor();
    await dashboard.getByText('promote-release',{exact:true}).click();
    await page.getByRole('link',{name:'Dashboard',exact:true}).click();
    await page.mouse.move(0,0);
    await page.locator('#dashboard h2').focus();
    await page.locator('#dashboard h2').evaluate(h=>h.blur());
    await audit(page);await mkdir(out,{recursive:true});
    await page.screenshot({path:path.join(out,'operator-console.png')});
    await page.setViewportSize({width:320,height:800});await audit(page);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.evaluate(()=>window.scrollTo(0,0));
    const workloadSetup = dashboard.getByRole('button',{name:'Review workload access',exact:true});
    assert(await workloadSetup.isVisible());
    const actionBox = await workloadSetup.boundingBox();
    assert(actionBox && actionBox.y >= 0 && actionBox.y + actionBox.height <= 800);
    await workloadSetup.focus();
    await page.keyboard.press('Enter');
    await page.locator('#keys h2:focus').waitFor();
    await page.getByRole('heading',{name:'Issue a key',exact:true}).waitFor();
    await page.goBack();
    await dashboard.getByRole('heading',{name:'Policy dashboard',exact:true}).waitFor();
    await dashboard.locator('#db-mode').selectOption('approval');
    await dashboard.getByText('promote-release',{exact:true}).click();
    await dashboard.getByText('Two distinct operators',{exact:true}).waitFor();
    await page.screenshot({path:path.join(out,'dashboard-mobile.png'),fullPage:true});

    const issuer={username:'key-issuer',password:randomBytes(32).toString('hex')};
    assert.equal((await request('/v1/users','POST',{...issuer,role:'operator'})).status,201);
    const login=await request('/v1/auth/login','POST',issuer);
    assert.equal(login.status,200);
    const {token:issuerToken}=await login.json();
    const refresh=page.getByRole('button',{name:'Refresh inventory',exact:true});
    const inventory=async()=>{
      const response=await request('/v1/console/inventory','GET');
      assert.equal(response.status,200);
      return response.json();
    };
    const keyRequest=(agent,route,as)=>request('/v1/keys','POST',{agent,routes:[route],ttl_seconds:120},as);
    const seedKey=async(agent,route,as)=>{
      const response=await keyRequest(agent,route,as);
      assert.equal(response.status,201);
      return (await response.json()).id;
    };
    const blockedId=await seedKey('release-agent','check-release');
    const mixed=await inventory();
    assert.equal(mixed.routes.find(route=>route.name==='check-release').domain_allowed,false);
    assert.deepEqual(mixed.keys.map(key=>[key.id,key.agent,key.routes,key.suspended]),[[blockedId,'release-agent',['check-release'],false]]);
    const blocked=await keyRequest('release-agent','read-incidents');
    assert.equal(blocked.status,429);
    await refresh.click();
    await page.locator('#key-list').getByText(`release-agent · ${blockedId}`,{exact:true}).waitFor({state:'attached'});
    assert.equal(await page.locator('#agent').inputValue(),'release-agent');
    await workloadSetup.click();
    await page.locator('#keys h2:focus').waitFor();
    await page.locator('#scopes input[value="read-incidents"]').check();
    const [admitted]=await Promise.all([
      page.waitForResponse(res=>res.url()===base+'/v1/keys'&&res.request().method()==='POST'),
      page.getByRole('button',{name:'Issue key',exact:true}).click()
    ]);
    const chosen=admitted.request().postDataJSON();
    console.log(`Mixed capacity: release-agent control=${blocked.status}; browser selected ${chosen.agent}, POST=${admitted.status()}.`);
    assert.equal(admitted.status(),201,'shortcut must issue the allowed scope on a workload with capacity');
    assert.equal(chosen.agent,'status-monitor');
    assert.deepEqual(chosen.routes,['read-incidents']);
    const {id:mixedId}=await admitted.json();
    await page.locator('#key-list').getByText(`status-monitor · ${mixedId}`,{exact:true}).waitFor({state:'attached'});
    assert.deepEqual((await inventory()).keys.find(key=>key.id===mixedId)?.routes,['read-incidents']);
    assert.deepEqual(mixed.agents.map(agent=>[agent.name,agent.has_key_capacity]),[['release-agent',false],['status-monitor',true],['support-agent',true]]);
    await page.goBack();
    await dashboard.getByRole('heading',{name:'Policy dashboard',exact:true}).waitFor();
    assert.equal(await workloadSetup.count(),0,'a usable key at capacity still satisfies setup');
    assert.equal((await request('/v1/keys/'+mixedId,'DELETE')).status,204);
    await refresh.click();
    await workloadSetup.waitFor({state:'visible'});

    // Suspended keys are unusable but still occupy slots in server admission.
    const statusId=await seedKey('status-monitor','read-incidents',issuerToken);
    const supportId=await seedKey('support-agent','read-incidents',issuerToken);
    assert.equal((await request('/v1/identities/operator/key-issuer','PUT',{suspended:true})).status,204);
    const full=await inventory();
    assert.equal(full.keys.length,3);
    assert(full.keys.find(key=>key.id===statusId)?.suspended);
    assert(full.keys.find(key=>key.id===supportId)?.suspended);
    assert(full.keys.some(key=>key.id===blockedId));
    for (const agent of full.agents) {
      assert.equal(agent.has_key_capacity,false);
      assert.equal((await keyRequest(agent.name,'read-incidents')).status,429);
    }
    await refresh.click();
    await page.locator('#key-list').getByText(`support-agent · ${supportId}`,{exact:true}).waitFor({state:'attached'});
    assert.equal(await workloadSetup.count(),0,'no shortcut when every workload lacks key capacity');
    await page.setViewportSize({width:1440,height:1024});
    await page.getByRole('link',{name:'Workload keys',exact:true}).click();
    await page.locator('#agent').selectOption('release-agent');
    assert.equal(await page.locator('#scopes input[value="check-release"]').count(),0);
    page.once('dialog',dialog=>dialog.accept());
    const [revoked]=await Promise.all([
      page.waitForResponse(res=>res.url()===base+'/v1/keys/'+blockedId&&res.request().method()==='DELETE'),
      page.locator('#key-list li').filter({hasText:`release-agent · ${blockedId}`}).getByRole('button',{name:'Revoke',exact:true}).click()
    ]);
    assert.equal(revoked.status(),204);
    const reopened=await inventory();
    assert(!reopened.keys.some(key=>key.id===blockedId));
    assert.equal(reopened.agents.find(agent=>agent.name==='release-agent').has_key_capacity,true);
    await page.getByRole('link',{name:'Dashboard',exact:true}).click();
    await workloadSetup.waitFor({state:'visible'});
    console.log('No eligible workload: three POSTs returned 429; manual revocation returned 204 and restored the shortcut.');
    for (const id of [statusId,supportId]) assert.equal((await request('/v1/keys/'+id,'DELETE')).status,204);
    assert.equal((await request('/v1/identities/operator/key-issuer','PUT',{suspended:false})).status,204);
    assert.equal((await inventory()).keys.length,0);

    const resumed=await request('/v1/auth/login','POST',issuer);
    assert.equal(resumed.status,200);
    const {token:resumedToken}=await resumed.json();
    const issued=await request('/v1/keys','POST',{agent:'release-agent',routes:['build-status'],ttl_seconds:120},resumedToken);
    assert.equal(issued.status,201);
    const {id}=await issued.json();
    await refresh.click();
    await workloadSetup.waitFor({state:'hidden'});

    // Exercise the console edge case where no destination is permitted at all.
    const inventoryRoute = '**/v1/console/inventory';
    await page.route(inventoryRoute, async route => {
      const response = await route.fetch();
      const inventory = await response.json();
      assert(inventory.keys.some(key => key.id === id && key.routes.includes('build-status')));
      inventory.policy_revision = 72;
      for (const item of inventory.routes) item.domain_allowed = false;
      inventory.keys = [];
      await route.fulfill({response,json:inventory});
    });
    try {
      await refresh.click();
      await dashboard.getByText('Policy revision 72',{exact:true}).waitFor();
      assert.equal(await workloadSetup.count(),0,'no allowed destination means no setup shortcut even with no keys');
    } finally {
      await page.unroute(inventoryRoute);
    }
    await refresh.click();
    await dashboard.getByText('Policy revision 0',{exact:true}).waitFor();
    assert.equal((await request('/v1/identities/operator/key-issuer','PUT',{suspended:true})).status,204);
    await refresh.click();
    await workloadSetup.waitFor({state:'visible'});
    assert.equal((await request('/v1/identities/operator/key-issuer','PUT',{suspended:false})).status,204);
    await refresh.click();
    await workloadSetup.waitFor({state:'hidden'});
    assert.equal((await request('/v1/identities/workload/release-agent','PUT',{suspended:true})).status,204);
    await refresh.click();
    await workloadSetup.waitFor({state:'visible'});
    await workloadSetup.click();
    await page.locator('#keys h2:focus').waitFor();
    assert.equal(await page.locator('#agent').inputValue(),'status-monitor');
    assert.equal(await page.getByRole('button',{name:'Issue key',exact:true}).isEnabled(),true);
    await page.goBack();
    await dashboard.getByRole('heading',{name:'Policy dashboard',exact:true}).waitFor();
    assert.equal((await request('/v1/rules','PUT',{revision:0,default:{mode:'allowlist',rules:[]},agents:{}})).status,200);
    assert.equal((await request('/v1/keys/'+id,'DELETE')).status,204);
    await refresh.click();
    await workloadSetup.waitFor({state:'hidden'});

    await dashboard.getByRole('button',{name:'Open queue'}).click();
    await page.getByRole('heading',{name:'Approvals',exact:true}).waitFor();
    assert.deepEqual(errors,[]);
    console.log('Dashboard inventory counts, filtered decisions, operation controls, mobile setup eligibility, and axe checks passed.');
  } finally {
    await browser?.close();
    if(child && child.exitCode===null && child.signalCode===null){
      const done=new Promise(resolve=>child.once('exit',resolve));
      child.kill();await done;
    }
    await rm(dir,{recursive:true,force:true});
  }
}
main().catch(err=>{console.error(err);process.exitCode=1});
