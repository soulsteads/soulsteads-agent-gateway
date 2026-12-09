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
    'check-release':read('https://releases.example.com/v1/status'),
    'promote-release':{...change('https://releases.example.com/v1/promotions'),consequential:{account:'production',operation_daily_limit:4,account_daily_limit:12}},
    'read-incidents':read('https://status.example.com/v1/incidents'),
    'rotate-deploy-key':change('https://builds.example.com/v1/keys'),
    'service-health':read('https://status.example.com/v1/health')
  };
  const credentials={service:{host:'builds.example.com',auth:{kind:'bitwarden',record:'service',socket:'/run/gateway-demo/bitwarden.sock',inject:{kind:'bearer'}}}};
  routes['build-status'].credential=routes['rotate-deploy-key'].credential='service';
  return {routes,credentials,
    agents:{'release-agent':Object.keys(routes),'status-monitor':['build-status','read-incidents','service-health'],'support-agent':['read-incidents','service-health','check-release']},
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
    browser=await chromium.launch({headless:true,executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE||undefined,args:['--no-sandbox']});
    const page=await browser.newPage({viewport:{width:1440,height:1024}});
    const errors=[];page.on('pageerror',err=>errors.push(err.message));
    await page.addInitScript({content:axe.source});await page.goto(base+'/console');
    await page.locator('#auth-panel').getByLabel('Bootstrap key').fill(setupKey);
    await page.locator('#auth-panel').getByLabel('Username',{exact:true}).fill('release-owner');
    await page.locator('#auth-panel').getByLabel('Password',{exact:true}).fill('fixture-browser-setup-only-2026');
    await page.getByRole('button',{name:'Create owner'}).click();
    await page.getByRole('heading',{name:'Policy dashboard'}).waitFor();
    const dashboard=page.locator('#dashboard');
    assert.equal(await dashboard.locator('.db-value').first().innerText(),'3');
    assert.equal(await dashboard.locator('.db-ring-label strong').innerText(),'12');
    assert.equal(await dashboard.locator('.db-rows details').count(),6);
    assert.equal(await dashboard.getByRole('progressbar',{name:'Gateway credentials'}).getAttribute('value'),'2');
    await dashboard.locator('#db-mode').selectOption('deny');
    assert.equal(await dashboard.locator('.db-rows details').count(),1);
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
    await dashboard.locator('#db-mode').selectOption('approval');
    await dashboard.getByText('promote-release',{exact:true}).click();
    await dashboard.getByText('Two distinct operators',{exact:true}).waitFor();
    await page.screenshot({path:path.join(out,'dashboard-mobile.png'),fullPage:true});
    await dashboard.getByRole('button',{name:'Open queue'}).click();
    await page.getByRole('heading',{name:'Approvals',exact:true}).waitFor();
    assert.deepEqual(errors,[]);
    console.log('Dashboard inventory counts, filtered decisions, operation controls, mobile navigation, and axe checks passed.');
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
