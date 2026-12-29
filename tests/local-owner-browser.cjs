'use strict';

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const { mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync, statSync, rmSync } = require('node:fs');
const { spawn, spawnSync } = require('node:child_process');
const { join, resolve } = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

const directory = mkdtempSync(join(process.env.HOME, '.gateway-registration.'));
const gateway = process.env.GATEWAY_BIN || resolve(__dirname, '../target/debug/soulsteads-agent-gateway');
const path = join(directory, 'open-setup.html');
const bootstrap = randomBytes(32).toString('hex');
const password = 'fixture-' + randomBytes(24).toString('hex');
const secrets = [bootstrap, password];
writeFileSync(join(directory, 'gateway.json'), JSON.stringify({
  routes: {'fixture-read':{method:'GET',url:'https://example.com/status'}},
  agents: {'fixture-agent':['fixture-read']}
}), {mode:0o600});
writeFileSync(join(directory,'bootstrap'), bootstrap+'\n', {mode:0o600});

let service, browser;
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function stop() {
  if (service && service.exitCode === null) {
    const ended = once(service, 'exit');
    service.kill();
    await ended;
  }
}
async function start(enable, remote = false) {
  let log = '';
  const env = {
    HOME:directory, PATH:process.env.PATH, NO_COLOR:'1', RUST_LOG:'info',
    GATEWAY_ADMIN_KEY_FILE:join(directory,'bootstrap'), GATEWAY_OPERATOR_DB:join(directory,'operator.sqlite3'),
    GATEWAY_ADMIN_BIND:'127.0.0.1:0', GATEWAY_AGENT_BIND:'127.0.0.1:0'
  };
  if (enable) env.GATEWAY_LOCAL_REGISTRATION_DIR = directory;
  if (remote) env.SSH_CONNECTION = 'fixture';
  service=spawn(gateway, [join(directory,'gateway.json')], {env});
  for(const stream of [service.stdout,service.stderr]) stream.on('data',chunk=>log+=chunk);
  for(let attempt=0;attempt<300;attempt++){
    const port=log.replace(/\x1b\[[0-9;]*m/g,'').match(/admin=127\.0\.0\.1:(\d+)/)?.[1];
    if(port) return 'http://127.0.0.1:'+port;
    if(service.exitCode!==null) throw Error(log);
    await delay(50);
  }
  throw Error('Gateway did not start: '+log);
}
async function api(origin, path, options={}) {
  if (path.startsWith('/setup/open')) {
    return new Promise((resolve,reject)=>{
      const request=require('node:http').request(origin+path, {method:options.method,headers:options.headers},
        response=>{response.resume();resolve({status:response.statusCode})});
      request.on('error',reject);
      request.end(options.body?.toString());
    });
  }
  return fetch(origin+path, {redirect:'manual',...options});
}
async function verifyConditionalModes() {
  const origin=await start(true,true);
  assert.equal(existsSync(path), false);
  assert.equal((await api(origin,'/setup/open',{method:'POST'})).status,404);
  await stop();
  const existing=await start(true);
  assert.equal(existsSync(path), false);
  assert.equal((await api(existing,'/setup/open',{method:'POST'})).status,404);
  await stop();
  rmSync(join(directory,'operator.sqlite3'));
}

function verifyAppDispatch(origin) {
  if (process.platform !== 'linux') return;
  const port = new URL(origin).port;
  const different = String(Number(port) === 65535 ? 65534 : Number(port) + 1);
  const bin = join(directory, '.soulsteads/bin');
  const config = join(directory, 'config');
  const productConfig = join(directory, '.soulsteads/gateway');
  const preference = join(productConfig, 'desktop.port');
  mkdirSync(bin, {recursive:true,mode:0o700});
  mkdirSync(productConfig, {mode:0o700});
  mkdirSync(join(config,'soulsteads/desktop'), {recursive:true,mode:0o700});
  writeFileSync(join(config,'soulsteads/desktop/gateway.port'),'invalid legacy preference\n',{mode:0o600});
  writeFileSync(join(bin,'soulsteads-gateway-desktop'),
    '#!/bin/sh\nexit 93\n', {mode:0o700});

  const launch = (...args) => {
    const launched = spawnSync(gateway, ['app', ...args], {
      timeout: 5000, encoding: 'utf8',
      env: {HOME:directory, DISPLAY:':99', XDG_CONFIG_HOME:config, GATEWAY_LOCAL_REGISTRATION_DIR:directory},
    });
    assert.equal(launched.status,0,launched.stderr);
    return launched.stdout.trim().split('\n');
  };
  const guidance = (p, pending = false) => [
    'Native desktop is not included in this headless build.',
    `Browser URL when Gateway console is running: http://127.0.0.1:${p}/console`,
    ...(pending ? [`Private setup launcher: ${path}`] : []),
  ];
  const launchSetup = guidance(port, true);
  assert.deepEqual(launch(),launchSetup);
  assert.deepEqual(launch('--open-setup',path),launchSetup);
  assert.deepEqual(launch('--port',different),guidance(different));
  writeFileSync(preference,different+'\n',{mode:0o600});
  assert.deepEqual(launch(),guidance(different));
  assert.deepEqual(launch('--port',port),launchSetup);
  const mismatch = spawnSync(gateway, ['app', '--port', different, '--open-setup', path], {
    timeout: 5000, encoding: 'utf8',
    env: {HOME:directory, DISPLAY:':99', XDG_CONFIG_HOME:config, GATEWAY_LOCAL_REGISTRATION_DIR:directory},
  });
  assert.notEqual(mismatch.status,0);
  assert.equal(mismatch.stdout,'');
  rmSync(preference);
  console.log('Gateway app passed pending setup, explicit port and desktop preference selection.');
}

(async()=>{
  await verifyConditionalModes();
  const origin=await start(true);
  assert.equal(statSync(path).mode & 0o777,0o600);
  const source=readFileSync(path,'utf8');
  assert.match(source,/form method="post"/);
  verifyAppDispatch(origin);
  const ticket=source.match(/name="ticket" value="([a-f0-9]{64})"/)[1];
  secrets.push(ticket);
  assert.notEqual(ticket,bootstrap);
  const anchor={origin:'null','content-type':'application/x-www-form-urlencoded'};
  const post={method:'POST',headers:anchor,body:new URLSearchParams({ticket})};
  for (const [suffix,headers] of [
    ['?ignored=1',anchor], ['',{...anchor,origin:origin}], ['',{...anchor,'x-forwarded-for':'127.0.0.1'}],
  ]) {
    assert.equal((await api(origin,'/setup/open'+suffix,{...post,headers})).status,403);
    assert.equal(existsSync(path),true);
  }
  assert.equal((await api(origin,'/setup/open',{...post,body:'ticket=wrong'})).status,410);
  assert.equal(existsSync(path),true);
  assert.equal((await api(origin,'/v1/auth/local-setup',{
    method:'POST', headers:{origin,'content-type':'application/json',authorization:'Bearer '+ticket},
    body:JSON.stringify({username:'fixture-owner',password}),
  })).status,401);
  const direct=await api(origin,'/v1/auth/status');
  assert.equal((await direct.json()).local_setup,true);

  browser=await chromium.launch({executablePath:process.env.CHROMIUM,chromiumSandbox:process.env.CHROMIUM_NO_SANDBOX!=='1'});
  const page=await browser.newPage({viewport:{width:390,height:820}});
  const missing=await page.goto(origin+'/console');
  assert.equal(missing.headers()['x-soulsteads-product'],'gateway');
  await page.getByRole('heading',{name:'Finish local owner setup'}).waitFor();
  const landing=page.waitForResponse(response=>response.url()===origin+'/setup/open');
  await page.goto(pathToFileURL(path).href,{waitUntil:'domcontentloaded'}).catch(error=>{
    if(!error.message.includes('ERR_ABORTED')) throw error;
  });
  const response=await landing;
  assert.equal(response.status(),200);
  assert.equal(response.headers()['set-cookie'],undefined);
  assert.equal(response.headers()['x-soulsteads-product'],'gateway');
  assert.match(response.headers()['cache-control'],/no-store/);
  const html=await response.text();
  assert.equal(html.includes(ticket),false);
  const grant=html.match(/name="soulsteads-local-registration" content="([a-f0-9]{64})"/)[1];
  secrets.push(grant);
  assert.equal(existsSync(path),false);
  assert.equal((await (await api(origin,'/v1/auth/status')).json()).mode,'setup');
  assert.equal((await api(origin,'/v1/console/inventory')).status,401);
  assert.equal((await api(origin,'/v1/console/inventory',{headers:{authorization:'Bearer '+grant}})).status,401);
  assert.equal((await api(origin,'/v1/auth/local-setup',{
    method:'POST', headers:{origin:'null','content-type':'application/json',authorization:'Bearer '+grant},
    body:JSON.stringify({username:'fixture-owner',password}),
  })).status,401);
  assert.equal((await api(origin,'/setup/open',post)).status,410);
  await page.getByRole('heading',{name:'Create the first owner account'}).waitFor();
  assert.equal(await page.getByLabel('One-time enrollment code').count(),0);
  assert.equal(await page.locator('#auth-panel [autocomplete="username"]').evaluate(node=>node===document.activeElement),true);
  if (process.env.AUDIT_DIR) await page.screenshot({path:join(process.env.AUDIT_DIR,'gateway-local-registration.png')});
  await page.locator('#auth-panel').getByLabel('Username',{exact:true}).fill('fixture-owner');
  await page.locator('#auth-panel').getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Create account'}).press('Enter');
  await page.locator('#identity').getByText('fixture-owner · owner',{exact:true}).waitFor();
  assert.equal((await (await api(origin,'/v1/auth/status')).json()).mode,'login');
  await stop();
  const relocated=await start(true);
  assert.equal(existsSync(path),false);
  assert.equal((await (await api(relocated,'/v1/auth/status')).json()).mode,'login');
  assert.equal((await api(relocated,'/setup/open',post)).status,404);
  console.log('Gateway fresh local registration passed browser-first setup, SSH and existing-store refusal, header/proxy refusal, one-use handoff, no authority on landing, verified owner creation and restart.');
})().catch(error=>{
  let message=error.stack;
  for (const secret of secrets) message=message.replaceAll(secret,'[redacted]');
  console.error(message);
  process.exitCode=1;
}).finally(async()=>{
  if(browser) await browser.close();
  await stop();
  rmSync(directory,{recursive:true});
});
