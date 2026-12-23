'use strict';
const {spawn}=require('node:child_process');
const {mkdtempSync,writeFileSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {randomBytes}=require('node:crypto');
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const {once}=require('node:events');

const scratch=mkdtempSync(join(tmpdir(),'gateway-enroll-'));
const boot=randomBytes(32).toString('hex');
const password='test-only-'+randomBytes(20).toString('hex');
const config=join(scratch,'gateway.json');
const bootstrapFile=join(scratch,'bootstrap-key');
const db=join(scratch,'operator.sqlite3');
// A single inert example route fulfills the configuration schema. No workload is executed.
writeFileSync(config,JSON.stringify({routes:{'fixture-read':{method:'GET',url:'https://example.com/status'}},agents:{'fixture-agent':['fixture-read']}}),{mode:0o600});
writeFileSync(bootstrapFile,boot+'\n',{mode:0o600});
const env={PATH:process.env.PATH,GATEWAY_OPERATOR_DB:db,GATEWAY_ADMIN_KEY_FILE:bootstrapFile,GATEWAY_ADMIN_BIND:'127.0.0.1:0',GATEWAY_AGENT_BIND:'127.0.0.1:0'};
const bin=resolve(process.env.GATEWAY_BIN || join(__dirname,'../target/debug/soulsteads-agent-gateway'));
let instance, browser;
const wait = ms=>new Promise(ok=>setTimeout(ok,ms));
async function start(){
  const child=spawn(bin,[config],{env,stdio:['ignore','pipe','pipe']});
  instance=child;
  let output='';
  child.stdout.on('data',buf=>output+=buf.toString());
  child.stderr.on('data',buf=>output+=buf.toString());
  for(let i=0;i<100;i++){
    if(child.exitCode!==null) throw Error('Gateway fixture exited before listener was ready: '+output.replace(/\x1b\[[0-9;]*m/g,''));
    const log=output.replace(/\x1b\[[0-9;]*m/g,'');
    const port=log.match(/admin=127\.0\.0\.1:(\d+)/)?.[1];
    if(port)return 'http://127.0.0.1:'+port;
    await wait(100);
  }
  throw Error('Gateway did not announce the admin loopback listener');
}
async function stop(){
  if(!instance || instance.exitCode!==null)return;
  const p=instance;instance=null;p.kill('SIGTERM');
  await Promise.race([once(p,'exit'),wait(2000).then(()=>{if(p.exitCode===null)p.kill('SIGKILL')})]);
}
async function pageFor(origin){
  const context=await browser.newContext();
  // No browser requests may escape the single disposable local origin.
  await context.route('**/*',route=>route.request().url().startsWith(origin+'/') ? route.continue():route.abort());
  const page=await context.newPage();
  await page.goto(origin+'/console');
  return page;
}
async function normalLogin(page,name='fixture-owner',pw=password){
  const panel=page.locator('#auth-panel');
  await panel.getByRole('heading',{name:'Sign in',exact:true}).waitFor();
  assert.equal(await panel.getByLabel('One-time enrollment code',{exact:true}).count(),0);
  await panel.getByLabel('Username',{exact:true}).fill(name);
  await panel.getByLabel('Password',{exact:true}).fill(pw);
  const response=page.waitForResponse(r=>r.url().endsWith('/v1/auth/login')&&r.request().method()==='POST');
  await panel.getByRole('button',{name:'Sign in',exact:true}).click();
  assert.equal((await response).status(),200);
  await page.locator('#identity').getByText(name+' · owner',{exact:true}).waitFor();
}
async function logout(page){
  const res=page.waitForResponse(r=>r.url().endsWith('/v1/auth/session')&&r.request().method()==='DELETE');
  await page.getByRole('button',{name:'Sign out',exact:true}).click();
  assert.equal((await res).ok(),true);
  await page.locator('#auth-panel').getByRole('heading',{name:'Sign in',exact:true}).waitFor();
  await page.getByText('Signed out.',{exact:true}).waitFor();
  assert.equal(await page.locator('#workspace').isVisible(),false);
  assert.equal(await page.locator('#auth-panel').getByLabel('Password',{exact:true}).inputValue(),'');
}
(async()=>{
  const origin=await start();
  browser=await chromium.launch({executablePath:process.env.CHROMIUM,chromiumSandbox:true,headless:true});
  const page=await pageFor(origin);
  const stale=await pageFor(origin);
  for(const candidate of [page,stale]){
    const panel=candidate.locator('#auth-panel');
    await panel.getByRole('heading',{name:'Create the first owner account',exact:true}).waitFor();
    assert.deepEqual(await panel.locator('form label span').allTextContents(),['One-time enrollment code','Username','Password']);
    assert.equal(await panel.getByLabel('One-time enrollment code',{exact:true}).inputValue(),'');
    assert.equal(await panel.getByLabel('One-time enrollment code',{exact:true}).getAttribute('type'),'password');
  }
  const panel=page.locator('#auth-panel');
  await panel.getByLabel('One-time enrollment code',{exact:true}).fill(boot);
  await panel.getByLabel('Username',{exact:true}).fill('fixture-owner');
  await panel.getByLabel('Password',{exact:true}).fill(password);
  const setup=page.waitForResponse(r=>r.url().endsWith('/v1/auth/setup')&&r.request().method()==='POST');
  await panel.getByRole('button',{name:'Create account',exact:true}).click();
  assert.equal((await setup).status(),201);
  await page.locator('#identity').getByText('fixture-owner · owner',{exact:true}).waitFor();
  assert.equal(await page.locator('body').innerText().then(t=>t.includes(boot)||t.includes(password)),false);
  // A setup tab opened before the initial owner is created must not create another owner.
  const second=stale.locator('#auth-panel');
  await second.getByLabel('One-time enrollment code',{exact:true}).fill(boot);
  await second.getByLabel('Username',{exact:true}).fill('other-fixture');
  await second.getByLabel('Password',{exact:true}).fill(password);
  const replay=stale.waitForResponse(r=>r.url().endsWith('/v1/auth/setup')&&r.request().method()==='POST');
  await second.getByRole('button',{name:'Create account',exact:true}).click();
  assert.equal((await replay).status(),409);
  await second.getByRole('heading',{name:'Sign in',exact:true}).waitFor();
  assert.equal(await second.getByLabel('One-time enrollment code',{exact:true}).count(),0);
  await stale.context().close();
  await logout(page);
  await normalLogin(page);
  await logout(page);
  await page.context().close();
  // Restart the actual service with its private persisted database.
  await stop();
  const restarted=await start();
  const reopened=await pageFor(restarted);
  await normalLogin(reopened);
  await logout(reopened);
  await reopened.context().close();
  console.log('Gateway actual compiled loopback + sandboxed Chromium: first owner created, code-first form, stale enrollment refused, logout confirmed, normal login/logout and restart persistence passed.');
})().catch(err=>{
  let message=String(err?.stack||err);
  console.error(message.replaceAll(boot,'[test-only]').replaceAll(password,'[test-only]'));
  process.exitCode=1;
}).finally(async()=>{if(browser)await browser.close();await stop();rmSync(scratch,{recursive:true,force:true})});
