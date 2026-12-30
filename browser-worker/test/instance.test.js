import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:http';
import { createWorker, matchesWorkerInstance } from '../src/worker.js';

const header = 'x-soulsteads-worker-instance';
function local(socketPath, method, path, instance) {
  return new Promise((resolve, reject) => {
    const req = request({socketPath, method, path, headers: {
      'content-type':'application/json', ...(instance === undefined ? {} : {[header]:instance}),
    }}, res => {
      res.resume();
      res.on('end', () => resolve({status:res.statusCode, marker:res.headers[header]}));
    });
    req.on('error', reject);
    // Deliberately invalid, inert operation: never launch or interact with a browser.
    req.end(method === 'POST' ? '{"op":"fixture-invalid"}' : undefined);
  });
}

test('personal instance admission requires a single exact current marker', () => {
  const current = 'a'.repeat(64);
  assert.equal(matchesWorkerInstance(current,[current]),true);
  assert.equal(matchesWorkerInstance(current,undefined),false);
  assert.equal(matchesWorkerInstance(current,[]),false);
  assert.equal(matchesWorkerInstance(current,[current,current]),false);
  assert.equal(matchesWorkerInstance(current,['b'.repeat(64)]),false);
});

test('trusted local worker identity is stable, distinct and fails closed across replacement', async () => {
  const root = await mkdtemp(join(tmpdir(), 'worker-instance-'));
  const paths = [join(root,'first.sock'), join(root,'second.sock')];
  const workers = [];
  try {
    for (const socketPath of paths) workers.push(await createWorker({socketPath, personal:true, startUrl:''}));
    const a = await local(paths[0],'HEAD','/v1/identity');
    const b = await local(paths[1],'HEAD','/v1/identity');
    assert.equal(a.status,204);
    assert.equal(b.status,204);
    assert.match(a.marker,/^[a-f0-9]{64}$/);
    assert.match(b.marker,/^[a-f0-9]{64}$/);
    assert.notEqual(a.marker,b.marker);
    assert.deepEqual(await local(paths[0],'HEAD','/v1/identity'),a);
    assert.equal((await local(paths[0],'POST','/v1/control')).status,409);
    assert.equal((await local(paths[0],'POST','/v1/control',b.marker)).status,409);
    assert.equal((await local(paths[0],'POST','/v1/control',[a.marker,a.marker])).status,409);
    assert.equal((await local(paths[0],'POST','/v1/control',a.marker)).status,400);
    await workers[0].stop();
    workers[0] = await createWorker({socketPath:paths[0], personal:true, startUrl:''});
    const current = await local(paths[0],'HEAD','/v1/identity');
    assert.equal(current.status,204);
    assert.notEqual(current.marker,a.marker);
    assert.equal((await local(paths[0],'POST','/v1/control',a.marker)).status,409);
    assert.equal((await local(paths[0],'POST','/v1/control',current.marker)).status,400);
  } finally {
    await Promise.all(workers.map(worker => worker.stop()));
    await rm(root,{recursive:true,force:true});
  }
});
