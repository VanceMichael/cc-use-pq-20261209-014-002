import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdir, mkdtemp, readFile as fsRead, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execute } from '../src/main.js';
import { audit, readFile, saveProof, writeOnce } from '../src/archive/files.js';
import { encodeProof } from '../src/archive/proof.js';
import { Catalog } from '../src/ingest/catalog.js';
import { assess } from '../src/analysis/assess.js';
import { profile, request } from '../src/analysis/profile.js';
import { sha } from '../src/input.js';
import { campaign, chamber, flat, frame, packet, plan, ready, requestData } from '../examples/material.js';

async function root(t:{after(fn:()=>Promise<void>):void}) {
  const dir=await mkdtemp(join(tmpdir(),'thermal-archive-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  return dir;
}

function proof(wire=packet()) {
  return encodeProof(assess(profile(plan),new Catalog(chamber,campaign,[wire]),request(requestData())));
}

test('repeat concurrent writes retain one durable proof under its byte identity',async t=>{
  const dir=await root(t);
  const wire=proof();
  const [a,b,c]=await Promise.all([saveProof(dir,wire),saveProof(dir,wire),saveProof(dir,wire)]);
  assert.equal([a,b,c].filter(x=>x.kept).length,2);
  assert.equal(a.file,b.file);
  const filename=sha(wire)+'.tcx';
  assert.deepEqual(await readdir(dir),[filename]);
  assert.deepEqual(await audit(dir),{intact:[filename],damaged:[],unfinished:0});
  assert.ok((await fsRead(a.file)).equals(wire));
});

test('a changed archive cannot be overwritten by another receipt with the same path',async t=>{
  const dir=await root(t);
  const bytes=proof();
  const saved=await saveProof(dir,bytes);
  const changed=Buffer.from(bytes);
  changed[5]=3;
  await writeFile(saved.file,changed);
  await mkdir(join(dir,'.incoming-old'));
  await assert.rejects(saveProof(dir,bytes),/different bytes/);
  const listed=await audit(dir);
  assert.equal(listed.unfinished,1);
  assert.equal(listed.intact.length,0);
  assert.equal(listed.damaged.length,1);
  assert.ok((await fsRead(saved.file)).equals(changed));
});

test('audit recognizes moved proof bytes, symlink paths and unrelated files',async t=>{
  const dir=await root(t);
  const result=await saveProof(dir,proof());
  const corrupt=join(dir,'0'.repeat(64)+'.tcx');
  await rename(result.file,corrupt);
  await symlink(corrupt,result.file);
  await writeFile(join(dir,'notes.txt'),'operator check');
  const observed=await audit(dir);
  assert.equal(observed.intact.length,0);
  assert.equal(observed.damaged.length,2);
  assert.ok(observed.damaged.some(x=>x.reason.includes('name and bytes')));
  await assert.rejects(readFile(result.file,1024*1024),{code:'ELOOP'});
  await assert.rejects(readFile(dir,1024),/regular file/);
  await assert.rejects(writeOnce(dir,'../desk',Buffer.of(0)),/invalid archive filename/);
});

test('read budgets count bytes and an empty file never becomes a valid packet',async t=>{
  const dir=await root(t);
  const file=join(dir,'small');
  await writeFile(file,Buffer.of(1,2,3));
  assert.ok((await readFile(file,3)).equals(Buffer.of(1,2,3)));
  await assert.rejects(readFile(file,2),/byte limit/);
  await writeFile(file,Buffer.alloc(0));
  assert.equal((await readFile(file,0)).length,0);
  await assert.rejects(execute('inspect',[file]),/outer packet marker/);
});

test('public archive and replay commands operate through trial and request files',async t=>{
  const dir=await root(t);
  const casePath=join(dir,'case.json'), req=join(dir,'request.json'), raw=join(dir,'trial.tcb');
  await writeFile(raw,packet());
  await writeFile(casePath,JSON.stringify({profile:plan,packets:['trial.tcb']}));
  await writeFile(req,JSON.stringify(requestData()));
  const a=await execute('assess',[casePath,req]);
  assert.equal(a.denied,false);
  const trend=await execute('trend',[casePath,req]);
  assert.equal((trend.output as {observed:number}).observed,10);
  const output=await execute('export',[casePath,req,join(dir,'proofs')]);
  const file=(output.output as {file:string}).file;
  const replay=await execute('verify',[file,casePath]);
  assert.equal((replay.output as {replayed:boolean}).replayed,true);
  const plain=await execute('verify',[file]);
  assert.equal((plain.output as {replayed:boolean}).replayed,false);
  const partial=packet([ready()[0]!]);
  await writeFile(raw,partial);
  const denied=await execute('export',[casePath,req,join(dir,'proofs')]);
  assert.equal(denied.denied,true);
  assert.equal((await readdir(join(dir,'proofs'))).length,1);
  await assert.rejects(execute('verify',[file,casePath]),/do not reproduce/);
});

test('transcode and transport CLI preserve distinct original and rewritten identities',async t=>{
  const dir=await root(t);
  const a=join(dir,'a.tcb'), b=join(dir,'b.tcb');
  await writeFile(a,packet());
  await writeFile(b,packet([frame('lower',2,1010,flat(10,330))],11));
  const plain=await execute('rewrite',[a,'plain',join(dir,'converted')]);
  const summary=plain.output as {bytes:number; file:string};
  assert.ok(summary.bytes>(await fsRead(a)).length);
  const volume=await execute('volume',[join(dir,'volumes'),a,b]);
  const seen=await execute('inspect-volume',[(volume.output as {file:string}).file]);
  assert.deepEqual((seen.output as {entries:{batch:number}[]}).entries.map(x=>x.batch),[10,11]);
  await assert.rejects(execute('volume',[join(dir,'volumes'),a,summary.file]),/same volume batch/);
  await assert.rejects(execute('rewrite',[a,'unknown',dir]),/unknown rewrite policy/);
  await assert.rejects(execute('verify',[]),/incorrect arguments/);
});

test('failed export cannot mask ambiguous readings by silently choosing a new probe batch',async t=>{
  const dir=await root(t);
  const input=join(dir,'base.tcb'), another=join(dir,'overlap.tcb');
  const config=join(dir,'case.json'), req=join(dir,'request.json');
  await writeFile(input,packet());
  await writeFile(another,packet([frame('upper',7,1004,[390,391])],11));
  await writeFile(config,JSON.stringify({profile:plan,packets:['base.tcb','overlap.tcb']}));
  await writeFile(req,JSON.stringify(requestData('handoff')));
  const a=await execute('export',[config,req,join(dir,'sealed')]);
  assert.equal(a.denied,true);
  assert.deepEqual((a.output as {losses:unknown[]}).losses,[
    {probe:'upper',code:'conflict',intervals:[{start:1004,end:1006}]},
  ]);
  await assert.rejects(readdir(join(dir,'sealed')),{code:'ENOENT'});
  await writeFile(req,JSON.stringify(requestData('review')));
  const b=await execute('export',[config,req,join(dir,'sealed')]);
  assert.equal(b.denied,undefined);
  assert.equal((await readdir(join(dir,'sealed'))).length,1);
});
