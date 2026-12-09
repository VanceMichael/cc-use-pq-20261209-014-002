import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { Catalog } from '../src/ingest/catalog.js';
import { assess } from '../src/analysis/assess.js';
import { profile, request } from '../src/analysis/profile.js';
import { trends } from '../src/analysis/trends.js';
import { transcode } from '../src/ingest/transcode.js';
import { decodePacket } from '../src/protocol/envelope.js';
import { audit, readFile, saveProof } from '../src/archive/files.js';
import { confirmProof, encodeProof, MAX_PROOF_BYTES } from '../src/archive/proof.js';
import { makeVolume, readVolume } from '../src/archive/volume.js';
import { blockOffset,chamber,campaign,flat,frame,outer,packet,plan,ready,requestData } from './material.js';

const rules=profile(plan);
const work=request(requestData());
const original=packet();
const clean=new Catalog(chamber,campaign,[original]);
const first=assess(rules,clean,work);
assert.equal(first.accepted,true);
assert.equal(trends(first).upper?.average,360);
const body=Buffer.from(original.subarray(0,-32));
const block=blockOffset(original,1);
body[block+16]=body[block+16]!^1;
const damaged=outer(body);
const recovered=decodePacket(damaged);
assert.equal(recovered.frames.length,1);
assert.equal(recovered.faults[0]?.code,'frame-digest');
const incomplete=assess(rules,new Catalog(chamber,campaign,[damaged]),work);
assert.equal(incomplete.accepted,false);
assert.deepEqual(incomplete.losses[0]?.intervals,[{start:1000,end:1010}]);
const spare=packet([frame('lower',1,1000,flat(10,310))],11);
const repair=assess(rules,new Catalog(chamber,campaign,[spare,damaged]),work);
assert.equal(repair.accepted,true);
assert.equal(repair.pairs[0]?.sources.lower.batch,11);

const plain=transcode(original,'plain');
assert.equal(plain.comparisons.every(change=>change.newMode==='raw'),true);
const volume=readVolume(makeVolume([spare,original]));
assert.deepEqual(volume.entries.map(e=>e.batch),[10,11]);
assert.ok(volume.packets[0]?.equals(original));

const directory=await mkdtemp(tmpdir()+'/thermal-proof-');
try {
  const bytes=encodeProof(repair);
  const path=await saveProof(directory,bytes);
  const receipt=confirmProof(await readFile(path.file,MAX_PROOF_BYTES),repair);
  assert.equal(receipt.pairs.length,10);
  assert.equal((await audit(directory)).intact.length,1);
  assert.equal((await saveProof(directory,bytes)).kept,true);
  assert.equal(ready().length,2);
  process.stdout.write(JSON.stringify({
    intactFrames:recovered.frames.length, badRecord:recovered.faults[0]?.index,
    baseline:first.accepted,damaged:incomplete.accepted,recovered:repair.accepted,
    averageUpper:trends(first).upper?.average,receipt:receipt.wireDigest,
  })+'\n');
} finally {
  await rm(directory,{recursive:true,force:true});
}
