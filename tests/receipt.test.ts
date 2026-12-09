import assert from 'node:assert/strict';
import test from 'node:test';
import { assess } from '../src/analysis/assess.js';
import { profile, request } from '../src/analysis/profile.js';
import { Catalog } from '../src/ingest/catalog.js';
import { encodeProof, confirmProof, inspectProof, MAX_PROOF_BYTES } from '../src/archive/proof.js';
import { makeVolume, readVolume } from '../src/archive/volume.js';
import { jsonText, sha } from '../src/input.js';
import { campaign, chamber, flat, frame, outer, packet, plan, requestData, ready } from '../examples/material.js';

function matrix(wire=packet(),kind:'handoff'|'review'='handoff') {
  const source=new Catalog(chamber,campaign,[wire]);
  return assess(profile(plan),source,request(requestData(kind)));
}

test('proof binds ordered sensor readings and two traceable physical origins per row',()=>{
  const a=matrix();
  const bytes=encodeProof(a);
  const received=inspectProof(bytes);
  assert.equal(received.wireDigest,sha(bytes));
  assert.equal(received.source,a.source);
  assert.equal(received.profile,a.profile);
  assert.deepEqual(received.request,a.request);
  assert.deepEqual(received.pairs,a.pairs);
  assert.equal(received.pairs.at(-1)?.minute,1009);
  assert.notEqual(received.pairs[0]?.sources.upper.frame,received.pairs[0]?.sources.lower.frame);
  assert.deepEqual(confirmProof(bytes,a),received);
  assert.throws(()=>confirmProof(bytes,{...a,source:'a'.repeat(64)}),/do not reproduce/);
});

test('a review proof retains uncovered and contradictory readings without inventing measurements',()=>{
  const partial=packet([frame('upper',1,1000,flat(10,350)),frame('lower',1,1003,flat(7,310))]);
  const review=matrix(partial,'review');
  const handoff=matrix(partial);
  const sealed=inspectProof(encodeProof(review));
  assert.equal(sealed.request.purpose,'review');
  assert.equal(sealed.pairs.length,7);
  assert.equal(sealed.pairs[0]?.minute,1003);
  assert.deepEqual(sealed.losses,[{probe:'lower',code:'gap',intervals:[{start:1000,end:1003}]}]);
  assert.equal(sealed.pairs[0]?.sources.lower.index,0);
  assert.equal(sealed.pairs[0]?.sources.upper.index,3);
  assert.throws(()=>encodeProof(handoff),/must be accepted/);
  assert.throws(()=>encodeProof({...review,accepted:true,pairs:[]}),/number of measured pairs/);
});

test('binary proof rejects oversized, short, reordered or invalid record shapes',()=>{
  const full=encodeProof(matrix());
  assert.throws(()=>inspectProof(Buffer.alloc(MAX_PROOF_BYTES+1)),/signature|budget/);
  assert.throws(()=>inspectProof(full.subarray(0,11)),/signature/);
  assert.throws(()=>inspectProof(full.subarray(0,-1)),/byte count/);
  const mod=Buffer.from(full.subarray(0,-32));
  const pos=12+mod.readUInt32LE(6);
  mod.writeUInt32LE(1005,pos);
  assert.throws(()=>inspectProof(outer(mod)),/row position/);
  mod.writeUInt32LE(1000,pos);
  mod[pos+8]=7;
  assert.throws(()=>inspectProof(outer(mod)),/row position/);
  mod[pos+8]=0;
  mod.writeUInt16LE(256,pos+11);
  assert.throws(()=>inspectProof(outer(mod)),/source sample reference/);
});

test('outer proof digest alone cannot excuse unpaired evidence or undeclared intervals',()=>{
  const full=encodeProof(matrix());
  const body=Buffer.from(full.subarray(0,-32));
  const metaLen=body.readUInt32LE(6);
  const pos=12+metaLen;
  body.writeUInt16LE(body.readUInt16LE(pos+9),pos+13);
  assert.throws(()=>inspectProof(outer(body)),/separate probe/);
  const meta=JSON.parse(full.subarray(12,pos).toString('utf8'));
  meta.excluded=[{start:1003,end:1005}];
  const b=Buffer.from(jsonText(meta));
  const head=Buffer.from(full.subarray(0,12));
  head.writeUInt32LE(b.length,6);
  const forged=outer(Buffer.concat([head,b,full.subarray(pos,-32)]));
  assert.throws(()=>inspectProof(forged),/stated measurement scope/);
  const damaged=Buffer.from(full);
  damaged[damaged.length-1]=damaged[damaged.length-1]!^2;
  assert.throws(()=>inspectProof(damaged),/digest mismatch/);
});

test('volume preserves original byte identity and canonical order across repeated source files',()=>{
  const a=packet();
  const b=packet([frame('lower',2,1010,[291])],11);
  const made=makeVolume([b,a,b]);
  const volume=readVolume(made);
  assert.equal(volume.digest,sha(made));
  assert.equal(volume.chamber,chamber);
  assert.equal(volume.campaign,campaign);
  assert.deepEqual(volume.entries.map(x=>[x.batch,x.offset]),[[10,0],[11,a.length]]);
  assert.ok(volume.packets[0]?.equals(a));
  assert.ok(volume.packets[1]?.equals(b));
  assert.ok(makeVolume([a,b]).equals(made));
  assert.throws(()=>makeVolume([a,packet(ready(),10,{campaign:'swapped'})]),/trial identity/);
  assert.throws(()=>makeVolume([a,packet([frame('lower',2,1010,[291])],10)]),/same volume batch/);
});

test('volume rejects noncanonical directories even with a coherent outer digest',()=>{
  const volume=makeVolume([packet()]);
  assert.throws(()=>readVolume(volume.subarray(0,-40)),/digest|directory/);
  const metaLen=volume.readUInt32LE(6);
  const index=12+metaLen;
  const meta=JSON.parse(volume.subarray(12,index).toString('utf8'));
  const header=Buffer.from(volume.subarray(0,12));
  const build=(meta:object)=>{
    const next=Buffer.from(jsonText(meta));
    header.writeUInt32LE(next.length,6);
    return outer(Buffer.concat([header,next,volume.subarray(index,-32)]));
  };
  meta.entries[0].offset=1;
  assert.throws(()=>readVolume(build(meta)),/boundaries/);
  meta.entries[0].offset=0;
  meta.entries[0].batch=99;
  assert.throws(()=>readVolume(build(meta)),/identity differs/);
  meta.entries[0].batch=10;
  meta.entries[0].sha256='0'.repeat(64);
  assert.throws(()=>readVolume(build(meta)),/match their digest/);
  const pretty=Buffer.from(JSON.stringify(JSON.parse(volume.subarray(12,index).toString()),null,2));
  header.writeUInt32LE(pretty.length,6);
  assert.throws(()=>readVolume(outer(Buffer.concat([header,pretty,volume.subarray(index,-32)]))),/noncanonical/);
});
