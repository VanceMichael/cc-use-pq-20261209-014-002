import test from 'node:test';
import assert from 'node:assert/strict';
import { BitReader, BitWriter } from '../src/protocol/bits.js';
import { decodeFrame, encodeFrame } from '../src/protocol/frame.js';
import { MAX_SAMPLES, pack, unpack } from '../src/protocol/samples.js';
import { decodePacket, encodePacket, MAX_PACKAGE_BYTES } from '../src/protocol/envelope.js';
import { transcode } from '../src/ingest/transcode.js';
import { blockOffset, campaign, chamber, flat, frame, outer, packet, ready, sample } from '../examples/material.js';
import { MAX_MINUTE, RecordError } from '../src/input.js';

test('bit-crossing unsigned and signed fields round-trip at their exact boundaries',()=>{
  const b=new BitWriter(8);
  b.bits(2,2);
  b.signed(15,-16384);
  b.bits(7,127);
  b.signed(7,63);
  b.signed(7,-64);
  const wire=b.finish();
  assert.equal(wire.length,5);
  const r=new BitReader(wire,50);
  assert.equal(r.bits(2),2);
  assert.equal(r.signed(15),-16384);
  assert.equal(r.bits(7),127);
  assert.equal(r.signed(7),63);
  assert.equal(r.signed(7),-64);
  assert.doesNotThrow(()=>r.end());
  assert.throws(()=>b.signed(7,64),/outside/);
  assert.throws(()=>b.signed(7,-65),/outside/);
  assert.throws(()=>r.bits(9),e=>e instanceof RecordError && e.code==='bit-truncation' && e.offset===55);
});

test('packing distinguishes low drift, repeated state and widely different readings',()=>{
  const stable=flat(100,410).map(t=>sample(t));
  const drift=Array.from({length:25},(_,i)=>sample(420+i,i%2?'reading':'door'));
  const jumps=Array.from({length:21},(_,i)=>sample(i%2?600:-330));
  const repeated=pack(stable), changing=pack(drift), turbulent=pack(jumps);
  assert.equal(repeated.mode,'runs');
  assert.equal(changing.mode,'delta');
  assert.equal(turbulent.mode,'raw');
  assert.deepEqual(unpack(repeated.bytes,stable.length,0).samples,stable);
  assert.deepEqual(unpack(changing.bytes,drift.length,0).samples,drift);
  assert.deepEqual(unpack(turbulent.bytes,jumps.length,0).samples,jumps);
  assert.throws(()=>pack(jumps,'delta'),/outside its representation/);
  assert.throws(()=>pack([sample(2,'offline')]),/offline/);
});

test('all representations agree on masked samples and signed calibration inputs',()=>{
  const readings=[sample(-60),sample(-10,'door'),sample(0,'offline'),sample(-30),sample(15)];
  const modes=['raw','runs','delta'] as const;
  for (const mode of modes) {
    const encoded=pack(readings,mode);
    const decoded=unpack(encoded.bytes,readings.length,70);
    assert.equal(decoded.mode,mode);
    assert.deepEqual(decoded.samples,readings);
    assert.throws(()=>unpack(encoded.bytes.subarray(0,-1),readings.length,70),/outside|invalid payload/);
  }
  const full=flat(MAX_SAMPLES,-211).map(t=>sample(t));
  assert.deepEqual(unpack(pack(full,'runs').bytes,MAX_SAMPLES,0).samples,full);
  assert.throws(()=>pack([...full,sample(-211)]),/samples/);
});

test('bad padding and unsupported states are separate from bit counts',()=>{
  const raw=pack([sample(481)],'raw').bytes;
  const padded=Buffer.from(raw);
  padded[2]=padded[2]!|128;
  const extra=Buffer.concat([raw,Buffer.of(0)]);
  const mode=Buffer.from(raw);
  mode[0]=mode[0]!|3;
  const reserved=Buffer.from(raw);
  reserved[2]=reserved[2]!|6;
  assert.throws(()=>unpack(padded,1,1),/unused bits/);
  assert.throws(()=>unpack(extra,1,1),/whole bytes/);
  assert.throws(()=>unpack(mode,1,1),/reserved sample encoding/);
  assert.throws(()=>unpack(reserved,1,1),/reserved sample state/);
  assert.deepEqual(unpack(raw,1,1).samples,[sample(481)]);
});

test('false run lengths are rejected at logical sample boundary',()=>{
  const encoded=pack(flat(10,391).map(t=>sample(t)),'runs').bytes;
  assert.throws(()=>unpack(encoded,9,3),/run exceeds/);
  assert.throws(()=>unpack(encoded,11,3),/outside/);
  assert.equal(unpack(encoded,10,3).samples.length,10);
  const bad=Buffer.from(encoded);
  bad[3]=bad[3]!|128;
  assert.throws(()=>unpack(bad,10,3),/unused bits/);
  assert.throws(()=>unpack(encoded,0,3),/sample count/);
});

test('frame limits and identities apply before producing samples',()=>{
  const a=frame('upper',0xffffffff,MAX_MINUTE-2,[-12000,16000],255,'raw');
  const f=decodeFrame(encodeFrame(a),55);
  assert.equal(f.offset,55);
  assert.equal(f.probe,'upper');
  assert.equal(f.sequence,0xffffffff);
  assert.equal(f.minute,MAX_MINUTE-2);
  assert.equal(f.calibration,255);
  assert.deepEqual(f.samples,a.samples);
  assert.throws(()=>encodeFrame({...a,minute:MAX_MINUTE-1}),/start minute/);
  assert.throws(()=>encodeFrame({...a,sequence:0}),/sequence/);
  assert.throws(()=>encodeFrame({...a,calibration:0}),/calibration/);
});

test('enclosing directory can skip one damaged frame and still read the following frames',()=>{
  const wire=packet([...ready(),frame('upper',2,1010,[320,322])]);
  const changed=Buffer.from(wire.subarray(0,-32));
  const second=blockOffset(wire,1);
  changed[second+16]=changed[second+16]!^16;
  const result=decodePacket(outer(changed));
  assert.deepEqual(result.frames.map(f=>[f.probe,f.sequence]),[['upper',1],['upper',2]]);
  assert.equal(result.faults.length,1);
  assert.equal(result.faults[0]?.index,1);
  assert.equal(result.faults[0]?.code,'frame-digest');
  assert.ok(result.faults[0]!.offset>=second);
  assert.throws(()=>decodePacket(Buffer.concat([changed,wire.subarray(-32)])),/outer packet digest/);
});

test('an invalid outer directory cannot declare content beyond the signed body',()=>{
  const wire=packet();
  const body=Buffer.from(wire.subarray(0,-32));
  const directory=9+body[4]!+body[5]!;
  const altered=Buffer.from(body);
  altered.writeUInt16LE(65535,directory+2);
  assert.throws(()=>decodePacket(outer(altered)),/directory bounds/);
  const appended=Buffer.concat([body,Buffer.of(0)]);
  assert.throws(()=>decodePacket(outer(appended)),/extra bytes/);
  assert.throws(()=>decodePacket(Buffer.alloc(MAX_PACKAGE_BYTES+1)),/too large/);
  assert.throws(()=>encodePacket({chamber,campaign,batch:10,frames:[]}),/frames/);
});

test('wrong inner version, length and probe are diagnosable without losing unrelated records',()=>{
  const original=packet();
  const start=blockOffset(original);
  for (const [relative,value,fault] of [[2,3,'frame-version'],[3,6,'probe'],[14,0,'frame-length']] as const) {
    const body=Buffer.from(original.subarray(0,-32));
    body[start+relative]=value;
    const decoded=decodePacket(outer(body));
    assert.equal(decoded.frames.length,1);
    assert.equal(decoded.frames[0]?.probe,'lower');
    assert.equal(decoded.faults[0]?.code,fault);
  }
  const invalid=Buffer.from(original.subarray(0,-32));
  invalid[9]=255;
  assert.throws(()=>decodePacket(outer(invalid)),/invalid chamber identifier/);
});

test('rewriting changes the bytes and preserves scope and exact readings',()=>{
  const original=packet();
  const plain=transcode(original,'plain');
  const restored=transcode(plain.output,'compact');
  assert.ok(plain.output.length>original.length);
  assert.ok(restored.output.equals(original));
  assert.equal(restored.readings,plain.readings);
  assert.ok(plain.comparisons.every(x=>x.oldMode==='runs' && x.newMode==='raw'));
  assert.ok(plain.comparisons.every(x=>x.oldDigest!==x.newDigest));
  assert.equal(decodePacket(plain.output).chamber,chamber);
  const wrong=Buffer.from(original.subarray(0,-32));
  wrong[blockOffset(wrong)+16]=3;
  assert.throws(()=>transcode(outer(wrong),'plain'),/unverified/);
});
