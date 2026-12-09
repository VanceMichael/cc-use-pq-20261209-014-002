import test from 'node:test';
import assert from 'node:assert/strict';
import { Catalog } from '../src/ingest/catalog.js';
import { assess, differences } from '../src/analysis/assess.js';
import { profile, profileId, request } from '../src/analysis/profile.js';
import { trends } from '../src/analysis/trends.js';
import { blockOffset,campaign,chamber,flat,frame,outer,packet,plan,ready,requestData,sample } from '../examples/material.js';

const catalog=(...entries:Buffer[])=>new Catalog(chamber,campaign,entries);
const review=()=>request(requestData('review'));

test('scope sorts packet ordering, collapses exact duplicates, and locates source sample offsets',()=>{
  const a=packet();
  const b=packet([frame('lower',2,1010,[330,331])],11);
  const one=catalog(a,b,a), two=catalog(b,a);
  assert.equal(one.signature,two.signature);
  assert.equal(one.describe().batches.length,2);
  assert.deepEqual(one.describe().frames,{upper:1,lower:2});
  const result=one.scope('lower',{start:1008,end:1012});
  assert.deepEqual(result.cells.map(x=>[x.minute,x.reading.temp,x.origin.index]),[
    [1008,310,8],[1009,310,9],[1010,330,0],[1011,331,1],
  ]);
  assert.equal(result.cells[0]?.origin.offset,blockOffset(a,1));
  assert.equal(result.cells[2]?.origin.batch,11);
});

test('equivalent alternate frame encoding is deduplicated without changing the selected reading',()=>{
  const one=packet(ready(),11);
  const alt=packet([frame('lower',1,1000,flat(10,310),1,'raw')],12);
  const result=catalog(alt,one).scope('lower',{start:1000,end:1010});
  assert.equal(result.contradictions.length,0);
  assert.equal(result.cells.length,10);
  assert.ok(result.cells.every(x=>x.origin.batch===11));
  const candidate=packet([frame('lower',1,1000,flat(10,309),1,'raw')],12);
  const fork=catalog(one,candidate).scope('lower',{start:1000,end:1010});
  assert.deepEqual(fork.contradictions,[{start:1000,end:1010}]);
  assert.equal(fork.cells.length,0);
});

test('opaque packet failures and foreign trial packets are explicit but leave compatible scans intact',()=>{
  const f=packet(ready(),20,{campaign:'summer'});
  const a=packet();
  const damaged=a.subarray(0,-1);
  const q=catalog(f,a,damaged);
  assert.equal(q.scope('upper',{start:1000,end:1009}).cells.length,9);
  assert.deepEqual(q.describe().findings.map(x=>x.code).sort(),['foreign-scope','packet-digest']);
  assert.equal(q.describe().batches.length,1);
  const different=packet([frame('upper',1,1000,flat(10,370))]);
  assert.throws(()=>catalog(a,different),/same batch/);
});

test('partial overlap disagreement remains local when the source sequence differs',()=>{
  const base=packet();
  const overlay=packet([frame('upper',21,1005,[450,452])],11);
  const result=catalog(base,overlay).scope('upper',{start:999,end:1012});
  assert.deepEqual(result.gaps,[{start:999,end:1000},{start:1010,end:1012}]);
  assert.deepEqual(result.contradictions,[{start:1005,end:1007}]);
  assert.deepEqual(result.cells.map(x=>x.minute),[1000,1001,1002,1003,1004,1007,1008,1009]);
  assert.throws(()=>request(requestData('review',1005,1005)),/request window end/);
  const observed=assess(profile(plan),catalog(base,overlay),review());
  assert.equal(observed.accepted,true);
  assert.equal(observed.pairs.length,8);
  assert.deepEqual(observed.losses,[{probe:'upper',code:'conflict',intervals:[{start:1005,end:1007}]}]);
  assert.equal(assess(profile(plan),catalog(base,overlay),request(requestData())).accepted,false);
});

test('calibration windows are half-open and cannot silently replace missing calibration',()=>{
  const calibration=profile(plan);
  const changed=packet([
    frame('upper',1,1002,flat(8,350),2),
    frame('lower',1,1000,flat(10,310)),
  ]);
  const outcome=assess(calibration,catalog(changed),review());
  assert.deepEqual(outcome.losses,[
    {probe:'upper',code:'gap',intervals:[{start:1000,end:1002}]},
    {probe:'upper',code:'calibration',intervals:[{start:1002,end:1004}]},
  ]);
  assert.equal(outcome.pairs[0]?.minute,1004);
  assert.equal(outcome.pairs[0]?.upper,335);
  assert.equal(outcome.pairs[0]?.lower,300);
  assert.equal(outcome.inspected,10);
  assert.equal(outcome.accepted,true);
});

test('door exception resets the deviation streak and neither hides gaps nor changes the raw reading',()=>{
  const a=frame('upper',1,1000,[
    350,720,720,sample(720,'door'),720,720,720,720,720,350,
  ]);
  const b=frame('lower',1,1000,flat(10,315));
  const values=assess(profile(plan),catalog(packet([a,b])),request(requestData()));
  assert.deepEqual(values.excluded,[{start:1003,end:1006}]);
  assert.deepEqual(values.deviations,[{start:1006,end:1009}]);
  assert.equal(values.pairs[3]?.status,'excused');
  assert.equal(values.pairs[3]?.upper,730);
  assert.equal(values.pairs[1]?.status,'deviation');
  assert.equal(values.accepted,false);
  const trend=trends(values);
  assert.equal(trend.flagged,3);
  assert.equal(trend.excluded,3);
  assert.equal(trend.upper?.maximum,730);
  assert.equal(trend.lower?.minimum,305);
});

test('raw missing or invalid sensor frames do not yield an apparently paired temperature',()=>{
  const missing=frame('lower',1,1000,[310,310,sample(0,'offline'),310,310,310,310,310,310,310]);
  const scope=review();
  const trial=assess(profile(plan),catalog(packet([ready()[0]!,missing])),scope);
  assert.deepEqual(trial.losses,[{probe:'lower',code:'offline',intervals:[{start:1002,end:1003}]}]);
  assert.equal(trial.pairs.find(x=>x.minute===1002),undefined);
  assert.equal(trial.pairs.find(x=>x.minute===1001)?.lower,300);
  const trend=trends(trial);
  assert.equal(trend.lost,1);
  assert.equal(trend.observed,9);
  assert.deepEqual(trend.discontinuities,[{start:1002,end:1003}]);
  assert.equal(trend.scheduled,10);
});

test('differences distinguish an unchanged sample from a moved source and changed usable coverage',()=>{
  const old=packet(ready(),15);
  const changedSource=packet(ready(),16);
  const p=profile(plan), scope=review();
  const former=assess(p,catalog(old),scope);
  const moved=assess(p,catalog(changedSource),scope);
  assert.deepEqual(differences(former,moved),{
    acceptanceChanged:false,changed:[],sourcesChanged:[{start:1000,end:1010}],
  });
  const a=Buffer.from(old.subarray(0,-32));
  a[blockOffset(old,0)+16]=a[blockOffset(old,0)+16]!^1;
  const partial=assess(p,catalog(outer(a)),scope);
  const delta=differences(former,partial);
  assert.equal(delta.acceptanceChanged,true);
  assert.deepEqual(delta.changed,[{start:1000,end:1010}]);
  assert.throws(()=>differences(moved,{...partial,request:request(requestData('review',1001,1007))}),/same request/);
});

test('profile version ordering is stable but a changed offset affects identity and the measured result',()=>{
  const original=profile(plan);
  const another=structuredClone(plan);
  another.calibration.reverse();
  assert.equal(profileId(profile(another)),profileId(original));
  another.calibration[0]!.bias=1200;
  another.calibration[2]!.bias=9;
  assert.notEqual(profileId(profile(another)),profileId(original));
  assert.throws(()=>profile({...plan,calibration:[plan.calibration[0],plan.calibration[0]]}),/duplicate/);
  assert.throws(()=>profile({...plan,calibration:plan.calibration.filter(value=>value.probe==='upper')}),/both probes/);
  assert.throws(()=>assess(original,new Catalog(chamber,'summer',[]),review()),/disagree/);
});
