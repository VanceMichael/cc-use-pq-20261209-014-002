import { assessmentId, type Assessment, type Loss, type Pair } from '../analysis/assess.js';
import { request, type Request } from '../analysis/profile.js';
import type { Evidence } from '../ingest/catalog.js';
import {
  MAX_WINDOW, RecordError, array, compare, digest, distinct, jsonText, number, object, sha, span, type Span,
} from '../input.js';
import type { Probe } from '../protocol/frame.js';

const MAGIC=Buffer.from('TCX1');
const HEADER=12;
const SEAL=32;
const ROW=19;
const MAX_META=512*1024;
export const MAX_PROOF_BYTES=MAX_META+HEADER+MAX_WINDOW*ROW+SEAL;
const STATES:Pair['status'][]=['stable','excused','deviation'];
const LOSS_CODES:Loss['code'][]=['gap','conflict','offline','calibration'];

type Anchor=Omit<Evidence,'index'>;

interface Metadata {
  request:Request;
  assessment:string;
  source:string;
  profile:string;
  losses:Loss[];
  deviations:Span[];
  excluded:Span[];
  anchors:Anchor[];
}

export interface Proof extends Omit<Assessment,'accepted'|'inspected'> {
  assessment:string;
  wireDigest:string;
}

function anchor(source:Evidence):Anchor {
  const {index,...rest}=source;
  return rest;
}

function index(a:Assessment):{table:Anchor[]; ids:Map<string,number>} {
  const slots=new Map<string,Anchor>();
  for (const row of a.pairs) {
    for (const sensor of ['upper','lower'] as const) {
      const item=anchor(row.sources[sensor]);
      slots.set(jsonText(item),item);
    }
  }
  const keys=[...slots.keys()].sort(compare);
  return {table:keys.map(k=>slots.get(k)!),ids:new Map(keys.map((key,i)=>[key,i]))};
}

export function encodeProof(assessment:Assessment):Buffer {
  if (!assessment.accepted) throw new RecordError('proof','assessment must be accepted before export');
  if (assessment.pairs.length<1 || assessment.pairs.length>MAX_WINDOW) {
    throw new RecordError('proof-size','number of measured pairs is outside the export budget');
  }
  const {table,ids}=index(assessment);
  const meta:Metadata={
    assessment:assessmentId(assessment), request:assessment.request, source:assessment.source,
    profile:assessment.profile, losses:assessment.losses, deviations:assessment.deviations,
    excluded:assessment.excluded,anchors:table,
  };
  const head=Buffer.from(jsonText(meta));
  if (!head.length || head.length>MAX_META) throw new RecordError('proof-size','proof metadata exceeds budget');
  const body=Buffer.alloc(HEADER+head.length+assessment.pairs.length*ROW);
  MAGIC.copy(body);
  body[4]=1;
  body[5]=0;
  body.writeUInt32LE(head.length,6);
  body.writeUInt16LE(assessment.pairs.length,10);
  head.copy(body,HEADER);
  let row=HEADER+head.length;
  for (const reading of assessment.pairs) {
    body.writeUInt32LE(reading.minute,row);
    body.writeInt16LE(reading.upper,row+4);
    body.writeInt16LE(reading.lower,row+6);
    const status=STATES.indexOf(reading.status);
    if (status<0) throw new RecordError('proof','unknown calibrated state');
    body[row+8]=status;
    body.writeUInt16LE(ids.get(jsonText(anchor(reading.sources.upper)))!,row+9);
    body.writeUInt16LE(reading.sources.upper.index,row+11);
    body.writeUInt16LE(ids.get(jsonText(anchor(reading.sources.lower)))!,row+13);
    body.writeUInt16LE(reading.sources.lower.index,row+15);
    body.writeUInt16LE(0,row+17);
    row+=ROW;
  }
  return Buffer.concat([body,Buffer.from(sha(body),'hex')]);
}

function interval(value:unknown,window:Request):Span {
  const row=object(value,'proof interval',['start','end']);
  const item=span(row.start,row.end,'proof interval');
  if (item.start<window.start || item.end>window.end) {
    throw new RecordError('proof','proof interval extends beyond request');
  }
  return item;
}

function ranges(values:unknown,key:string,window:Request):Span[] {
  const result=array(values,key,0,MAX_WINDOW).map(row=>interval(row,window));
  for (let i=1;i<result.length;i++) {
    if (result[i-1]!.end>=result[i]!.start) {
      throw new RecordError('proof','duplicate, adjacent or unsorted intervals');
    }
  }
  return result;
}

function loss(value:unknown,window:Request):Loss {
  const row=object(value,'proof loss',['probe','code','intervals']);
  if ((row.probe!=='upper' && row.probe!=='lower') || !LOSS_CODES.includes(row.code as Loss['code'])) {
    throw new RecordError('proof','unknown gap source or cause');
  }
  const intervals=ranges(row.intervals,'loss ranges',window);
  if (!intervals.length) throw new RecordError('proof','empty proof loss');
  return {probe:row.probe,code:row.code as Loss['code'],intervals};
}

function locator(value:unknown):Anchor {
  const row=object(value,'proof evidence',['packet','frame','batch','offset','sequence']);
  return {
    packet:digest(row.packet,'source packet digest'),frame:digest(row.frame,'record digest'),
    batch:number(row.batch,'source packet batch',1,0xffffff),
    offset:number(row.offset,'record source offset',1,1024*1024-1),
    sequence:number(row.sequence,'record sequence',1,0xffffffff),
  };
}

function metadata(bytes:Buffer):Metadata {
  let raw:unknown;
  try {
    raw=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
  } catch {
    throw new RecordError('proof','proof metadata is not a UTF-8 JSON document');
  }
  if (jsonText(raw)!==bytes.toString('utf8')) throw new RecordError('proof','proof metadata is not canonical');
  const row=object(raw,'proof metadata',['assessment','source','profile','request','losses','deviations','excluded','anchors']);
  const scope=request(row.request);
  const losses=array(row.losses,'probe losses',0,8).map(x=>loss(x,scope));
  distinct(losses.map(x=>x.probe+':'+x.code),'probe loss cause');
  const anchors=array(row.anchors,'proof anchors',1,2*MAX_WINDOW).map(locator);
  const key=anchors.map(item=>jsonText(item));
  distinct(key,'proof locator');
  if (key.some((v,i)=>i>0 && compare(key[i-1]!,v)>=0)) {
    throw new RecordError('proof','proof locators are not canonically ordered');
  }
  return {
    request:scope,
    assessment:digest(row.assessment,'assessment digest'),
    source:digest(row.source,'catalog digest'),
    profile:digest(row.profile,'profile digest'),
    anchors,
    losses,
    deviations:ranges(row.deviations,'deviations',scope),
    excluded:ranges(row.excluded,'door windows',scope),
  };
}

function evidence(table:Anchor[],id:number,index:number):Evidence {
  const location=table[id];
  if (!location || index>255) throw new RecordError('proof','invalid table or source sample reference');
  return {...location,index};
}

function row(body:Buffer,offset:number,data:Metadata,firstMinute:number,used:Set<number>):Pair {
  const minute=body.readUInt32LE(offset);
  const status=STATES[body[offset+8]!];
  if (minute<firstMinute || minute>=data.request.end || !status || body.readUInt16LE(offset+17)!==0) {
    throw new RecordError('proof','invalid row position or status',offset);
  }
  const a=body.readUInt16LE(offset+9), b=body.readUInt16LE(offset+13);
  if (a===b) throw new RecordError('proof','row must reference separate probe records',offset+9);
  used.add(a);
  used.add(b);
  return {
    minute,status,
    upper:body.readInt16LE(offset+4),lower:body.readInt16LE(offset+6),
    sources:{
      upper:evidence(data.anchors,a,body.readUInt16LE(offset+11)),
      lower:evidence(data.anchors,b,body.readUInt16LE(offset+15)),
    },
  };
}

function contains(spans:Span[],point:number):boolean {
  return spans.some(span=>point>=span.start && point<span.end);
}

function coherent(data:Metadata,points:Pair[]):void {
  const byMinute=new Map(points.map(row=>[row.minute,row]));
  for (let at=data.request.start;at<data.request.end;at++) {
    const row=byMinute.get(at);
    const missing=data.losses.some(item=>contains(item.intervals,at));
    const excluded=contains(data.excluded,at),deviation=contains(data.deviations,at);
    if (missing===!!row || (!row && (excluded || deviation)) ||
        (row && ((row.status==='excused')!==excluded || (deviation && row.status!=='deviation')))) {
      throw new RecordError('proof','proof rows and stated measurement scope disagree');
    }
  }
  if (data.request.purpose==='handoff' && (data.losses.length || data.deviations.length)) {
    throw new RecordError('proof','handoff proof carries disqualifying evidence');
  }
}

export function inspectProof(bytes:Buffer):Proof {
  if (bytes.length>MAX_PROOF_BYTES || bytes.length<=HEADER+SEAL ||
      !bytes.subarray(0,4).equals(MAGIC) || bytes[4]!==1 || bytes[5]!==0) {
    throw new RecordError('proof-header','invalid proof signature or byte budget',0);
  }
  const length=bytes.readUInt32LE(6), count=bytes.readUInt16LE(10);
  if (!length || length>MAX_META || !count || count>MAX_WINDOW ||
      HEADER+length+count*ROW+SEAL!==bytes.length) {
    throw new RecordError('proof-header','proof byte count disagrees with declared rows',6);
  }
  const body=bytes.subarray(0,-SEAL);
  if (sha(body)!==bytes.subarray(-SEAL).toString('hex')) {
    throw new RecordError('proof-digest','proof digest mismatch',body.length);
  }
  const data=metadata(body.subarray(HEADER,HEADER+length));
  const points:Pair[]=[];
  const used=new Set<number>();
  let next=data.request.start;
  for (let i=0;i<count;i++) {
    const item=row(body,HEADER+length+i*ROW,data,next,used);
    next=item.minute+1;
    points.push(item);
  }
  if (used.size!==data.anchors.length) throw new RecordError('proof','proof has unused locators');
  coherent(data,points);
  const {anchors,...rest}=data;
  return {...rest,pairs:points,wireDigest:sha(bytes)};
}

export function confirmProof(bytes:Buffer,value:Assessment):Proof {
  const verified=inspectProof(bytes);
  if (verified.assessment!==assessmentId(value) || !value.accepted || !encodeProof(value).equals(bytes)) {
    throw new RecordError('proof-source','source files do not reproduce the proof');
  }
  return verified;
}
