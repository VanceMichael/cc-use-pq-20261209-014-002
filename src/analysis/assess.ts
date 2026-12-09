import type { Catalog, Cell, Evidence, Scan } from '../ingest/catalog.js';
import { RecordError, intervals, jsonText, sha, type Span } from '../input.js';
import type { Probe } from '../protocol/frame.js';
import { corrected, profileId, type Profile, type Request } from './profile.js';

export interface Pair {
  minute:number;
  upper:number;
  lower:number;
  status:'stable'|'excused'|'deviation';
  sources:Record<Probe,Evidence>;
}

export interface Loss {
  probe:Probe;
  code:'gap'|'conflict'|'offline'|'calibration';
  intervals:Span[];
}

export interface Assessment {
  accepted:boolean;
  profile:string;
  source:string;
  request:Request;
  pairs:Pair[];
  losses:Loss[];
  deviations:Span[];
  excluded:Span[];
  inspected: number;
}

function lost(scan:Scan):Loss[] {
  const result:Loss[]=[];
  if (scan.gaps.length) result.push({probe:scan.probe,code:'gap',intervals:scan.gaps});
  if (scan.contradictions.length) {
    result.push({probe:scan.probe,code:'conflict',intervals:scan.contradictions});
  }
  return result;
}

function valid(scan:Scan, profile:Profile, losses:Loss[]):Map<number,{temp:number;cell:Cell}> {
  const accepted=new Map<number,{temp:number;cell:Cell}>();
  const offline:number[]=[];
  const calibration:number[]=[];
  for (const cell of scan.cells) {
    if (cell.reading.state==='offline') {
      offline.push(cell.minute);
      continue;
    }
    const temp=corrected(profile,scan.probe,cell.calibration,cell.minute,cell.reading.temp);
    if (temp===undefined) calibration.push(cell.minute);
    else accepted.set(cell.minute,{temp,cell});
  }
  if (offline.length) losses.push({probe:scan.probe,code:'offline',intervals:intervals(offline)});
  if (calibration.length) losses.push({probe:scan.probe,code:'calibration',intervals:intervals(calibration)});
  return accepted;
}

function elevated(profile:Profile,a:number,b:number):boolean {
  return Math.min(a,b)<profile.min || Math.max(a,b)>profile.max || Math.abs(a-b)>profile.separation;
}

export function assess(profile:Profile,catalog:Catalog,request:Request):Assessment {
  if (profile.campaign!==catalog.campaign || profile.chamber!==catalog.chamber) {
    throw new RecordError('profile','trial and calibration profiles disagree');
  }
  const upper=catalog.scope('upper',request);
  const lower=catalog.scope('lower',request);
  const losses=[...lost(upper),...lost(lower)];
  const a=valid(upper,profile,losses), b=valid(lower,profile,losses);
  const pairs:Pair[]=[];
  const deviations:number[]=[];
  const excluded:number[]=[];
  let graceUntil=-1;
  let streak=0;
  for (let minute=request.start;minute<request.end;minute++) {
    const one=a.get(minute),two=b.get(minute);
    if (!one || !two) {
      streak=0;
      graceUntil=-1;
      continue;
    }
    if (one.cell.reading.state==='door' || two.cell.reading.state==='door') {
      graceUntil=minute+profile.doorGrace;
    }
    let status:Pair['status']='stable';
    if (minute<=graceUntil) {
      excluded.push(minute);
      status='excused';
    } else if (elevated(profile,one.temp,two.temp)) {
      status='deviation';
    }
    if (status==='deviation') {
      streak++;
      if (streak===profile.consecutive) {
        for (let p=minute-streak+1;p<=minute;p++) deviations.push(p);
      } else if (streak>profile.consecutive) deviations.push(minute);
    } else streak=0;
    pairs.push({
      minute, upper:one.temp,lower:two.temp,status,
      sources:{upper:one.cell.origin,lower:two.cell.origin},
    });
  }
  const accepted=pairs.length>0 && (request.purpose==='review' || (!losses.length && !deviations.length));
  return {
    accepted,profile:profileId(profile),source:catalog.signature,request,pairs,losses,
    deviations:intervals(deviations),excluded:intervals(excluded),inspected:request.end-request.start,
  };
}

export function assessmentId(value:Assessment):string {
  return sha(jsonText(value));
}

export function differences(a:Assessment,b:Assessment):{acceptanceChanged:boolean; changed:Span[]; sourcesChanged:Span[]} {
  if (jsonText(a.request)!==jsonText(b.request)) {
    throw new RecordError('request','comparisons require the same request');
  }
  const first=new Map(a.pairs.map(row=>[row.minute,row]));
  const second=new Map(b.pairs.map(row=>[row.minute,row]));
  const changed:number[]=[];
  const sourcesChanged:number[]=[];
  for (let at=a.request.start;at<a.request.end;at++) {
    const x=first.get(at),y=second.get(at);
    if (!x || !y) {
      if (x || y) changed.push(at);
      continue;
    }
    if (x.status!==y.status || x.upper!==y.upper || x.lower!==y.lower) changed.push(at);
    if (jsonText(x.sources)!==jsonText(y.sources)) sourcesChanged.push(at);
  }
  return {acceptanceChanged:a.accepted!==b.accepted,changed:intervals(changed),sourcesChanged:intervals(sourcesChanged)};
}
