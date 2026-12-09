import { MAX_WINDOW, RecordError, array, distinct, jsonText, number, object, sha, span, token, type Span } from '../input.js';
import type { Probe } from '../protocol/frame.js';

export interface Calibration {
  version:number;
  probe:Probe;
  bias:number;
  valid:Span;
}

export interface Profile {
  chamber:string;
  campaign:string;
  revision:string;
  calibration:Calibration[];
  min:number;
  max:number;
  separation:number;
  doorGrace:number;
  consecutive:number;
}

export interface Request extends Span { id:string; purpose:'handoff'|'review' }

function calibration(raw:unknown):Calibration {
  const item=object(raw,'calibration',['version','probe','bias','start','end']);
  if (item.probe!=='upper' && item.probe!=='lower') throw new RecordError('profile','unrecognized calibrated probe');
  return {
    version:number(item.version,'version',1,255),probe:item.probe,
    bias:number(item.bias,'bias',-2000,2000),
    valid:span(item.start,item.end,'calibration validity',0xffffff),
  };
}

export function profile(raw:unknown):Profile {
  const value=object(raw,'profile',['chamber','campaign','revision','calibration','min','max','separation','doorGrace','consecutive']);
  const entries=array(value.calibration,'calibration',2,64).map(calibration);
  distinct(entries.map(row=>row.probe+':'+row.version),'calibration version for probe');
  if (!entries.some(x=>x.probe==='upper') || !entries.some(x=>x.probe==='lower')) {
    throw new RecordError('profile','both probes require calibration');
  }
  entries.sort((a,b)=>a.probe===b.probe?a.version-b.version:a.probe==='upper'?-1:1);
  const min=number(value.min,'lower temperature bound',-12000,15999);
  return {
    chamber:token(value.chamber,'chamber'),campaign:token(value.campaign,'campaign'),revision:token(value.revision,'revision'),
    min,max:number(value.max,'upper temperature bound',min+1,16000),
    separation:number(value.separation,'maximum separation',1,20000),
    doorGrace:number(value.doorGrace,'door exception minutes',0,100),
    consecutive:number(value.consecutive,'required consecutive deviations',1,MAX_WINDOW),
    calibration:entries,
  };
}

export function profileId(value:Profile):string {
  return sha(jsonText(value));
}

export function request(raw:unknown):Request {
  const value=object(raw,'request',['id','purpose','start','end']);
  if (value.purpose!=='handoff' && value.purpose!=='review') {
    throw new RecordError('request','unrecognized request purpose');
  }
  return {id:token(value.id,'request id'),purpose:value.purpose,...span(value.start,value.end,'request window')};
}

export function corrected(profile:Profile,probe:Probe,version:number,minute:number,raw:number):number|undefined {
  const record=profile.calibration.find(row=>row.probe===probe && row.version===version);
  if (!record || minute<record.valid.start || minute>=record.valid.end) return undefined;
  return raw+record.bias;
}
