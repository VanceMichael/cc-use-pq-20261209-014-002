import type { Assessment, Pair } from './assess.js';
import { RecordError, jsonText, sha, type Span } from '../input.js';
import type { Probe } from '../protocol/frame.js';

interface Channel {
  minimum:number;
  maximum:number;
  atMinimum:number;
  atMaximum:number;
  average:number;
}

export interface Trend {
  request:string;
  observed:number;
  scheduled:number;
  lost:number;
  excluded:number;
  flagged:number;
  first:number|null;
  last:number|null;
  upper:Channel|null;
  lower:Channel|null;
  discontinuities:Span[];
  boundTo:string;
}

function metrics(rows:Pair[],probe:Probe):Channel|null {
  const first=rows[0];
  if (!first) return null;
  let minimum=first[probe],maximum=first[probe],atMinimum=first.minute,atMaximum=first.minute,total=0;
  for (const row of rows) {
    const value=row[probe];
    total+=value;
    if (value<minimum) {
      minimum=value;
      atMinimum=row.minute;
    }
    if (value>maximum) {
      maximum=value;
      atMaximum=row.minute;
    }
  }
  return {minimum,maximum,atMinimum,atMaximum,average:Math.round(total/rows.length)};
}

export function trends(result:Assessment):Trend {
  const discontinuities:Span[]=[];
  let next=result.request.start;
  for (const row of result.pairs) {
    if (row.minute<next || row.minute>=result.request.end) {
      throw new RecordError('trend','measurement rows must be ordered and inside the request');
    }
    if (row.minute>next) discontinuities.push({start:next,end:row.minute});
    next=row.minute+1;
  }
  if (next<result.request.end) discontinuities.push({start:next,end:result.request.end});
  const inspected=result.pairs.filter(row=>row.status!=='excused');
  const flagged=result.deviations.reduce((n,range)=>n+range.end-range.start,0);
  return {
    request:result.request.id,
    observed:result.pairs.length,
    scheduled:result.request.end-result.request.start,
    lost:discontinuities.reduce((n,range)=>n+range.end-range.start,0),
    excluded:result.pairs.length-inspected.length,
    flagged,
    first:inspected[0]?.minute??null,
    last:inspected.at(-1)?.minute??null,
    upper:metrics(inspected,'upper'),
    lower:metrics(inspected,'lower'),
    discontinuities,
    boundTo:sha(jsonText({profile:result.profile,source:result.source,request:result.request})),
  };
}
