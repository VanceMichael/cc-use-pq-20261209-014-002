import { decodePacket, type FrameFault, MAX_PACKAGE_BYTES } from '../protocol/envelope.js';
import type { Probe, SampleFrame } from '../protocol/frame.js';
import type { Sample } from '../protocol/samples.js';
import { RecordError, compare, intersection, intervals, jsonText, sha, type Span } from '../input.js';

const MAX_PACKETS=24;
const MAX_TOTAL_BYTES=12*MAX_PACKAGE_BYTES;

export interface Evidence {
  packet:string;
  frame:string;
  batch:number;
  index:number;
  offset:number;
  sequence:number;
}

export interface Cell {
  minute:number;
  reading:Sample;
  calibration:number;
  origin:Evidence;
}

interface Choice {
  value:Cell;
  conflicting:boolean;
}

interface Material {
  packet:string;
  batch:number;
  frame:SampleFrame;
}

export interface Danger {
  code:string;
  batch?:number;
  packet:string;
  offset?:number;
  message:string;
}

export interface Scan {
  probe:Probe;
  cells:Cell[];
  gaps:Span[];
  contradictions:Span[];
}

function content(frame:SampleFrame):string {
  return sha(jsonText({
    probe:frame.probe,sequence:frame.sequence,minute:frame.minute,
    calibration:frame.calibration,samples:frame.samples,
  }));
}

function same(a:Cell,b:Cell):boolean {
  return a.calibration===b.calibration && a.reading.state===b.reading.state && a.reading.temp===b.reading.temp;
}

function location(a:Evidence,b:Evidence):number {
  return a.batch-b.batch || a.sequence-b.sequence || compare(a.packet,b.packet) || a.offset-b.offset;
}

function chosenCell(input:Material,minute:number): Cell {
  const {frame,batch,packet}=input;
  const index=minute-frame.minute;
  return {
    minute,
    reading:{...frame.samples[index]!},
    calibration:frame.calibration,
    origin:{packet,batch,frame:frame.digest,offset:frame.offset,sequence:frame.sequence,index},
  };
}

function push(map:Map<number,Choice>,cell:Cell):void {
  const old=map.get(cell.minute);
  if (!old) {
    map.set(cell.minute,{value:cell,conflicting:false});
    return;
  }
  if (!same(cell,old.value)) old.conflicting=true;
  if (location(cell.origin,old.value.origin)<0) old.value=cell;
}

function fault(packet:string,batch:number,value:FrameFault):Danger {
  return {packet,batch,code:value.code,offset:value.offset,message:value.message};
}

export class Catalog {
  private readonly packets = new Map<number,string>();
  private readonly tracks: Record<Probe,Material[]> = {upper:[],lower:[]};
  readonly findings: Danger[]=[];
  readonly signature:string;

  constructor(readonly chamber:string,readonly campaign:string,inputs:readonly Buffer[]) {
    if (inputs.length>MAX_PACKETS) throw new RecordError('catalog-budget','too many input packets');
    const ordered = inputs.map(bytes=>({bytes,digest:sha(bytes)})).sort((a,b)=>compare(a.digest,b.digest));
    const seen=new Set<string>();
    let total=0;
    for (const {bytes,digest} of ordered) {
      total+=bytes.length;
      if (total>MAX_TOTAL_BYTES) throw new RecordError('catalog-budget','combined packet bytes exceed budget');
      if (seen.has(digest)) continue;
      seen.add(digest);
      let packet;
      try {
        packet=decodePacket(bytes);
      } catch (cause) {
        if (!(cause instanceof RecordError)) throw cause;
        const issue:Danger={code:cause.code,packet:digest,message:cause.message};
        if (cause.offset!==undefined) issue.offset=cause.offset;
        this.findings.push(issue);
        continue;
      }
      if (packet.chamber!==chamber || packet.campaign!==campaign) {
        this.findings.push({code:'foreign-scope',batch:packet.batch,packet:digest,message:'packet belongs to another trial'});
        continue;
      }
      const prior=this.packets.get(packet.batch);
      if (prior && prior!==packet.digest) {
        throw new RecordError('packet-fork','multiple different packets claim the same batch');
      }
      this.packets.set(packet.batch,packet.digest);
      for (const f of packet.faults) this.findings.push(fault(digest,packet.batch,f));
      for (const frame of packet.frames) {
        this.tracks[frame.probe].push({packet:packet.digest,batch:packet.batch,frame});
      }
    }
    this.signature=sha(jsonText({
      chamber,campaign,
      input:[...seen].sort(compare),
      active:[...this.packets].sort(([a],[b])=>a-b),
    }));
  }

  scope(probe:Probe,window:Span):Scan {
    const choices=new Map<number,Choice>();
    const bySequence=new Map<number,Set<string>>();
    for (const source of this.tracks[probe]) {
      const frame=source.frame;
      const set=bySequence.get(frame.sequence)??new Set<string>();
      set.add(content(frame));
      bySequence.set(frame.sequence,set);
    }
    for (const source of this.tracks[probe]) {
      const frame=source.frame;
      const shared=intersection(window,{start:frame.minute,end:frame.minute+frame.samples.length});
      if (!shared) continue;
      const fork = bySequence.get(frame.sequence)!.size>1;
      for (let i=shared.start;i<shared.end;i++) {
        push(choices,chosenCell(source,i));
        if (fork) choices.get(i)!.conflicting=true;
      }
    }
    const cells:Cell[]=[];
    const missing:number[]=[];
    const disputes:number[]=[];
    for (let at=window.start;at<window.end;at++) {
      const point=choices.get(at);
      if (!point) missing.push(at);
      else if (point.conflicting) disputes.push(at);
      else cells.push(point.value);
    }
    return {probe,cells,gaps:intervals(missing),contradictions:intervals(disputes)};
  }

  describe(): {signature:string; batches:{batch:number;packet:string}[]; frames:Record<Probe,number>; findings:Danger[]} {
    return {
      signature:this.signature,
      batches:[...this.packets.entries()].sort(([a],[b])=>a-b).map(([batch,packet])=>({batch,packet})),
      frames:{upper:this.tracks.upper.length,lower:this.tracks.lower.length},
      findings:[...this.findings],
    };
  }
}
