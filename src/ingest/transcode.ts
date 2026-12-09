import { RecordError, jsonText, sha } from '../input.js';
import { decodePacket, encodePacket, type Packet } from '../protocol/envelope.js';
import type { FrameInput } from '../protocol/frame.js';
import type { Encoding } from '../protocol/samples.js';

export interface Change {
  sequence:number;
  probe:string;
  oldMode:Encoding;
  newMode:Encoding;
  oldDigest:string;
  newDigest:string;
  oldBytes:number;
  newBytes:number;
}

function dataEquivalent(packet:Packet):string {
  return sha(jsonText({
    chamber:packet.chamber,campaign:packet.campaign,batch:packet.batch,
    frames:packet.frames.map(f=>({
      sequence:f.sequence,probe:f.probe,minute:f.minute,calibration:f.calibration,samples:f.samples,
    })),
  }));
}

export function transcode(source:Buffer,policy:'compact'|'plain'): {output:Buffer;comparisons:Change[];readings:string} {
  const decoded=decodePacket(source);
  if (decoded.faults.length) {
    throw new RecordError('transcode-loss','cannot rewrite packet while some records are unverified');
  }
  const frames:FrameInput[]=decoded.frames.map(item=>({
    sequence:item.sequence, probe:item.probe, minute:item.minute,
    calibration:item.calibration,samples:item.samples,
    ...(policy==='plain'?{mode:'raw' as const}:{}),
  }));
  const output=encodePacket({...decoded,frames});
  const readback=decodePacket(output);
  const readings=dataEquivalent(decoded);
  if (readback.faults.length || dataEquivalent(readback)!==readings) {
    throw new RecordError('transcode-loss','rewritten packet changes verified readings');
  }
  return {
    output,readings,comparisons:decoded.frames.map((previous,index)=>{
      const current=readback.frames[index]!;
      return {
        sequence:previous.sequence,probe:previous.probe,oldMode:previous.mode,newMode:current.mode,
        oldDigest:previous.digest,newDigest:current.digest,oldBytes:previous.size,newBytes:current.size,
      };
    }),
  };
}
