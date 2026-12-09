import { RecordError, array, compare, digest, distinct, jsonText, number, object, sha, token } from '../input.js';
import { decodePacket, MAX_PACKAGE_BYTES } from '../protocol/envelope.js';

const MAGIC=Buffer.from('TCV1');
const HEADER=12;
const SEAL=32;
const MAX_META=16*1024;
const MAX_COUNT=16;
export const MAX_VOLUME_BYTES=12*MAX_PACKAGE_BYTES+MAX_META+HEADER+SEAL;

interface Block {
  batch:number;
  offset:number;
  bytes:number;
  sha256:string;
}

export interface Volume {
  chamber:string;
  campaign:string;
  entries:Block[];
  packets:Buffer[];
  digest:string;
}

function directory(raw:unknown):Omit<Volume,'packets'|'digest'> {
  const value=object(raw,'volume directory',['chamber','campaign','entries']);
  const entries=array(value.entries,'volume entries',1,MAX_COUNT).map(raw=>{
    const body=object(raw,'volume entry',['batch','offset','bytes','sha256']);
    return {
      batch:number(body.batch,'batch number',1,0xffffff),
      offset:number(body.offset,'packet offset',0,MAX_VOLUME_BYTES),
      bytes:number(body.bytes,'packet bytes',49,MAX_PACKAGE_BYTES),
      sha256:digest(body.sha256,'packet hash'),
    };
  });
  distinct(entries.map(e=>e.batch),'volume packet batch');
  return {chamber:token(value.chamber,'chamber'),campaign:token(value.campaign,'campaign'),entries};
}

function healthy(packet:Buffer):{batch:number;chamber:string;campaign:string} {
  const value=decodePacket(packet);
  if (value.faults.length) throw new RecordError('volume-packet','volume cannot carry a packet with unverified records');
  return value;
}

function same(a:{chamber:string;campaign:string},b:{chamber:string;campaign:string}):boolean {
  return a.chamber===b.chamber && a.campaign===b.campaign;
}

export function makeVolume(packets:readonly Buffer[]):Buffer {
  number(packets.length,'packet count',1,MAX_COUNT);
  let total=0;
  const seen=new Map<number,{source:Buffer;hash:string;batch:number}>();
  let scope:{chamber:string;campaign:string}|undefined;
  for (const input of packets) {
    total+=input.length;
    if (total>12*MAX_PACKAGE_BYTES) throw new RecordError('volume-budget','source packet bytes exceed volume budget');
    const packet=healthy(input);
    if (scope && !same(scope,packet)) throw new RecordError('volume-scope','trial identity must agree across all packets');
    scope={chamber:packet.chamber,campaign:packet.campaign};
    const hash=sha(input);
    const previous=seen.get(packet.batch);
    if (previous && previous.hash!==hash) {
      throw new RecordError('volume-conflict','two packet contents claim the same volume batch');
    }
    if (!previous) seen.set(packet.batch,{source:input,hash,batch:packet.batch});
  }
  const ordered=[...seen.values()].sort((a,b)=>a.batch-b.batch || compare(a.hash,b.hash));
  let cursor=0;
  const entries=ordered.map(value=>{
    const block={batch:value.batch,offset:cursor,bytes:value.source.length,sha256:value.hash};
    cursor+=block.bytes;
    return block;
  });
  const meta=Buffer.from(jsonText({...scope,entries}));
  if (meta.length>MAX_META) throw new RecordError('volume-budget','volume directory exceeds size limit');
  const header=Buffer.alloc(HEADER);
  MAGIC.copy(header);
  header[4]=1;
  header.writeUInt32LE(meta.length,6);
  header.writeUInt16LE(entries.length,10);
  const body=Buffer.concat([header,meta,...ordered.map(value=>value.source)]);
  return Buffer.concat([body,Buffer.from(sha(body),'hex')]);
}

export function readVolume(bytes:Buffer):Volume {
  if (bytes.length>MAX_VOLUME_BYTES || bytes.length<=HEADER+SEAL ||
      !bytes.subarray(0,4).equals(MAGIC) || bytes[4]!==1 || bytes[5]!==0) {
    throw new RecordError('volume-header','volume signature or framing is invalid',0);
  }
  const size=bytes.readUInt32LE(6), count=bytes.readUInt16LE(10);
  const body=bytes.subarray(0,-SEAL);
  if (!size || size>MAX_META || HEADER+size>=body.length || count<1 || count>MAX_COUNT) {
    throw new RecordError('volume-directory','volume directory is outside its byte bounds',6);
  }
  if (sha(body)!==bytes.subarray(-SEAL).toString('hex')) {
    throw new RecordError('volume-digest','volume digest mismatch',body.length);
  }
  const raw=body.subarray(HEADER,HEADER+size);
  let parsed:unknown;
  try {
    parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw));
  } catch {
    throw new RecordError('volume-directory','invalid UTF-8 volume directory',HEADER);
  }
  const meta=directory(parsed);
  if (meta.entries.length!==count || jsonText(meta)!==raw.toString('utf8')) {
    throw new RecordError('volume-directory','directory is noncanonical or has the wrong entry count',HEADER);
  }
  const payload=body.subarray(HEADER+size);
  let cursor=0;
  let highest=0;
  const packets:Buffer[]=[];
  for (const item of meta.entries) {
    if (item.batch<=highest || item.offset!==cursor || cursor+item.bytes>payload.length) {
      throw new RecordError('volume-index','volume packets must follow the declared batch and byte boundaries',HEADER+size+cursor);
    }
    const packet=payload.subarray(cursor,cursor+item.bytes);
    if (sha(packet)!==item.sha256) {
      throw new RecordError('volume-index','volume entry packet bytes do not match their digest',HEADER+size+cursor);
    }
    const checked=healthy(packet);
    if (!same(meta,checked) || checked.batch!==item.batch) {
      throw new RecordError('volume-index','volume entry identity differs from enclosed packet',HEADER+size+cursor);
    }
    packets.push(packet);
    cursor+=item.bytes;
    highest=item.batch;
  }
  if (cursor!==payload.length) {
    throw new RecordError('volume-index','undeclared bytes after final packet',HEADER+size+cursor);
  }
  return {...meta,packets,digest:sha(bytes)};
}
