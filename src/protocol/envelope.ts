import { TextDecoder } from 'node:util';
import { RecordError, number, sha, token } from '../input.js';
import { decodeFrame, encodeFrame, MAX_FRAME_BYTES, type FrameInput, type SampleFrame } from './frame.js';

const MAGIC = Buffer.from('TCB1');
const PREFIX = 9;
const SEAL = 32;
export const MAX_PACKAGE_BYTES = 1024*1024;
const MAX_FRAMES = 768;

export interface PacketInput {
  chamber: string;
  campaign: string;
  batch: number;
  frames: readonly FrameInput[];
}

export interface FrameFault {
  offset: number;
  length: number;
  index: number;
  code: string;
  message: string;
}

export interface Packet extends Omit<PacketInput,'frames'> {
  frames: SampleFrame[];
  faults: FrameFault[];
  digest: string;
  bytes: number;
}

function id(value: Buffer,name:string):string {
  try {
    return token(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value),name);
  } catch {
    throw new RecordError('packet-id','invalid ' + name + ' identifier');
  }
}

export function encodePacket(input:PacketInput):Buffer {
  const chamber=Buffer.from(token(input.chamber,'chamber'));
  const campaign=Buffer.from(token(input.campaign,'campaign'));
  const count=number(input.frames.length,'frames',1,MAX_FRAMES);
  const prefix=Buffer.alloc(PREFIX+chamber.length+campaign.length+2+count*2);
  MAGIC.copy(prefix);
  prefix[4]=chamber.length;
  prefix[5]=campaign.length;
  prefix.writeUIntLE(number(input.batch,'packet batch',1,0xffffff),6,3);
  chamber.copy(prefix,PREFIX);
  campaign.copy(prefix,PREFIX+chamber.length);
  const directory=PREFIX+chamber.length+campaign.length;
  prefix.writeUInt16LE(count,directory);
  const chunks:Buffer[]=[prefix];
  let total=prefix.length+SEAL;
  input.frames.forEach((value,index)=>{
    const frame=encodeFrame(value);
    prefix.writeUInt16LE(frame.length,directory+2+index*2);
    total+=frame.length;
    if (total>MAX_PACKAGE_BYTES) throw new RecordError('packet-budget','packet is too large');
    chunks.push(frame);
  });
  const body=Buffer.concat(chunks);
  return Buffer.concat([body,Buffer.from(sha(body),'hex')]);
}

export function decodePacket(bytes:Buffer):Packet {
  if (bytes.length>MAX_PACKAGE_BYTES) throw new RecordError('packet-budget','packet is too large');
  if (bytes.length<PREFIX+2+SEAL || !bytes.subarray(0,4).equals(MAGIC)) {
    throw new RecordError('packet-header','invalid outer packet marker',0);
  }
  const content=bytes.subarray(0,-SEAL);
  if (sha(content)!==bytes.subarray(-SEAL).toString('hex')) {
    throw new RecordError('packet-digest','outer packet digest mismatch',content.length);
  }
  const a=bytes[4]!, b=bytes[5]!, batch=bytes.readUIntLE(6,3);
  if (!a || !b || a>40 || b>40 || !batch) {
    throw new RecordError('packet-header','invalid packet scope',4);
  }
  const directory=PREFIX+a+b;
  if (directory+2>content.length) throw new RecordError('packet-directory','missing packet directory',directory);
  const chamber=id(content.subarray(PREFIX,PREFIX+a),'chamber');
  const campaign=id(content.subarray(PREFIX+a,directory),'campaign');
  const count=content.readUInt16LE(directory);
  const first=directory+2+count*2;
  if (count<1 || count>MAX_FRAMES || first>content.length) {
    throw new RecordError('packet-directory','invalid frame directory size',directory);
  }
  const lengths:number[]=[];
  let expected=first;
  for (let index=0;index<count;index++) {
    const entry=directory+2+index*2;
    const size=content.readUInt16LE(entry);
    if (size<49 || size>MAX_FRAME_BYTES || expected+size>content.length) {
      throw new RecordError('packet-directory','frame length outside packet directory bounds',entry);
    }
    lengths.push(size);
    expected+=size;
  }
  if (expected!==content.length) throw new RecordError('packet-directory','extra bytes outside packet frames',expected);
  const frames:SampleFrame[]=[];
  const faults:FrameFault[]=[];
  let base=first;
  lengths.forEach((length,index)=>{
    try {
      frames.push(decodeFrame(content.subarray(base,base+length),base));
    } catch (cause) {
      if (!(cause instanceof RecordError)) throw cause;
      faults.push({offset:cause.offset??base,length,index,code:cause.code,message:cause.message});
    }
    base+=length;
  });
  return {chamber,campaign,batch,frames,faults,digest:sha(bytes),bytes:bytes.length};
}
