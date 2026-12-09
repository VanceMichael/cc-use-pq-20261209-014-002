import { MAX_MINUTE, RecordError, number, sha } from '../input.js';
import { MAX_SAMPLE_BYTES, MAX_SAMPLES, pack, unpack, type Encoding, type Sample } from './samples.js';

export type Probe = 'upper' | 'lower';
const probes: Probe[] = ['upper','lower'];

const HEADER = 16;
const SEAL = 32;
const MAGIC = Buffer.from('CH');
export const MAX_FRAME_BYTES = HEADER + MAX_SAMPLE_BYTES + SEAL;

export interface FrameInput {
  probe: Probe;
  sequence: number;
  minute: number;
  calibration: number;
  samples: readonly Sample[];
  mode?: Encoding;
}

export interface SampleFrame extends FrameInput {
  mode: Encoding;
  samples: Sample[];
  digest: string;
  offset: number;
  size: number;
}

export function encodeFrame(input:FrameInput):Buffer {
  const probe=probes.indexOf(input.probe);
  if (probe<0) throw new RecordError('probe','unknown probe position');
  const count=number(input.samples.length,'frame length',1,MAX_SAMPLES);
  const minute=number(input.minute,'start minute',0,MAX_MINUTE-count);
  const content=pack(input.samples,input.mode);
  const header=Buffer.alloc(HEADER);
  MAGIC.copy(header);
  header[2]=1;
  header[3]=probe;
  header.writeUInt32LE(number(input.sequence,'sequence',1,0xffffffff),4);
  header.writeUIntLE(minute,8,3);
  header[11]=number(input.calibration,'calibration',1,255);
  header.writeUInt16LE(count,12);
  header.writeUInt16LE(content.bytes.length,14);
  const signed=Buffer.concat([header,content.bytes]);
  return Buffer.concat([signed,Buffer.from(sha(signed),'hex')]);
}

export function decodeFrame(bytes:Buffer,offset=0):SampleFrame {
  if (bytes.length>MAX_FRAME_BYTES || bytes.length<=HEADER+SEAL) {
    throw new RecordError('frame-size','incorrect framed record size',offset);
  }
  if (!bytes.subarray(0,2).equals(MAGIC)) {
    throw new RecordError('frame-sync','unrecognized record marker',offset);
  }
  if (bytes[2]!==1) throw new RecordError('frame-version','unsupported record version',offset+2);
  const probe=probes[bytes[3]!];
  if (!probe) throw new RecordError('probe','unknown probe position',offset+3);
  const sequence=bytes.readUInt32LE(4);
  const minute=bytes.readUIntLE(8,3);
  const calibration=bytes[11]!;
  const count=bytes.readUInt16LE(12);
  const size=bytes.readUInt16LE(14);
  if (!sequence || !calibration || !count || count>MAX_SAMPLES || minute+count>MAX_MINUTE) {
    throw new RecordError('frame-header','scope or decoded frame size is invalid',offset+4);
  }
  if (size>MAX_SAMPLE_BYTES || HEADER+size+SEAL!==bytes.length) {
    throw new RecordError('frame-length','internal payload size disagrees with enclosing boundary',offset+14);
  }
  const original=bytes.subarray(0,-SEAL);
  const sig=bytes.subarray(-SEAL).toString('hex');
  if (sha(original)!==sig) throw new RecordError('frame-digest','record digest mismatch',offset+bytes.length-SEAL);
  const value=unpack(bytes.subarray(HEADER,-SEAL),count,offset+HEADER);
  return {probe,sequence,minute,calibration,digest:sig,offset,size:bytes.length,...value};
}
