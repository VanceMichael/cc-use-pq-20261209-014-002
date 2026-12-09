import { RecordError, number } from '../input.js';
import { BitReader, BitWriter } from './bits.js';

export const MAX_SAMPLES = 256;
export const MIN_TEMP = -12000;
export const MAX_TEMP = 16000;
export const MAX_SAMPLE_BYTES = 1024;

export type Encoding = 'raw' | 'delta' | 'runs';
export type Status = 'reading' | 'door' | 'offline';

export interface Sample {
  temp: number;
  state: Status;
}

const statuses: Status[] = ['reading','door','offline'];
const modes: Encoding[] = ['raw','delta','runs'];
const MISSING = 0;

function modeCode(mode: Encoding): number {
  const index=modes.indexOf(mode);
  if (index < 0) throw new RecordError('sample-mode','unknown sample encoding');
  return index;
}

function quality(state:Status):number {
  const code=statuses.indexOf(state);
  if (code<0) throw new RecordError('sample-state','unknown sample status');
  return code;
}

function assess(sample: Sample, offset?: number): void {
  if (!Number.isInteger(sample.temp) || sample.temp < MIN_TEMP || sample.temp > MAX_TEMP) {
    throw new RecordError('temperature','temperature out of supported sensor range',offset);
  }
  quality(sample.state);
  if (sample.state==='offline' && sample.temp!==MISSING) {
    throw new RecordError('offline-value','offline sample cannot carry a temperature',offset);
  }
}

function word(writer:BitWriter,sample:Sample):void {
  writer.signed(15,sample.temp);
  writer.bits(2,quality(sample.state));
}

function fromState(value:number,offset:number):Status {
  const state=statuses[value];
  if (!state) throw new RecordError('sample-state','reserved sample state',offset);
  return state;
}

function readWord(reader:BitReader,offset:number):Sample {
  const temp=reader.signed(15);
  const state=fromState(reader.bits(2),offset);
  const sample={temp,state};
  assess(sample,offset);
  return sample;
}

function equal(a:Sample,b:Sample):boolean {
  return a.temp===b.temp && a.state===b.state;
}

function encodeAs(samples: readonly Sample[], mode: Encoding):Buffer {
  const writer=new BitWriter(MAX_SAMPLE_BYTES);
  writer.bits(2,modeCode(mode));
  if (mode==='raw') {
    for (const value of samples) word(writer,value);
  } else if (mode==='delta') {
    word(writer,samples[0]!);
    for (let i=1;i<samples.length;i++) {
      const sample=samples[i]!;
      writer.signed(7,sample.temp-samples[i-1]!.temp);
      writer.bits(2,quality(sample.state));
    }
  } else {
    for (let i=0;i<samples.length;) {
      const sample=samples[i]!;
      let tail=i+1;
      while (tail<samples.length && equal(sample,samples[tail]!)) tail++;
      writer.bits(8,tail-i-1);
      word(writer,sample);
      i=tail;
    }
  }
  return writer.finish();
}

export function pack(samples: readonly Sample[], preferred?: Encoding): {bytes:Buffer;mode:Encoding} {
  number(samples.length,'samples',1,MAX_SAMPLES);
  samples.forEach(s=>assess(s));
  if (preferred) return {mode:preferred,bytes:encodeAs(samples,preferred)};
  let best={mode:'raw' as Encoding,bytes:encodeAs(samples,'raw')};
  const eligible=samples.every((sample,i)=>{
    if (!i) return true;
    const d=sample.temp-samples[i-1]!.temp;
    return d>=-64 && d<=63;
  });
  if (eligible) {
    const bytes=encodeAs(samples,'delta');
    if (bytes.length<best.bytes.length) best={mode:'delta',bytes};
  }
  const bytes=encodeAs(samples,'runs');
  if (bytes.length<best.bytes.length) best={mode:'runs',bytes};
  return best;
}

export function unpack(bytes:Buffer,length:number,absoluteStart:number):{mode:Encoding;samples:Sample[]} {
  if (length<1 || length>MAX_SAMPLES || !Number.isInteger(length)) {
    throw new RecordError('sample-count','invalid decoded sample count',absoluteStart);
  }
  if (!bytes.length || bytes.length>MAX_SAMPLE_BYTES) {
    throw new RecordError('sample-bytes','invalid payload size',absoluteStart);
  }
  const reader=new BitReader(bytes,absoluteStart);
  const mode=modes[reader.bits(2)];
  if (!mode) throw new RecordError('sample-mode','reserved sample encoding',absoluteStart);
  const samples:Sample[]=[];
  switch (mode) {
    case 'raw':
      for (let i=0;i<length;i++) samples.push(readWord(reader,absoluteStart));
      break;
    case 'delta':
      samples.push(readWord(reader,absoluteStart));
      while (samples.length<length) {
        const temp=samples.at(-1)!.temp+reader.signed(7);
        const state=fromState(reader.bits(2),absoluteStart);
        const sample={temp,state};
        assess(sample,absoluteStart);
        samples.push(sample);
      }
      break;
    case 'runs':
      while (samples.length<length) {
        const run=reader.bits(8)+1;
        if (samples.length+run>length) {
          throw new RecordError('sample-run','run exceeds declared sample count',absoluteStart);
        }
        const value=readWord(reader,absoluteStart);
        for (let i=0;i<run;i++) samples.push({...value});
      }
      break;
  }
  reader.end();
  return {mode,samples};
}
