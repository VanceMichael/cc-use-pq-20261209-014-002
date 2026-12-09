import { sha } from '../src/input.js';
import { encodePacket, type PacketInput } from '../src/protocol/envelope.js';
import type { Encoding, Sample, Status } from '../src/protocol/samples.js';
import type { FrameInput, Probe } from '../src/protocol/frame.js';

export const chamber='blue-box';
export const campaign='winter';
export const plan={
  chamber,campaign,revision:'edition-one',min:180,max:600,separation:150,doorGrace:2,consecutive:3,
  calibration:[
    {version:1,probe:'upper',bias:10,start:0,end:2000},
    {version:1,probe:'lower',bias:-10,start:0,end:2000},
    {version:2,probe:'upper',bias:-15,start:1004,end:2000},
    {version:2,probe:'lower',bias:5,start:1004,end:2000},
  ],
};

export function requestData(purpose:'handoff'|'review'='handoff',start=1000,end=1010) {
  return {id:'morning',purpose,start,end};
}

export function sample(temp:number,state:Status='reading'):Sample {
  return {temp,state};
}

export function frame(
  probe:Probe,sequence:number,minute:number,temps:readonly (number|Sample)[],
  calibration=1,mode?:Encoding,
):FrameInput {
  return {
    probe,sequence,minute,calibration,
    samples:temps.map(value=>typeof value==='number'?sample(value):value),
    ...(mode?{mode}:{}),
  };
}

export function flat(count:number,value:number):number[] {
  return Array.from({length:count},()=>value);
}

export function ready() {
  return [frame('upper',1,1000,flat(10,350)),frame('lower',1,1000,flat(10,310))];
}

export function packet(frames:readonly FrameInput[]=ready(),batch=10,extra:Partial<PacketInput>={}):Buffer {
  return encodePacket({chamber,campaign,batch,frames,...extra});
}

export function outer(body:Buffer):Buffer {
  return Buffer.concat([body,Buffer.from(sha(body),'hex')]);
}

export function blockOffset(wire:Buffer,index=0):number {
  const offset=9+wire[4]!+wire[5]!;
  let cursor=offset+2+wire.readUInt16LE(offset)*2;
  for (let i=0;i<index;i++) cursor+=wire.readUInt16LE(offset+2+i*2);
  return cursor;
}
