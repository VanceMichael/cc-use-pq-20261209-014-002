import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readFile, audit, saveProof, writeOnce } from './archive/files.js';
import { confirmProof, encodeProof, inspectProof, MAX_PROOF_BYTES } from './archive/proof.js';
import { makeVolume, readVolume, MAX_VOLUME_BYTES } from './archive/volume.js';
import { makeHandoff, readHandoff, replayHandoff, MAX_HANDOFF_BYTES, SEGMENT_CAP, LEGACY_FRAME_BYTES } from './handoff/handoff.js';
import { trends } from './analysis/trends.js';
import { assess, differences } from './analysis/assess.js';
import { profile, request, type Profile } from './analysis/profile.js';
import { Catalog } from './ingest/catalog.js';
import { transcode } from './ingest/transcode.js';
import { decodePacket, MAX_PACKAGE_BYTES } from './protocol/envelope.js';
import { RecordError, array, distinct, object, sha } from './input.js';

const MAX_JSON=256*1024;
const help={
  usage:'npm run chamber -- <command> [arguments]',
  commands:[
    'inspect <packet>',
    'catalog <case>',
    'trend <case> <request>',
    'volume <output-directory> <packet> [packet ...]',
    'inspect-volume <volume>',
    'handoff <output-directory> <packet> [packet ...]',
    'inspect-handoff <volume>',
    'replay-handoff <volume> <packet> [packet ...]',
    'assess <case> <request>',
    'compare <before-case> <after-case> <request>',
    'rewrite <packet> <compact|plain> <output-directory>',
    'export <case> <request> <archive>',
    'verify <proof> [case]',
    'audit <archive>',
  ],
};

async function readJson(file:string):Promise<unknown> {
  const body=await readFile(file,MAX_JSON);
  try {
    return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(body));
  } catch {
    throw new RecordError('document','case or request must be valid UTF-8 JSON');
  }
}

async function openCase(file:string):Promise<{plan:Profile;catalog:Catalog}> {
  const raw=object(await readJson(file),'case',['profile','packets']);
  const plan=profile(raw.profile);
  const names=array(raw.packets,'case packets',0,24).map(value=>{
    if (typeof value!=='string' || !value || value.length>250 || value.includes('\0')) {
      throw new RecordError('file','invalid packet path');
    }
    return resolve(dirname(resolve(file)),value);
  });
  distinct(names,'packet pathname');
  const bytes:Buffer[]=[];
  let budget=0;
  for (const name of names) {
    const input=await readFile(name,MAX_PACKAGE_BYTES);
    budget+=input.length;
    if (budget>12*MAX_PACKAGE_BYTES) throw new RecordError('catalog-budget','combined packet bytes exceed budget');
    bytes.push(input);
  }
  return {plan,catalog:new Catalog(plan.chamber,plan.campaign,bytes)};
}

function count(args:string[],min:number,max=min):void {
  if (args.length<min || args.length>max || args.some(value=>!value.trim())) {
    throw new RecordError('arguments','incorrect arguments for command');
  }
}

export async function execute(command:string,args:string[]):Promise<{output:unknown;denied?:boolean}> {
  switch (command) {
    case 'help':
    case '--help':
      count(args,0);
      return {output:help};
    case 'inspect': {
      count(args,1);
      const data=decodePacket(await readFile(args[0]!,MAX_PACKAGE_BYTES));
      return {
        denied:data.faults.length>0,
        output:{...data,frames:data.frames.map(({samples,...rest})=>({...rest,count:samples.length}))},
      };
    }
    case 'catalog': {
      count(args,1);
      const {catalog}=await openCase(args[0]!);
      return {output:catalog.describe()};
    }
    case 'volume': {
      count(args,2,17);
      const packets:Buffer[]=[];
      let total=0;
      for (const name of args.slice(1)) {
        const file=await readFile(name,MAX_PACKAGE_BYTES);
        total+=file.length;
        if (total>12*MAX_PACKAGE_BYTES) throw new RecordError('volume-budget','input files exceed volume budget');
        packets.push(file);
      }
      const out=makeVolume(packets);
      return {output:await writeOnce(args[0]!,sha(out)+'.tcv',out)};
    }
    case 'inspect-volume': {
      count(args,1);
      const {packets,...summary}=readVolume(await readFile(args[0]!,MAX_VOLUME_BYTES));
      return {output:summary};
    }
    case 'handoff': {
      count(args,2,25);
      const inputs:Buffer[]=[];
      let total=0;
      for (const name of args.slice(1)) {
        const file=await readFile(name,MAX_PACKAGE_BYTES);
        total+=file.length;
        if (total>12*MAX_PACKAGE_BYTES) throw new RecordError('handoff-budget','input files exceed handoff budget');
        inputs.push(file);
      }
      const out=makeHandoff(inputs);
      const saved=await writeOnce(args[0]!,sha(out)+'.tch',out);
      const summary=readHandoff(out);
      return {
        output:{
          ...saved,bytes:out.length,frameLimit:LEGACY_FRAME_BYTES,segmentCap:SEGMENT_CAP,
          sources:summary.sources.length,segments:summary.segments.length,readings:summary.readings,
        },
      };
    }
    case 'inspect-handoff': {
      count(args,1);
      const {packets,...summary}=readHandoff(await readFile(args[0]!,MAX_HANDOFF_BYTES));
      return {output:summary};
    }
    case 'replay-handoff': {
      count(args,2,25);
      const volume=await readFile(args[0]!,MAX_HANDOFF_BYTES);
      const sources:Buffer[]=[];
      let total=0;
      for (const name of args.slice(1)) {
        const file=await readFile(name,MAX_PACKAGE_BYTES);
        total+=file.length;
        if (total>12*MAX_PACKAGE_BYTES) throw new RecordError('handoff-budget','source files exceed handoff budget');
        sources.push(file);
      }
      const checked=replayHandoff(volume,sources);
      return {output:{replayed:true,digest:checked.digest,segments:checked.segments.length,readings:checked.readings}};
    }
    case 'trend': {
      count(args,2);
      const {plan,catalog}=await openCase(args[0]!);
      const result=assess(plan,catalog,request(await readJson(args[1]!)));
      return {output:trends(result),denied:!result.accepted};
    }
    case 'assess': {
      count(args,2);
      const {plan,catalog}=await openCase(args[0]!);
      const result=assess(plan,catalog,request(await readJson(args[1]!)));
      return {output:result,denied:!result.accepted};
    }
    case 'compare': {
      count(args,3);
      const [a,b]=await Promise.all([openCase(args[0]!),openCase(args[1]!)]);
      const window=request(await readJson(args[2]!));
      const before=assess(a.plan,a.catalog,window);
      const after=assess(b.plan,b.catalog,window);
      return {output:{before,after,delta:differences(before,after)}};
    }
    case 'rewrite': {
      count(args,3);
      const policy=args[1]!;
      if (policy!=='plain' && policy!=='compact') throw new RecordError('arguments','unknown rewrite policy');
      const input=await readFile(args[0]!,MAX_PACKAGE_BYTES);
      const {output,comparisons,readings}=transcode(input,policy);
      const saved=await writeOnce(args[2]!,sha(output)+'.tcb',output);
      return {output:{...saved,bytes:output.length,readings,comparisons}};
    }
    case 'export': {
      count(args,3);
      const {plan,catalog}=await openCase(args[0]!);
      const result=assess(plan,catalog,request(await readJson(args[1]!)));
      if (!result.accepted) return {output:result,denied:true};
      return {output:await saveProof(args[2]!,encodeProof(result))};
    }
    case 'verify': {
      count(args,1,2);
      const bytes=await readFile(args[0]!,MAX_PROOF_BYTES);
      const checked=inspectProof(bytes);
      if (args.length===1) return {output:{replayed:false,proof:checked}};
      const {plan,catalog}=await openCase(args[1]!);
      const result=assess(plan,catalog,checked.request);
      return {output:{replayed:true,proof:confirmProof(bytes,result)}};
    }
    case 'audit': {
      count(args,1);
      const output=await audit(args[0]!);
      return {output,denied:output.damaged.length>0};
    }
    default:
      throw new RecordError('arguments','unknown chamber command');
  }
}

async function run():Promise<void> {
  const [command='help',...args]=process.argv.slice(2);
  try {
    const value=await execute(command,args);
    console.log(JSON.stringify(value.output,null,2));
    if (value.denied) process.exitCode=3;
  } catch (error) {
    const value=error instanceof RecordError
      ? {code:error.code,message:error.message,offset:error.offset}
      : {code:'io',message:error instanceof Error?error.message:String(error)};
    console.error(JSON.stringify(value));
    process.exitCode=2;
  }
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) await run();
