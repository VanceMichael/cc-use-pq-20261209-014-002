import { constants } from 'node:fs';
import { link, lstat, mkdir, mkdtemp, open, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { RecordError, sha } from '../input.js';
import { inspectProof, MAX_PROOF_BYTES } from './proof.js';

export async function readFile(file:string,limit:number):Promise<Buffer> {
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const initial=await handle.stat();
    if (!initial.isFile()) throw new RecordError('file','expected a regular file');
    if (initial.size>limit) throw new RecordError('file-budget','input exceeds the file byte limit');
    const out=Buffer.allocUnsafe(initial.size);
    let offset=0;
    while (offset<out.length) {
      const {bytesRead}=await handle.read(out,offset,out.length-offset,offset);
      if (!bytesRead) throw new RecordError('file','input shortened during read');
      offset+=bytesRead;
    }
    const extra=await handle.read(Buffer.alloc(1),0,1,out.length);
    if (extra.bytesRead) throw new RecordError('file','input grew during read');
    const final=await handle.stat();
    if (final.ctimeMs!==initial.ctimeMs || final.mtimeMs!==initial.mtimeMs || final.size!==initial.size) {
      throw new RecordError('file','input changed during read');
    }
    return out;
  } finally {
    await handle.close();
  }
}

async function syncDirectory(path:string):Promise<void> {
  const handle=await open(path,constants.O_RDONLY|constants.O_DIRECTORY);
  try { await handle.sync(); }
  finally { await handle.close(); }
}

function code(error:unknown):string {
  return typeof error==='object' && error!==null && 'code' in error ? String(error.code) : '';
}

export async function writeOnce(directory:string,filename:string,bytes:Buffer):Promise<{file:string;kept:boolean}> {
  if (!/^[a-z0-9.-]{1,110}$/.test(filename) || filename==='.' || filename==='..') {
    throw new RecordError('file','invalid archive filename');
  }
  await mkdir(directory,{recursive:true,mode:0o700});
  if (!(await lstat(directory)).isDirectory()) throw new RecordError('file','archive directory is not a real directory');
  const temp=await mkdtemp(join(directory,'.incoming-'));
  const file=join(directory,filename);
  const staged=join(temp,'stage');
  try {
    const handle=await open(staged,'wx',0o600);
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await link(staged,file);
    } catch (error) {
      if (code(error)!=='EEXIST') throw error;
      if (!(await readFile(file,bytes.length)).equals(bytes)) {
        throw new RecordError('file-conflict','archive already contains different bytes');
      }
      return {file,kept:true};
    }
    await syncDirectory(directory);
    return {file,kept:false};
  } finally {
    await rm(temp,{recursive:true,force:true});
  }
}

export async function saveProof(directory:string,body:Buffer):Promise<{file:string;kept:boolean}> {
  const proof=inspectProof(body);
  return writeOnce(directory,proof.wireDigest+'.tcx',body);
}

export async function audit(directory:string):Promise<{
  intact:string[];
  damaged:{file:string;reason:string}[];
  unfinished:number;
}> {
  const intact:string[]=[];
  const damaged:{file:string;reason:string}[]=[];
  let unfinished=0;
  const dir=await lstat(directory);
  if (!dir.isDirectory()) throw new RecordError('file','archive directory is not a real directory');
  for (const file of (await readdir(directory)).sort()) {
    if (file.startsWith('.incoming-')) {
      unfinished++;
      continue;
    }
    if (!/^[a-f0-9]{64}\.tcx$/.test(file)) continue;
    try {
      const body=await readFile(join(directory,file),MAX_PROOF_BYTES);
      inspectProof(body);
      if (file!==sha(body)+'.tcx') throw new RecordError('file','file name and bytes disagree');
      intact.push(file);
    } catch (cause) {
      damaged.push({file,reason:cause instanceof Error?cause.message:String(cause)});
    }
  }
  return {intact,damaged,unfinished};
}
