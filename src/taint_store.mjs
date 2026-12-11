// Host-owned file provenance. This module never clears chat taint or grants an effect.
// Digests/checkpoints detect accidental damage and edits not accompanied by a complete rewrite of every local
// witness. As with the approvals journal, an owner-rights rewrite of all witnesses requires an external anchor.
import {readFileSync,lstatSync,openSync,closeSync,writeSync,readSync,fstatSync,fsyncSync,renameSync,unlinkSync,mkdirSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {dirname,win32,posix} from 'node:path';
import {canonicalPath,networkPath,pathWithin} from './path_guard.mjs';

export const TAINT_STORE_MAX_FILES=20000,TAINT_STORE_PER_CHAT=2000,TAINT_STORE_MAX_RETIRED=20000,TAINT_STORE_MAX_BYTES=16*1024*1024;
const HEX=/^[a-f0-9]{64}$/,GENESIS='0'.repeat(64);
const plain=value=>value&&typeof value==='object'&&!Array.isArray(value);
const absoluteStorePath=value=>!networkPath(value)&&(win32.isAbsolute(value)||posix.isAbsolute(value));
const chatId=value=>typeof value==='string'&&value.length>0&&value.length<=200&&!/[\x00-\x1f]/.test(value);
const canonical=value=>Array.isArray(value)?'['+value.map(canonical).join(',')+']':plain(value)?'{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}':JSON.stringify(value);
const digest=value=>createHash('sha256').update(canonical(value),'utf8').digest('hex');
const limits=options=>({maxFiles:options.maxFiles??TAINT_STORE_MAX_FILES,maxPerChat:options.maxPerChat??TAINT_STORE_PER_CHAT,maxRetired:options.maxRetired??TAINT_STORE_MAX_RETIRED,maxBytes:options.maxBytes??TAINT_STORE_MAX_BYTES});
function validLimits(value){return Object.values(value).every(item=>Number.isSafeInteger(item)&&item>0)&&value.maxFiles<=TAINT_STORE_MAX_FILES&&value.maxPerChat<=TAINT_STORE_PER_CHAT&&value.maxRetired<=TAINT_STORE_MAX_RETIRED&&value.maxBytes<=TAINT_STORE_MAX_BYTES;}
const empty=(status='empty')=>({ok:true,files:new Map(),retiredHashes:new Map(),unknownAll:false,unknownChats:new Set(),unknownPaths:new Set(),unknownHashes:new Set(),status,generation:0,checkpoint:null});
const unknown=reason=>({...empty(reason),ok:false,unknownAll:true});
const sidecars=file=>({checkpoint:file+'.checkpoint.json',backup:file+'.verified.json',pending:file+'.pending.json',uncertain:file+'.uncertain.json'});
function readJSON(file,maxBytes){
  const info=lstatSync(file);if(!info.isFile()||info.size>maxBytes)throw new Error('not_plain_bounded_file');
  return JSON.parse(readFileSync(file,'utf8'));
}
function entryOf(value){
  if(!plain(value)||Object.keys(value).sort().join(',')!=='at,chat,path,sha256,size'||!chatId(value.chat)||typeof value.path!=='string'||!value.path||value.path.length>4096||value.path.includes('\0')||networkPath(value.path))return null;
  if(!(win32.isAbsolute(value.path)||posix.isAbsolute(value.path)))return null;
  if(value.sha256!==null&&!(typeof value.sha256==='string'&&HEX.test(value.sha256)))return null;
  if(value.size!==null&&!(Number.isSafeInteger(value.size)&&value.size>=0)||!Number.isFinite(value.at)||value.at<0)return null;
  try{if(canonicalPath(value.path)!==value.path)return null;}catch{return null;}
  return {path:value.path,sha256:value.sha256,size:value.size,chat:value.chat,at:value.at};
}
function entriesOf(list,cap,chat){
  if(!Array.isArray(list)||list.length>cap)return null;
  const files=new Map();for(const value of list){const entry=entryOf(value);if(!entry||chat!==undefined&&entry.chat!==chat||files.has(entry.path))return null;files.set(entry.path,entry);}return files;
}
const retiredKey=entry=>entry.chat+'\n'+entry.sha256;
function retiredOf(list,cap,chat){
  if(!Array.isArray(list)||list.length>cap)return null;
  const hashes=new Map();
  for(const entry of list){
    if(!plain(entry)||Object.keys(entry).sort().join(',')!=='at,chat,sha256'||!chatId(entry.chat)||chat!==undefined&&entry.chat!==chat||!HEX.test(entry.sha256??'')||!Number.isFinite(entry.at)||entry.at<0||hashes.has(retiredKey(entry)))return null;
    hashes.set(retiredKey(entry),{chat:entry.chat,sha256:entry.sha256,at:entry.at});
  }
  return hashes;
}
function checkpointOf(value,cap){
  if(!plain(value)||value.version!==1||!Number.isSafeInteger(value.generation)||value.generation<1||!HEX.test(value.previous??'')||!HEX.test(value.snapshot_digest??'')||!HEX.test(value.digest??'')||!Array.isArray(value.manifest)||value.manifest.length>cap.maxFiles+cap.maxRetired)return null;
  const {digest:claimed,...payload}=value;if(digest(payload)!==claimed)return null;
  const seen=new Set(),seenPaths=new Set();let total=0,totalRetired=0;
  for(const row of value.manifest){
    if(!plain(row)||Object.keys(row).sort().join(',')!=='chat,count,digest,hashes,paths,retired_count'||!chatId(row.chat)||seen.has(row.chat)||!HEX.test(row.digest??'')||!Number.isSafeInteger(row.count)||row.count<0||row.count>cap.maxPerChat||!Number.isSafeInteger(row.retired_count)||row.retired_count<0||row.retired_count>cap.maxRetired||row.count+row.retired_count<1||!Array.isArray(row.paths)||row.paths.length!==row.count||!Array.isArray(row.hashes)||row.hashes.length>row.count+row.retired_count||row.hashes.some(hash=>!HEX.test(hash))||new Set(row.hashes).size!==row.hashes.length)return null;
    for(const path of row.paths){if(!entryOf({path,chat:row.chat,sha256:null,size:null,at:0})||seenPaths.has(path))return null;seenPaths.add(path);}
    seen.add(row.chat);total+=row.count;totalRetired+=row.retired_count;
  }
  return total<=cap.maxFiles&&totalRetired<=cap.maxRetired?value:null;
}
function snapshotState(data,checkpoint,cap,{requireWhole=false}={}){
  if(!plain(data)||data.version!==2||data.generation!==checkpoint.generation||!Array.isArray(data.partitions)||data.partitions.length>cap.maxFiles+cap.maxRetired)return null;
  const files=new Map(),retiredHashes=new Map(),unknownChats=new Set(),unknownPaths=new Set(),unknownHashes=new Set(),expected=new Map(checkpoint.manifest.map(row=>[row.chat,row])),parts=new Map();
  for(const part of data.partitions){
    if(!plain(part)||!chatId(part.chat)||parts.has(part.chat)||!expected.has(part.chat))return null;
    parts.set(part.chat,part);
  }
  for(const row of checkpoint.manifest){
    const part=parts.get(row.chat),entries=part&&Object.keys(part).sort().join(',')==='chat,digest,files,retired'?entriesOf(part.files,cap.maxPerChat,row.chat):null;
    const retired=part?retiredOf(part.retired,cap.maxRetired,row.chat):null;
    const hashes=entries&&retired?new Set([...entries.values(),...retired.values()].map(entry=>entry.sha256).filter(Boolean)):null;
    if(!entries||!retired||entries.size!==row.count||retired.size!==row.retired_count||hashes.size!==row.hashes.length||row.hashes.some(hash=>!hashes.has(hash))||row.paths.some(path=>!entries.has(path))||part.digest!==row.digest||digest({chat:part.chat,files:part.files,retired:part.retired})!==row.digest){unknownChats.add(row.chat);for(const path of row.paths)unknownPaths.add(path);for(const hash of row.hashes)unknownHashes.add(hash);continue;}
    for(const [path,entry] of entries){if(files.has(path))return null;files.set(path,entry);}
    for(const [key,entry] of retired)retiredHashes.set(key,entry);
  }
  const whole=digest(data)===checkpoint.snapshot_digest;
  // A whole-snapshot mismatch with no identified broken partition is structural damage, not a clean scope proof.
  if(!whole&&!unknownChats.size||requireWhole&&(!whole||unknownChats.size))return null;
  return {ok:unknownChats.size===0,files,retiredHashes,unknownAll:false,unknownChats,unknownPaths,unknownHashes,status:unknownChats.size?'partial':'verified',generation:checkpoint.generation,checkpoint};
}

/** Returns healthy partitions plus explicitly unknown scopes. Missing is empty only when no checkpoint exists.
 * expectedCheckpoint is an optional already-trusted in-process digest: a changed witness cannot silently replace it.
 * v1 input preserves the preexisting migration boundary, then the first successful save creates witnesses. */
export function loadTaintFileStore(file,options={}){
  const {expectedCheckpoint}=options;
  if(!file)return expectedCheckpoint===undefined?empty():unknown('checkpoint_changed');
  if(typeof file!=='string'||networkPath(file)||!(win32.isAbsolute(file)||posix.isAbsolute(file)))return unknown('invalid_store');
  const cap=limits(options);if(!validLimits(cap))return unknown('invalid_limits');
  const paths=sidecars(file);let checkpoint,checkpointMissing=false;
  // A known post-effect provenance failure is durable. Neither a legacy empty file nor a verified older backup may
  // turn the untracked output clean after restart. Only explicit owner recovery can remove this marker.
  try{readJSON(paths.uncertain,4096);return unknown('explicit_uncertainty');}catch(error){if(error.code!=='ENOENT')return unknown('uncertainty_unreadable');}
  try{checkpoint=checkpointOf(readJSON(paths.checkpoint,cap.maxBytes),cap);if(!checkpoint)return unknown('checkpoint_invalid');}
  catch(error){if(error.code==='ENOENT')checkpointMissing=true;else return unknown('checkpoint_unreadable');}
  // A crash during a newer save must not recover an older snapshot that omits a freshly recorded artifact.
  try{
    const pending=readJSON(paths.pending,4096);
    if(pending?.version!==1||!HEX.test(pending.checkpoint??'')||!Number.isSafeInteger(pending.generation)||pending.generation<1)return unknown('pending_invalid');
    if(checkpointMissing||pending.checkpoint!==checkpoint.digest||pending.generation!==checkpoint.generation)return unknown('write_uncommitted');
  }catch(error){if(error.code!=='ENOENT')return unknown('pending_unreadable');}
  if(expectedCheckpoint!==undefined&&checkpoint?.digest!==expectedCheckpoint)return unknown('checkpoint_changed');
  let data,mainError;
  try{data=readJSON(file,cap.maxBytes);}catch(error){mainError=error;}
  if(checkpointMissing){
    if(mainError?.code==='ENOENT'){
      try{lstatSync(paths.backup);return unknown('orphan_backup');}catch(error){return error.code==='ENOENT'?empty():unknown('backup_unreadable');}
    }
    if(data?.version!==1)return unknown('checkpoint_missing');
    const files=entriesOf(data.files,cap.maxFiles);if(!files)return unknown('legacy_invalid');
    const counts=new Map();for(const entry of files.values())counts.set(entry.chat,(counts.get(entry.chat)??0)+1);
    return [...counts.values()].some(count=>count>cap.maxPerChat)?unknown('legacy_quota'):{...empty('legacy'),files,legacyDigest:digest(data)};
  }
  let current=data?snapshotState(data,checkpoint,cap):null;
  if(current?.ok)return current;
  // Backups only establish the checkpoint's exact snapshot, never an older generation that could omit recent taint.
  try{const recovered=snapshotState(readJSON(paths.backup,cap.maxBytes),checkpoint,cap,{requireWhole:true});if(recovered)return {...recovered,status:'recovered'};}catch{}
  return current??unknown(mainError?'snapshot_unreadable':'snapshot_invalid');
}
export const taintFileScopeKnown=(state,chat)=>state?.unknownAll===false&&chatId(chat)&&!state.unknownChats?.has(chat);
export function markTaintFileStoreUnknown(file,{reason='untracked_provenance',now=Date.now}={}){
  if(typeof file!=='string'||!absoluteStorePath(file)||!['untracked_provenance','retired_full','partial_write'].includes(reason))return {ok:false,reason:'invalid_store'};
  const path=sidecars(file).uncertain;
  try{const prior=readJSON(path,4096);if(prior?.version===1&&prior.unknown===true)return {ok:true,existing:true};return {ok:false,reason:'uncertainty_invalid'};}
  catch(error){if(error.code!=='ENOENT')return {ok:false,reason:'uncertainty_unwritable'};}
  try{atomicJSON(path,{version:1,unknown:true,reason,at:now()},limits({}));const saved=readJSON(path,4096);return {ok:saved?.version===1&&saved.unknown===true};}
  catch{return {ok:false,reason:'uncertainty_unwritable'};}
}
export function taintFileTargetsKnown(state,{paths=[],search=false,hashes=[],normalized=false}={}){
  if(state?.unknownAll!==false||!Array.isArray(paths)||!Array.isArray(hashes)||hashes.some(hash=>state.unknownHashes.has(hash)))return false;
  const foldPath=path=>String(path).replaceAll('\\','/').toLowerCase();
  try{
    const unknownPaths=normalized?Array.from(state.unknownPaths,foldPath):[...state.unknownPaths];
    return paths.every(path=>{
      const target=normalized?foldPath(path):canonicalPath(path);
      return !unknownPaths.some(unknownPath=>target===unknownPath||search&&pathWithin(target,unknownPath));
    });
  }catch{return false;}
}

function atomicJSON(file,value,cap){
  const bytes=Buffer.from(JSON.stringify(value)+'\n');if(bytes.length>cap.maxBytes)throw new Error('snapshot_too_large');
  for(const target of [file,dirname(file)])try{if(lstatSync(target).isSymbolicLink())throw new Error('link');}catch(error){if(error.code!=='ENOENT')throw error;}
  mkdirSync(dirname(file),{recursive:true});const pending=file+'.tmp-'+randomUUID();let fd;
  try{fd=openSync(pending,'wx',0o600);let offset=0;while(offset<bytes.length)offset+=writeSync(fd,bytes,offset,bytes.length-offset);fsyncSync(fd);closeSync(fd);fd=undefined;renameSync(pending,file);}
  finally{if(fd!==undefined)closeSync(fd);try{unlinkSync(pending);}catch{}}
}
/** Never overwrite an unknown partition. A failed checkpoint commit keeps the old verified backup usable. */
export function saveTaintFileStore(file,entries,options={}){
  const cap=limits(options);if(typeof file!=='string'||!file||networkPath(file)||!(win32.isAbsolute(file)||posix.isAbsolute(file))||!validLimits(cap))return {ok:false,reason:'invalid_store'};
  const previous=options.state??loadTaintFileStore(file,options);if(!previous.ok)return {ok:false,reason:'unknown_partition',state:previous};
  if(options.expectedCheckpoint!==undefined&&options.expectedCheckpoint!==previous.checkpoint?.digest)return {ok:false,reason:'checkpoint_changed',state:previous};
  const values=entries instanceof Map?[...entries.values()]:entries;
  if(Array.isArray(values)&&values.length>cap.maxFiles)return {ok:false,reason:'quota'};
  const files=entriesOf(values,cap.maxFiles);if(!files)return {ok:false,reason:'invalid_entries'};
  const rawRetired=options.retiredHashes??previous.retiredHashes??new Map();
  const retired=retiredOf(rawRetired instanceof Map?[...rawRetired.values()]:rawRetired,cap.maxRetired);if(!retired)return {ok:false,reason:'invalid_retired'};
  const groups=new Map(),groupOf=chat=>{let group=groups.get(chat);if(!group){group={files:[],retired:[]};groups.set(chat,group);}return group;};
  for(const entry of files.values()){const group=groupOf(entry.chat);group.files.push(entry);if(group.files.length>cap.maxPerChat)return {ok:false,reason:'quota'};}
  for(const entry of retired.values())groupOf(entry.chat).retired.push(entry);
  const partitions=[...groups].sort(([a],[b])=>a.localeCompare(b)).map(([chat,group])=>{const payload={chat,files:group.files.sort((a,b)=>a.path.localeCompare(b.path)),retired:group.retired.sort((a,b)=>a.sha256.localeCompare(b.sha256))};return {...payload,digest:digest(payload)};});
  const generation=previous.generation+1,data={version:2,generation,partitions};
  const payload={version:1,generation,previous:previous.checkpoint?.digest??GENESIS,snapshot_digest:digest(data),manifest:partitions.map(part=>({chat:part.chat,count:part.files.length,retired_count:part.retired.length,digest:part.digest,paths:part.files.map(entry=>entry.path),hashes:[...new Set([...part.files,...part.retired].map(entry=>entry.sha256).filter(Boolean))].sort()}))};
  const checkpoint={...payload,digest:digest(payload)},paths=sidecars(file);
  let lock;
  try{
    mkdirSync(dirname(file),{recursive:true});lock=openSync(file+'.lock','wx',0o600);
    const observed=loadTaintFileStore(file,{...options,...previous.checkpoint?{expectedCheckpoint:previous.checkpoint.digest}:{}});
    if(!observed.ok||observed.generation!==previous.generation||previous.legacyDigest&&observed.legacyDigest!==previous.legacyDigest)return {ok:false,reason:'store_changed',state:observed};
    atomicJSON(paths.pending,{version:1,generation,checkpoint:checkpoint.digest},cap);
    atomicJSON(file,data,cap);
    atomicJSON(paths.checkpoint,checkpoint,cap);
    let backupOk=true;try{atomicJSON(paths.backup,data,cap);}catch{backupOk=false;}
    try{unlinkSync(paths.pending);}catch{}
    const state=loadTaintFileStore(file,{...options,expectedCheckpoint:checkpoint.digest});
    return {ok:state.ok,backupOk,state,...state.ok?{}:{reason:'verification_failed'}};
  }catch(error){return {ok:false,reason:error.code==='EEXIST'?'locked':'write_failed',state:loadTaintFileStore(file,options)};}
  finally{if(lock!==undefined){closeSync(lock);try{unlinkSync(file+'.lock');}catch{}}}
}

export function taintFileQuota(files,{chat,maxFiles=TAINT_STORE_MAX_FILES,maxPerChat=TAINT_STORE_PER_CHAT}={}){
  let mine=0;for(const entry of files.values())if(entry.chat===chat)mine++;
  const total=files.size;return {total,mine,maxFiles,maxPerChat,near:total>=Math.ceil(maxFiles*.9)||mine>=Math.ceil(maxPerChat*.9),full:total>=maxFiles||mine>=maxPerChat};
}
const sameStat=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs;
function artifactFact(path,hashMax){
  let fd,consumed=0;const uncertain=()=>({unknown:true,bytesRead:consumed});
  try{
    const api=/^[a-z]:[\\/]/i.test(path)?win32:posix;
    for(let target=path,depth=0;;depth++){
      if(depth>128)return uncertain();
      try{if(lstatSync(target).isSymbolicLink())return uncertain();}catch(error){if(!['ENOENT','ENOTDIR'].includes(error.code))return uncertain();}
      const parent=api.dirname(target);if(parent===target)break;target=parent;
    }
    let before;try{before=lstatSync(path);}catch(error){return ['ENOENT','ENOTDIR'].includes(error.code)?{missing:true,bytesRead:0}:uncertain();}
    if(!before.isFile()||before.size>hashMax)return uncertain();
    fd=openSync(path,'r');const opened=fstatSync(fd);if(!sameStat(before,opened))return uncertain();
    const hash=createHash('sha256'),chunk=Buffer.alloc(65536);let position=0;
    while(position<opened.size){const count=readSync(fd,chunk,0,Math.min(chunk.length,opened.size-position),position);if(!count)break;position+=count;consumed+=count;hash.update(chunk.subarray(0,count));}
    const after=fstatSync(fd);if(!sameStat(opened,after)||!sameStat(after,lstatSync(path))||position!==after.size)return uncertain();
    return {sha256:hash.digest('hex'),bytesRead:consumed};
  }catch{return uncertain();}finally{if(fd!==undefined)closeSync(fd);}
}
/** Read the digest of stable local bytes using the same bounds and link checks as pruning. */
export function readTaintArtifact(path){
  if(typeof path!=='string'||!absoluteStorePath(path))return {unknown:true};
  return artifactFact(path,64*1024*1024);
}
/** Returns a proposed new map; caller persists it before replacing current provenance. No sessions are touched. */
export function pruneTaintFiles(state,{hashMax=64*1024*1024,maxRetired=TAINT_STORE_MAX_RETIRED,maxChecks=128,maxHashBytes=64*1024*1024}={}){
  const files=new Map(state?.files??[]),retiredHashes=new Map(state?.retiredHashes??[]),removed=[];let uncertain=0,retiredSkipped=0;
  if(!state?.ok||!Number.isSafeInteger(hashMax)||hashMax<0||hashMax>64*1024*1024||!Number.isSafeInteger(maxRetired)||maxRetired<0||maxRetired>TAINT_STORE_MAX_RETIRED||!Number.isSafeInteger(maxChecks)||maxChecks<1||maxChecks>1024||!Number.isSafeInteger(maxHashBytes)||maxHashBytes<0||maxHashBytes>64*1024*1024)return {files,retiredHashes,removed,uncertain,retiredSkipped,reason:'unknown_state'};
  const entries=[...files],start=entries.length?(state.pruneCursor??0)%entries.length:0;let checked=0,hashedBytes=0;
  for(let offset=0;offset<Math.min(maxChecks,entries.length);offset++){
    const [path,entry]=entries[(start+offset)%entries.length],fact=artifactFact(path,Math.min(hashMax,Math.max(0,maxHashBytes-hashedBytes)));
    checked++;hashedBytes+=fact.bytesRead??0;
    if(fact.missing||entry.sha256!==null&&fact.sha256&&fact.sha256!==entry.sha256){
      if(entry.sha256!==null&&!retiredHashes.has(retiredKey(entry))){
        if(retiredHashes.size>=maxRetired){retiredSkipped++;continue;}
        retiredHashes.set(retiredKey(entry),{chat:entry.chat,sha256:entry.sha256,at:entry.at});
      }
      files.delete(path);removed.push({path,chat:entry.chat,reason:fact.missing?'missing':'replaced'});
    }
    else if(fact.unknown)uncertain++;
  }
  return {files,retiredHashes,removed,uncertain,retiredSkipped,checked,hashedBytes,nextCursor:entries.length?(start+checked)%entries.length:0,retiredNear:retiredHashes.size>=Math.ceil(maxRetired*.9)};
}
