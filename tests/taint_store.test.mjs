import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,rmdirSync,writeFileSync,readFileSync,unlinkSync,symlinkSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {canonicalPath} from '../src/path_guard.mjs';
import {loadTaintFileStore,saveTaintFileStore,markTaintFileStoreUnknown,taintFileScopeKnown,taintFileTargetsKnown,pruneTaintFiles,taintFileQuota} from '../src/taint_store.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
test('normalized host paths preserve uncertainty checks without resolving paths again',()=>{
  const state={unknownAll:false,unknownHashes:new Set(['a'.repeat(64)]),unknownPaths:new Set(['z:/replay/uncertain.txt','/Replay/Unknown.txt'])};
  assert.equal(taintFileTargetsKnown(state,{paths:['Z:/replay/public.txt'],normalized:true}),true);
  assert.equal(taintFileTargetsKnown(state,{paths:['Z:/replay/uncertain.txt'],normalized:true}),false);
  assert.equal(taintFileTargetsKnown(state,{paths:['Z:/replay'],search:true,normalized:true}),false);
  assert.equal(taintFileTargetsKnown(state,{paths:['/replay/unknown.txt'],normalized:true}),false);
  assert.equal(taintFileTargetsKnown(state,{paths:['/replay'],search:true,normalized:true}),false);
  assert.equal(taintFileTargetsKnown(state,{paths:['/replay/unknown.txt']}),true);
  assert.equal(taintFileTargetsKnown(state,{hashes:['a'.repeat(64)],normalized:true}),false);
  assert.equal(taintFileTargetsKnown({...state,unknownAll:true},{paths:[],normalized:true}),false);
});
function fixture(t){
  const root=realpathSync.native(mkdtempSync(fileURLToPath(new URL('../.taint-store-', import.meta.url))));t.after(()=>rmSync(root,{recursive:true,force:true}));
  const file=join(root,'taint.json');
  const entry=(name,chat='a',content='untrusted')=>{const path=canonicalPath(join(root,name));writeFileSync(path,content);return {path,chat,sha256:sha(content),size:Buffer.byteLength(content),at:1};};
  return {root,file,entry};
}
test('legacy provenance validates canonically and atomically gains exact checkpoint/backup witnesses',t=>{
  const f=fixture(t),a=f.entry('report.md');
  assert.equal(loadTaintFileStore(f.file).status,'empty');
  writeFileSync(f.file,JSON.stringify({version:1,files:[a]}));
  const legacy=loadTaintFileStore(f.file);assert.equal(legacy.status,'legacy');assert.equal(legacy.files.size,1);
  const saved=saveTaintFileStore(f.file,legacy.files,{state:legacy});assert.equal(saved.ok,true);assert.equal(saved.backupOk,true);
  assert.equal(saved.state.status,'verified');assert.equal(saved.state.generation,1);
  assert.deepEqual([...saved.state.files.values()],[a]);
  const cp=JSON.parse(readFileSync(f.file+'.checkpoint.json'));assert.deepEqual(cp.manifest[0].paths,[a.path]);
  assert.equal(loadTaintFileStore(f.file,{expectedCheckpoint:'f'.repeat(64)}).status,'checkpoint_changed');
  const invalid={...a,path:'relative.md'};assert.equal(saveTaintFileStore(f.file,[invalid],{state:saved.state}).ok,false);
  assert.equal(loadTaintFileStore(f.file).generation,1,'invalid save preserves snapshot');
});
test('a pinned checkpoint cannot fall back to an empty or legacy store',t=>{
  const f=fixture(t),a=f.entry('report.md');
  const saved=saveTaintFileStore(f.file,[a]);assert.equal(saved.ok,true);
  const options={expectedCheckpoint:saved.state.checkpoint.digest};
  unlinkSync(f.file+'.checkpoint.json');
  unlinkSync(f.file+'.verified.json');
  unlinkSync(f.file);
  for(const file of [undefined,f.file]){
    const loaded=loadTaintFileStore(file,options);
    assert.equal(loaded.status,'checkpoint_changed');assert.equal(loaded.unknownAll,true);
  }
  writeFileSync(f.file,JSON.stringify({version:1,files:[a]}));
  const legacy=loadTaintFileStore(f.file,options);
  assert.equal(legacy.status,'checkpoint_changed');assert.equal(legacy.unknownAll,true);
});
test('truncated main recovers only the exact checkpoint snapshot; older backups cannot erase newer taint',t=>{
  const f=fixture(t),a=f.entry('one.md'),b=f.entry('two.md','b');
  const one=saveTaintFileStore(f.file,[a]);assert.equal(one.ok,true);
  const old=readFileSync(f.file+'.verified.json','utf8');
  const two=saveTaintFileStore(f.file,[a,b],{state:one.state});assert.equal(two.ok,true);
  writeFileSync(f.file,'{"version":2');
  const recovered=loadTaintFileStore(f.file);assert.equal(recovered.status,'recovered');assert.equal(recovered.files.size,2);
  writeFileSync(f.file+'.verified.json',old);
  assert.equal(loadTaintFileStore(f.file).unknownAll,true,'older generation is never a clean recovery');
});
test('damage to one partition preserves independent healthy scope and the protected unknown-path index',t=>{
  const f=fixture(t),a=f.entry('healthy.md','healthy'),b=f.entry('unknown.md','damaged');
  const saved=saveTaintFileStore(f.file,[a,b]);assert.equal(saved.ok,true);
  for(const path of [f.file,f.file+'.verified.json']){
    const data=JSON.parse(readFileSync(path));data.partitions.find(part=>part.chat==='damaged').files[0].sha256='0'.repeat(64);writeFileSync(path,JSON.stringify(data));
  }
  const partial=loadTaintFileStore(f.file);assert.equal(partial.status,'partial');assert.equal(partial.ok,false);assert.equal(partial.unknownAll,false);
  assert.equal(taintFileScopeKnown(partial,'healthy'),true);assert.equal(taintFileScopeKnown(partial,'damaged'),false);
  assert.equal(partial.files.size,1);assert.equal(partial.unknownPaths.has(b.path),true);
  assert.equal(taintFileTargetsKnown(partial,{paths:[a.path]}),true);
  assert.equal(taintFileTargetsKnown(partial,{paths:[b.path]}),false);
  assert.equal(taintFileTargetsKnown(partial,{paths:[a.path],hashes:[b.sha256]}),false);
  assert.equal(taintFileTargetsKnown(partial,{paths:[f.root],search:true}),false);
  assert.equal(saveTaintFileStore(f.file,[a],{state:partial}).reason,'unknown_partition','unknown entries cannot be overwritten away');
});
test('tampered checkpoint or in-process witness mismatch closes unknown scopes rather than trusting backup data',t=>{
  const f=fixture(t),a=f.entry('active.ps1');const saved=saveTaintFileStore(f.file,[a]);assert.equal(saved.ok,true);
  const cp=JSON.parse(readFileSync(f.file+'.checkpoint.json'));cp.manifest[0].count++;writeFileSync(f.file+'.checkpoint.json',JSON.stringify(cp));
  assert.equal(loadTaintFileStore(f.file).status,'checkpoint_invalid');
  assert.equal(taintFileScopeKnown(loadTaintFileStore(f.file),'a'),false);
  assert.equal(saveTaintFileStore(f.file,[a],{state:saved.state}).reason,'store_changed');
});
test('an unfinished newer save blocks stale backup recovery; commit witnesses are finite and failed writes fail closed',t=>{
  const f=fixture(t),a=f.entry('one.md');const saved=saveTaintFileStore(f.file,[a]);assert.equal(saved.ok,true);
  writeFileSync(f.file+'.pending.json',JSON.stringify({version:1,generation:2,checkpoint:'1'.repeat(64)}));
  assert.equal(loadTaintFileStore(f.file).status,'write_uncommitted');
  unlinkSync(f.file+'.pending.json');
  const second=join(f.root,'small.json');const failed=saveTaintFileStore(second,[a],{maxBytes:256});
  assert.equal(failed.ok,false);assert.equal(loadTaintFileStore(second,{maxBytes:256}).unknownAll,true);
});
test('concurrent or changed stores cannot be overwritten by a stale in-process snapshot',t=>{
  const f=fixture(t),a=f.entry('one.md'),b=f.entry('two.md','b');
  const first=saveTaintFileStore(f.file,[a]);const second=saveTaintFileStore(f.file,[a,b],{state:first.state});assert.equal(second.ok,true);
  assert.equal(saveTaintFileStore(f.file,[a],{state:first.state}).reason,'store_changed');
  assert.equal(loadTaintFileStore(f.file).files.size,2);
  writeFileSync(f.file+'.lock','synthetic other writer');
  assert.equal(saveTaintFileStore(f.file,[a],{state:second.state}).reason,'locked');
  assert.equal(loadTaintFileStore(f.file).files.size,2);
});
test('a supplied state and expected checkpoint must agree before saving',t=>{
  const f=fixture(t),a=f.entry('one.md'),b=f.entry('two.md','b');
  const first=saveTaintFileStore(f.file,[a]);
  assert.equal(first.ok,true);
  const checkpoint=first.state.checkpoint.digest;
  const conflict=saveTaintFileStore(f.file,[a,b],{state:first.state,expectedCheckpoint:'0'.repeat(64)});
  assert.equal(conflict.ok,false);
  assert.deepEqual([...loadTaintFileStore(f.file,{expectedCheckpoint:checkpoint}).files.values()],[a]);
  assert.equal(saveTaintFileStore(f.file,[a,b],{state:first.state,expectedCheckpoint:checkpoint}).ok,true);
});
test('pruning checks stable actual bytes or proven absence and retains unchanged active scripts and unknown hashes',t=>{
  const f=fixture(t),active=f.entry('active.ps1'),missing=f.entry('missing.md'),changed=f.entry('changed.md'),unknown=f.entry('unknown.md'),large=f.entry('large.md','a','longer');unknown.sha256=null;
  const state=saveTaintFileStore(f.file,[active,missing,changed,unknown,large]).state;
  unlinkSync(missing.path);writeFileSync(changed.path,'replaced');writeFileSync(unknown.path,'other');
  const proposed=pruneTaintFiles(state,{hashMax:5});
  assert.equal(proposed.files.has(missing.path),false);assert.equal(proposed.files.has(changed.path),true,'oversize cannot prove a hash replacement');
  const checked=pruneTaintFiles(state);
  assert.deepEqual(checked.removed.map(row=>row.reason).sort(),['missing','replaced']);
  assert.equal(checked.files.has(active.path),true);assert.equal(checked.files.has(unknown.path),true);
  assert.equal(state.files.size,5,'pruning proposes; it does not mutate persisted or in-process original state');
  assert.equal(saveTaintFileStore(f.file,checked.files,{state,retiredHashes:checked.retiredHashes}).ok,true);
  assert.equal(loadTaintFileStore(f.file).files.size,3);
  assert.equal(loadTaintFileStore(f.file).retiredHashes.size,1,'same bytes retain copy provenance after original paths are pruned');
});
test('pruning retains a link swap and a malformed/unverified state instead of dropping active provenance',t=>{
  const f=fixture(t);mkdirSync(join(f.root,'original'));mkdirSync(join(f.root,'target'));
  const entry=f.entry('original/script.ps1');f.entry('target/script.ps1','b');
  const state=saveTaintFileStore(f.file,[entry]).state;unlinkSync(entry.path);rmdirSync(join(f.root,'original'));
  try{symlinkSync(join(f.root,'target'),join(f.root,'original'),'junction');}catch(error){t.skip('junction unavailable: '+error.code);return;}
  const result=pruneTaintFiles(state);assert.equal(result.removed.length,0);assert.equal(result.uncertain,1);
  assert.equal(pruneTaintFiles({...state,ok:false}).reason,'unknown_state');
});
test('retired hash archive is bounded and pruning never forgets a live renamed copy when that archive is full',t=>{
  const f=fixture(t),original=f.entry('original.md');f.entry('renamed.md','other');
  const state=saveTaintFileStore(f.file,[original]).state;unlinkSync(original.path);
  const blocked=pruneTaintFiles(state,{maxRetired:0});assert.equal(blocked.files.has(original.path),true);assert.equal(blocked.retiredSkipped,1);
  const cleaned=pruneTaintFiles(state);assert.equal(cleaned.files.size,0);assert.equal(cleaned.retiredHashes.size,1);
  const persisted=saveTaintFileStore(f.file,cleaned.files,{state,retiredHashes:cleaned.retiredHashes});assert.equal(persisted.ok,true);
  assert.equal([...persisted.state.retiredHashes.values()][0].sha256,sha(readFileSync(join(f.root,'renamed.md'))));
});
test('pruning has finite work and byte budgets and advances a process-local cursor',t=>{
  const f=fixture(t),a=f.entry('a.md','a','1111'),b=f.entry('b.md','a','2222'),c=f.entry('c.md','a','3333');
  const state=saveTaintFileStore(f.file,[a,b,c]).state;
  const first=pruneTaintFiles(state,{maxChecks:2,maxHashBytes:4});assert.equal(first.checked,2);assert.equal(first.hashedBytes,4);assert.equal(first.uncertain,1);
  assert.equal(first.nextCursor,2);
  unlinkSync(c.path);const next=pruneTaintFiles({...state,pruneCursor:first.nextCursor},{maxChecks:1});
  assert.equal(next.checked,1);assert.equal(next.removed[0].path,c.path);
});
test('quotas remain finite and near-quota diagnostics are specific to total and chat counts',t=>{
  const f=fixture(t),a=f.entry('a.md'),b=f.entry('b.md'),c=f.entry('c.md','b');
  const saved=saveTaintFileStore(f.file,[a,b],{maxFiles:3,maxPerChat:2});assert.equal(saved.ok,true);
  assert.deepEqual(taintFileQuota(saved.state.files,{chat:'a',maxFiles:3,maxPerChat:2}),{total:2,mine:2,maxFiles:3,maxPerChat:2,near:true,full:true});
  assert.equal(saveTaintFileStore(f.file,[a,b,{...c,chat:'a'}],{state:saved.state,maxFiles:3,maxPerChat:2}).reason,'quota');
  assert.equal(saveTaintFileStore(f.file,[a,b,c],{state:saved.state,maxFiles:2,maxPerChat:2}).reason,'quota');
});
test('known untracked post-effect output leaves a durable uncertainty witness that valid older snapshots cannot clear',t=>{
  const f=fixture(t),a=f.entry('old.md');const state=saveTaintFileStore(f.file,[a]).state;
  assert.equal(markTaintFileStoreUnknown(f.file,{reason:'partial_write',now:()=>1}).ok,true);
  assert.equal(loadTaintFileStore(f.file).status,'explicit_uncertainty');
  assert.equal(loadTaintFileStore(f.file).unknownAll,true);
  assert.equal(saveTaintFileStore(f.file,[a],{state}).ok,false,'a successful older snapshot cannot erase the marker');
  assert.equal(markTaintFileStoreUnknown(f.file).ok,true,'repeat marking preserves the durable guard');
  assert.equal(markTaintFileStoreUnknown('\\\\host\\share\\taint.json').ok,false);
  const refused=join(f.root,'unwritable.json');mkdirSync(refused+'.uncertain.json');
  assert.equal(markTaintFileStoreUnknown(refused).ok,false,'an invalid/unwritable marker is not reported as retained');
  assert.equal(loadTaintFileStore(refused).unknownAll,true);
});
