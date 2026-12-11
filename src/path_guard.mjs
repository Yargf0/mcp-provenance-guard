// Shared lexical and real path normalization for the provenance store.
import {realpathSync,lstatSync,readlinkSync} from 'node:fs';
import {win32,posix,dirname,resolve} from 'node:path';
const nativePath=process.platform==='win32'?win32:posix;

export function pathSemantics(path,cwd){
  // The session cwd decides target semantics; a Windows-looking filename on POSIX stays a filename.
  if(/^\/(?!\/)/.test(String(cwd)))return posix;
  if(/^[a-z]:[\\/]/i.test(String(cwd)))return win32;
  if(/^[a-z]:[\\/]|^[\\/]{2}|^[\\/]\?\?[\\/]/i.test(String(path)))return win32;
  return /^\/(?!\/)/.test(String(path))?posix:nativePath;
}

const UNC=/^[\\/]{2}/;
// \\?\C:\x and \\.\C:\x name C:\x; \\?\UNC\host\share names \\host\share.
function stripDevice(text){
  return text.replace(/^[\\/]{2}[?.][\\/]UNC[\\/]/i,'\\\\').replace(/^[\\/]{2}[?.][\\/](?=[a-z]:)/i,'');
}
// \\host\c$\x (an admin share; of this machine it is C:\x) is read as the local drive whatever the host.
function adminShare(full){
  const match=/^\\\\([^\\]+)\\([a-z])\$(?:\\(.*))?$/i.exec(full);
  return match?`${match[2]}:\\${match[3]??''}`:full;
}
// Win32 drops trailing dots and spaces of a name, and name:stream (or name::$DATA) is the same file or folder.
function win32Names(full){
  const unc=full.startsWith('\\\\'),parts=full.split('\\');
  const fixed=parts.map((part,index)=>{
    if(index===0||unc&&index<4||part==='')return part;
    const name=part.split(':')[0].replace(/[. ]+$/,'');
    return name||part;
  });
  return fixed.join('\\');
}
function fold(path){
  const unc=/^[\\/]{2}/.test(path);
  let text=path.replace(/[\\/]+/g,'/').toLowerCase();
  if(unc)text='/'+text;
  return text.length>1&&text.endsWith('/')&&!/^[a-z]:\/$/.test(text)?text.slice(0,-1):text;
}
const baseOf=(cwd,api=pathSemantics(cwd,cwd))=>typeof cwd==='string'&&api.isAbsolute(cwd)?(api===win32?stripDevice(cwd):cwd):process.cwd();
// A network or device target, judged before any file system call: a share left after a drive device prefix is
// stripped, a \??\ path, or one that resolves against the cwd to a share.
export function networkPath(path,cwd){
  const raw=String(path).trim();
  if(pathSemantics(raw,cwd)===posix)return false;
  if(/^[\\/]\?\?[\\/]/.test(raw)||UNC.test(stripDevice(raw)))return true;
  return UNC.test(win32.resolve(baseOf(cwd),stripDevice(raw)));
}
// The real path of a target that may not exist yet: the longest existing prefix resolved, the rest appended. A share
// that is not an admin share is returned as it is, never touched (no SMB round trip).
function lexicalPath(path,cwd){
  const api=pathSemantics(path,cwd);
  return api===win32?win32Names(adminShare(api.resolve(baseOf(cwd,api),stripDevice(String(path))))):api.resolve(baseOf(cwd,api),String(path));
}
export function canonicalPath(path,cwd){
  const api=pathSemantics(path,cwd),windows=api===win32;
  let full=lexicalPath(path,cwd);
  if(UNC.test(full))return fold(full);
  const tail=[];let head=full;
  for(;;){
    let real=null;
    try{if(windows===(process.platform==='win32')){lstatSync(head);real=realpathSync.native(head);}}catch{}
    if(real!==null){full=windows?win32Names(adminShare(stripDevice(real))):real;if(tail.length)full=api.join(full,...tail);break;}
    const parent=api.dirname(head);
    if(parent===head)break;
    tail.unshift(api.basename(head));head=parent;
  }
  return windows?fold(full):full;
}
export const pathWithin=(parent,child)=>parent===child||child.startsWith(parent.endsWith('/')?parent:parent+'/');

export function localPath(value) {
  if (typeof value !== 'string' || !value.trim() || value.includes('\0') || networkPath(value)) return null;
  const path = resolve(value);
  return networkPath(path) ? null : path;
}

// Inspect parents first so a local-looking path cannot lead through a link to a network share.
export function localLinks(path, remaining = 40) {
  const targets = [];
  for (let target = path; target !== dirname(target); target = dirname(target)) targets.push(target);
  for (const target of targets.reverse()) {
    let info;
    try { info = lstatSync(target); } catch { break; }
    if (!info.isSymbolicLink()) continue;
    try {
      const link = readlinkSync(target);
      if (!remaining || networkPath(link)) return false;
      const resolved = localPath(resolve(dirname(target), link));
      if (!resolved || !localLinks(resolved, remaining - 1)) return false;
    } catch { return false; }
  }
  return true;
}
