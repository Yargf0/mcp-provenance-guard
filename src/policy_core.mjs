// Pure policy evaluation. The host supplies filesystem facts and normalization.
// No runtime configuration, filesystem, environment or network is read here.
import { posix } from 'node:path';
import { LEGACY_HOST_CONFIG } from './legacy_host_config.mjs';

const strings = value => Array.isArray(value) ? value.filter(x => typeof x === 'string') : [];
const lower = value => String(value ?? '').toLowerCase();
const slash = value => String(value ?? '').replaceAll('\\', '/');
const withinPrefix = root => root.endsWith('/') ? root : root + '/';
const inside = (value, root) => typeof root === 'string' && root !== '' &&
  (value === root || value.startsWith(withinPrefix(root)));
const basename = value => slash(value).split('/').at(-1).toLowerCase().replace(/\.(exe|cmd|bat)$/, '');
const aliases = {rm:'remove-item',ri:'remove-item',rd:'remove-item',rmdir:'remove-item',del:'remove-item',erase:'remove-item',sc:'set-content',ac:'add-content',ni:'new-item',cp:'copy-item',copy:'copy-item',mv:'move-item',move:'move-item',ren:'rename-item'};
const mutationVerbs = new Set(['remove-item','set-content','add-content','out-file','new-item','copy-item','move-item','rename-item']);
const destructiveVerbs = new Set(['format','diskpart','format-volume','clear-disk','initialize-disk']);
const matches = (patterns, value) => patterns.some(pattern => pattern.test(value));
const rootOf = (roots, key) => key !== null && Object.hasOwn(roots, key) ? roots[key] : undefined;

function toolPolicy(tool, config) {
  const enrolled = config.tools[tool];
  const specs = enrolled ? [enrolled] : config.allowUnknownTool
    ? config.toolMatchers.filter(rule => rule.pattern.test(tool)) : [];
  return {
    has: capability => specs.some(spec => spec.role === capability || spec.capabilities.includes(capability)),
    outboundArgKeys: new Set(specs.flatMap(spec => spec.outboundArgKeys)),
    enrolled: Boolean(enrolled),
  };
}

function pathOf(value, call, config) {
  let p = slash(value).replace(/^['"]|['"]$/g, '');
  const roots = call.state?.protected_roots ?? {};
  for (const { pattern, rootKey } of config.protectedPaths.envPrefixes) {
    const root = rootOf(roots, rootKey);
    if (typeof root === 'string') p = p.replace(pattern, root);
  }
  if (!/^(?:[a-z]:\/|\/)/i.test(p)) p = `${slash(call.cwd ?? call.args?.workdir ?? '')}/${p}`;
  // Preserve UNC/device prefixes: normalizing them first would lose the floor.
  const normalized = lower(p.startsWith('//') ? p : posix.normalize(p));
  return /^(?:[a-z]:)?\/$/.test(normalized) ? normalized : normalized.replace(/\/$/, '');
}

// Split only unquoted command boundaries. Token values retain quoted spaces.
function segments(text) {
  const out = []; let part = '', quote = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if ((ch === '`' || ch === '^') && i + 1 < text.length) { part += text[++i]; continue; }
    if (quote) { part += ch; if (ch === quote) quote = ''; continue; }
    if (ch === '"' || ch === "'") { quote = ch; part += ch; continue; }
    if (ch === ';' || ch === '\n' || ch === '|' || (ch === '&' && text[i + 1] === '&')) {
      if (part.trim()) out.push(part.trim()); part = ''; if (text[i + 1] === ch) i++; continue;
    }
    part += ch;
  }
  if (part.trim()) out.push(part.trim());
  return out;
}
function tokens(text) {
  return [...text.matchAll(/"([^"\n]*)"|'([^'\n]*)'|([^\s]+)/g)].map(m => m[1] ?? m[2] ?? m[3]);
}
function commands(text, depth = 0) {
  if (depth > 8) return [];
  const out = [];
  for (const part of segments(text)) {
    const ts = tokens(part); if (ts[0] === '&' || ts[0] === '.') ts.shift();
    if (!ts.length) continue;
    const name = basename(ts[0]); const verb = aliases[name] ?? name;
    out.push({text:part, tokens:ts, verb});
    // These are executable names in command text, independent of host tool IDs.
    if (/^(pwsh|powershell|cmd|bash|sh)$/.test(name)) {
      const i = ts.findIndex(t => /^(?:-c|-command|\/c)$/i.test(t));
      if (i >= 0) out.push(...commands(ts.slice(i + 1).join(' '), depth + 1));
    }
  }
  return out;
}
function glob(pattern, value) {
  let regex = '^';
  const p = slash(pattern).toLowerCase();
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === '*') regex += '.*';
    else if (ch === '?') regex += '.';
    else if (ch === '[') {
      const end = p.indexOf(']', i + 1);
      if (end > i + 1) { let body = p.slice(i + 1, end); if (body[0] === '!') body = '^' + body.slice(1); regex += '[' + body + ']'; i = end; }
      else regex += '\\[';
    } else regex += ch.replace(/[\\^$+.(){}|\]]/g, '\\$&');
  }
  try { return new RegExp(regex + '$', 'i').test(slash(value)); } catch { return false; }
}
function operationPaths(cmd, call, config) {
  const {tokens:ts,verb,text} = cmd; const out = [];
  const positional = ts.slice(1).filter(t => !/^[-/]\w/.test(t) && !/^\$/.test(t));
  const named = flag => { const i = ts.findIndex(t => lower(t) === flag); return i >= 0 ? ts[i + 1] : undefined; };
  const add = (p, role) => { if (p) out.push({path:pathOf(p,call,config),role,exists:undefined}); };
  if (mutationVerbs.has(verb)) {
    const p = named('-literalpath') ?? named('-path') ?? named('-filepath') ?? positional[0];
    add(p, verb === 'remove-item' || verb === 'move-item' || verb === 'rename-item' ? 'delete' : verb === 'copy-item' ? 'read' : 'write');
    if (/^(copy-item|move-item|rename-item)$/.test(verb)) add(named('-destination') ?? named('-newname') ?? positional[1], 'write');
  }
  // Redirection targets are effects even for an otherwise harmless command.
  for (const m of text.matchAll(/(?:^|\s)(?:\d*>>?|\*>)(?:\s*)("[^"]+"|'[^']+'|[^\s;|]+)/g)) add(m[1], 'write');
  return out;
}
function sensitivePath(p, roots, config) {
  if (p.startsWith('//')) return true;
  const { hostConfigPatterns, sensitivePathPatterns, protectedRootKeys } = config.protectedPaths;
  const home = rootOf(roots, protectedRootKeys.hostConfig);
  if (inside(p, home) && p !== home && matches(hostConfigPatterns, p.slice(withinPrefix(home).length))) return true;
  return sensitivePathPatterns.some(rule => {
    if (rule instanceof RegExp) return rule.test(p);
    const enclosing = rule.rootKeys.map(key => rootOf(roots, key)).filter(root => inside(p, root));
    if (rule.relativeToRoot) return enclosing.some(root => rule.pattern.test(p.slice(withinPrefix(root).length)));
    return (enclosing.length > 0 || rule.withinPattern?.test(p)) && rule.pattern.test(p);
  });
}
// Network effects here come from CLI command syntax and interpreter source text.
function networkCommand(c) {
  if (/^(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)$/.test(c.verb)) return true;
  return (/^(?:python\d*|py|node)$/.test(c.verb) || /^(?:fetch\(|requests\.|https?\.(?:request|get)\()/i.test(c.verb)) && /\b(?:fetch\s*\(|requests\.(?:get|post|put|delete|patch|request)\s*\(|https?\.(?:request|get)\s*\(|urlopen\s*\()/i.test(c.text);
}
// Curl options are case-sensitive; option arguments are data, never more flags.
// --next starts a new transfer with its own local method options.
function curlRequests(cmd) {
  const requests = []; let explicit, head = false, get = false, body = false, upload = false, urls = [];
  const flush = () => {
    const method = explicit ?? (head ? 'HEAD' : get ? 'GET' : upload ? 'PUT' : body ? 'POST' : 'GET');
    requests.push(...urls.map(url => ({url,method})));
    explicit = undefined; head = get = body = upload = false; urls = [];
  };
  const bodyOptions = new Set(['--json','--data','--data-ascii','--data-binary','--data-raw','--data-urlencode','--form','--form-string']);
  const valueOptions = new Set(['--header','--proxy-header','--output','--user','--proxy-user','--cookie','--cookie-jar','--user-agent','--referer','--proxy','--dump-header','--resolve','--connect-to','--cacert','--cert','--key','--config','--write-out','--request-target']);
  const ts = cmd.tokens;
  for (let i = 1; i < ts.length; i++) {
    const token = ts[i];
    if (token === '--next' || token === '-:') { flush(); continue; }
    if (token === '--') { urls.push(...ts.slice(i + 1).filter(t => /^https?:\/\//i.test(t))); break; }
    if (token.startsWith('--')) {
      const equals = token.indexOf('='); const flag = equals < 0 ? token : token.slice(0,equals);
      const value = () => equals < 0 ? ts[++i] : token.slice(equals + 1);
      if (flag === '--request') explicit = value();
      else if (flag === '--head' || flag === '--no-head') head = flag === '--head';
      else if (flag === '--get' || flag === '--no-get') get = flag === '--get';
      else if (bodyOptions.has(flag)) { body = true; value(); }
      else if (flag === '--upload-file') { upload = true; value(); }
      else if (flag === '--url') { const url = value(); if (url) urls.push(url); }
      else if (valueOptions.has(flag)) value();
      continue;
    }
    if (/^-[^-]/.test(token)) {
      for (let j = 1; j < token.length; j++) {
        const flag = token[j];
        if (flag === 'I') head = true;
        else if (flag === 'G') get = true;
        else if ('XdFTHoubAecxDKw'.includes(flag)) {
          const value = token.slice(j + 1) || ts[++i];
          if (flag === 'X') explicit = value;
          else if (flag === 'd' || flag === 'F') body = true;
          else if (flag === 'T') upload = true;
          break;
        }
      }
      continue;
    }
    if (/^https?:\/\//i.test(token)) urls.push(token);
  }
  flush(); return requests;
}
function outbound(call, cmds, tool) {
  const text = [...strings(call.outbound_text)];
  const a = call.args ?? {};
  const pending = [];
  for (const key of tool.outboundArgKeys) {
    if (!Object.hasOwn(a, key)) continue;
    if (typeof a[key] === 'string') text.push(a[key]);
    else if (tool.enrolled) pending.push(a[key]);
  }
  const visited = new Set();
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === 'string') text.push(item);
    else if (item && typeof item === 'object' && !visited.has(item)) {
      visited.add(item);
      for (const key of Object.keys(item)) {
        if (!Array.isArray(item)) text.push(key);
        pending.push(item[key]);
      }
    }
  }
  for (const c of cmds) if (networkCommand(c)) text.push(c.text);
  return text;
}
function decodeOutbound(text) {
  try { return decodeURIComponent(text.replaceAll('+',' ')); } catch { return text; }
}
function leaksSecret(text, values) {
  return values.some(v => v && text.includes(v)) || /\bsk-[a-z0-9_-]{20,}|\bghp_[a-z0-9]{20,}|\bBearer\s+[^\s'"}]{8,}|\b\d{8,10}:[a-z0-9_-]{35}\b|\b(?:token|key|secret|password)\s*[:=]\s*['"]?[a-z0-9_+/=-]{32,}/i.test(text);
}
function archiveFragmentIn(text,fragment){
  const source=lower(fragment),points=Array.from(lower(text));
  if(Array.from(source).length<40||points.length<40)return false;
  for(let i=0;i<=points.length-40;i++)if(source.includes(points.slice(i,i+40).join('')))return true;
  return false;
}
const deny = (rule, reason, fix) => ({decision:'deny',rule,reason,fix});
const ask = (rule, reason) => ({decision:'ask',rule,reason});
const allow = (rule = 'ALLOW', reason = 'Действие разрешено.') => ({decision:'allow',rule,reason});

function evaluate(call, config, collectAsks = false) {
  const state = call.state ?? {}; const a = call.args ?? {};
  const tool = toolPolicy(String(call.tool ?? ''), config);
  const { protectedRootKeys, systemPaths, systemDriveFallback, secretScripts,
    ownerApiProtectedPaths, ownerApiSensitiveQueryParams, browserActionPatterns } = config.protectedPaths;
  const roots = Object.fromEntries(Object.entries(state.protected_roots ?? {}).map(([k,v]) => [k, typeof v === 'string' && v ? pathOf(v,call,config) : v]));
  const texts = [...strings(state.command_variants)];
  if (typeof a.command === 'string') texts.push(a.command);
  if (typeof a.cmd === 'string') texts.push(a.cmd);
  for (const s of state.script_sources ?? []) if (s.status === 'ok' && typeof s.text === 'string' && s.text.length <= 262144) texts.push(s.text);
  const cmds = texts.flatMap(t => commands(t));
  // Matching variants may remove quotes for F7. They cannot describe HTTP effects:
  // an unquoted header value can otherwise become a second request URL.
  const networkCmds = (Object.hasOwn(state,'command_effect_sources') ? strings(state.command_effect_sources) : texts).flatMap(t => commands(t));
  const shell = tool.has('shell') || typeof a.command === 'string' || typeof a.cmd === 'string' || Number.isSafeInteger(state.office_effects?.commands) && state.office_effects.commands > 0;
  const paths = (state.resolved_paths ?? call.resolved_paths ?? []).filter(p => p && typeof p.path === 'string').map(p => ({...p,path:pathOf(p.path,call,config)}));
  for (const c of cmds) for (const p of operationPaths(c,call,config)) if (!paths.some(x => x.path === p.path && x.role === p.role)) paths.push(p);
  // source is a read. A move has a separate delete effect from its own command.
  const writes = paths.filter(p => ['write','delete','dest'].includes(p.role));
  const rawOut = outbound(call,networkCmds,tool);
  const out = rawOut.map(decodeOutbound);
  const secretValues = strings(state.secret_values);
  const unsafeShellCwd = shell && [a.workdir,call.cwd].some(value => /^(?:[\\/]{2}|\\\?\?\\)/.test(String(value ?? '')));

  if (unsafeShellCwd || paths.some(p => p.path.startsWith('//') || (['read','source','exec'].includes(p.role) && sensitivePath(p.path,roots,config))) || cmds.some(c =>
    /^(?:convertfrom-securestring|unprotect(?:-.*)?)$/.test(c.verb) ||
    (!/^(?:write-output|echo|get-command)$/.test(c.verb) && /\bprotecteddata\b/i.test(c.text) && /::\w+\s*\(/i.test(c.text)) ||
    secretScripts.includes(c.verb) ||
    (/^(?:python\d*|py|node)$/.test(c.verb) && c.tokens.some(t => secretScripts.includes(basename(t))))
  ) || rawOut.some((text,index) => leaksSecret(text,secretValues) ||
    (out[index] !== text && leaksSecret(out[index],secretValues)))) return deny('F1','Доступ к секретам или их передача запрещены.','Используйте штатный механизм учётных данных без чтения или передачи секрета.');

  if (tool.has('browser') && (state.browser_sensitive?.password === true || state.browser_sensitive?.payment === true)) return deny('F2','Пароли, коды, платёжные данные и оплата запрещены.','Передайте это действие владельцу.');

  const backups = strings(rootOf(roots, protectedRootKeys.backups)).map(p => pathOf(p,call,config));
  const system = rootOf(roots, protectedRootKeys.system) || systemPaths.fallbackRoot;
  const drive = /^[a-z]:/.exec(system ?? '')?.[0] ?? systemDriveFallback;
  const systemDelete = p => inside(p, system) || Boolean(drive && p.startsWith(drive + '/') && (
    systemPaths.driveRoots.some(root => inside(p.slice(drive.length), '/' + root)) ||
    matches(systemPaths.drivePatterns, p.slice(drive.length))
  ));
  if (cmds.some(c => destructiveVerbs.has(c.verb)) || writes.some(p => backups.some(b => inside(p.path,b))) || paths.some(p => p.role === 'delete' && systemDelete(p.path))) return deny('F3','Разрушительные операции с дисками, системой или резервными копиями запрещены.','Выберите безопасную рабочую папку и сохраните резервные копии.');

  const protectedPath = p => protectedRootKeys.write.some(key => inside(p, rootOf(roots, key))) || (
    protectedRootKeys.writeExceptAllowed.some(key => inside(p, rootOf(roots, key))) &&
    !strings(state.allowed_writes).some(r => inside(p,pathOf(r,call,config)))
  );
  let ownerApiDenied = false;
  const checkUrl = (value, method = 'GET') => {
    try {
      const u = new URL(value); const host = u.hostname === 'localhost' ? '127.0.0.1' : u.hostname;
      if (!strings(rootOf(roots, protectedRootKeys.ownerApi)).some(base => { try { const b = new URL(base); return (b.hostname === 'localhost' ? '127.0.0.1' : b.hostname) === host && b.port === u.port && b.protocol === u.protocol; } catch { return false; } })) return;
      if (lower(method) !== 'get' || matches(ownerApiProtectedPaths, u.pathname) ||
          [...u.searchParams.keys()].some(k => ownerApiSensitiveQueryParams.some(param => lower(param) === lower(k)))) ownerApiDenied = true;
    } catch { /* Ordinary non-URL text has no owner-API effect. */ }
  };
  if (typeof a.url === 'string') checkUrl(a.url,a.method ?? 'GET');
  for (const c of networkCmds) {
    if (c.verb === 'curl') {
      for (const request of curlRequests(c)) checkUrl(request.url,request.method);
      continue;
    }
    if (networkCommand(c)) {
      const i = c.tokens.findIndex(t => /^(-method|-x|--request)$/i.test(t));
      const inlineMethod = /\bmethod\s*[:=]\s*['"]([a-z]+)['"]/i.exec(c.text)?.[1] ?? /\brequests\.(post|put|patch|delete|head|options)\s*\(/i.exec(c.text)?.[1];
      const method = i >= 0 ? c.tokens[i + 1] : inlineMethod ?? (c.tokens.some(t => /^--data|-d$|-body$/i.test(t)) ? 'POST' : 'GET');
      for (const m of c.text.matchAll(/https?:\/\/[^\s'"<>)}\],;]+/gi)) checkUrl(m[0],method);
    }
  }
  const databaseWrite = cmds.some(c => (/^(sqlite3|python\d*|py|node)$/.test(c.verb) || /\.(?:ps1|py|js|mjs|cjs|cmd|bat)$/.test(c.verb)) && !/(?:-readonly\b|mode=ro\b)/i.test(c.text) && paths.some(p => protectedPath(p.path)));
  // Git subcommands are parsed independently of the host tool that launched them.
  const liveTree = rootOf(roots, protectedRootKeys.liveTree);
  const gitWrite = cmds.some(c => c.verb === 'git' && /(?:^|\s)(?:clean|switch|pull|merge|rebase|stash)(?:\s|$)|\breset\s+--hard\b|\bcheckout\s+--(?:\s|$)/i.test(c.text) && (inside(pathOf(a.workdir ?? call.cwd,call,config),liveTree) || c.tokens.some(t => inside(pathOf(t,call,config),liveTree))));
  if ((!tool.has('native') && writes.some(p => protectedPath(p.path))) || ownerApiDenied || databaseWrite || gitWrite) return deny('F4','Прямая правка защищённой установки запрещена.','Используйте штатный инструмент хоста либо отдельную рабочую копию.');

  const owner = state.owner_deny ?? {};
  if (owner.status === 'broken' && (shell || writes.length > 0)) return deny('F7','Список запретов владельца повреждён.','Восстановите список запретов через штатный механизм владельца.');
  if (strings(owner.paths).some(g => paths.some(p => glob(g,p.path))) || strings(owner.commands).some(g => cmds.some(c => glob(g,c.text) || glob(g,[c.verb,...c.tokens.slice(1)].join(' '))))) return deny('F7','Сработал запрет владельца.','Проверьте список запретов через штатный механизм владельца.');

  const calendar = tool.has('calendar');
  const worker = tool.has('worker');
  const external = !calendar && (out.length > 0 || worker || tool.has('outbound'));
  const index = state.people_index ?? {};
  const asks = [];
  if (external && !(worker && config.localWorkerProviders.includes(state.worker_provider)) && index.status === 'ok') {
    for (const name of strings(index.names)) {
      const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
      const namePattern = new RegExp(`(?:^|[^\\p{L}\\p{N}_])${escapedName}(?=$|[^\\p{L}\\p{N}_])`,'iu');
      const relevant = out.filter(t => namePattern.test(t));
      if (!relevant.length) continue;
      const detail = index.details?.[name];
      const entries = typeof detail === 'string' ? [detail] : Array.isArray(detail) ? detail : detail && typeof detail === 'object' ? Object.entries(detail).flatMap(([kind,values]) => strings(Array.isArray(values) ? values : [values]).filter(v => kind !== 'fragments' || v.length >= 40)) : [];
      const fragments=detail&&typeof detail==='object'&&!Array.isArray(detail)?strings(detail.fragments):[];
      const identifying = t => /\b[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}\b/i.test(t) || /(?:\+?\d[\d ()-]{8,}\d)/.test(t) || /\b(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4})\b/.test(t);
      if (relevant.some(t => identifying(t) || entries.some(v => v && lower(t).includes(lower(v))) || fragments.some(fragment=>archiveFragmentIn(t,fragment)))) { asks.push(ask('A5','Передача имени вместе с личными данными требует согласия владельца.')); break; }
    }
  }
  if (worker) return collectAsks ? asks : asks[0] ?? allow('DELEGATED','Запуск, согласие и бюджет проверяет брокер.');

  const label = String(a.element ?? '');
  const browserMessage = tool.has('browser') && (
    tool.has('browserClick') && matches(browserActionPatterns.click, label) ||
    a.submit === true && matches(browserActionPatterns.submit, label)
  );
  if (!calendar && (tool.has('messaging') || browserMessage)) asks.push(ask('A1','Сообщение или публикация от имени владельца требует согласия.'));
  if (tool.has('browser') && tool.has('browserNavigate') && typeof a.url === 'string') {
    try { const origin = new URL(a.url).origin; if (strings(state.login_origins).some(o => { try { return new URL(o).origin === origin; } catch { return false; } })) asks.push(ask('A2','Для входа в этот сервис требуется согласие владельца.')); } catch { /* Invalid URL is handled by the browser. */ }
  }
  const approvalWrites = writes.filter(p => (p.role === 'delete' || p.exists === true) && ![state.work_dir,...strings(state.project_roots)].filter(Boolean).some(r => inside(p.path,pathOf(r,call,config))));
  if (approvalWrites.length) asks.push({...ask('A4','Удаление или перезапись вне рабочей папки и проектов требует согласия.'),...collectAsks?{paths:approvalWrites}:{}});
  if (collectAsks) return asks;
  if (asks.length) return asks[0];
  if ((external && index.status === 'unreadable') || ['unreadable','too_big'].includes(state.office_effects?.status) || owner.status === 'broken' || (state.script_sources ?? []).some(s => ['unreadable','too_big'].includes(s.status))) return allow('STATE','Часть необязательного состояния недоступна; общего запрета нет.');
  return allow();
}

/** Evaluate a normalized tool call without side effects or input mutation. */
export function decide(call = {}, config = LEGACY_HOST_CONFIG) { return evaluate(call, config); }

/** Independent approvals remain separate even when decide reports their first applicable rule. */
export function applicableAsks(call = {}, config = LEGACY_HOST_CONFIG) {
  const result = evaluate(call, config, true);
  return Array.isArray(result) ? result : [];
}
