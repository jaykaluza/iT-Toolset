'use strict';
/* PC safety check (Windows): looks for signs of a keylogger, remote control or something loaded into Silos. A read-only script collects facts, analyze() judges them.
   Nothing is changed and nothing leaves the PC. It cannot prove that a PC is clean: a well-made keylogger hides from checks like this, and the texts must never claim otherwise. */
const path = require('path');

/* Store apps are signed as a whole package, not file by file, so for a file without its own signature Windows is asked about the package it belongs to. */
/* Only single quotes in here: it is passed as one argument. $own = process ids of Silos, $app = its folder. Every part may fail by itself; what could not be read is reported as such. */
const SCRIPT = `
$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false
try{(Get-Process -Id $PID).PriorityClass='BelowNormal'}catch{}
$win=$env:SystemRoot.ToLower()+'\\';$r=@{};$seen=@{};$script:apps=$null
function Look($p){if(!$p){return $null};$k=$p.ToLower();if($seen.ContainsKey($k)){return $seen[$k]}
 $o=@{path=$p;sig='';by='';co='';prod='';hash=''};if(!(Test-Path -LiteralPath $p)){$o.sig='missing'}else{
 $s=Get-AuthenticodeSignature -LiteralPath $p;$o.sig=[string]$s.Status;if($s.SignerCertificate){$o.by=$s.SignerCertificate.GetNameInfo('SimpleName',$false)}
 $v=(Get-Item -LiteralPath $p -Force).VersionInfo;$o.co=[string]$v.CompanyName;$o.prod=[string]$v.ProductName
 if($o.sig -eq 'NotSigned' -and $k.Contains('\\windowsapps\\')){if($null -eq $script:apps){$script:apps=@{};foreach($q in Get-AppxPackage){if([string]$q.SignatureKind -in 'Store','System' -and [string]$q.Status -eq 'Ok'){$script:apps[([string]$q.InstallLocation).ToLower()]=1}}}
  if(@($script:apps.Keys|Where-Object{$_ -and $k.StartsWith($_+'\\')}).Count){$o.sig='Valid';$o.by='Microsoft Store'}}
 if($o.sig -ne 'Valid'){$o.hash=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}};$seen[$k]=$o;return $o}
$k=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e96b-e325-11ce-bfc1-08002be10318}'
if($k){$r.kbd=@(foreach($n in @($k.UpperFilters)+@($k.LowerFilters)){if($n){$i=[string](Get-ItemProperty ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\'+$n)).ImagePath
 $i=$i -replace '^\\\\SystemRoot',$env:SystemRoot -replace '^system32',($env:SystemRoot+'\\system32') -replace '^\\\\\\?\\?\\\\','';if(!$i){$i=$env:SystemRoot+'\\system32\\drivers\\'+$n+'.sys'};@{name=$n;file=(Look $i)}}})}
$d=Get-MpComputerStatus;if($d){$r.def=@{on=[bool]$d.RealTimeProtectionEnabled;tamper=[bool]$d.IsTamperProtected;mode=[string]$d.AMRunningMode}
 $t=@(Get-MpThreatDetection|Where-Object{$_.InitialDetectionTime -gt (Get-Date).AddDays(-90)});$r.found=@($t|Where-Object{!$_.ActionSuccess}).Count;$r.handled=$t.Count-$r.found}
$a=Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct;if($a){$r.av=@($a|ForEach-Object{@{name=[string]$_.displayName;on=(($_.productState -band 0x1000) -ne 0)}})}
$ps=Get-Process;if($ps){$r.procs=@($ps|Where-Object{$_.Path -and !$_.Path.ToLower().StartsWith($win) -and !$_.Path.ToLower().StartsWith($app.ToLower())}|Group-Object Path|ForEach-Object{@{name=$_.Group[0].ProcessName;file=(Look $_.Name)}})}
$r.auto=@(foreach($h in 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run'){
 $q=Get-Item $h;if($q){foreach($n in $q.GetValueNames()){$c=[Environment]::ExpandEnvironmentVariables([string]$q.GetValue($n));$f='';if($c -match '^\\s*\\x22([^\\x22]+)\\x22'){$f=$matches[1]}elseif($c -match '^\\s*(.+?\\.(exe|com|bat|cmd|vbs|js|ps1|scr))(\\s|$)'){$f=$matches[1]}
 if($f -and !$f.ToLower().StartsWith($app.ToLower())){@{name=$n;file=(Look $f)}}}}})
$bad=0;$m=@{};foreach($i in $own){$x=(Get-Process -Id $i).Modules;if(!$x){$bad++}else{foreach($y in $x){$f=$y.FileName;if($f -and !$f.ToLower().StartsWith($win) -and !$f.ToLower().StartsWith($app.ToLower())){$m[$f.ToLower()]=$f}}}}
$r.mods=@($m.Values|ForEach-Object{@{file=(Look $_)}});$r.unread=$bad;$r.own=$own.Count
try{$r.ports=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$own -contains $_.OwningProcess}|ForEach-Object{[string]$_.LocalAddress+':'+$_.LocalPort})}catch{$r.ports=$null}
$r.npcap=[bool](Get-Service npcap,npf)
$r|ConvertTo-Json -Depth 6 -Compress`;

/* names are compared with the program's file name, without .exe */
const LOGGERS = /^(spyrix|spkl|refog|mpkview|actualkeylogger|actual ?spy|revealer.?keylogger|rvlkl|ardamax|kidlogger|perfect ?keylogger|elite ?keylogger|all ?in ?one ?keylogger|homekeylogger|blackbox.?keylogger|spytech|spyagent|sasagent|realtime-?spy|webwatcher|flexispy|hoverwatch|keylogger.*|.*keylogger)$/i;
const REMOTE = [[/^teamviewer/i, 'TeamViewer'], [/^anydesk/i, 'AnyDesk'], [/^rustdesk/i, 'RustDesk'], [/^(screenconnect|connectwisecontrol)/i, 'ScreenConnect'], [/^(remoting_host|remote_assistance_host)/i, 'Chrome Remote Desktop'], [/^(winvnc|tvnserver|vncserver|uvnc)/i, 'VNC'], [/^(logmein|lmiguardian|lmi_rescue)/i, 'LogMeIn'], [/^(splashtop|srserver|sragent|strwinclt)/i, 'Splashtop'], [/^(ateraagent|splashtopremote)/i, 'Atera'], [/^(supremo|ultraviewer|ammyy|aa_v3|dwagent|dwservice|parsecd|radmin|rserver3|client32|quickassist|getscreen|hoptodesk|meshagent|ninjarmm.*|remotepc.*|zohoassist.*|zaservice)/i, '']];
const WIDE = [[/^(screenpal|screencast-?o-?matic|som)/i, 'can record your screen'], [/^(obs64|obs32|obs|bandicam|camtasia.*|sharex|snagit.*|loom|fraps)$/i, 'can record your screen'], [/^(logioptionsplus.*|logioptions.*|lghub.*|icue|razer.*|steelseriesgg.*|autohotkey.*|powertoys.*|espanso.*)$/i, 'works with your keyboard or mouse'], [/^(wireshark|dumpcap|fiddler.*|charles|burpsuite.*|mitmproxy)$/i, 'can read network traffic']];
const AI = [[/^claude/i, 'Claude'], [/^chatgpt/i, 'ChatGPT'], [/^copilot/i, 'Copilot'], [/^(ollama.*|lm ?studio|jan|gpt4all)$/i, 'a local AI model'], [/^(cursor|windsurf)$/i, 'an AI code editor']];
const NORMAL_KBD = new Set(['kbdclass']);
const SWITCHES = /^--?(remote-debugging-(port|pipe|address)|inspect(-brk|-port)?|load-extension|disable-web-security|ignore-certificate-errors|proxy-server|host-resolver-rules|js-flags|no-sandbox)(=|$)/i;

const list = v => Array.isArray(v) ? v : v && typeof v === 'object' ? [v] : [];
const str = (v, n) => String(v === undefined || v === null ? '' : v).replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, n || 200);
const nameOf = p => path.win32.basename(str(p, 400)).replace(/\.exe$/i, '');
const signed = f => !!f && f.sig === 'Valid';
const ours = f => !!f && /^nesiam\.com$/i.test(str(f.co).trim());
const idOf = (kind, f) => kind + ':' + str(f && f.path, 400).toLowerCase() + (f && f.hash ? ':' + str(f.hash, 64) : '');   // a changed file counts as a new one

/* raw: what the script found; ctx: { argv, trusted: [ids] }. Returns [{ id, level, title, text, path?, known? }]: bad = act on it, look = worth a look, info = good to know, ok, unknown = could not be checked */
function analyze(raw, ctx) {
  raw = raw && typeof raw === 'object' ? raw : {}; ctx = ctx || {}; const out = [], trusted = new Set(ctx.trusted || []);
  const add = (level, id, title, text, file) => { const known = (level === 'look' || level === 'bad') && trusted.has(id); out.push({ level: known ? 'info' : level, id, title, text, path: file ? str(file.path, 400) : '', known, canTrust: level === 'look' || (level === 'bad' && /^(kbd|mod|logger):/.test(id)) }); };
  const who = f => signed(f) ? 'Signed by ' + (str(f.by, 80) || 'an unknown publisher') + '.' : f && f.sig === 'missing' ? 'Its file could not be found.' : !f || !f.sig ? 'Its signature could not be read.' : 'It is not signed, so its maker cannot be confirmed.';

  /* keyboard */
  if (raw.kbd === undefined) add('unknown', 'kbd', 'Keyboard drivers', 'Could not be read.');
  else {
    const extra = list(raw.kbd).filter(k => k && !NORMAL_KBD.has(str(k.name).toLowerCase()));
    for (const k of extra) add(!k.file || signed(k.file) || !k.file.sig || k.file.sig === 'missing' ? 'look' : 'bad', idOf('kbd', k.file || { path: k.name }), 'Something sits between your keyboard and Windows: ' + str(k.name, 60), 'This driver can see every key you press. ' + who(k.file) + ' Keyboard and security software sometimes add one. If you do not recognise it, scan the PC.', k.file);
    if (!extra.length) add('ok', 'kbd', 'Keyboard', 'Only the standard Windows driver handles it.');
  }
  const procs = list(raw.procs).filter(p => p && p.file), seen = new Set();
  const named = p => [nameOf(p.file.path), str(p.name, 100)];
  const guard = p => /anti[- _]?(key|logger|spy)/i.test(named(p).join(' ') + ' ' + str(p.file.prod));   // a program against keyloggers is not one
  const isLogger = p => !guard(p) && (named(p).some(n => LOGGERS.test(n)) || /key ?logger|keystroke (log|record)/i.test(str(p.file.prod) + ' ' + str(p.file.co)));
  for (const p of procs.filter(isLogger)) { seen.add(p); add('bad', idOf('logger', p.file), 'This looks like a keylogger: ' + nameOf(p.file.path), 'A program with the name of known key-recording or monitoring software is running. ' + who(p.file) + ' If you did not install it, do not type passwords on this PC until it is removed.', p.file); }

  /* virus protection */
  const others = list(raw.av).filter(a => a && a.on && !/defender/i.test(str(a.name)));
  if (!raw.def && !others.length) add('unknown', 'av', 'Virus protection', 'Could not be read.');
  else if (raw.def && raw.def.on) {
    add('ok', 'av', 'Virus protection', 'Windows Defender is checking files as they are used.');
    if (!raw.def.tamper) add('look', 'tamper', 'Tamper Protection is off', 'A harmful program could switch Defender off. To turn it on, open the Windows Security app and choose Virus & threat protection. Under "Virus & threat protection settings" click Manage settings, then scroll down to Tamper Protection. If it says the setting is managed by your administrator, only the organization that manages this PC can change it.');
  } else if (others.length) add('ok', 'av', 'Virus protection', str(others[0].name, 80) + ' is on.');
  else if (raw.av === undefined && /passive|edr/i.test(str(raw.def && raw.def.mode))) add('unknown', 'av', 'Virus protection', 'Defender has stepped aside for another security program, whose state could not be read.');
  else add('bad', 'av', 'Virus protection is off', 'Turn on real-time protection in Windows Security, under Virus & threat protection.');
  if (raw.def && Number(raw.found) > 0) add('look', 'found:' + Number(raw.found), 'Defender found something it may not have removed', 'Number of finds in the last 90 days: ' + Number(raw.found) + '. Open Windows Security, Protection history, and check them.');
  if (raw.def && Number(raw.handled) > 0) add('info', 'handled', 'Defender blocked or removed something', 'Number of finds in the last 90 days: ' + Number(raw.handled) + '. Nothing more to do.');

  /* remote control */
  const remotes = [];
  for (const p of procs) { if (seen.has(p)) continue; const hit = REMOTE.find(([re]) => named(p).some(n => re.test(n))); if (hit) { seen.add(p); const n = hit[1] || nameOf(p.file.path); if (!remotes.includes(n)) { remotes.push(n); add('look', 'remote:' + n.toLowerCase(), 'Remote control program running: ' + n, 'It can let someone see and use this PC. ' + who(p.file) + ' If you are not using it now, close it. If someone who phoned you asked you to install it, it is very likely a scam.', p.file); } } }
  if (!remotes.length) { if (raw.procs === undefined) add('unknown', 'remote', 'Running programs', 'Could not be read.'); else add('ok', 'remote', 'Remote control', 'No known remote control program is running.'); }

  /* Silos itself */
  const sw = [...new Set((ctx.argv || []).map(a => SWITCHES.exec(str(a))).filter(Boolean).map(m => m[1].toLowerCase()))], ports = raw.ports === null || raw.ports === undefined ? null : [].concat(raw.ports).filter(Boolean);
  if (sw.length) add('bad', 'switch:' + sw.join(','), 'Silos was started in an unsafe way', 'It was started with: ' + sw.join(', ') + '. That can let another program watch or control it. Close Silos and start it from the Start menu; if this comes back, something changed the shortcut.');
  if (ports && ports.length) add('bad', 'port', 'Silos is accepting connections', 'It should not listen for other programs, but it does on ' + ports.slice(0, 4).map(p => str(p, 60)).join(', ') + '. Close Silos and start it again.');
  const mods = list(raw.mods).filter(m => m && m.file);
  for (const m of mods.filter(m => !signed(m.file) && m.file.sig).slice(0, 10)) {
    const inst = /^[a-z]:\\program files( \(x86\))?\\/i.test(path.win32.normalize(str(m.file.path, 400)));   // only an administrator can put files there: usually an add-on of an installed program (7-Zip adds one to every Save window)
    add(inst ? 'look' : 'bad', idOf('mod', m.file), (inst ? 'An add-on of another program is loaded inside Silos: ' : 'An unknown file is loaded inside Silos: ') + path.win32.basename(str(m.file.path, 400)), (inst ? 'It belongs to a program installed on this PC, and it can see what you do in Silos. If you know that program, this is normal. ' : 'Another program put it there, and it can see what you do in Silos. ') + who(m.file), m.file);
  }
  for (const m of mods.filter(m => signed(m.file)).slice(0, 10)) add('info', idOf('mod', m.file), 'Loaded inside Silos: ' + path.win32.basename(str(m.file.path, 400)), who(m.file) + ' Security and graphics software often does this.', m.file);
  if (raw.mods === undefined || (raw.own && raw.unread >= raw.own)) add('unknown', 'mod', 'Files loaded inside Silos', 'Could not be read.');
  else if (!sw.length && !(ports && ports.length) && !mods.length) add('ok', 'self', 'Silos itself', 'Started normally' + (ports ? ', not listening for connections' : '') + ', and no outside files were seen in it.' + (raw.unread ? ' ' + Number(raw.unread) + ' of its ' + Number(raw.own) + ' parts could not be looked into.' : ''));

  /* unsigned programs: running, or starting with Windows */
  const starts = new Set(list(raw.auto).filter(a => a && a.file).map(a => path.win32.normalize(str(a.file.path, 400)).toLowerCase())), done = new Set();
  const unsigned = (f, running) => { const k = path.win32.normalize(str(f.path, 400)).toLowerCase(); if (!k || done.has(k) || signed(f) || f.sig === 'missing' || !f.sig) return; done.add(k);
    const how = running && starts.has(k) ? 'It is running and starts with Windows. ' : running ? 'It is running now. ' : 'It starts with Windows. ', n = nameOf(f.path);
    if (ours(f)) add('info', idOf('unsigned', f), n, how + 'It says it is made by Nesiam.com and is not signed.', f); else add('look', idOf('unsigned', f), 'Program without a signature: ' + n, how + 'Its maker cannot be confirmed. That does not make it harmful; remove it if you do not recognise it.', f); };
  for (const p of procs) if (!seen.has(p)) unsigned(p.file, true);
  for (const a of list(raw.auto)) if (a && a.file) unsigned(a.file, false);

  const blind = [...procs, ...list(raw.auto), ...mods].filter(x => x.file && !x.file.sig).length;   // never pass over what could not be checked
  if (blind) add('unknown', 'sig', 'Program signatures', 'The signatures of ' + blind + ' programs could not be read, so unsigned programs may be missing from this list.');

  /* good to know */
  const tell = (table, id, make) => { const got = new Map(); for (const p of procs) { if (seen.has(p)) continue; const hit = table.find(([re]) => named(p).some(n => re.test(n))); if (hit) { const [t, n] = make(hit, p); if (!got.has(t)) got.set(t, n); } } for (const [t, n] of got) add('info', id + ':' + t.toLowerCase(), t, n); };
  tell(WIDE, 'wide', (hit, p) => [str(p.file.prod, 60) || nameOf(p.file.path), 'It ' + hit[1] + '. Fine if you installed it.']);
  if (raw.npcap) add('info', 'npcap', 'Npcap is installed', 'Programs can use it to read network traffic. Wireshark and network scanners install it.');
  tell(AI, 'ai', hit => ['AI program running: ' + hit[1], 'It is separate from Silos. What it can see or do on this PC depends on the permissions you gave it.']);
  const rank = { bad: 0, look: 1, unknown: 2, info: 3, ok: 4 }; return out.map((x, i) => [x, i]).sort((a, b) => rank[a[0].level] - rank[b[0].level] || a[1] - b[1]).map(x => x[0]);
}

/* runs the script; opts: { spawn, own: [pids], app: folder, argv, trusted, timeout }. Resolves { ok, items } or { ok: false, msg } */
function run(opts) {
  return new Promise(resolve => {
    const own = (opts.own || []).filter(Number.isInteger), app = path.win32.resolve(String(opts.app || '')).replace(/\\*$/, '\\').replace(/'/g, "''");
    const ps = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    let out = '', over = false, ended = false, child; const done = r => { if (!ended) { ended = true; clearTimeout(timer); resolve(r); } };
    const timer = setTimeout(() => { try { child.kill(); } catch (e) { /* gone */ } done({ ok: false, msg: 'The check took too long and was stopped.' }); }, opts.timeout || 90000);
    const env = {}; for (const k of Object.keys(process.env)) if (!/^PSModulePath$/i.test(k)) env[k] = process.env[k];   // PowerShell 7 or another program may have set one that breaks (or replaces) the commands used here
    try { child = opts.spawn(ps, ['-NoProfile', '-NonInteractive', '-Command', '$own=@(' + own.join(',') + ');$app=\'' + app + '\';' + SCRIPT], { shell: false, windowsHide: true, env, stdio: ['ignore', 'pipe', 'ignore'] }); } catch (e) { done({ ok: false, msg: 'Windows PowerShell could not be started.' }); return; }
    child.stdout.setEncoding('utf8'); child.stdout.on('data', d => { if (out.length > 4e6) { over = true; child.kill(); } else out += d; });
    child.on('error', () => done({ ok: false, msg: 'Windows PowerShell could not be started.' }));
    child.on('close', () => { let raw = null; if (!over) { try { raw = JSON.parse(out.trim()); } catch (e) { raw = null; } } done(raw ? { ok: true, items: analyze(raw, opts) } : { ok: false, msg: 'The check gave no usable answer. Something on this PC may be blocking it.' }); });
  });
}
module.exports = { analyze, run, SCRIPT };
