#!/usr/bin/env node
'use strict';
/* Writes the fingerprint list Silos compares itself with (src/selfcheck.js). Run it last, on the finished folder:  node scripts/file-list.js out/win-unpacked out/SILOS-FILES-windows.txt out/Silos-Browser-Setup.exe
   With an installer given, the list is made from what the installer really puts on a PC: electron-builder adds resources/elevate.exe only there, and without it in the list every installed copy would look tampered with. Needs 7z. */
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process'), { makeList, parseList } = require('../src/selfcheck');
const [dir, out, setup] = process.argv.slice(2); if (!dir || !out) { console.error('usage: file-list.js <folder> <list>'); process.exit(2); }
const unzip = (file, to) => { const own = path.join(process.env.ProgramFiles || '', '7-Zip', '7z.exe'), r = spawnSync(fs.existsSync(own) ? own : '7z', ['x', '-y', '-bso0', '-bsp0', '-o' + to, file], { stdio: ['ignore', 'ignore', 'inherit'] }); if (r.error || r.status !== 0) throw new Error('7z could not open ' + path.basename(file)); };
async function fromSetup() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'silo-list-'));
  try {
    unzip(setup, path.join(tmp, 'a')); const inner = fs.readdirSync(path.join(tmp, 'a'), { recursive: true }).map(String).filter(f => /app-64\.7z$/i.test(f)); if (inner.length !== 1) throw new Error('no app-64.7z inside the installer');
    unzip(path.join(tmp, 'a', inner[0]), path.join(tmp, 'b')); const text = await makeList(fs, path.join(tmp, 'b')), a = parseList(await makeList(fs, dir)), b = parseList(text); if (!a || !b) throw new Error('this does not look like a packaged Silos');
    const odd = [...new Set([...a.keys(), ...b.keys()])].filter(k => k !== 'resources/elevate.exe' && (!a.has(k) || !b.has(k) || a.get(k).hash !== b.get(k).hash)); if (odd.length) throw new Error('the installer and the folder differ: ' + odd.slice(0, 5).join(', '));
    return text;
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}
(setup ? fromSetup() : makeList(fs, dir)).then(t => { const m = parseList(t); if (!m) throw new Error('this does not look like a packaged Silos'); fs.writeFileSync(out, t); console.log(m.size + ' files listed in ' + out); }).catch(e => { console.error(e.message); process.exit(1); });
