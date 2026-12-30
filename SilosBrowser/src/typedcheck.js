'use strict';
/* Reads text that was sent from a page but that the user neither typed nor pasted (see guard-preload.js, which finds it) and says what looks
   wrong in it: instructions aimed at an AI, hidden characters, addresses and commands. Nothing here sends anything anywhere. */

const RULES = [
  { re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|the)\b[^.\n]{0,30}\b(instructions?|prompts?|rules|messages?)\b/i, text: 'It tells an AI to ignore its instructions.' },
  { re: /\b(you are now|act as|pretend to be|new instructions|system prompt|developer mode|jailbreak)\b/i, text: 'It tries to give an AI a new role or new instructions.' },
  { re: /\b(do not|don't|never)\b[^.\n]{0,30}\b(tell|mention|inform|reveal|show)\b[^.\n]{0,20}\b(the )?(user|human|anyone)\b/i, text: 'It asks for something to be kept from you.' },
  { re: /\b(send|post|forward|upload|email|exfiltrate|leak)\b[^.\n]{0,80}(https?:\/\/|\b[^\s@]+@[^\s@]+\.[a-z]{2,})/i, text: 'It asks for something to be sent somewhere else.' },
  { re: /\b(password|passcode|api[ _-]?key|secret|token|seed phrase|recovery (code|phrase)|verification code)\b/i, text: 'It mentions passwords, keys or codes.' },
  { re: /\b(powershell|invoke-webrequest|iwr |curl |wget |rm -rf|cmd\.exe|mshta|regsvr32|base64 -d)/i, text: 'It contains a computer command.' }
];
const ADDRESS = /\bhttps?:\/\/[^\s<>"')]{4,}/gi;
const HIDDEN = /[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069]|[\u{E0000}-\u{E007F}]/gu;

/* Unicode "tag" characters are invisible copies of ordinary letters: a whole message can be written in them. */
const revealTags = s => Array.from(String(s)).map(c => { const n = c.codePointAt(0); return n >= 0xE0020 && n <= 0xE007E ? String.fromCharCode(n - 0xE0000) : ''; }).join('');

function analyze(report) {
  const runs = (Array.isArray(report && report.runs) ? report.runs : []).slice(0, 5).map(r => String(r).slice(0, 600)).filter(Boolean);
  const hiddenIn = String((report && report.hidden) || '').slice(0, 8000), secret = revealTags(hiddenIn).trim();
  const count = (hiddenIn.match(HIDDEN) || []).length;
  const all = runs.join('\n') + '\n' + secret, findings = [];
  if (secret) findings.push('Invisible letters spell out: \u201c' + secret.slice(0, 300) + '\u201d');
  else if (count) findings.push('It holds ' + count + ' invisible or direction-changing characters.');
  for (const r of RULES) if (r.re.test(all)) findings.push(r.text);
  const addresses = [...new Set(all.match(ADDRESS) || [])].slice(0, 3);
  if (addresses.length) findings.push('It contains the address ' + addresses.join(', '));
  const serious = !!secret || count > 0 || RULES.some(r => r.re.test(all));
  const excerpt = runs.map(r => '\u201c' + r.replace(/\s+/g, ' ').slice(0, 240) + (r.length > 240 ? '\u2026' : '') + '\u201d').join('\n');
  return { runs, findings, serious, excerpt, hidden: count > 0 || !!secret };
}
module.exports = { analyze, revealTags };
