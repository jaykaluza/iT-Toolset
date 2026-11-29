r"""
Latest threats: recently published Windows, Intel and AI vulnerabilities, whether this PC is affected, and how to fix them.

Sources (public lists, downloaded when the app starts and when asked):
  Microsoft Security Response Center, the monthly security updates (which Windows build fixes each flaw)
  US National Vulnerability Database: everything Intel published, and flaws in AI tools
  CISA's list of vulnerabilities being exploited right now
Only fixed questions are sent (a month, "published by Intel", names of well-known AI tools). Nothing about this PC leaves it:
the comparison with what is installed happens here. Everything downloaded is untrusted text.
"""

import datetime as dt
import html
import http.client
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import winreg

import scans_win as S

MSRC_INDEX = 'https://api.msrc.microsoft.com/cvrf/v3.0/updates'
MSRC_MONTH = 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/'
NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
PARSER = 2                    # raise this when parse_month keeps different things, so saved months are read again
MONTHS = 3                    # Windows updates are cumulative, so a few months show where this PC stands
DAYS = 119                    # the longest range the vulnerability database answers in one question
NVD_PAUSE = 6.5               # seconds between questions: the database allows 5 every 30 seconds without a key
LIMIT = 80 * 1024 * 1024
CACHE_NAME = 'latest-threats.json'
CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$')
MONTH_ID = re.compile(r'^\d{4}-[A-Z][a-z]{2}$')
KB = re.compile(r'^\d{6,8}$')
INTEL_SA = re.compile(r'(intel-sa-\d{5})', re.I)
AI_SEARCHES = ('ollama', 'langchain', 'llama.cpp', 'LiteLLM', 'ComfyUI', 'Open WebUI', 'Claude', 'ChatGPT', 'Copilot', 'Model Context Protocol', 'prompt injection', 'LM Studio', 'llama-index', 'vLLM')
STATE_ORDER = {'affected': 0, 'check': 1, 'fixed': 2, 'vendor': 3, 'none': 4}


class Offline(Exception):
    """The address could not be reached at all."""


def clean(text, limit=600):
    text = html.unescape(re.sub(r'<[^>]{0,200}>', ' ', str(text or '')[:limit * 4]))
    return ' '.join(''.join(c for c in text if c.isprintable() or c.isspace()).split())[:limit]


def version(text):
    """A version number as a tuple, or () when there isn't one."""
    found = re.search(r'\d+(?:\.\d+){0,5}', str(text or ''))
    return tuple(int(p) for p in found.group(0).split('.')) if found else ()


def older(installed, fixed):
    """True / False when two versions can be compared, None when they can't."""
    a, b = version(installed), version(fixed)
    if not a or not b or (len(a) == 1) != (len(b) == 1):
        return None
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) < b + (0,) * (width - len(b))


def fetch(url, timeout=60):
    request = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) MySecurity', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(LIMIT + 1)
    except urllib.error.HTTPError as e:
        raise OSError(f'the service answered with error {e.code}') from None
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise Offline(clean(getattr(e, 'reason', e), 120)) from None
    except http.client.HTTPException:
        raise OSError('the download was cut short') from None
    if len(data) > LIMIT:
        raise OSError('the download was unexpectedly large')
    return json.loads(data.decode('utf-8-sig'))


def finding(area, key, title, state, **extra):
    base = {'Area': area, 'Id': key, 'Title': clean(title, 220), 'State': state, 'Cves': [], 'Date': '', 'Severity': '', 'Score': 0, 'Exploited': False,
            'What': '', 'Why': '', 'Fix': [], 'Link': '', 'Page': ''}
    base.update(extra)
    return base


def nvd_link(cve):
    return f'https://nvd.nist.gov/vuln/detail/{cve}' if CVE.match(cve) else ''


# ---------------------------------------------------------------- this computer

HARDWARE_PS = r'''
$cpu = @(Get-CimInstance Win32_Processor)[0].Name
$bios = Get-CimInstance Win32_BIOS
$sys = Get-CimInstance Win32_ComputerSystem
$drivers = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName -and ($_.Manufacturer -match '^Intel' -or $_.DeviceName -match '^Intel') } | ForEach-Object { [pscustomobject]@{ Name = [string]$_.DeviceName; Version = [string]$_.DriverVersion } })
$appx = @(Get-AppxPackage | Where-Object { $_.Name -match 'Copilot|Claude|ChatGPT|OpenAI|ImageExtension|VideoExtension|MediaExtension' } | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Version = [string]$_.Version } })
$clr = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\clr.dll'
if (-not (Test-Path -LiteralPath $clr)) { $clr = Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\clr.dll' }
$netfx = $(if (Test-Path -LiteralPath $clr) { (Get-Item -LiteralPath $clr).VersionInfo.FileVersionRaw.ToString() } else { '' })
[pscustomobject]@{ netfx = $netfx; cpu = [string]$cpu; bios = [string]$bios.SMBIOSBIOSVersion; biosDate = $(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { '' }); maker = [string]$sys.Manufacturer; model = [string]$sys.Model; drivers = $drivers; appx = $appx } | ConvertTo-Json -Depth 4 -Compress
'''


def windows_facts():
    build, ubr, release = S.windows_build()
    cv = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    server = str(S.reg_get(S.HKLM, cv, 'InstallationType', '')).lower().startswith('server')
    machine = str(S.reg_get(S.HKLM, r'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'PROCESSOR_ARCHITECTURE', 'AMD64')).upper()
    arch = {'ARM64': 'ARM64', 'X86': '32-bit'}.get(machine, 'x64')
    name = f'Windows Server (build {build})' if server else f'Windows {11 if int(build) >= 22000 else 10} {release}'.strip()
    return {'build': int(build), 'ubr': int(ubr or 0), 'release': str(release), 'server': server, 'arch': arch, 'name': name}


def _folders(path, limit=4000):
    try:
        return os.listdir(path)[:limit]
    except OSError:
        return []


def python_packages():
    """{package: version} from the folder names Python leaves behind. Nothing is run: these folders can be changed by any program."""
    home = os.path.expanduser('~')
    local = os.environ.get('LOCALAPPDATA', '')
    roots = [os.path.join(local, 'Programs', 'Python'), os.path.join(os.environ.get('APPDATA', ''), 'Python'), os.environ.get('ProgramFiles', r'C:\Program Files'),
             os.path.join(home, 'anaconda3'), os.path.join(home, 'miniconda3')]
    sites = []
    for root in roots:
        sites.append(os.path.join(root, 'Lib', 'site-packages'))
        for sub in _folders(root, 200):
            if re.match(r'(?i)python\d', sub):
                sites.append(os.path.join(root, sub, 'Lib', 'site-packages'))
                sites.append(os.path.join(root, sub, 'site-packages'))
    found = {}
    for folder in sites:
        for entry in _folders(folder):
            m = re.match(r'^(.+?)-(\d[^-]*)\.(?:dist|egg)-info$', entry)
            if not m:
                continue
            name, ver = re.sub(r'[_.]+', '-', m.group(1)).lower(), m.group(2)
            if name not in found or older(ver, found[name]):    # the oldest copy is the one at risk
                found[name] = ver
    return found


AI_PACKAGES = re.compile(r'^(langchain(-[a-z0-9-]+)?|llama-cpp-python|llama-index(-core)?|litellm|open-webui|mcp|fastmcp|transformers|torch|vllm|gradio|chromadb|openai|anthropic|huggingface-hub|crewai|autogen(-[a-z]+)?|semantic-kernel|comfyui|mlflow|ollama|diffusers|keras|tensorflow)$')
NPM_AI = ('@anthropic-ai/claude-code', '@openai/codex', '@google/gemini-cli', '@github/copilot', '@modelcontextprotocol/inspector', '@modelcontextprotocol/sdk',
          '@modelcontextprotocol/server-filesystem', 'mcp-remote')
EXTENSIONS_AI = ('github.copilot', 'github.copilot-chat', 'anthropic.claude-code', 'continue.continue', 'saoudrizwan.claude-dev', 'openai.chatgpt', 'codeium.codeium')


def ai_inventory(apps, appx):
    """AI tools found on this PC: [{'Name', 'Version', 'Kind', 'Match'}], Match being the pattern a flaw's description names it by."""
    items = []

    def add(label, ver, kind, pattern):
        items.append({'Name': label, 'Version': clean(ver, 40), 'Kind': kind, 'Match': pattern})

    desktop = (('Ollama', r'^ollama\b', r'ollama'), ('Claude Desktop', r'^claude$', r'claude (desktop|for (windows|desktop))'), ('ChatGPT', r'^chatgpt', r'chatgpt (desktop|for windows|app)'),
               ('LM Studio', r'^lm studio', r'lm studio'), ('Cursor', r'^cursor\b', r'cursor'), ('ComfyUI', r'^comfyui', r'comfyui'), ('Windsurf', r'^windsurf', r'windsurf'))
    for label, installed, pattern in desktop:
        hit = next((a for a in apps if re.search(installed, a['Name'], re.I)), None)
        if hit:
            add(label, hit['Version'], 'app', pattern)
    for package in appx:
        name = str(package.get('Name', ''))
        if re.search('claude', name, re.I) and not any(i['Name'] == 'Claude Desktop' for i in items):
            add('Claude Desktop', package.get('Version'), 'Store app', r'claude (desktop|for (windows|desktop))')
        elif re.search('openai|chatgpt', name, re.I) and not any(i['Name'] == 'ChatGPT' for i in items):
            add('ChatGPT', package.get('Version'), 'Store app', r'chatgpt (desktop|for windows|app)')
        elif re.search(r'^Microsoft\.Copilot$', name, re.I):
            add('Microsoft Copilot', package.get('Version'), 'Store app', r'(microsoft|windows) copilot(?! studio)')
    for name, ver in python_packages().items():
        if AI_PACKAGES.match(name):
            add(name, ver, 'Python package', re.escape(name).replace(r'\-', '[-_ ]'))
    modules = os.path.join(os.environ.get('APPDATA', ''), 'npm', 'node_modules')
    for package in NPM_AI:
        try:
            with open(os.path.join(modules, *package.split('/'), 'package.json'), encoding='utf-8') as f:
                ver = str(json.loads(f.read(200000)).get('version', ''))
        except (OSError, ValueError, AttributeError):
            continue
        pattern = {'@anthropic-ai/claude-code': r'claude code', '@openai/codex': r'codex', '@google/gemini-cli': r'gemini cli', '@github/copilot': r'copilot cli'}.get(package, re.escape(package.split('/')[-1]))
        add(package, ver, 'npm package', pattern)
    for editor in ('.vscode', '.cursor'):
        newest = {}
        for folder in _folders(os.path.join(os.path.expanduser('~'), editor, 'extensions')):
            m = re.match(r'^(.+?)-(\d+\.\d+\.\d+)', folder)
            if m and m.group(1).lower() in EXTENSIONS_AI:
                ident = m.group(1).lower()
                if ident not in newest or older(newest[ident], m.group(2)):
                    newest[ident] = m.group(2)
        for ident, ver in newest.items():
            pattern = {'anthropic.claude-code': r'claude code', 'github.copilot': r'copilot (extension|plugin|for visual studio code)', 'github.copilot-chat': r'copilot chat'}.get(ident, re.escape(ident.split('.')[-1]))
            add(ident, ver, 'editor extension', pattern)
    return items


def computer():
    rows = S.run_powershell(HARDWARE_PS, timeout=90)
    hw = next((r for r in rows if isinstance(r, dict)), {})
    apps = S.installed_apps()
    appx = [x for x in S.as_list(hw.get('appx')) if isinstance(x, dict)]
    edge = next((a['Version'] for a in apps if a['Name'].lower() == 'microsoft edge'), '')
    return {'windows': windows_facts(), 'netfx': clean(hw.get('netfx'), 40), 'cpu': clean(hw.get('cpu'), 120), 'bios': clean(hw.get('bios'), 80), 'biosDate': clean(hw.get('biosDate'), 20),
            'maker': clean(hw.get('maker'), 80), 'model': clean(hw.get('model'), 80), 'edge': edge,
            'drivers': [{'Name': clean(d.get('Name'), 160), 'Version': clean(d.get('Version'), 40)} for d in S.as_list(hw.get('drivers')) if isinstance(d, dict)],
            'apps': apps, 'appx': appx, 'ai': ai_inventory(apps, appx), 'hardwareRead': bool(hw)}


# ---------------------------------------------------------------- Microsoft

def _product_names(tree):
    names = {}

    def walk(node):
        for product in node.get('FullProductName', []) or []:
            names[product.get('ProductID')] = str(product.get('Value', ''))
        for child in (node.get('Branch') or node.get('Items') or []):
            walk(child)
    walk(tree or {})
    return names


def parse_month(doc, win):
    """The flaws in one month's document that concern this Windows, Edge, this Windows' media extensions or Microsoft's AI services.
    What is kept depends only on the document and the Windows version, so it can be saved and compared again later."""
    names = _product_names(doc.get('ProductTree'))
    this_windows = re.compile(r' on Windows 1[01] [Vv]ersion ' + re.escape(win['release']) + r'\b') if win['release'] else None
    out = []
    for v in doc.get('Vulnerability', []) or []:
        cve = str(v.get('CVE', ''))
        if not CVE.match(cve):
            continue
        row = {'cve': cve, 'title': clean((v.get('Title') or {}).get('Value'), 200), 'what': '', 'action': True, 'exploited': False, 'public': False, 'severity': '', 'score': 0.0,
               'fixed': [], 'hotpatch': [], 'kb': [], 'edge': '', 'extension': [], 'ai': []}
        for note in v.get('Notes', []) or []:
            if note.get('Title') == 'Description' and not row['what']:
                row['what'] = clean(note.get('Value'), 500)
            if note.get('Title') == 'Customer Action Required':
                row['action'] = str(note.get('Value', '')).strip().lower() != 'no'
        ranks = {'Critical': 4, 'Important': 3, 'Moderate': 2, 'Low': 1}
        for threat in v.get('Threats', []) or []:
            text = str((threat.get('Description') or {}).get('Value', ''))
            if threat.get('Type') == 1:
                row['exploited'] = row['exploited'] or 'Exploited:Yes' in text
                row['public'] = row['public'] or 'Publicly Disclosed:Yes' in text
            elif threat.get('Type') == 3 and ranks.get(text, 0) > ranks.get(row['severity'], 0):
                row['severity'] = text
        for score in v.get('CVSSScoreSets', []) or []:
            try:
                row['score'] = max(row['score'], float(score.get('BaseScore') or 0))
            except (TypeError, ValueError):
                pass
        affected = {i for status in v.get('ProductStatuses', []) or [] for i in status.get('ProductID', []) or []}
        for ident in affected:
            name = names.get(ident, '')
            if re.search(r'copilot|azure ai|openai|agent framework|ai foundry', name, re.I) and name not in row['ai']:
                row['ai'].append(clean(name, 80))
        for fix in v.get('Remediations', []) or []:
            fixed = str(fix.get('FixedBuild', '')).strip()
            kb = str((fix.get('Description') or {}).get('Value', '')).strip()
            for ident in fix.get('ProductID', []) or []:
                name = names.get(ident, '')
                if name.startswith('Microsoft Edge (Chromium') and version(fixed):
                    row['edge'] = row['edge'] or fixed[:40]
                elif this_windows and this_windows.search(name) and version(fixed):
                    item = [clean(name.split(' on Windows')[0], 80), fixed[:200]]
                    if item not in row['extension']:
                        row['extension'].append(item)
                elif (fixed.startswith(f'10.0.{win["build"]}.') and name.startswith('Windows ') and ('Server' in name) == win['server']
                        and (f'{win["arch"]}-based' in name or win['server'])):
                    target = row['hotpatch'] if 'hotpatch' in str(fix.get('SubType', '')).lower() else row['fixed']
                    if fixed not in target:
                        target.append(fixed[:40])
                    if KB.match(kb) and kb not in row['kb']:
                        row['kb'].append(kb)
        if row['fixed'] or row['hotpatch'] or row['edge'] or row['extension'] or row['ai']:
            out.append(row)
    return out


def _plain(name):
    name = re.sub(r'(?i)from device manufacturer|for licensed applications|^microsoft\.', '', name)
    return re.sub(r'[^a-z0-9]', '', name.lower()).rstrip('s')


def add_on_finding(r, base, pc):
    """A flaw in .NET Framework or in a Microsoft Store add-on (picture and video formats)."""
    cve = r['cve']
    best = None
    for name, fixed in r['extension']:
        if '.NET Framework' in name:
            wanted = next(iter(re.findall(r'(?<![\d.])4\.\d+\.\d+\.\d+', fixed)), '')
            have = pc.get('netfx', '')
            behind = older(have, wanted) if wanted and have and version(wanted)[:2] == version(have)[:2] else None
            state = 'check' if behind is None else 'affected' if behind else 'fixed'
            why = f'.NET Framework {have or "(version unknown)"} is on this PC' + (f'; the fix is in {wanted} or later.' if wanted else '.')
            fix, page = ['Open Settings > Windows Update, install the .NET Framework update, and restart.'], 'windowsupdate'
        else:
            installed = [a for a in pc.get('appx', []) if _plain(str(a.get('Name', ''))) == _plain(name)]
            if not installed:
                state, why = 'none', f'The add-on "{name}" is not installed for this user.'
            else:
                have = str(installed[0].get('Version', ''))
                behind = older(have, fixed)
                state = 'check' if behind is None else 'affected' if behind else 'fixed'
                why = f'The add-on "{name}" {have} is installed; the fix is in {fixed} or later.'
            fix, page = ['Open the Microsoft Store > Downloads (or Library) > Check for updates.', 'If you do not need the add-on, uninstall it in Settings > Apps.'], 'store'
        found = finding('windows', f'ext:{cve}', f'{name}: {r["title"]}', state, Why=why, Fix=fix if state in ('affected', 'check') else [], Page=page if state in ('affected', 'check') else '', **base)
        if best is None or STATE_ORDER[state] < STATE_ORDER[best['State']]:
            best = found
    return best


def windows_findings(rows, month, released, pc):
    """Compares one month's rows with this PC."""
    win, out = pc['windows'], []
    here = f'10.0.{win["build"]}.{win["ubr"]}'
    for r in rows:
        cve = r['cve']
        base = {'Cves': [cve], 'Date': released, 'Severity': r['severity'], 'Score': r['score'], 'Exploited': r['exploited'], 'What': r['what'],
                'Link': f'https://msrc.microsoft.com/update-guide/vulnerability/{cve}', 'Month': month}
        if r['fixed'] or r['hotpatch']:
            full = max(r['fixed'], key=version, default='')
            hot = max(r['hotpatch'], key=version, default='')
            kbs = ', '.join('KB' + k for k in r['kb'][:3])
            if full and older(here, full) is False:
                state, why = 'fixed', f'This PC has build {here}; the fix is in {full} or later.'
            elif hot and older(here, hot) is False:
                if full:
                    state, why = 'check', f'This PC has build {here}. That includes the hotpatch ({hot}); PCs not enrolled in hotpatching need {full}.'
                else:
                    state, why = 'fixed', f'This PC has build {here}; the fix is in {hot} or later.'
            else:
                state, why = 'affected', f'This PC has build {here}. The fix needs {full or hot}.'
            fix = [] if state == 'fixed' else ['Open Settings > Windows Update, choose Check for updates, install everything, and restart.',
                                              f'The update is {kbs}.' if kbs else 'Install the latest cumulative update.', 'Check the build afterwards by running winver.']
            out.append(finding('windows', f'win:{cve}', r['title'], state, Why=why, Fix=fix, Page='windowsupdate' if fix else '', **base))
        if r['edge']:
            if not pc['edge']:
                continue
            behind = older(pc['edge'], r['edge'])
            state = 'check' if behind is None else 'affected' if behind else 'fixed'
            out.append(finding('windows', f'edge:{cve}', 'Microsoft Edge: ' + r['title'], state, Why=f'Edge {pc["edge"]} is installed; the fix is in {r["edge"]} or later.',
                               Fix=[] if state == 'fixed' else ['In Edge open Settings > About Microsoft Edge, let it update, then choose Restart.'], **base))
        if r['extension']:
            out.append(add_on_finding(r, base, pc))
        if r['ai']:
            local = [i for i in pc['ai'] if any(re.search(i['Match'], p, re.I) for p in r['ai'])]
            state = 'vendor' if not r['action'] else 'check' if local else 'none'
            why = ('Microsoft fixed this in its online service; nothing to install.' if state == 'vendor'
                   else f'Affects {", ".join(r["ai"][:3])}. ' + (f'Found here: {local[0]["Name"]} {local[0]["Version"]}.' if local else 'My Security found none of these on this PC.'))
            out.append(finding('ai', f'msai:{cve}', r['title'], state, Why=why, Fix=['Update the product named here to its newest version.'] if state == 'check' else [], **base))
    return out


# ---------------------------------------------------------------- the National Vulnerability Database

def nvd_entries(doc):
    out = []
    for wrap in doc.get('vulnerabilities', []) or []:
        c = wrap.get('cve') or {}
        cve = str(c.get('id', ''))
        if not CVE.match(cve) or c.get('vulnStatus') == 'Rejected':
            continue
        text = next((d.get('value', '') for d in c.get('descriptions', []) or [] if d.get('lang') == 'en'), '')
        score, severity = 0.0, ''
        for group in (c.get('metrics') or {}).values():
            for metric in group if isinstance(group, list) else []:
                data = metric.get('cvssData') or {}
                try:
                    if float(data.get('baseScore') or 0) > score:
                        score, severity = float(data['baseScore']), str(data.get('baseSeverity') or metric.get('baseSeverity') or '').title()
                except (TypeError, ValueError):
                    pass
        links = [str(r.get('url', '')) for r in c.get('references', []) or []]
        advisory = next((m.group(1).lower() for m in map(INTEL_SA.search, links) if m), '')
        ranges = []
        for config in c.get('configurations', []) or []:
            for node in config.get('nodes', []) or []:
                for match in node.get('cpeMatch', []) or []:
                    parts = str(match.get('criteria', '')).split(':')
                    if match.get('vulnerable') and len(parts) > 5:
                        ranges.append([parts[4], str(match.get('versionEndExcluding', '')), str(match.get('versionEndIncluding', ''))])
        out.append({'cve': cve, 'date': str(c.get('published', ''))[:10], 'text': clean(text, 900), 'score': score, 'severity': severity, 'advisory': advisory, 'ranges': ranges[:20]})
    return out


SERVER_ONLY = re.compile(r'\b(TDX|Trust Domain|MigTD|Xeon|SGX|DCAP|Data ?Center|Server (Board|System|Firmware|Platform)|Gaudi|Endurance Gateway|Ethernet 800|QuickAssist|QAT)\b', re.I)
FIRMWARE = re.compile(r'\b(UEFI|BIOS|firmware|microcode|processors?|CSME|Converged Security|AMT|Active Management)\b', re.I)
FILLER = {'intel', 'r', 'tm', 'some', 'software', 'driver', 'drivers', 'the', 'for', 'and', 'of', 'in', 'windows', 'application', 'applications', 'tool', 'tools', 'installer', 'utility', 'products', 'product', 'version', 'versions', 'all', 'a', 'an'}
BEFORE = re.compile(r'\b(?:before|prior to)\s+(?:versions?\s+)?v?(\d+(?:\.\d+){1,5})', re.I)
THROUGH = re.compile(r'(?:\b(?:through|up to and including|up to)|<=)\s+(?:versions?\s+)?v?(\d+(?:\.\d+){1,5})', re.I)
# "A security flaw has been discovered in <product> up to 1.2": the product comes after the opening words
REPORTED_IN = re.compile(r'^(?:A|An)\s[^.]{0,60}?\b(?:found|discovered|detected|determined|identified|reported)\s+in\s+(.{2,90}?)(?=\s+(?:up to|through|before|prior to|\d+\.\d+)\b|\.\s|,|$)', re.I)


def intel_product(text):
    """The product an Intel description is about, in Intel's own words."""
    m = re.search(r'\b(?:for|in)\s+(?:some\s+)?(?:the\s+)?((?:[\w/+.()-]+\s+){0,3}?(?:[\w/+.-]*Intel\(R\)|UEFI|Intel)[^.]{0,110}?)(?=\s+(?:before|prior to|within|may|could|all versions)\b|[.;]|$)', text)
    return clean(m.group(1), 130) if m else clean(text, 90)


def tokens(name):
    return {t for t in re.findall(r'[a-z0-9]+', name.lower().replace('(r)', ' ').replace('(tm)', ' ').replace('wi-fi', 'wifi')) if t not in FILLER}


def intel_findings(entries, pc):
    """One finding per Intel advisory."""
    groups = {}
    for e in entries:
        groups.setdefault(e['advisory'] or e['cve'], []).append(e)
    intel_cpu = 'intel' in pc['cpu'].lower()
    installed = [(d['Name'], d['Version']) for d in pc['drivers']] + [(a['Name'], a['Version']) for a in pc['apps'] if 'intel' in (a['Name'] + ' ' + a['Publisher']).lower()]
    xeon = 'xeon' in pc['cpu'].lower()
    maker = ' '.join(x for x in (pc['maker'], pc['model']) if x) or 'your PC maker'
    out = []
    for key, group in groups.items():
        top = max(group, key=lambda e: e['score'])
        products = list(dict.fromkeys(intel_product(e['text']) for e in group))
        product, text = products[0], ' '.join(e['text'] for e in group)
        wanted = tokens(re.split(r'\s+(?:software|drivers?|firmware)\b', product)[0])
        hit = next(((n, v) for n, v in installed if wanted and wanted <= tokens(n)), None)
        bound = BEFORE.search(top['text'])
        firmware = bool(FIRMWARE.search(product))
        fix = []
        if re.search(r'\bfor Linux\b|\bLinux kernel\b', product, re.I):
            state, why = 'none', 'This is for Linux.'
        elif hit:
            behind = older(hit[1], bound.group(1)) if bound else None
            # driver and package numbering often differ; only trust a comparison between numbers of the same shape
            if behind is not None and len(version(hit[1])) != len(version(bound.group(1))):
                behind = None
            state = 'check' if behind is None else 'affected' if behind else 'fixed'
            why = f'Found: {hit[0]} {hit[1]}.' + (f' Fixed in version {bound.group(1)}.' if bound else ' Compare it with the advisory.')
        elif SERVER_ONLY.search(product) and not xeon:
            state, why = 'none', 'This is for server or data-centre hardware that this PC does not have.'
        elif firmware and intel_cpu:
            state = 'check'
            why = f'This PC has an Intel processor ({pc["cpu"]}). Firmware flaws are fixed by a BIOS update. Current BIOS: {pc["bios"] or "unknown"} ({pc["biosDate"] or "date unknown"}).'
            if pc['biosDate'] and pc['biosDate'] > max(e['date'] for e in group):
                state, why = 'check', why + ' Your BIOS is newer than this advisory, so it may already include the fix.'
        else:
            state, why = 'none', 'My Security did not find this Intel product on this PC.' if intel_cpu or installed else 'No Intel hardware or software was found.'
        if state in ('affected', 'check'):
            fix = ([f'Install the newest BIOS / firmware from {maker}\'s support page (or its update tool). Back up first and keep the PC plugged in.', 'Suspend BitLocker before a BIOS update so you are not asked for the recovery key.'] if firmware and not hit
                   else ['Update with Intel Driver & Support Assistant (intel.com/content/www/us/en/support/detect.html) or your PC maker\'s update tool.', 'If you do not use the program, uninstall it in Settings > Apps.'])
        advisory = INTEL_SA.match(key)
        out.append(finding('intel', f'intel:{key}', product + (f' (and {len(products) - 1} more)' if len(products) > 1 else ''), state, Cves=sorted(e['cve'] for e in group),
                           Date=max(e['date'] for e in group), Severity=top['severity'], Score=top['score'], What=top['text'], Why=why, Fix=fix,
                           Link=f'https://www.intel.com/content/www/us/en/security-center/advisory/{key}.html' if advisory else nvd_link(top['cve'])))
    return out


def ai_findings(entries, pc):
    out = []
    for e in {e['cve']: e for e in entries}.values():
        text = e['text']
        # what the flaw is in comes first: "Open WebUI before 1.2 ... talks to Ollama" is about Open WebUI, not Ollama
        reported = REPORTED_IN.match(text)
        subject = reported.group(1) if reported else re.split(r'\b(?:before|prior to|through|contains?|is|are|allows?|has|have|fails?|could|may|versions?)\b', text, maxsplit=1)[0][:160]
        hits = sorted((i for i in pc['ai'] if re.search(r'(?<![\w-])(?:' + i['Match'] + r')(?![\w-])', subject, re.I)), key=lambda i: -len(i['Name']))
        state, why, fix = 'none', 'My Security did not find this AI tool on this PC.', []
        if hits:
            item = hits[0]
            before = [m.group(1) for m in BEFORE.finditer(text)]
            through = [m.group(1) for m in THROUGH.finditer(text)]
            bound, inclusive = (before[0], False) if len(set(before)) == 1 else (through[0], True) if not before and len(set(through)) == 1 else ('', False)
            if not bound:
                for product, excluding, including in e.get('ranges', []):
                    if re.search(item['Match'], product.replace('_', ' '), re.I) and (excluding or including):
                        bound, inclusive = excluding or including, not excluding
                        break
            behind = older(item['Version'], bound) if bound else None
            if behind is False and inclusive and version(item['Version']) == version(bound):
                behind = True
            state = 'check' if behind is None else 'affected' if behind else 'fixed'
            why = f'Found: {item["Name"]} {item["Version"]} ({item["Kind"]}).' + (f' {"Affected up to and including" if inclusive else "Fixed in"} {bound}.' if bound else ' The description gives no single fixed version.')
            if state != 'fixed':
                command = {'Python package': f'Update: python -m pip install --upgrade {item["Name"]}', 'npm package': f'Update: npm install -g {item["Name"]}@latest',
                           'editor extension': 'Update the extension in the editor\'s Extensions view.', 'Store app': 'Update it in the Microsoft Store > Downloads.'}.get(item['Kind'], f'Update {item["Name"]} from inside the app or its official website.')
                fix = [command, 'If you do not use it, uninstall it.', 'Until updated: do not let it open untrusted files, web pages or repositories, and do not expose it to the network.']
        out.append(finding('ai', f'ai:{e["cve"]}', f'{e["cve"]}: {clean(subject, 90) or clean(text, 90)}', state, Cves=[e['cve']], Date=e['date'], Severity=e['severity'], Score=e['score'],
                           What=text, Why=why, Fix=fix, Link=nvd_link(e['cve'])))
    return out


# ---------------------------------------------------------------- the list kept by the app

class Feed:
    def __init__(self, folder, changed=None, safe_to_write=lambda folder: True):
        self.folder, self.changed, self.safe = folder, changed or (lambda: None), safe_to_write
        self.path = os.path.join(folder, CACHE_NAME)
        self.lock = threading.Lock()
        self.rev = 0
        self.busy, self.step, self.offline = False, '', False
        self.items, self.pc = [], None
        self._kev = None
        self.sources = {}                       # 'windows' | 'intel' | 'ai' -> {'at', 'error', 'saved'}
        self.data = {'months': {}, 'intel': [], 'ai': [], 'at': {}}
        try:
            with open(self.path, encoding='utf-8') as f:
                saved = json.loads(f.read(40 * 1024 * 1024))
            if isinstance(saved, dict) and all(isinstance(saved.get(k), type(v)) for k, v in self.data.items()):
                self.data = saved
        except (OSError, ValueError):
            pass

    def _bump(self, step=None):
        with self.lock:
            if step is not None:
                self.step = step
            self.rev += 1
        self.changed()

    def refresh(self):
        """Starts getting the latest lists in the background. False if that is already happening."""
        with self.lock:
            if self.busy:
                return False
            self.busy, self.offline = True, False
            self.sources = {}
            self._kev = None
        self._bump('Looking at this PC…')
        threading.Thread(target=self.run, daemon=True, name='latest-threats').start()
        return True

    def run(self):
        try:
            self.pc = computer()
            self._compare()                                  # show the saved lists while new ones arrive
            for name, getter in (('windows', self._get_windows), ('intel', self._get_intel), ('ai', self._get_ai)):
                try:
                    if self.offline:
                        raise Offline('no connection')
                    getter()
                    self.data['at'][name] = dt.datetime.now().astimezone().isoformat(timespec='seconds')
                    self.sources[name] = {'ok': True, 'error': ''}
                    self._save()
                except Offline as e:
                    self.offline = True
                    self.sources[name] = {'ok': False, 'error': f'No connection ({e}).'}
                except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
                    self.sources[name] = {'ok': False, 'error': f'Could not be read: {clean(e, 120)}.'}
                self._compare()
            if self.offline and any(s['ok'] for s in self.sources.values()):
                self.offline = False                          # some sources answered, so there is a connection
        except Exception as e:                                # never leave the page saying "loading" forever
            self.sources['windows'] = {'ok': False, 'error': f'This PC could not be checked: {clean(e, 160)}'}
        finally:
            self.busy = False
            self._bump('')

    def _month_key(self, win):
        return f'{PARSER}/{win["build"]}/{win["arch"]}/{int(win["server"])}/{win["release"]}'

    def _get_windows(self):
        self._bump('Downloading Microsoft\'s security updates…')
        index = fetch(MSRC_INDEX)
        today = dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        months = sorted((m for m in index.get('value', []) if MONTH_ID.match(str(m.get('ID', ''))) and str(m.get('InitialReleaseDate', '')) <= today),
                        key=lambda m: str(m.get('InitialReleaseDate', '')))[-MONTHS:]
        if not months:
            raise ValueError('Microsoft returned no monthly updates')
        win, kept = self.pc['windows'], {}
        key = self._month_key(win)
        for m in reversed(months):
            ident, changed = m['ID'], str(m.get('CurrentReleaseDate', ''))
            saved = self.data['months'].get(ident)
            if saved and saved.get('changed') == changed and saved.get('key') == key:
                kept[ident] = saved
                continue
            self._bump(f'Downloading Microsoft\'s {ident} security updates…')
            doc = fetch(MSRC_MONTH + ident, timeout=120)
            kept[ident] = {'changed': changed, 'released': str(m.get('InitialReleaseDate', ''))[:10], 'key': key, 'rows': parse_month(doc, win)}
            del doc
        self.data['months'] = kept

    def _nvd(self, **question):
        end = dt.datetime.now(dt.timezone.utc)
        question.update(pubStartDate=(end - dt.timedelta(days=DAYS)).strftime('%Y-%m-%dT00:00:00.000'), pubEndDate=end.strftime('%Y-%m-%dT%H:%M:%S.000'))
        entries, start = [], 0
        for attempt in range(8):
            query = urllib.parse.urlencode({**question, 'resultsPerPage': 500, 'startIndex': start}, safe=':@')
            wait = getattr(self, '_asked', 0) + NVD_PAUSE - time.time()
            if wait > 0:
                time.sleep(wait)
            self._asked = time.time()
            try:
                doc = fetch(f'{NVD}?{query}', timeout=90)
            except OSError:
                if attempt >= 2:
                    raise
                time.sleep(20)          # busy or rate limited: wait and ask again
                continue
            entries += nvd_entries(doc)
            start += 500
            if start >= int(doc.get('totalResults', 0)):
                break
        return entries

    def _get_intel(self):
        self._bump('Downloading Intel\'s advisories…')
        self.data['intel'] = self._nvd(sourceIdentifier='secure@intel.com')

    def _get_ai(self):
        found, failed = {}, 0
        for number, words in enumerate(AI_SEARCHES, 1):
            self._bump(f'Looking for AI threats ({number} of {len(AI_SEARCHES)})…')
            try:
                for e in self._nvd(keywordSearch=words):
                    found[e['cve']] = e
            except OSError:
                failed += 1
            if found:
                self.data['ai'] = sorted({**{e['cve']: e for e in self.data['ai'] if e['date'] >= self._oldest()}, **found}.values(), key=lambda e: e['date'], reverse=True)[:1500]
                self._compare()
        if failed:
            raise OSError(f'{failed} of {len(AI_SEARCHES)} searches did not answer')

    @staticmethod
    def _oldest():
        return (dt.date.today() - dt.timedelta(days=DAYS)).isoformat()

    def _save(self):
        try:
            if not self.safe(self.folder):
                return
            os.makedirs(self.folder, exist_ok=True)
            with open(self.path + '.tmp', 'w', encoding='utf-8') as f:
                json.dump(self.data, f)
            os.replace(self.path + '.tmp', self.path)
        except OSError:
            pass

    def _compare(self):
        if not self.pc:
            return
        items = []
        try:
            key = self._month_key(self.pc['windows'])
            seen = set()
            for ident, month in sorted(self.data['months'].items(), key=lambda m: m[1].get('released', ''), reverse=True):
                if month.get('key') != key:
                    continue
                for f in windows_findings(month.get('rows', []), ident, month.get('released', ''), self.pc):
                    if f['Id'] not in seen:
                        seen.add(f['Id'])
                        items.append(f)
            items += intel_findings(self.data['intel'], self.pc)
            items += ai_findings(self.data['ai'], self.pc)
            exploited = self._exploited()
            for f in items:
                if any(c in exploited for c in f['Cves']):
                    f['Exploited'] = True
        except (KeyError, TypeError, ValueError, AttributeError, re.error) as e:
            self.sources['saved'] = {'ok': False, 'error': f'A saved list was damaged and is skipped: {clean(e, 100)}'}
        items.sort(key=lambda f: f['Date'], reverse=True)
        items.sort(key=lambda f: (STATE_ORDER[f['State']], not f['Exploited'], -f['Score']))
        with self.lock:
            self.items = items
        self._bump()

    def _exploited(self):
        """CVE numbers CISA says are being exploited, from the copy the Threats scan keeps (downloaded if there is none)."""
        if self._kev is None:
            data, _source = S.fetch_kev()
            found = {str(v.get('cveID')) for v in (data or {}).get('vulnerabilities', []) if isinstance(v, dict)}
            if not found:
                return found
            self._kev = found
        return self._kev

    # ---- what the page shows

    def status(self):
        with self.lock:
            items, busy, step = self.items, self.busy, self.step
        count = {}
        for f in items:
            count[f['State']] = count.get(f['State'], 0) + 1
        sources, at = dict(self.sources), dict(self.data['at'])
        failed = [s['error'] for s in sources.values() if not s['ok']]
        saved = max(map(str, at.values()), default='')
        if busy:
            message = ''
        elif self.offline:
            message = 'No internet connection, so the latest threats could not be downloaded. ' + (
                'Showing the list saved on ' + saved[:16].replace('T', ' ') + '.' if saved else 'There is no saved list yet. Connect and choose Get the latest.')
        elif failed:
            message = 'Some lists could not be updated. ' + ' '.join(dict.fromkeys(failed))
        else:
            message = ''
        return {'rev': self.rev, 'busy': busy, 'step': step, 'offline': self.offline, 'message': message, 'counts': count, 'at': at,
                'sources': sources, 'total': len(items)}

    def listing(self):
        status = self.status()
        with self.lock:
            items = self.items
        pc = self.pc or {}
        win = pc.get('windows') or {}
        # everything that concerns this PC, and the newest of the rest
        shown, rest = [], {}
        for f in items:
            if f['State'] in ('affected', 'check'):
                shown.append(f)
            else:
                rest.setdefault((f['Area'], f['State']), []).append(f)
        for group in rest.values():
            shown += sorted(group, key=lambda f: (f['Exploited'], f['Date'], f['Score']), reverse=True)[:150]
        return {**status, 'items': shown, 'pc': {'windows': f'{win.get("name", "")}, build {win.get("build", "")}.{win.get("ubr", "")}, {win.get("arch", "")}' if win else '',
                'cpu': pc.get('cpu', ''), 'bios': ' '.join(x for x in (pc.get('bios', ''), pc.get('biosDate', '')) if x), 'edge': pc.get('edge', ''),
                'ai': [f'{i["Name"]} {i["Version"]}' for i in pc.get('ai', [])]}}
