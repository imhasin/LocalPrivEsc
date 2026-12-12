#!/usr/bin/env python3
"""Score privesc enumerators against the seeded lab (bench/vectors.tsv).

Each tool's output is cut into "units" carrying the tool's OWN priority marking:
  privchk : one finding (title + hint)    top=[CRIT]                 flagged=[CRIT]/[HIGH]
  linPEAS : one line                       top=RED/YELLOW (1;31;103m) flagged=top or RED (1;31m)
  lse     : one test block (header+detail) top='[!] ... yes!'         flagged=any '[!]'/'[*]' test answering yes!
  LinEnum : one section block              top=flagged='[+]' section  (LinEnum has a single tier)
A vector is SURFACED if its evidence regex matches anywhere in the output, FLAGGED/TOP if it
matches inside a unit carrying that marking. Noise = flagged/top units on the clean control image.
"""
import json, re, sys, pathlib
ANSI = re.compile(r'\x1b\[[0-9;]*[mK]')
strip = lambda s: ANSI.sub('', s)
TIER = {'none': 0, 'flag': 1, 'top': 2}

def units_privchk(raw):
    out, cur = [], None
    for l in raw.splitlines():
        s = strip(l); m = re.match(r'\[(CRIT|HIGH|MED |LOW |INFO)\]', s)
        if m:
            sev = m.group(1).strip()
            cur = [s, 'top' if sev == 'CRIT' else 'flag' if sev == 'HIGH' else 'none']; out.append(cur)
        elif cur and s.startswith('        '):
            cur[0] += '\n' + s
        else:
            cur = None
            if s.strip(): out.append([s, 'none'])
    return out

def units_linpeas(raw):
    return [[strip(l), 'top' if '1;31;103m' in l else 'flag' if '1;31m' in l else 'none'] for l in raw.splitlines()]

def units_lse(raw):
    out, cur = [], None
    for l in raw.splitlines():
        s = strip(l); m = re.match(r'\[([!*i])\] \w+ .*?(yes!|nope|skip)\s*$', s)
        if m:
            t = 'none'
            if m.group(2) == 'yes!' and m.group(1) == '!': t = 'top'
            elif m.group(2) == 'yes!' and m.group(1) == '*': t = 'flag'
            cur = [s, t]; out.append(cur)
        elif cur: cur[0] += '\n' + s
        else: out.append([s, 'none'])
    return out

def units_linenum(raw):
    out, cur = [], None
    for l in raw.splitlines():
        s = strip(l)
        if s.startswith('[+]') or s.startswith('[-]'):
            cur = [s, 'top' if s.startswith('[+]') else 'none']; out.append(cur)
        elif cur: cur[0] += '\n' + s
        else: out.append([s, 'none'])
    return out

PARSERS = {'privchk': units_privchk, 'linpeas': units_linpeas, 'lse': units_lse, 'linenum': units_linenum}

def best_tier(units, rx):
    best = None
    for text, t in units:
        if any(rx.search(line) for line in text.splitlines()):
            best = t if best is None or TIER[t] > TIER[best] else best
    return best  # None = not surfaced

def main(rawdir, timings):
    vecs = [l.split('\t') for l in pathlib.Path(__file__).with_name('vectors.tsv').read_text().splitlines()[1:] if l.strip()]
    tim = {}
    for l in pathlib.Path(timings).read_text().splitlines():
        img, tool, secs, lines = l.split('\t'); tim[(img.split(':')[1], tool)] = (float(secs), int(lines))
    res = {}
    for tool, parse in PARSERS.items():
        seeded = parse(pathlib.Path(rawdir, f'{tool}.seeded.txt').read_text(errors='replace'))
        clean = parse(pathlib.Path(rawdir, f'{tool}.clean.txt').read_text(errors='replace'))
        per = {}
        for vid, _, rx in vecs:
            t = best_tier(seeded, re.compile(rx, re.I | re.M))
            per[vid] = 'missed' if t is None else {'none': 'surfaced', 'flag': 'flagged', 'top': 'top'}[t]
        res[tool] = {
            'per_vector': per,
            'surfaced': sum(v != 'missed' for v in per.values()),
            'flagged_or_top': sum(v in ('flagged', 'top') for v in per.values()),
            'top': sum(v == 'top' for v in per.values()),
            'clean_noise_flagged_or_top': sum(t != 'none' for _, t in clean),
            'clean_noise_top': sum(t == 'top' for _, t in clean),
            'seeded_runtime_s': tim[('seeded', tool)][0], 'seeded_output_lines': tim[('seeded', tool)][1],
            'clean_runtime_s': tim[('clean', tool)][0], 'clean_output_lines': tim[('clean', tool)][1],
        }
    json.dump({'vectors': {v[0]: v[1] for v in vecs}, 'results': res}, sys.stdout, indent=2)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
