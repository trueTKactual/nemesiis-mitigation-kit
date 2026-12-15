"""Minimal Sigma evaluator for the field modifiers used by the kit and Autohunt rules
(plain equality, contains, endswith, startswith, re, |all). Case-insensitive like Sigma defaults.
Supports 'and'/'or'/'not', parentheses, '1 of x*' / 'all of x*' / '1 of them'. Test use only."""
import re, yaml

def _vals(v): return v if isinstance(v, list) else [v]

def match_item(key, vals, ev):
    parts = key.split('|'); field = parts[0]; mods = parts[1:]
    allmod = 'all' in mods; mods = [m for m in mods if m != 'all']
    mod = mods[0] if mods else 'eq'
    if field not in ev or ev[field] is None: return False
    fv = str(ev[field]).lower()
    res = []
    for v in _vals(vals):
        raw = str(v); v = raw.lower()
        if mod == 'eq': res.append(fv == v)
        elif mod == 'contains': res.append(v in fv)
        elif mod == 'endswith': res.append(fv.endswith(v))
        elif mod == 'startswith': res.append(fv.startswith(v))
        elif mod == 're': res.append(re.search(raw, str(ev[field])) is not None)
        else: raise ValueError('unsupported modifier ' + mod)
    return all(res) if allmod else any(res)

def match_sel(sel, ev):
    if isinstance(sel, list): return any(match_sel(s, ev) for s in sel)
    return all(match_item(k, v, ev) for k, v in sel.items())

def eval_cond(cond, sels, ev):
    toks = re.findall(r'\(|\)|[\w\*]+', cond)
    pos = [0]
    def peek(): return toks[pos[0]] if pos[0] < len(toks) else None
    def take():
        t = toks[pos[0]]; pos[0] += 1; return t
    def atom():
        t = take()
        if t == '(':
            v = orx(); take(); return v
        if t == 'not': return not atom()
        if t in ('1', 'all') and peek() == 'of':
            take(); what = take()
            names = [n for n in sels if n != 'condition']
            if what != 'them':
                pre = what.rstrip('*'); names = [n for n in names if n.startswith(pre)]
            hits = sum(match_sel(sels[n], ev) for n in names)
            return hits >= 1 if t == '1' else hits == len(names)
        return match_sel(sels[t], ev)
    def andx():
        v = atom()
        while peek() == 'and':
            take(); r = atom(); v = v and r
        return v
    def orx():
        v = andx()
        while peek() == 'or':
            take(); r = andx(); v = v or r
        return v
    return orx()

def load(path):
    return list(yaml.safe_load_all(open(path)))

def fires(rule, ev):
    d = rule['detection']
    return bool(eval_cond(str(d['condition']), d, ev))
