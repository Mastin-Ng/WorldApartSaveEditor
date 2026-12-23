import json, os, re
L = os.environ.get('LUBAN')
_cache = {}
def T(name):
    if name not in _cache:
        _cache[name] = json.load(open(os.path.join(L, name + '.json'), encoding='utf-8'))
    return _cache[name]
def zh(v):
    if isinstance(v, dict): return v.get('zh-Hans', '')
    return '' if v is None else str(v)
def clean(s):  # tsv 安全
    return zh(s).replace('\t', ' ').replace('\r', '').replace('\n', '\\n')
def num(v):
    if isinstance(v, float) and v.is_integer(): return str(int(v))
    return str(v)
def write(path, rows):
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        for r in rows: f.write('\t'.join(r) + '\n')
def read_tsv(path):
    if not os.path.exists(path): return []
    return [l.rstrip('\n').split('\t') for l in open(path, encoding='utf-8') if l.strip()]
