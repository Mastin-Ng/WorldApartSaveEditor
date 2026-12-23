# 把 Luban 表达式树（tbitemuseeffect 等的 effect 字段）压缩成简单结构
def strip(n):
    if isinstance(n, list) and len(n) == 2 and isinstance(n[0], str) and isinstance(n[1], dict):
        k, d = n
        if k in ('int', 'float', 'string', 'bool'): return d.get('value')
        if k == 'variable': return '$' + d['name']
        if k == 'index': return f"{strip(d['target'])}.{strip(d['index'])}"
        return {k: {kk: strip(vv) for kk, vv in d.items() if kk != 'location'}}
    if isinstance(n, dict):
        if 'func' in n: return {'call': strip(n['func']), 'args': [strip(a) for a in n.get('args', [])]}
        return {k: strip(v) for k, v in n.items() if k != 'location'}
    if isinstance(n, list): return [strip(x) for x in n]
    return n
