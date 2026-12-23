import json,sys
L=sys.argv[1]
for t in sys.argv[2:]:
    d=json.load(open(f"{L}/{t}.json",encoding='utf-8'))
    if isinstance(d,dict): print(t,'DICT',list(d.keys())[:30]); continue
    print('=====',t,len(d))
    def short(v):
        if isinstance(v,dict) and 'zh-Hans' in v: return v['zh-Hans'][:60]
        s=json.dumps(v,ensure_ascii=False); return s[:120]
    for r in d[:2]: print({k:short(v) for k,v in r.items()})
