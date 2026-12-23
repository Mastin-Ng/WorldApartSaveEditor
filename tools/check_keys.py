# 检查修改器用到的存档字段在各个存档里是否存在
# 用法: check_keys.py <keys.txt> <槽位名>...
import sys, glob, os, save
B = os.path.expanduser("~/AppData/LocalLow/Nuverse/WorldApart/StorageV1/1.0/")
keys = [l.strip() for l in open(sys.argv[1], encoding='utf-8') if l.strip()]
def allkeys(o, acc):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(k, str): acc.add(k)
            allkeys(v, acc)
    elif isinstance(o, list):
        for v in o: allkeys(v, acc)
    return acc
res = {}
for slot in sys.argv[2:]:
    d = glob.glob(B + "*/slots/" + slot)[0]
    acc = allkeys(save.load(d + "/gameworld.msgpack"), set()); allkeys(save.load(d + "/meta.msgpack"), acc)
    res[slot] = acc
print('字段'.ljust(48), *[s.ljust(10) for s in res])
for k in keys:
    flags = ['有' if k in a else '—' for a in res.values()]
    if len(set(flags)) > 1 or flags[0] == '—': print(k.ljust(50), *[f.ljust(10) for f in flags])
