# 用法: cmp.py old.tsv new.tsv [keycols]   比对两份 tsv（按前 keycols 列作主键）
import sys
from common import read_tsv
a, b = read_tsv(sys.argv[1]), read_tsv(sys.argv[2])
k = int(sys.argv[3]) if len(sys.argv) > 3 else 1
ka = {tuple(r[:k]): r for r in a}; kb = {tuple(r[:k]): r for r in b}
only_a = [x for x in ka if x not in kb]; only_b = [x for x in kb if x not in ka]
diff = [x for x in ka if x in kb and ka[x] != kb[x]]
order_same = [tuple(r[:k]) for r in a if tuple(r[:k]) in kb] == [tuple(r[:k]) for r in b if tuple(r[:k]) in ka]
print(f"old {len(a)} new {len(b)} | 仅旧 {len(only_a)} 仅新 {len(only_b)} 改动 {len(diff)} 顺序一致 {order_same}")
for x in only_a[:8]: print('  -', '\t'.join(ka[x])[:200])
for x in only_b[:8]: print('  +', '\t'.join(kb[x])[:200])
for x in diff[:int(__import__("os").environ.get("N","10"))]:
    ra, rb = ka[x], kb[x]
    cols = [i for i in range(max(len(ra), len(rb))) if (ra[i] if i < len(ra) else None) != (rb[i] if i < len(rb) else None)]
    print('  ~', x, ' '.join(f"[{i}] {ra[i] if i<len(ra) else '∅'!r:.90} -> {rb[i] if i<len(rb) else '∅'!r:.90}" for i in cols))
