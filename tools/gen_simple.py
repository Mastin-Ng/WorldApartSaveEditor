import sys, re
from common import *
OUT = sys.argv[1]

# attr_db.tsv: id, 名称
write(f'{OUT}/attr_db.tsv', [[str(r['id']), clean(r['name'])] for r in T('tbattribute')])

# talent_db.tsv: id, 名称, 品质, 分类, 境界, 占位未实装, 描述   排序：品质降序、id 升序
rows = []
for r in T('tbnpctalent'):
    name, desc = clean(r['name']), clean(r['effect_desc'])
    preview = '1' if ('敬请期待' in name or '暂未实装' in desc) else '0'
    rows.append([str(r['id']), name, str(r['quality']), str(r['category']), str(r['realm_id']), preview, desc])
rows.sort(key=lambda x: (-int(x[2]), int(x[0])))
write(f'{OUT}/talent_db.tsv', rows)

# daopath_db.tsv: 节点id, 道途名, 节点名, 消耗, 描述
nodes = {r['id']: r for r in T('tbtalentpathnode')}
rows = []
for p in T('tbtalentpath'):
    for nid in p['node_ids']:
        n = nodes[nid]
        rows.append([str(nid), clean(p['name']), clean(n['name']), str(n['cost']), clean(n['desc'])])
rows.sort(key=lambda x: int(x[0]))
write(f'{OUT}/daopath_db.tsv', rows)

# affix_db.tsv: id, 池, 境界, 品质, 属性id, 描述模板, 最小, 最大, 未实装
rows = []
for r in T('tbalchemyartifactaffixpool'):
    remark = zh(r.get('remark'))
    realm = remark.split('_')[0]
    rows.append([str(r['id']), str(r['pool_id']), realm, str(r['quality_id']), str(r['attribute_id']), clean(r['desc']),
                 num(r['min_value']), num(r['max_value']), '1' if '待程序支持' in remark else '0'])
write(f'{OUT}/affix_db.tsv', rows)
