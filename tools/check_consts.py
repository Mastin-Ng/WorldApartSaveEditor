# 对照新配置表，检查 Program.cs 里写死的常量是否还对
import re, sys
from common import *
src = open(sys.argv[1], encoding='utf-8').read()
def arr(name):
    m = re.search(name + r'\s*=\s*\{([^}]*)\}', src); return [int(x) for x in re.findall(r'\d+', m.group(1))]
ok = lambda b: '✔' if b else '✘ 需要更新'
fog = sorted(r['id'] for r in T('tbmapfog'))
print('地图迷雾区域 FogRegionIds', arr('FogRegionIds'), '表里', fog, ok(arr('FogRegionIds') == fog))
print('  迷雾所在地图', sorted({r['mapId'] for r in T('tbmapfog')}), '（代码里写死 200）')
ia = T('tbinteractattribute')
exp = [c['maxExp'] for c in ia[0]['levelConfigs'] if c['maxExp'] > 0]   # 最后一级 maxExp=0 表示满级
same = all([c['maxExp'] for c in r['levelConfigs'] if c['maxExp'] > 0] == exp for r in ia)
print('探索属性经验表 ExploreLevelExp', ok(arr('ExploreLevelExp') == exp and same), '' if arr('ExploreLevelExp') == exp else exp)
caps, cur = {}, 0
for c in ia[0]['levelConfigs']:     # 表里个别等级的 realmId 标错（如 15 级标成筑基），按单调递增处理
    cur = max(cur, c['realmId'])
    if c['maxExp'] > 0: caps[cur] = c['maxExp']
print('  各境界上限（帮助文字里写死）', caps)
print('  五项 id', [r['id'] for r in ia], ok([r['id'] for r in ia] == arr('ExploreIds')))
items = {r['id'] for r in T('tbitem')}
for i in arr('CurrencyItemIds') + [220004, 50000]:
    print(f'  物品 {i} 存在', ok(i in items))
talents = {r['id'] for r in T('tbnpctalent')}
print('  默认天赋 106001 存在', ok(106001 in talents))
print('  默认词条 20023 存在', ok(20023 in {r['id'] for r in T('tbalchemyartifactaffixpool')}))
alc = json.load(open(os.path.join(L, 'tbconstants.alchemy.json'), encoding='utf-8'))
alc = alc[0] if isinstance(alc, list) else alc.get('rows', [alc])[0] if 'rows' in alc else alc
m = re.search(r'MaxPillEffects\s*=\s*(\d+)', src)
print('  丹方药效上限 MaxPillEffects', m and int(m.group(1)), '表里 ALCHEMY_MAX_EFFECTS', alc.get('ALCHEMY_MAX_EFFECTS'), ok(m and int(m.group(1)) == alc.get('ALCHEMY_MAX_EFFECTS')))
