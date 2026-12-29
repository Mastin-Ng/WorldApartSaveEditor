# pill_db.tsv：recipe（丹方）/ effect（药效词条）/ ptalent（炼丹天赋）
#   uselimit（属性丹服用上限加成的来源）/ permcap（丹药累计永久属性的总上限）
#   丹方的"来源提示 / 来源"两列是人工整理的：旧表有的沿用，新丹方按规则推断
import sys, re
from common import *
OUT, OLD = sys.argv[1], sys.argv[2]
old = {(r[0], r[1]): r for r in read_tsv(OLD)}
items = {r['id']: r for r in T('tbitem')}
CAT = {0: '特殊', 1: '战斗', 2: '属性', 3: '突破'}
EL = ['无', '金', '木', '水', '火', '土']
untag = lambda s: re.sub(r'<[^>]+>', '', s)
portal = {}   # 丹方名 -> 遁点
for p in T('tbpillsecretportal'):
    m = re.search(r'「(.+?)」', zh(p['description']))
    if m: portal[m.group(1)] = p

def guess_source(r, name):
    if not r['is_enabled']: return '游戏暂未开放此丹方', '未开放'
    p = portal.get(name)
    if p:
        realm = {2: '筑基', 3: '结丹', 4: '元婴', 5: '化神'}.get(p['destination_realm'], str(p['destination_realm']))
        return (f"炼丹秘境【{realm}·{zh(p['name'])}】附近可探索（需 {realm} 期、丹炉 Lv.{p['min_furnace']}+；{untag(zh(p['unlock_hint']))}）", '炼丹秘境')
    if not (40000 <= r['item_id'] < 50000):   # 奇遇丹方的成品都是 40xxx 剧情物品；其余在秘境地图上按 阶×五行 区域刷出
        el = f"{EL[r['element']]}行区域的丹方点" if 0 < r['element'] < len(EL) else '无五行属性的丹方点（不在五行区域里）'
        return f"炼丹秘境探索：{r['tier']}阶 · {el}【新版本，未核实】", '炼丹秘境'
    desc = clean(items.get(r['item_id'], {}).get('itemDesc')).split('\\n')[0].rstrip('。')
    return f"来源：奇遇获得（不在炼丹地图上）【新版本，未核实】；物品描述：{desc}", '奇遇获得'

rows = []
for r in T('tbpillrecipe'):
    name = clean(r['name'])
    o = old.get(('recipe', str(r['id'])))
    if o and len(o) > 10 and o[10] == '未开放' and r['is_enabled']:
        o = None                    # 旧版本未开放、新版本开放了：重新推断来源
    hint, src = (o[9], o[10]) if o and len(o) > 10 else guess_source(r, name)
    rows.append(['recipe', str(r['id']), name, str(r['tier']), str(r['element']), CAT.get(r.get('pill_category'), str(r.get('pill_category'))),
                 '1' if r['is_enabled'] else '0', str(r['max_use']), str(r['item_id']), hint, src])
for r in T('tbpilleffect'):
    rows.append(['effect', str(r['id']), clean(r['name']), str(r['tier']), str(r['element']), untag(clean(r['desc']))])
for r in T('tbpilltalent'):
    lv = ';'.join(f"{l['rank']}:{num(l['value'])}{zh(l.get('unit'))}:{l['cost']}:{l['required_level']}" for l in r['levels'])
    rows.append(['ptalent', str(r['id']), clean(r['name']), clean(r['phase']), clean(r['desc']), lv])
# 属性丹服用上限加成：局外效果里调用 炼丹["属性丹药使用上限增加"](N) 的条目（sourceType 4 = 道途节点）
def find_calls(o, key):
    if isinstance(o, dict):
        if o.get('index') == ['string', {'value': key}]: yield o
        for v in o.values(): yield from find_calls(v, key)
    elif isinstance(o, list):
        if len(o) == 2 and o[0] == 'call' and isinstance(o[1], dict) and list(find_calls(o[1].get('target'), key)):
            args = o[1].get('arguments') or []
            if args and args[0][0] == 'int': yield ('value', args[0][1]['value'])
        for v in o: yield from find_calls(v, key)
for r in T('tbexploreleveloutgameeffect'):
    vals = [x[1] for x in find_calls(r.get('effectExprs'), '属性丹药使用上限增加') if isinstance(x, tuple)]
    if vals:
        rows.append(['uselimit', str(r['id']), str(r['sourceType']), str(r['sourceId']), str(sum(vals)), clean(r['effectName'])])
# 永久属性总上限（tbconstants.alchemy ALCHEMY_PERM_ATTR_TOTAL_CAP，"属性id:上限,..."；游戏按 服用上限/5 等比放大）
alc = T('tbconstants.alchemy')
alc = alc[0] if isinstance(alc, list) else alc
for kv in str(alc['ALCHEMY_PERM_ATTR_TOTAL_CAP']).split(','):
    k, v = kv.split(':')
    rows.append(['permcap', k.strip(), v.strip()])
# 限次永久属性物品：物品.限次增加永久属性(物品实例, {属性}, {数值}, 上限, 使用数量) —— itemlimit, 物品 id, 上限, 属性:数值,...
#   节日礼物的参数更多（每境 / 累计两个上限），不在这里
def ints(node): return [e[1]['value'] for e in node[1]['elements']]
def limited(o):
    if isinstance(o, dict):
        for v in o.values(): yield from limited(v)
    elif isinstance(o, list):
        if len(o) == 2 and o[0] == 'call' and isinstance(o[1], dict):
            t = o[1].get('target'); a = o[1].get('arguments') or []
            if isinstance(t, list) and t[0] == 'index' and t[1].get('index') == ['string', {'value': '限次增加永久属性'}] \
               and len(a) == 5 and a[1][0] == a[2][0] == 'list' and a[3][0] == 'int':
                yield a[3][1]['value'], list(zip(ints(a[1]), ints(a[2])))
        for v in o: yield from limited(v)
use = {r['id']: r['effect'] for r in T('tbitemuseeffect')}
limits = {}
for i, r in sorted(items.items()):
    f = next(limited(use.get(r.get('useEffectId'))), None)
    if f:
        limits[i] = f
        rows.append(['itemlimit', str(i), str(f[0]), ','.join(f'{a}:{num(v)}' for a, v in f[1])])
# 奇遇副产物：游戏 RefiningPillsModel.IsAdventurePill = 物品类型 19 且来源含 18（奇遇获得）；不吃道途【药力无穷】的 +3
#   special, 物品 id, 名字, 丹方 id（0 = 不是丹方丹，走 itemlimit）, 上限, 效果序号:属性:数值,..., 附带效果
adventure = lambda i: items[i]['itemType'] == 19 and 18 in items[i]['sourceRoutes']
for r in sorted(T('tbpillrecipe'), key=lambda x: x['item_id']):
    i = r['item_id']
    if i not in items or not adventure(i) or r['max_use'] <= 0: continue
    ef = [(n, e['values'][0], e['values'][1]) for n, e in enumerate(r['main_effects']) if e['type'] == 1]
    extra = '、'.join(f"修为 +{num(e['values'][0])}" for e in r['main_effects'] if e['type'] == 11)
    rows.append(['special', str(i), clean(r['name']), str(r['id']), str(r['max_use']), ','.join(f'{n}:{a}:{num(v)}' for n, a, v in ef), extra])
for i, (lim, ef) in limits.items():
    if adventure(i):
        rows.append(['special', str(i), clean(items[i]['itemName']), '0', str(lim), ','.join(f'{n}:{a}:{num(v)}' for n, (a, v) in enumerate(ef)), ''])
write(f'{OUT}/pill_db.tsv', rows)
