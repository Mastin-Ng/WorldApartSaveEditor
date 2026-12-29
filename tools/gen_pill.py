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
# 属性果实（物品类型 24）：用一颗加一次永久属性，没有次数上限，也不进 rp_pill_use_count
#   fruit, 物品 id, 名字, 境界, 属性:数值,...（空 = 这个版本还没配效果）, 发它的任务 id（0 = 没有任务发）
#   fruitline, 任务 id, 线名, 人物, NPC id, 前置条件;..., 怎么开始      前置条件见 PREREQ
#   fruitstep, 任务 id, 所属奖励任务 id, 步骤名, 目标
quests = {}
def collect(o):
    if isinstance(o, dict):
        if 'quest_chain_id' in o: quests[o['id']] = o; return
        for v in o.values(): collect(v)
    elif isinstance(o, list):
        for v in o: collect(v)
collect(T('tbquest'))
conds = {r['id']: r['condition'] for r in T('tbconditionexpr')}
drops = {r['id']: r for r in T('tbrewarddrop')}
def plus_attrs(o):   # 物品.增加永久属性(物品实例, 属性, 数值, 属性, 数值, 使用数量)
    if isinstance(o, dict):
        for v in o.values(): yield from plus_attrs(v)
    elif isinstance(o, list):
        if len(o) == 2 and o[0] == 'call' and isinstance(o[1], dict):
            t = o[1].get('target'); a = o[1].get('arguments') or []
            if isinstance(t, list) and t[0] == 'index' and t[1].get('index') == ['string', {'value': '增加永久属性'}]:
                yield a
        for v in o: yield from plus_attrs(v)
def all_ints(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k != 'location': yield from all_ints(v)
    elif isinstance(o, list):
        if len(o) == 2 and o[0] in ('int', 'float', 'number') and isinstance(o[1], dict) and 'value' in o[1]: yield o[1]['value']
        else:
            for v in o: yield from all_ints(v)
def func_names(o):
    if isinstance(o, dict):
        if isinstance(o.get('index'), list) and o['index'][0] == 'string': yield o['index'][1]['value']
        for k, v in o.items():
            if k != 'location': yield from func_names(v)
    elif isinstance(o, list):
        for v in o: yield from func_names(v)
# 条件表达式 → 前置条件：quest:任务:任务名 / explore:属性:等级 / layer:层 / realm:境界 / town:城镇:声望
PREREQ = {'任务提交': 'quest', '探索属性等级': 'explore', '达到修炼层数': 'layer', '境界': 'realm', '城镇声望至少': 'town'}
def prereq(cid):
    c = conds.get(cid)
    if c is None: return ''
    kind = next((PREREQ[n] for n in func_names(c) if n in PREREQ), None)
    if kind is None: raise SystemExit(f'条件 {cid} 不认识，要在 PREREQ 里补：{list(func_names(c))}')
    a = [str(x) for x in all_ints(c)]
    if kind == 'quest': a.append(clean(quests[int(a[0])]['name']))
    return ':'.join([kind] + a)
# 每条剧情线（tbquest.taskGroup）的人物和第一个任务；可选的引子单独标出来。人工整理，任务变了要一起改
LINES = {
    '女主-芊儿支线': (193401, '芊儿', 80000, 80000, '在云芝山·灵露暖庐找芊儿说话，选「午夜约定」'),
    '隐藏支线-飞行法宝': (110071, '欧冶青', 70070, 7007001, '进入 浮尘石林·黄玉石脊，会自动触发「尘下异响」'),
    '女主-沈桐桐支线': (194401, '沈桐桐', 80079, 80079, '等杜青耒的传音，看完去青麦村杂货铺找杜青耒'),
    '隐藏支线-空鞍归': (170081, '卓岸', 70156, 7015601, '进入 黑槐林，会自动触发「林中兽踪」（先找何栖棠聊「客栈旧闻」是可选的引子）'),
    '隐藏支线-掘墓人': (0, '周玄', 70194, 7019401, '去临州城主府找临州城主说话，选「城主引荐」（中途三条分支选哪条都能拿到）'),
    '女主-云嫣支线': (190401, '云嫣', 80129, 80129, '等云嫣的传音，看完去玄一门广场'),
    '女主-赤遥支线': (191401, '赤遥', 80139, 80139, '等赤遥的传音，看完去焚天宗'),
    '女主-忘忧支线': (130302, '忘忧', 82000, 82000, '进入 天雍，会收到云嫣的传音，看完去天街听戏'),
}
def item_quest(i):   # 直接把物品放进任务奖励 / 任务目标奖励的任务
    ds = {d for d, r in drops.items() if any(x['itemId'] == i for v in r['variants'] for x in v['dropList'])}
    return [q for q in quests.values() if q.get('rewardId') in ds or any(o.get('rewardId') in ds for o in q['objectives'])]
steps = []
for i, r in sorted(items.items()):
    if r['itemType'] != 24: continue
    a = next(plus_attrs(use.get(r.get('useEffectId'))), None)
    ef = ''
    if a:
        n = list(all_ints(a))
        ef = ','.join(f'{k}:{num(v)}' for k, v in zip(n[::2], n[1::2]))
    qs = item_quest(i)
    if len(qs) > 1: raise SystemExit(f'果实 {i} 有多个任务会发：{[q["id"] for q in qs]}')
    q = qs[0] if qs else None
    rows.append(['fruit', str(i), clean(r['itemName']), str(r['cultivateRealm']), ef, str(q['id']) if q else '0'])
    if not q: continue
    npc, who, first, cond, how = LINES[q['taskGroup']]
    line = sorted((x for x in quests.values() if x['taskGroup'] == q['taskGroup'] and x['id'] < 100000), key=lambda x: x['id'])   # 6 位以上的是对话里的选项分支
    if quests[first]['taskGroup'] != q['taskGroup']: raise SystemExit(f'{q["taskGroup"]} 的第一个任务变了')
    name = q['taskGroup'].split('-', 1)[1]
    rows.append(['fruitline', str(q['id']), name if name.endswith('支线') else name + '支线', who, str(npc), prereq(cond), how])
    for x in line:
        steps.append(['fruitstep', str(x['id']), str(q['id']), clean(x['name']), ' / '.join(untag(clean(o['description'])) for o in x['objectives'])])
rows += steps
write(f'{OUT}/pill_db.tsv', rows)
