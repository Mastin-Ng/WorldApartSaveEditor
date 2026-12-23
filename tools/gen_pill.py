# pill_db.tsv：recipe（丹方）/ effect（药效词条）/ ptalent（炼丹天赋）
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
write(f'{OUT}/pill_db.tsv', rows)
