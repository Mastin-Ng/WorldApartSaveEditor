# item_db.tsv: id, 名称, 类型id, 类型名, 背包名, 品质, 每格上限, 可添加, 描述, 存档格式, 参数, 境界, 阶数
#   可添加：0 不可添加 / 1 已验证 / 2 未验证 / 3 任务物品 —— 人工整理的，旧表里有的沿用旧值，新物品按规则推断
#   境界：tbitem.cultivateRealm（0 无 / 1 炼气 … 5 化神，游戏提示框显示的就是它）
#   阶数：丹药 = 丹方 tier，药材 / 妖丹 = tbpillherb.tier，功法心法书 = skill_tier；其余没有单独阶数的 = 境界
#         （丹药、药材的阶数多半比境界高一级，不能拿境界代替）
#   存档格式：0 普通 / 2 法宝(未炼制) / 3 丹药 / 4 璞石 / 5 功法心法书
import sys
from common import *
from luaexpr import strip
OUT, OLD = sys.argv[1], sys.argv[2]
old = {r[0]: r for r in read_tsv(OLD)}
types = {r['id']: r for r in T('tbitemtype')}
bags = {r['id']: zh(r['typeName']) for r in T('tbbagtype')}
ue = {r['id']: strip(r['effect']) for r in T('tbitemuseeffect')}
skills = {r['id']: r for r in T('tbskill')}
passives = {r['id']: r for r in T('tbpassiveskill')}
recipes = {}
for r in T('tbpillrecipe'): recipes.setdefault(r['item_id'], r)

herb_tier = {r['item_id']: r['tier'] for r in T('tbpillherb')}
def item_tier(r, fmt, params):
    i = r['id']
    if i in recipes: return recipes[i]['tier']
    if i in herb_tier: return herb_tier[i]
    if fmt == 5 and params: return int(params.split(',')[3])
    return r['cultivateRealm']

def effs(lst):
    return ';'.join(f"{e['type']}:{','.join(num(v) for v in e['values'])}" if e['values'] else f"{e['type']}:" for e in lst)

def pill_params(rc):
    return '|'.join([str(rc['id']), str(rc['scope']),
                     effs(rc['main_effects']), num(rc['main_duration']),
                     effs(rc['main_effects_enhanced']), num(rc['main_duration_enhanced']),
                     effs(rc['main_effects_shen']), num(rc['main_duration_shen'])])

def book_params(r):
    e = ue.get(r.get('useEffectId'))
    if not isinstance(e, dict): return ''
    if e['call'] == '$解锁功法':
        sid, lv = e['args'][0], e['args'][1]
        return f"1,{sid},{lv},{skills[sid]['skill_tier'] if sid in skills else 1}"
    if e['call'] == '$小游戏解锁心法':
        pid = e['args'][0]
        tier = passives[pid]["skill_tier"] if pid in passives else 1
        return f"2,{pid},{tier},{tier}"   # 心法书：等级 = 阶（与真实存档一致）
    return ''

# 旧表里"类型 + 存档格式"全部已验证（=1）的组合：新物品属于这些组合时，存档格式已知，直接算可添加
from collections import defaultdict
_seen = defaultdict(set)
for o in old.values():
    if len(o) > 9 and o[7] != '0': _seen[(o[2], o[9])].add(o[7])
VERIFIED = {k for k, v in _seen.items() if v == {'1'}}

def guess_addable(r, fmt, params):
    t = r['itemType']
    if t == 4: return 3                      # 任务物品
    if t in (7, 17, 23): return 0            # 虚拟物品 / 本命法宝 / 机关道具
    if fmt == 5 and not params: return 0     # 不能使用的功法书
    if (str(t), str(fmt)) in VERIFIED: return 1   # 同类物品的存档格式已验证
    # 游戏里背包物品只有 6 种存档格式（BagItem / NpcBagItem / ArtifactBagItem / 丹药 / GambleStoneBagItem / GongfaBagItem）。
    # 玩家背包里的普通物品（格式 0）字段完全一样，和物品类型无关（结丹期版本 97 个存档 / 备份核对过）；
    # 功法书（格式 5）只要能推出要学的功法就和已验证的同类书一样。
    if fmt == 0: return 1
    if fmt == 5 and params: return 1
    return 2                                 # 其余先标"未验证"

rows, stats = [], {'kept': 0, 'new': 0}
for r in T('tbitem'):
    i = r['id']; t = r['itemType']; ty = types.get(t, {})
    fmt = 2 if t == 16 else 4 if t == 93 else 5 if t in (3, 95) else 3 if i in recipes else 0
    params = pill_params(recipes[i]) if fmt == 3 else book_params(r) if fmt == 5 else ''
    o = old.get(str(i))
    if fmt == 5 and not params and o and len(o) > 10: params = o[10]   # 新表推不出时沿用旧值
    if o and o[7] == '0' and fmt == 5 and params and not (len(o) > 10 and o[10]):
        o = None                             # 以前是不能用的"未知功法"，新版本变成了真功法：重新判断
    if o and o[7] == '2': o = None             # 以前标"未验证"的按新规则重新判断
    if o: addable = o[7]; stats['kept'] += 1
    else: addable = str(guess_addable(r, fmt, params)); stats['new'] += 1
    rows.append([str(i), clean(r['itemName']), str(t), clean(ty.get('typeName', '')), bags.get(ty.get('bagType'), ''),
                 str(r['quality']), str(r['maxCntPerGrid']), addable, clean(r['itemDesc']).replace('\\n', ' '), str(fmt), params,
                 str(r['cultivateRealm']), str(item_tier(r, fmt, params))])
rows.sort(key=lambda x: int(x[0]))
write(f'{OUT}/item_db.tsv', rows)
print(stats)
