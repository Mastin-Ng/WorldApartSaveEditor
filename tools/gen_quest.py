# 任务进度（quest_db.tsv）：主线章节、支线、红尘、奇遇，以及没做的去哪里接
# 用法: LUBAN=<json目录> python gen_quest.py <输出目录>
#   line, 线 id（第一个任务）, 分类, 分组, 标题, 人物, NPC id, 结尾任务,...（做完任意一个就算完成）, 能接的境界,...（空 = 不限）, 前置, 在哪接, 怎么接
#   step, 线 id, 任务 id, 步骤名, 目标, 交给谁（NPC id）, 怎么触发
# line 最后一列：奇遇所在场景 id（0 = 没有固定的点），用来判断地点关没关、把人送过去
# 前置还有 sect:宗门:名字（不是这个宗门的弟子进不去）/ closed:说明（这个版本没开放）
# 前置：「;」隔开的要全部满足，「|」隔开的满足一个就行。quest:任务:名字 / layer:层 / realm:境界 / favor:NPC:好感:名字 / explore:属性:等级 / town:城镇:声望 / month:月[-月]
#   choice:任务:另一个选项的任务:名字（对话二选一，选了另一个就错过） / disciple:档（已收这一档的徒弟）
import sys, re, json
from common import *
OUT = sys.argv[1]
quests = {}
def collect(o):
    if isinstance(o, dict):
        if 'quest_chain_id' in o: quests[o['id']] = o; return
        for v in o.values(): collect(v)
    elif isinstance(o, list):
        for v in o: collect(v)
collect(T('tbquest'))
untag = lambda s: re.sub(r'<[^>]+>', '', s)
spaces = {r['id']: r for r in T('tbspace')}
npcs = {r['id']: clean(r['npcName']) for r in T('tbnpcbasecfg')}
layers = {r['id']: clean(r.get('name')) for r in T('tbcultivatelayer')} if os.path.exists(os.path.join(L, 'tbcultivatelayer.json')) else {}
def place(i):
    out, seen = [], set()
    while i and i in spaces and i not in seen:
        seen.add(i); nm = clean(spaces[i]['spaceName'])
        if nm and (not out or out[-1] != nm): out.append(nm)
        i = spaces[i].get('fatherSpace')
    if not out: raise SystemExit(f'场景 {i} 没有名字')
    return ' › '.join(reversed(out))
def qname(i): return clean(quests[i]['name'])
def Q(*ids): return '|'.join(f'quest:{i}:{qname(i)}' for i in ids)
def favor(n, v): return f'favor:{n}:{v}:{npcs[n]}'

# ---------- 触发表达式 → 一句话（只认简单的，认不出就留空） ----------
def calls(o):
    """表达式树里的函数调用：(函数名, [整数参数])"""
    def ints(x):
        if isinstance(x, list) and len(x) == 2 and x[0] in ('int', 'float', 'number') and isinstance(x[1], dict): yield x[1].get('value')
        elif isinstance(x, list):
            for v in x: yield from ints(v)
        elif isinstance(x, dict):
            for k, v in x.items():
                if k != 'location': yield from ints(v)
    if isinstance(o, dict) and o.get('func'):
        js = json.dumps(o['func'], ensure_ascii=False)
        m = re.findall(r'"index": \["string", \{[^{}]*?"value": "([^"]+)"', js)
        if m: return m[-1], list(ints(o.get('args') or []))
    return None, []
def trigger(q):
    if q.get('acqNpcID') and clean(q.get('acqOptionText')):
        return f"找{npcs.get(q['acqNpcID'], '')}说话，选「{clean(q['acqOptionText'])}」"
    f, a = calls(q.get('triggerExpr'))
    if f == '进入场景' and a and a[0] in spaces: return '进入 ' + place(a[0])
    if f == 'NPC好感度达到' and len(a) > 1: return f'{npcs.get(a[0], "")}好感到 {a[1]}'
    return ''

rows, steps = [], []
def add(start, cat, group, title, npc, ends, realms, pre, where, how, ids, who=None, space=0):
    for i in [start, *ends, *ids]:
        if i not in quests: raise SystemExit(f'「{title}」里的任务 {i} 不在 tbquest 里了')
    rows.append(['line', str(start), cat, group, title, who if who is not None else npcs.get(npc, ''), str(npc), ','.join(map(str, ends)), ','.join(map(str, realms)), pre, where, how, str(space)])
    for i in ids:
        q = quests[i]
        goal = ' / '.join(x for x in (untag(clean(o['description'])) for o in q['objectives']) if x)
        sub = next((o['submitNpcID'] for o in q['objectives'] if o.get('submitNpcID')), 0)
        steps.append(['step', str(start), str(i), qname(i), goal, str(sub), trigger(q)])
def members(start, rng=None):   # 一条线的步骤：有剧情线名的按线名，没有的按编号范围；6 位以上的是对话选项分支，不算步骤
    g = quests[start]['taskGroup']
    ids = [i for i in quests if i in rng] if rng else [i for i, q in quests.items() if g and q['taskGroup'] == g]
    return sorted(i for i in ids if i < 100000)

# ---------- 主线 ----------
# 第一个任务, 结尾, 境界, 标题, 步骤范围（None = 按剧情线名）
MAIN = [
    (11117, [11142, 11143], '炼气期', '初入河望镇', [*range(11117, 11132), *range(11137, 11144), 11161]),
    (11150, [11162], '炼气期', '英雄帖与学炼丹', None),
    (11171, [11185], '炼气期', '临州群英会', None),
    (11191, [11204], '炼气期', '夜探戏班', None),
    (11230, [11242], '炼气期', '临州拍卖会', None),
    (11250, [11275], '炼气期', '役鬼殿的覆灭', None),
    (11280, [11286], '筑基期', '重伤初醒', None),
    (11290, [113011, 113012], '筑基期', '寻找赤遥', None),
    (11305, [11319], '筑基期', '噬心兽', None),
    (11330, [11343], '筑基期', '比武名额', None),
    (11350, [11363], '筑基期', '天帷秘境', None),
    (11369, [11369], '筑基期', '北行之前', [11369]),
    (11370, [11377], '结丹期', '结识寒玥', None),
    (11379, [11388], '结丹期', '鬼市', None),
    (11390, [11396], '结丹期', '密室与叔父', None),
    (11400, [11407], '结丹期', '揭露叔父', None),
    (11410, [11413], '结丹期', '战后修整', None),
    (11415, [11421], '结丹期', '外阵线索', None),
    (11425, [11429], '结丹期', '天雍比武大会', None),
    (11430, [11441], '结丹期', '太古镇龙墟', None),
    (11445, [11446], '结丹期', '善后与修行', None),
]
prev = None
for n, (s, ends, realm, title, rng) in enumerate(MAIN):
    how = '新游戏开始就有。' if n == 0 else f'做完上一章「{prev[1]}」后自动接到。' + ('要突破到结丹期才算完成。' if s == 11369 else '')
    add(s, '主线', realm, f'第 {n + 1} 章　{title}', 0, ends, [], '' if n == 0 else Q(*prev[0]), '自动', how, members(s, rng))
    prev = (ends, title)
in_main = {int(r[2]) for r in steps}
lost = [i for i, q in quests.items() if q['type'] == 1 and i < 100000 and i not in in_main and not 11132 <= i <= 11136 and i not in (1001, 1002)]   # 1001 / 1002 是没用到的旧任务
if lost: print('主线任务没归到章节：', [(i, qname(i)) for i in lost])

# ---------- 支线、红尘 ----------
talk = lambda s: f"找{npcs[quests[s]['acqNpcID']]}说话，选「{clean(quests[s]['acqOptionText'])}」。"
LATER = '前置满足后自动收到传音，看完就接到。'
# 第一个任务, 分组, 标题, NPC, 结尾, 前置, 在哪, 怎么接（None = 找 NPC 说话）, 步骤范围
SIDE = [
    (11132, '炼气期', '寄花小筑', 0, [11136], Q(11142), '自动', '主线拿到玄一门荐书后自动接到，去寄花小筑。', range(11132, 11137)),
    (70000, '炼气期', '老板娘的烦恼', 100000, [70006], Q(11131) + '|layer:7', '河望镇 › 客栈', None, range(70000, 70007)),
    (70020, '炼气期', '咪咪不吃鱼', 100221, [70023, 70026, 70029], Q(11131) + '|layer:7', '河望镇 › 杂货铺', None, range(70020, 70030)),
    (70040, '炼气期', '柜前旧剑', 100211, [70044, 70047, 70048, 70050, 70052], '', '河望镇 › 杂货铺', '在杂货铺柜台角落查看那把生锈的铁剑，江楚弦会过来搭话。', range(70040, 70053)),
    (70084, '炼气期', '客栈风声', 110302, [70089, 70093], '', '临州 › 客栈', None, range(70084, 70094)),
    (70100, '炼气期', '二十年陈酿', 110301, [701101, 701102, 70111], '', '临州 › 客栈', None, range(70100, 70112)),
    (70130, '炼气期', '炼器求学', 110071, [70138], '', '临州 › 炼器铺', None, range(70130, 70139)),
    (70185, '炼气期', '陈酿', 4000063, [70192, 701921], '', place(20301), '在客栈里点「溢出香味的酒坛」，和陈守一说话。', None),
    (70194, '炼气期', '掘墓人', 110031, [70209], 'town:110:1000', '临州 › 城主府', None, None),
    (70215, '炼气期', '命石蒙尘（柳婵）', 110402, [70222], Q(11240), '临州 › 拍卖行', None, None),
    (70225, '炼气期', '宝鉴不如一见', 110401, [70236, 70247, 702351, 702352], '', '临州 › 拍卖行', None, None),
    (70070, '炼气期', '飞行法宝', 110071, [70081], 'explore:1003:5', place(70910), '走进这里会自动触发「尘下异响」。', None),
    (70115, '炼气期', '河望别录（突破材料）', 100111, [70124], favor(100111, 100), '河望镇', None, None),
    (70139, '筑基期', '洞府会走路', 202203, [70153], favor(202203, 100), '自动', '沙栖云好感到 100 时会发来传音。好感已经超过 100 却没收到的话，再和沙栖云互动涨一次好感试试。', None),
    (70156, '筑基期', '空鞍归', 170081, [70169], 'explore:1003:10', place(218), '走进这里会自动触发「林中兽踪」。', None),
    (70175, '筑基期', '新月雪夜送故友', 190014, [70181], 'realm:2;' + favor(190102, 100), '玄一门', None, None),
    (70250, '筑基期', '纪小蝶寻仙', 100121, [70266, 70267], 'realm:2;' + favor(100121, 100), '自动', LATER + '纪小蝶必须还是凡人（没有境界）。', None),
    (80200, '结丹期', '河望镇变迁', 0, [80208], 'layer:31', '自动', '突破到结丹期后自动接到，回河望镇看看。', None),
    (80209, '结丹期', '归鹤镇变迁', 0, [80218], 'layer:31', '自动', '突破到结丹期后自动收到念乔的消息。', None),
    (84000, '结丹期', '裂金结契', 0, [84006], Q(5630100), '自动', '先做完天雍的奇遇「偷偷学两招」，之后自动接到。已经和裂金结契的话不会再来。', None),
    (84010, '结丹期', '本命法宝·炉心择主', 130602, [84017], 'realm:3', '天雍 › 炼器坊', None, None),
]
LOVE = [
    (80000, '炼气期', '芊儿', 193401, [80027], Q(11160), '云芝山 › 灵露暖庐', None, None),
    (800299, '炼气期', '念乔', 150101, [80070], 'layer:7', '自动', '修为到炼气 7 层后收到许怀仁的传音，看完去归鹤镇茶馆。', None),
    (80079, '炼气期', '沈桐桐', 194401, [80127], 'layer:10', '自动', '收到杜青耒的传音，看完去青麦村杂货铺找杜青耒。', None),
    (80129, '筑基期', '云嫣', 190401, [80138], Q(11362), '自动', '收到云嫣的传音，看完去玄一门广场。', None),
    (80139, '筑基期', '赤遥', 191401, [80151], Q(11311), '自动', '收到赤遥的传音，看完去焚天宗。', None),
    (80159, '筑基期', '慕云栖', 120101, [80188], 'realm:2', '自动', '收到穆晚烟的传音，看完照传音说的地方去。', None),
    (81000, '筑基期', '墨巧巧', 160101, [81010], 'layer:25', place(16004), '走进客栈大堂会自动触发「客栈来客」。', None),
    (82000, '结丹期', '忘忧', 130302, [82045], 'realm:3', place(130), '走进天雍会收到云嫣的传音，看完去天街听戏。', None),
    (85000, '结丹期', '救赤遥', 191401, [850321, 850322], Q(11363) + ';realm:3', place(130), '走进天雍会收到芊儿的传音。', None),
]
for cat, table in (('支线', SIDE), ('红尘', LOVE)):
    for s, grp, title, npc, ends, pre, where, how, rng in table:
        ids = members(s, rng)
        if s not in ids: ids.insert(0, s)
        rl = quests[s]['realm_id_list'] or []
        if not rl:   # 第一步不限境界、后面全都限同样的境界
            rest = {tuple(quests[i]['realm_id_list'] or []) for i in ids if i != s}
            if len(rest) == 1: rl = list(rest.pop())
        if s == 81000 or s == 82000: assert trigger(quests[s]), s
        add(s, cat, grp, title, npc, ends, rl, pre, where, how or talk(s), ids)

# ---------- 奇遇 ----------
events = {}
for e in T('tbrandomeventending'): events.setdefault(e['event_quest_id'], e)
SUB = {5020200, 5215900, 5215902, 5235900, 5255900, 5265998}   # 某件奇遇中途的附属任务
MONTH = {5080100: '7-12', 5190100: '12', 5280100: '5', 5380100: '5', 5440100: '5'}
HAND = {   # 地点不在交互点表里的：前置, 在哪, 怎么遇到
    5020100: ('layer:4', '河望镇 › 杂货铺', '炼气 4 层修为攒满（还没突破）时触发，去河望镇看两名散修在争什么。已经过了 4 层还没遇到的话，不确定还会不会触发。'),
    5080100: ('layer:5', place(10001), '走进客栈大堂会触发，再住满一夜。'),
    5190100: (f'choice:11143:11142:{qname(11143)}', place(205), '在这个月份走进雾影古森会触发。主线第 1 章陆浩元问要不要去玄一门时，要选「我再考虑考虑」才会有；选「好，我想去玄一门看看」就没有了。'),
    5440100: ('layer:26', place(212), '在这个月份走进境海幻都会触发。'),
    5620100: (Q(11179) + '|layer:9', '临州 / 砚州', '走进临州或砚州会触发。'),
    5630100: ('', place(130), '走进天雍会触发。已经和裂金结契的话不会再出现。'),
    5640100: ('realm:3', place(13006), '结丹期走进比武场会触发。要在结丹期来，境界过了就接不到。'),
}
uis = {}
for u in T('tbspaceinteractui'): uis.setdefault(u.get('interactActionId'), []).append(u)
acts = [(a['id'], set(map(int, re.findall(r'\b\d{7,8}\b', json.dumps(a))))) for a in T('tbinteractaction')]
def gates(i):   # 进这个场景的限制：只准某宗弟子进 / 地图入口没开放
    out = []
    for a in T('tbinteractaction'):
        x, c = json.dumps(a['interactExpr'], ensure_ascii=False), json.dumps(a['openConditionExpr'], ensure_ascii=False)
        if '"前往场景"' in x and re.search(r'"value": %d\b' % i, x) and '"宗门"' in c and '"等于"' in c:
            n = int(re.findall(r'"value": (\d+)', c)[-1]); out.append(f'sect:{n}:{sects[n]}')
    sid = spaces[i].get('stage_id')
    if sid:
        rooms = {r['space_id'] for d in T('tbstagedungeonmap') if d['id'] == sid for r in d['rooms']}
        ps = [p for p in T('tbmappoi') if rooms & set(p.get('poiTypeParams') or [])]
        if ps and all(p.get('showCond') == 99999 for p in ps):   # 99999 = 境界 ≥ 99，等于藏起来
            out.append(f"closed:地图上的入口「{clean(ps[0]['showName'])}」开放（游戏现在的版本把它藏起来了，进不去）")
    return out
def ui_of(k):
    for aid, ids in acts:
        if k in ids and aid in uis: return uis[aid][0]
tiers = {t['tier']: clean(t['numeral']) + '「' + clean(t['name']) + '」' for t in T('tbrandomeventseriestier')}
series = {n['quest_id']: n for n in T('tbrandomeventseriesnode')}
sects = {r['id']: clean(r.get('name') or r.get('sectName')) for r in T('tbsect')}
pupil = {}
for r in T('tbsectdisciple'): pupil.setdefault(r['tier'], []).append(sects[r['sect_id']] + npcs[r['npc_id']])
disciple = {d['quest_id']: d for d in T('tbdiscipleevent')}
dis_by_id = {d['id']: d for d in disciple.values()}
for k in sorted(events):
    if k in SUB: continue
    s, ids, who, npc, realms, space = k, [k], '', 0, [], 0
    grp = '各地奇遇'
    if k == 5010200: s, ids = 5010100, [5010100, 5010200]
    if k in disciple:
        d = disciple[k]; grp = '徒弟'
        pre = ';'.join([f"disciple:{d['disciple_slot']}"] + [Q(dis_by_id[i]['quest_id']) for i in d['prereq_event_ids']])
        where, how = '徒弟找你', f"收下面任意一位当徒弟，之后徒弟会带着这件事来找你，两件事之间要隔一段时间：{'、'.join(pupil[d['disciple_slot']])}。"
    elif k in series:
        n = series[k]; grp = '窃穹卷'; who = clean(n['npc_line'])
        pre = ';'.join([f"layer:{n['layer_req']}"] + [Q(i) for i in n['prereq_all']] + ([Q(*n['prereq_any'])] if n['prereq_any'] else []))
        space = ui_of(k)['spaceId']
        where, how = place(space), f"窃穹卷{tiers[n['tier']]}。" + (f"到这里找{who.split(' · ')[-1]}。" if ' · ' in who else f'到这里会遇到{who}。')
    elif k in HAND:
        pre, where, how = HAND[k]
        if k == 5640100: realms = [3]
    else:
        u = ui_of(k)
        if not u: raise SystemExit(f'奇遇 {k} {qname(k)} 没找到地点，要在 HAND 里补')
        f = re.findall(r'"value": (\d+)', json.dumps(u.get('unlockConditionExpr')))
        pre = f'layer:{f[0]}' if f else ''
        space = u['spaceId']
        where, how = place(space), '到这里点场景里的奇遇。境界没到时会显示「机缘未至」。'
    if space: pre = ';'.join([x for x in [pre] if x] + gates(space))
    if k in MONTH: pre = ';'.join(x for x in (pre, 'month:' + MONTH[k]) if x)
    add(s, '奇遇', grp, '第一件法宝' if k == 5010200 else qname(k), npc, [k], realms, pre, where, how, ids, who, space=space)
rows += steps
write(f'{OUT}/quest_db.tsv', rows)
