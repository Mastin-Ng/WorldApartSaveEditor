# misc_db.tsv：多段杂项配置，每行第一列是段名
import sys
from common import *
OUT = sys.argv[1]
rows = []
for r in T('tbcultivaterealm'):
    rows.append(['realm', str(r['id']), clean(r['realm_name']), str(r.get('npc_dao_ally_capacity', 0))])
phases = {p['id']: p for p in T('tbcultivatephase')}
for l in T('tbcultivatelayer'):
    p = phases[l['phase']]
    name = clean(p['phase_name']) if len(p['layers']) == 1 else f"{clean(p['phase_name'])} {l['layer']}层"
    # 第 6 列：开放这一层需要的游戏境界版本（tbcultivatelayer.version_required）；第 7 列：主角这一层要的修为（next_level_exp）
    rows.append(['layer', str(l['id']), name, str(l.get('npc_next_level_exp', 0)), str(p['realm']), str(l.get('version_required', 0)),
                 str(l.get('next_level_exp', 0))])
ver = T('tbconstants.version')[0]
rows.append(['realmver', str(ver['CURRENT_GAME_REALM_VERSION']), 'CURRENT_GAME_REALM_VERSION'])   # 当前版本开放到哪
for r in T('tbtown'): rows.append(['town', str(r['id']), clean(r['townName'])])
for r in T('tbsect'): rows.append(['sect', str(r['id']), clean(r['sectName'])])
for r in T('tbpilllevel'): rows.append(['plevel', str(r['level']), str(r['required_exp']), clean(r['title']), str(r['required_layer'])])
for r in T('tbpillfurnace'): rows.append(['furnace', str(r['id']), clean(r['name']), str(r['item_id'])])
for r in T('tbalchemyprototype'):
    tiers = [f"{t['tier_id']}:{t['score_min']}:" + ','.join(f"{a['type']}={num(a['value'])}" for a in t.get('attributes', []))
             for t in r['score_tiers']]
    rows.append(['proto', str(r['id']), ';'.join(tiers)])
for r in T('tbpassiveskill'):
    if not r.get('init_skills') and not r.get('skill_slot_count') and not r.get('item_id'): continue   # 法宝自带心法，不能学
    rows.append(['passive', str(r['id']), clean(r['name']), str(r['skill_tier']), ','.join(map(str, r.get('init_skills') or [])),
                 str(r.get('skill_slot_count', 0)), str(r.get('item_id', 0))])
for r in T('tbskill'):
    rows.append(['skill', str(r['id']), clean(r['name']), str(r['ability_kind']), str(r['skill_tier']), str(r.get('item_id', 0))])
for r in T('tbalchemylevel'):
    rows.append(['alevel', str(r['level']), clean(r['title']), str(r['required_exp']), str(r['talent_point_reward']),
                 ','.join(map(str, r.get('unlock_talent_ids') or []))])
for r in T('tbalchemytalent'):
    rows.append(['atalent', str(r['id']), clean(r['name']), clean(r['desc']), str(r['required_level']), str(r['talent_point_cost'])])

# 炼器品阶名（tbalchemyscoretier）：法宝 alchemy_tier_id 1..4
for r in T('tbalchemyscoretier'):
    rows.append(['atier', str(r['id']), clean(r['name'])])

# 本命法宝（tbsignatureartifact，只取有物品的）：id, 名字, 养成1属性, 上限, 统计项, 养成2属性, 上限, 统计项, 温养名, 养成1说明, 养成2说明,
#   养成1 结丹段次数, 累计到元婴段满的总次数, 结丹段加成, 养成2 同上（yb_count 是累计总数，不是第二段另外要的次数）
items = {r['id']: r for r in T('tbitem')}
for r in T('tbsignatureartifact'):
    if r['id'] not in items: continue
    desc = clean(r.get('nurture_desc')).rstrip('。').split('；')
    rows.append(['sigart', str(r['id']), clean(items[r['id']]['itemName']),
                 str(r.get('growth1_id', 0)), str(r.get('growth1_cap', 0)), str(r.get('growth1_metric', 0)),
                 str(r.get('growth2_id', 0)), str(r.get('growth2_cap', 0)), str(r.get('growth2_metric', 0)),
                 clean(r.get('nurture_name')), desc[0] if desc else '', desc[1] if len(desc) > 1 else '',
                 # 每项分两段（结丹期 / 元婴期，游戏代码核实）：结丹段次数、累计总次数、结丹段加成
                 str(r.get('growth1_cd_count', 0)), str(r.get('growth1_yb_count', 0)), str(r.get('growth1_cd_budget', 0)),
                 str(r.get('growth2_cd_count', 0)), str(r.get('growth2_yb_count', 0)), str(r.get('growth2_cd_budget', 0))])

# 问道天衡「完成不同的奇遇」算哪些任务（游戏 SignatureArtifactNurture.CompletedAdventures）：quest_id, 来源
#   memoria = 留影录里分类 3（奇遇）条目的 event_quest_id；series = 窃穹会追猎（系列 1）各幕的任务。任务完成（state 3）就算一个，去重
adv = set()
for r in T('tbmemoriaentry'):
    if r.get('category') == 3 and r.get('event_quest_id'): adv.add((r['event_quest_id'], 'memoria'))
for r in T('tbrandomeventseriesnode'):
    if r.get('series_id') == 1 and r.get('quest_id'): adv.add((r['quest_id'], 'series'))
for q, src in sorted(adv): rows.append(['sigadv', str(q), src])

# 本命法宝祭炼条目（tbsignatureartifactrefine）：id, 所属法宝, 名字, 效果, 解锁条件, 需要境界
for r in T('tbsignatureartifactrefine'):
    rows.append(['sigrefine', str(r['id']), str(r['artifact_id']), clean(r['name']), clean(r['effect']), clean(r['condition']), str(r.get('required_realm', 0))])
# 灵宠（tbpetbase）：npcId, 名字, 品质, 种族, 五行, 初始等阶, 结契物品, 数量, 初始主动灵技, 所在地点, 出现需要的玩家境界
npcnames = {n['id']: clean(n['npcName']) for n in T('tbnpcbasecfg')}
where, need_realm = {}, {}
for r in T('tbinitialspacenpc'):
    if r['npcId'] in where: continue
    where[r['npcId']] = clean(r.get('designerDesc')).replace('【占位】', '').strip()
    if r.get('initPlayerRealm'): need_realm[r['npcId']] = r['initPlayerRealm']
pet_skills = set()
for r in T('tbpetbase'):
    pet_skills.add(r['initialActiveSkill'])
    rows.append(['pet', str(r['npcId']), npcnames.get(r['npcId'], '?'), str(r['quality']), str(r['species']), str(r['element']),
                 str(r['initialRank']), str(r['contractItemId']), str(r['contractItemCount']), str(r['initialActiveSkill']),
                 where.get(r['npcId'], ''), str(need_realm.get(r['npcId'], 0))])
# 灵宠等阶（tbpetstage）：npcId, 等阶, 培养材料, 数量, 突破材料, 数量, 主动灵技, 被动A, 被动B
for r in sorted(T('tbpetstage'), key=lambda x: (x['npcId'], x['rank'])):
    pet_skills.update([r['activeSkill'], r['passiveA'], r['passiveB']])
    rows.append(['petstage', str(r['npcId']), str(r['rank']), str(r['material']), str(r['materialCount']),
                 str(r['breakthroughMaterial']), str(r['breakthroughCount']), str(r['activeSkill']), str(r['passiveA']), str(r['passiveB'])])
# 灵宠灵技名字和说明（在 tbpassiveskill 里）
ps = {r['id']: r for r in T('tbpassiveskill')}
for sid in sorted(x for x in pet_skills if x):
    r = ps.get(sid)
    if r: rows.append(['petskill', str(sid), clean(r['name']), clean(r.get('des'))])
# 灵宠等阶名（tbstrconfig.battlepet 的 PET_RANK_n）、品质 / 种族名（tbstrconfig.feitai）
s = T('tbstrconfig.battlepet')[0]
for i in range(10):
    if f'PET_RANK_{i}' in s: rows.append(['petrank', str(i), clean(s[f'PET_RANK_{i}'])])
f = T('tbstrconfig.feitai')[0]
for i in range(1, 10):
    if f'HOME_DISPATCH_PET_QUALITY_{i}' in f: rows.append(['petquality', str(i), clean(f[f'HOME_DISPATCH_PET_QUALITY_{i}'])])
    if f'HOME_DISPATCH_PET_SPECIES_{i}' in f: rows.append(['petspecies', str(i), clean(f[f'HOME_DISPATCH_PET_SPECIES_{i}'])])
# 辅助功法（同道的共鸣技能）：技能 id, 名字, 阶, 五行, 同道 npcId, 说明
#   来自 tbnpcbasecfg.resonance_skill_id；没有同道对应的辅助功法游戏里拿不到，不列
skills = {r['id']: r for r in T('tbskill')}
levels = {r['id']: r for r in T('tbskilllevel')}
for n in sorted(T('tbnpcbasecfg'), key=lambda x: x.get('resonance_skill_id', 0)):
    sid = n.get('resonance_skill_id')
    if not sid or sid not in skills: continue
    sk = skills[sid]
    des = re.sub(r'<[^>]+>', '', clean(levels[sid]['des'])) if sid in levels else ''
    rows.append(['support', str(sid), clean(sk['name']), str(sk['skill_tier']), str(sk['element']), str(n['id']), des])
# 共鸣加成（tbskill 里 resonance_npc_id 的条目）：技能 id, 名字, 同道 npcId, 解锁要同道到哪一层, 说明
for sk in T('tbskill'):
    if not sk.get('resonance_npc_id'): continue
    des = re.sub(r'<[^>]+>', '', clean(levels[sk['id']]['des'])) if sk['id'] in levels else ''
    rows.append(['resonance', str(sk['id']), clean(sk['name']), str(sk['resonance_npc_id']), str(sk.get('resonance_unlock_layer_id', 0)), des])
# 魂幡容量：道途节点 id, 加多少（"魂幡灵魂容量：30" 是基础，"+N" 是追加）
for r in T('tbtalentpathnode'):
    d = clean(r.get('desc') or r.get('des') or r.get('description'))
    m = re.search(r'灵魂容量[：:]\s*(\d+)', d) or re.search(r'灵魂容量\+(\d+)', d)
    if m: rows.append(['soulcap', str(r['id']), m.group(1)])
# 专属结缘动画（tbnpcrelationinteractionrule：action_type 4 = 结缘，presentation_result 1 = 成功，is_exclusive = 专属剧情；其余 NPC 用通用 9905100）
#   npcId, 剧情 id, 剧情名（tbdialogue.designerNote）, 附带内容（洞府结缘后场景 / 结缘头像 / 经典造型）
dlg_note = {}
for r in T('tbdialogue'):
    if '结缘' in clean(r.get('designerNote')): dlg_note.setdefault(r['id'], clean(r.get('designerNote')))   # 同一段剧情有多行，取第一条带「结缘」的名字
npc_cfg = {r['id']: r for r in T('tbnpcbasecfg')}
space_npc = {r['spaceId']: r['npcId'] for r in T('tbspacedaocompanionnpc')}
married_scene = {space_npc[r['sceneId']] for r in T('tbscenevideoresource') if r['sceneId'] in space_npc and any(b['key'] == 'Married' for b in r['bindings'])}
bond_avatar = {r['npc_id'] for r in T('tbavatarresource') if '结缘' in clean(r.get('name'))}
classic = {}
for r in T('tbofficialclassiclook'):
    if 'Married' in r['appearanceKey']: classic.setdefault(r['npcId'], []).append(clean(r['displayName']))
# 场景路径（tbspace 沿 fatherSpace 往上拼，相邻同名段只留一个）：spacepath, 场景 id, 「河望镇 › 客栈大堂」
spaces = {r['id']: r for r in T('tbspace')}
def space_path(i):
    out, seen = [], set()
    while i and i in spaces and i not in seen:
        seen.add(i); nm = clean(spaces[i]['spaceName'])
        if nm and (not out or out[-1] != nm): out.append(nm)
        i = spaces[i].get('fatherSpace')
    return ' › '.join(reversed(out))
for i in spaces:
    sp_path = space_path(i)
    if sp_path: rows.append(['spacepath', str(i), sp_path])
init_space = {}
for r in T('tbinitialspacenpc'): init_space.setdefault(r['npcId'], r['spaceId'])   # NPC 开局所在场景
for r in T('tbnpcrelationinteractionrule'):
    if r['action_type'] != 4 or r['presentation_result'] != 1 or not r.get('is_exclusive') or not r.get('video_id'): continue
    n = r['npc_id']
    if npc_cfg.get(n, {}).get('gender') != 2: continue
    extra = []
    if n in married_scene: extra.append('洞府有结缘后专属场景')
    if n in bond_avatar: extra.append('解锁结缘头像')
    if n in classic: extra.append('经典造型：' + '、'.join(classic[n]))
    rows.append(['bondvid', str(n), str(r['video_id']), dlg_note.get(r['video_id'], ''), '；'.join(extra), str(init_space.get(n, 0))])
# 头像（tbavatarresource）：avatar, id, 名字, 分类（1 境界 / 2 仙姝 / 3 成就类）, 获得方式
for r in T('tbavatarresource'):
    rows.append(['avatar', str(r['id']), clean(r['name']), str(r.get('category', 0)), clean(r.get('unlock_desc'))])
# 小重天：能入住的角色（tbnpcbedroom；游戏 NpcHousingService.CanInvite / CanRemain 都要求有房间配置，没有的不能入住）；仙居楼等级 → 房间数
for r in T('tbnpcbedroom'): rows.append(['bedroom', str(r['npcId']), '1'])
for r in T('tbhomebuilding'):
    if r['building'] == 1: rows.append(['houselv', str(r['level']), str(r['roomCount'])])
write(f'{OUT}/misc_db.tsv', rows)
