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
    # 第 6 列：开放这一层需要的游戏境界版本（tbcultivatelayer.version_required）
    rows.append(['layer', str(l['id']), name, str(l.get('npc_next_level_exp', 0)), str(p['realm']), str(l.get('version_required', 0))])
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

# 本命法宝（tbsignatureartifact，只取有物品的）：id, 名字, 养成1属性, 上限, 统计项, 养成2属性, 上限, 统计项, 温养名, 养成1说明, 养成2说明
items = {r['id']: r for r in T('tbitem')}
for r in T('tbsignatureartifact'):
    if r['id'] not in items: continue
    desc = clean(r.get('nurture_desc')).rstrip('。').split('；')
    rows.append(['sigart', str(r['id']), clean(items[r['id']]['itemName']),
                 str(r.get('growth1_id', 0)), str(r.get('growth1_cap', 0)), str(r.get('growth1_metric', 0)),
                 str(r.get('growth2_id', 0)), str(r.get('growth2_cap', 0)), str(r.get('growth2_metric', 0)),
                 clean(r.get('nurture_name')), desc[0] if desc else '', desc[1] if len(desc) > 1 else ''])

# 本命法宝祭炼条目（tbsignatureartifactrefine）：id, 所属法宝, 名字, 效果, 解锁条件, 需要境界
for r in T('tbsignatureartifactrefine'):
    rows.append(['sigrefine', str(r['id']), str(r['artifact_id']), clean(r['name']), clean(r['effect']), clean(r['condition']), str(r.get('required_realm', 0))])
write(f'{OUT}/misc_db.tsv', rows)
