# npc_db.tsv: id, 名字, 称号, 可结道侣, 天赋槽配置(槽:初始类型:固定天赋:随机池:需求境界,...), 天赋槽摘要, 槽位解锁条件
import sys, collections
from common import *
OUT = sys.argv[1]
talents = {r['id']: zh(r['name']) for r in T('tbnpctalent')}
realms = {r['id']: zh(r['realm_name']) for r in T('tbcultivaterealm')}
pool_size = collections.Counter(r['pool_group_id'] for r in T('tbnpctalentrandompool'))
rows = []
for n in T('tbnpcbasecfg'):
    slots = n.get('talent_slots') or []
    cfg, unlock = [], []
    summ = ['—'] * max([4] + [x['slot_id'] for x in slots])   # 按槽位编号摆放
    for s in slots:
        cfg.append(f"{s['slot_id']}:{s['init_type']}:{s['fixed_talent_id']}:{s['random_pool_group_id']}:{s['required_npc_realm_id']}")
        k = s['slot_id'] - 1
        if s['init_type'] == 1:
            summ[k] = f"随机：池{s['random_pool_group_id']}（{pool_size[s['random_pool_group_id']]} 选 1）"
        elif s['fixed_talent_id']:
            summ[k] = f"{talents.get(s['fixed_talent_id'], '?')}（{s['fixed_talent_id']}）"
        conds = []
        if s['required_npc_realm_id']: conds.append(f"境界达到{realms.get(s['required_npc_realm_id'], s['required_npc_realm_id'])}")
        conds += [clean(c['desc']) for c in s.get('unlock_conditions') or []]
        if conds: unlock.append(f"槽{s['slot_id']}：" + '；'.join(conds))
    rows.append([str(n['id']), clean(n['npcName']), clean(n['npcTitle']), '1' if n.get('can_be_dao_companion') else '0',
                 ','.join(cfg), ' | '.join(summ) if slots else '', ' ； '.join(unlock)])
rows.sort(key=lambda x: int(x[0]))
write(f'{OUT}/npc_db.tsv', rows)
