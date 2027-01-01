# 一键：从游戏 bundle 解出 Luban 配置表，重新生成全部 *_db.tsv，并和仓库里现有的逐行比对
# 用法: python gen_all.py <仓库目录> <输出目录>
import sys, os, subprocess, json
REPO, OUT = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
GAME = r"C:\Program Files (x86)\Steam\steamapps\common\A1\WorldApart_Data\StreamingAssets\yoo\DefaultPackage"
LUBAN = os.path.join(OUT, 'luban')
os.makedirs(LUBAN, exist_ok=True)
man = json.load(open(os.path.join(GAME, 'DefaultPackage_1.0.json'), encoding='utf-8'))
b = next(x for x in man['BundleList'] if x['BundleName'] == 'defaultpackage_assets_luban_data.bundle')
py = sys.executable
subprocess.check_call([py, os.path.join(HERE, 'extract.py'), os.path.join(GAME, b['FileHash'] + '.bundle'), LUBAN])
env = dict(os.environ, LUBAN=LUBAN)
def run(*a): subprocess.check_call([py, os.path.join(HERE, a[0])] + list(a[1:]), env=env, cwd=HERE)
run('gen_simple.py', OUT)
run('gen_items.py', OUT, os.path.join(REPO, 'item_db.tsv'))
run('gen_npc.py', OUT)
run('gen_misc.py', OUT)
run('gen_pill.py', OUT, os.path.join(REPO, 'pill_db.tsv'))
run('gen_quest.py', OUT)
for name, k in [('attr', 1), ('talent', 1), ('daopath', 1), ('affix', 1), ('item', 1), ('npc', 1), ('misc', 2), ('pill', 2), ('quest', 3)]:
    print(f'## {name}_db.tsv', flush=True)
    subprocess.call([py, os.path.join(HERE, 'cmp.py'), os.path.join(REPO, f'{name}_db.tsv'), os.path.join(OUT, f'{name}_db.tsv'), str(k)], cwd=HERE)
print('## Program.cs 写死的常量', flush=True)
subprocess.call([py, os.path.join(HERE, 'check_consts.py'), os.path.join(REPO, 'Program.cs')], env=env, cwd=HERE)
