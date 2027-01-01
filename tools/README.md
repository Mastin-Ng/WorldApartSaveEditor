# 数据表生成工具

游戏更新后，用这些脚本从游戏文件里重新生成修改器内置的 `*_db.tsv`，并检查存档格式和写死的常量有没有变。

需要 Python 3（只用于开发，修改器本身不依赖 Python）：

```
python -m venv venv
venv\Scripts\pip install -r tools\requirements.txt
```

## 游戏更新后的流程

1. **重新生成数据表**（输出到一个临时目录，不会动仓库里的文件）：

   ```
   venv\Scripts\python tools\gen_all.py . <输出目录>
   ```

   会依次：
   - 从游戏 bundle 解出 Luban 配置表；
   - 生成 9 个 tsv；
   - 和仓库里现有的逐行比对，列出新增、删除和改动；
   - 检查 Program.cs 里写死的常量。

   确认差异合理后，再把输出目录里的 tsv 复制回仓库。

2. **对比新旧存档结构**（需要新版本游戏存过的档）：

   ```
   cd tools
   python schema.py <旧存档槽位> <新存档槽位>       # 例如 manual_07 manual_06
   python check_keys.py editor_keys.txt <旧槽位> <新槽位>
   ```

   - `schema.py`：列出新增、删除、类型改变的字段。
   - `check_keys.py`：检查修改器读写的字段在新存档里还在不在。`editor_keys.txt` 是从 Program.cs 里提取的字段名，改了代码要重新提取。

## 各 tsv 的来源

| 文件 | 来源表 | 人工整理的列 |
|---|---|---|
| attr_db | tbattribute | — |
| talent_db | tbnpctalent（按品质降序、id 升序） | — |
| daopath_db | tbtalentpath + tbtalentpathnode | — |
| affix_db | tbalchemyartifactaffixpool（境界、未实装取自 remark） | — |
| item_db | tbitem + tbitemtype + tbbagtype；丹药参数来自 tbpillrecipe，功法书参数来自 tbitemuseeffect | 「可添加」：旧物品沿用，新物品按类型推断（多数标为"未验证"） |
| npc_db | tbnpcbasecfg 的 talent_slots + tbnpctalentrandompool | — |
| misc_db | tbcultivaterealm / layer / phase、tbtown、tbsect、tbpilllevel、tbpillfurnace、tbalchemyprototype、tbpassiveskill、tbskill、tbalchemylevel、tbalchemytalent | — |
| pill_db | tbpillrecipe、tbpilleffect、tbpilltalent | 丹方「来源提示 / 来源」：旧丹方沿用，新丹方按规则推断，并标【新版本，未核实】 |
| quest_db | tbquest、tbrandomeventending、tbrandomeventseriesnode、tbdiscipleevent、tbspaceinteractui + tbinteractaction（奇遇地点） | gen_quest.py 里的 `MAIN` / `SIDE` / `LOVE`（章节划分、标题、结尾任务、怎么接）和 `HAND` / `MONTH`（不在交互点表里的奇遇） |

## 文件说明

- `extract.py`：解 bundle。文件开头有 24 字节自定义头 `A1BNDLHP`，后面是标准 UnityFS。
- `save.py`：解密存档（AES-256-CBC + HMAC-SHA256，密钥同 Program.cs）。
- `common.py`、`luaexpr.py`：读表的辅助函数，以及 Luban 表达式树的简化。
- `cmp.py`：按主键比对两份 tsv。
- `peek.py`：快速查看某张配置表的字段，例如 `python peek.py <luban目录> tbitem`。
