using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

// 主窗口的排版：外壳（侧栏 / 顶栏 / 状态栏）和每一页怎么摆。读写存档的逻辑在 Program.cs，界面基础件在 UiKit.cs。
namespace WorldApartSaveEditor
{
    public partial class MainForm
    {
        // =========================================================================
        // 外壳
        // =========================================================================
        private class PageInfo { public string Group, Name, Desc; public TabPage Page; public NavBtn Nav; }
        private class FuncInfo { public string Name, Keys; public Action Go; }
        private readonly List<PageInfo> pages = new List<PageInfo>();
        private readonly List<FuncInfo> funcs = new List<FuncInfo>();
        private readonly Dictionary<TabPage, TabControl> subTabsOf = new Dictionary<TabPage, TabControl>();
        private TabControl mainTabs;
        private TabPage npcTabPage, talentDexPage, overviewPage;
        private Label lblPageTitle, lblPageDesc, lblGameState, lblGameVersion;
        private readonly ToolTip uiTip = new ToolTip { AutoPopDelay = 20000 };

        private TabPage AddPage(string group, string name, string desc)
        {
            var tp = new TabPage(name) { BackColor = Ui.Page, Padding = new Padding(0) };
            var info = new PageInfo { Group = group, Name = name, Desc = desc, Page = tp };
            info.Nav = new NavBtn(name, () => Go(tp, -1));
            pages.Add(info);
            mainTabs.TabPages.Add(tp);
            return tp;
        }

        private void Go(TabPage page, int sub)
        {
            mainTabs.SelectedTab = page;
            TabControl st;
            if (sub >= 0 && subTabsOf.TryGetValue(page, out st)) st.SelectedIndex = sub;
        }

        // 登记可以在侧栏搜到的功能
        private void Func(string name, string keys, TabPage page, int sub = -1) { funcs.Add(new FuncInfo { Name = name, Keys = keys, Go = () => Go(page, sub) }); }

        private static void LayoutAll(Control c)
        {
            c.PerformLayout();
            foreach (Control k in c.Controls) LayoutAll(k);
        }

        private static void Put(Control host, Control content) { content.Dock = DockStyle.Fill; host.Controls.Add(content); }

        // 页内子页：上面一排分段标签
        private void SubTabs(TabPage host, string[] names, Control[] contents)
        {
            var tabs = new HeadlessTabs();
            for (int i = 0; i < names.Length; i++)
            {
                var tp = new TabPage(names[i]) { BackColor = Ui.Page, Padding = new Padding(0) };
                Put(tp, contents[i]);
                tabs.TabPages.Add(tp);
            }
            host.Controls.Add(tabs);
            host.Controls.Add(SubBar(tabs, 16));
            subTabsOf[host] = tabs;
        }
        private static Panel SubBar(TabControl tabs, int side)
        {
            var seg = new SegBar(true) { Dock = DockStyle.Fill };
            seg.SetItems(tabs.TabPages.Cast<TabPage>().Select(x => x.Text));
            seg.Changed += (s, e) => tabs.SelectedIndex = seg.Selected;
            tabs.SelectedIndexChanged += (s, e) => { seg.Selected = tabs.SelectedIndex; if (tabs.SelectedTab != null) LayoutAll(tabs.SelectedTab); };
            var bar = new Panel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(side, 0, side, 8), BackColor = Ui.Page };
            bar.Controls.Add(seg);
            return bar;
        }

        // 列表页的左半边：筛选栏 + 列表 + 底部
        private static Card ListCard(SmartList lv, FilterBar bar, params Control[] foot)
        {
            var c = new Card { Padding = new Padding(12, 12, 12, 10) };
            if (bar != null) c.Add(bar);
            c.AddFill(lv);
            c.Add(foot);
            return c;
        }

        private static void KnowOrders()
        {
            foreach (var r in MiscDatabase.Realms.Values) { SortKey.Know(r.Name, r.Id * 100); SortKey.Know(r.Name.TrimEnd('期'), r.Id * 100); }
            foreach (var l in MiscDatabase.Layers) SortKey.Know(l.Name, l.Realm * 100 + l.Id % 20);
            SortKey.KnowAll("无", "金", "木", "水", "火", "土");
            SortKey.KnowAll("凡品·绿", "良品·蓝", "上品·紫", "极品·金", "仙品·红");
            SortKey.KnowAll("未炼制", "凡阶", "玄阶", "地阶", "天阶", "神阶");
            SortKey.Know("白", -4); SortKey.Know("绿", -3); SortKey.Know("蓝", -2); SortKey.Know("紫", -1); SortKey.Know("橙", 1); SortKey.Know("红", 10);   // 「金」既是品质也是五行，这样排两边都对
            SortKey.KnowAll("进行中", "待继续", "可接", "条件未到", "已错过", "已完成", "没有来源");
            SortKey.KnowAll("凡品", "良品", "上品", "极品", "仙品");
            SortKey.Know("玄品", 1); SortKey.Know("地品", 2); SortKey.Know("天品", 3);   // 灵宠品质：凡 玄 地 天
            for (int i = 0; i <= 3; i++) SortKey.Know(MiscDatabase.PetRankName(i), i);
            SortKey.Know("满", 0);
        }

        private void BuildUI()
        {
            Ui.Hold = true;
            KnowOrders();
            BackColor = Ui.Page;
            Application.AddMessageFilter(new WheelGuard());

            // ---------- 顶栏：这一页是什么 + 当前存档 ----------
            var top = new Panel { Dock = DockStyle.Top, Height = 68, BackColor = Color.White };
            top.Paint += (s, e) => { using (var p = new Pen(Ui.Line)) e.Graphics.DrawLine(p, 0, top.Height - 1, top.Width, top.Height - 1); };
            lblPageTitle = new Label { Location = new Point(16, 9), AutoSize = true, Font = Ui.Title, ForeColor = Ui.Ink, UseMnemonic = false };
            lblPageDesc = new Label { Location = new Point(18, 40), Height = 20, AutoEllipsis = true, Font = Ui.Small, ForeColor = Ui.Sub, UseMnemonic = false };
            var lblSlot = new Label { Text = "当前存档", AutoSize = true, Font = Ui.Small, ForeColor = Ui.Sub };
            cmbSlots = new ComboBox { Width = 400, DropDownStyle = ComboBoxStyle.DropDownList, Font = Ui.Base, MaxDropDownItems = 20, DropDownWidth = 520 };
            cmbSlots.SelectedIndexChanged += (s, e) => { if (!slotTextRefreshing) LoadSelectedSlot(false); };
            btnUndo = Ui.Btn("撤销上一次修改", UndoLastChange); btnUndo.Enabled = false;
            var btnMore = Ui.Btn("存档操作  ▾", null);
            var menu = new ContextMenuStrip { Font = Ui.Base };
            menu.Items.Add("刷新存档列表", null, (s, e) => ScanDefaultSaveSlots());
            menu.Items.Add("手动选档…", null, (s, e) => BrowseSaveFile());
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("备份此档", null, (s, e) => ManualBackupCurrentSlot());
            menu.Items.Add("还原备份…", null, (s, e) => RestoreFromBackup());
            btnMore.Click += (s, e) => menu.Show(btnMore, new Point(0, btnMore.Height + 2));
            top.Controls.AddRange(new Control[] { lblPageTitle, lblPageDesc, lblSlot, cmbSlots, btnUndo, btnMore });
            Action placeTop = () =>
            {
                int x = top.Width - 16 - btnMore.Width; btnMore.Location = new Point(x, 26);
                x -= btnUndo.Width + 8; btnUndo.Location = new Point(x, 26);
                cmbSlots.Width = Math.Max(240, Math.Min(400, top.Width - 780));
                x -= cmbSlots.Width + 8; cmbSlots.Location = new Point(x, 29);
                lblSlot.Location = new Point(x - 2, 9);
                lblPageDesc.Width = Math.Max(60, x - 36);
            };
            top.Resize += (s, e) => placeTop();
            btnUndo.SizeChanged += (s, e) => placeTop();

            // ---------- 底部状态栏 ----------
            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(16, 6, 16, 6), BackColor = Color.White };
            bottom.Paint += (s, e) => { using (var p = new Pen(Ui.Line)) e.Graphics.DrawLine(p, 0, 0, bottom.Width, 0); };
            btnSaveChanges = Ui.Btn("保存到选中存档", () => WriteCurrentSaveImmediately(true));
            btnSaveChanges.Dock = DockStyle.Right;
            uiTip.SetToolTip(btnSaveChanges, "平时不用点：各页的写入按钮点一下就已经存好了。\n只有写入时点了取消，之后又想保存，才需要这个。");
            lblStatus = new Label { Text = "就绪。", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Font = Ui.Bold, ForeColor = Ui.InfoInk, AutoEllipsis = true, UseMnemonic = false };
            lblStatus.TextChanged += (s, e) =>
            {
                string t = lblStatus.Text;
                lblStatus.ForeColor = t.StartsWith("✅") || t.StartsWith("↶") ? Ui.Green : t.StartsWith("⚠") || t.Contains("失败") || t.Contains("不能") ? Ui.Danger : Ui.InfoInk;
                uiTip.SetToolTip(lblStatus, t.Length > 60 ? t : "");
            };
            bottom.Controls.Add(lblStatus);
            bottom.Controls.Add(btnSaveChanges);

            // ---------- 页面 ----------
            mainTabs = new HeadlessTabs();
            var pOver = overviewPage = AddPage("开始", "总览", "这个存档现在的情况，以及有哪些事可以处理");
            var pQuest = AddPage("开始", "任务进度", "主线、支线、红尘和奇遇做到哪了，没做的去哪里接");
            var pHelp = AddPage("开始", "使用教程", "上手、找东西、安全须知和常见问题");
            var pNpc = npcTabPage = AddPage("人物", "NPC 编辑", "天赋、好感、境界、寿元、复活和修炼修复");
            var pComp = AddPage("人物", "同道 · 道侣 · 洞府", "结为同道、结缘、安排住客，批量满好感");
            var pDex = talentDexPage = AddPage("人物", "天赋图鉴", "每个天赋的效果、来源，以及存档里谁带着");
            var pAttr = AddPage("主角", "境界 · 属性", "境界、修为、精力、魂幡和属性加成");
            var pDao = AddPage("主角", "道途 · 灵根 · 善恶", "重置道途和灵根，改善恶、魅力、魔气和探索属性");
            var pLearn = AddPage("主角", "功法心法", "直接学会功法、心法和辅助功法");
            var pBag = AddPage("物品", "背包", "改数量、删除，或添加新物品");
            var pArt = AddPage("物品", "法宝", "改主属性、词条和品阶");
            var pSig = AddPage("物品", "本命法宝", "温养次数和祭炼");
            var pPet = AddPage("物品", "灵宠", "在哪里找、要什么材料，改等阶和被动灵技");
            var pSup = AddPage("丹药", "果实 · 副产物 · 属性丹", "能永久加属性的东西：怎么拿到、吃了多少、还差多少");
            var pRecipe = AddPage("丹药", "丹方图鉴", "哪些丹方还没收录、去哪里找，改药效词条和品级");
            var pCraft = AddPage("丹药", "炼丹 · 炼器", "炼丹炼器的等级、丹炉和天赋");
            var pRep = AddPage("世界", "货币 · 声望", "灵石、贡献、城镇和宗门声望");
            var pWorld = AddPage("世界", "迷雾 · 难度 · 头像", "地图全开、游戏难度和主角头像");
            var pCmp = AddPage("其他", "存档对比", "找出两个存档之间哪里不一样");
            var pDonate = AddPage("其他", "支持作者", "修改器免费使用，觉得好用可以请作者喝杯茶");

            BuildQuestTab(pQuest);
            BuildNpcTab(pNpc);
            BuildCompanionTab(pComp);
            BuildTalentDexTab(pDex);
            BuildAttrTab(pAttr);
            BuildDaoTab(pDao);
            BuildLearnTab(pLearn);
            BuildBagTab(pBag);
            BuildArtifactTab(pArt);
            BuildSigTab(pSig);
            BuildPetTab(pPet);
            BuildSupplementTab(pSup);
            BuildRecipeTab(pRecipe);
            BuildCraftTab(pCraft);
            BuildRepTab(pRep);
            BuildWorldTab(pWorld);
            BuildCompareTab(pCmp);
            BuildDonateTab(pDonate);
            BuildHelpTab(pHelp);
            BuildOverviewTab(pOver, pQuest, pComp, pLearn, pSup, pRecipe);

            Func("任务进度 / 完成预览图", "主线 支线 红尘 剧情 章节 没做 漏做 去哪接 领取任务", pQuest, 0);
            Func("奇遇进度", "随机事件 窃穹卷 徒弟 机缘 地点", pQuest, 0);
            Func("任务列表", "筛选 排序 可接 已错过", pQuest, 1);
            Func("NPC 天赋 / 好感", "天赋槽 解锁 换天赋 满好感", pNpc);
            Func("NPC 境界 / 寿元", "突破 筑基 结丹", pNpc, 1);
            Func("复活 NPC", "已故 死亡 去世", pNpc, 2);
            Func("修复 NPC 修炼卡住", "闭关 传功 开悟助道 吃不了丹药 结算", pNpc, 2);
            Func("结为同道 / 解除同道", "同道 上限", pComp);
            Func("结缘 / 道侣", "结缘动画 专属 主道侣", pComp);
            Func("洞府住客", "小重天 仙居楼 入住 房间", pComp);
            Func("批量满好感 / 解锁天赋槽", "批量", pComp);
            Func("天赋图鉴", "随机池 世界上限 谁带着 重复", pDex);
            Func("主角境界", "突破 只改境界", pAttr, 0);
            Func("修为 / 储备修为", "经验", pAttr, 0);
            Func("精力", "体力", pAttr, 0);
            Func("魂幡灵魂数", "魂数", pAttr, 0);
            Func("攻击 / 防御 / 暴击等属性", "生命 速度 灵力 加成", pAttr, 1);
            Func("道途点 / 重置道途", "天道点 节点", pDao, 0);
            Func("灵根点 / 重置灵根", "金木水火土", pDao, 1);
            Func("灵根通玄", "雷灵根 冰灵根 宗门", pDao, 1);
            Func("善恶值", "称号 德高望重", pDao, 2);
            Func("魅力值", "", pDao, 2);
            Func("魔气值", "吞魄入魔 走火入魔", pDao, 2);
            Func("探索属性", "灵机 体魄 神识 辩道 医术", pDao, 3);
            Func("学功法 / 心法", "秘籍", pLearn, 0);
            Func("辅助功法 / 共鸣境界", "同道共鸣", pLearn, 1);
            Func("我的背包", "改数量 删除", pBag, 0);
            Func("添加物品", "灵石 丹药 材料", pBag, 1);
            Func("法宝词条 / 品阶", "灵纹 洗练 主属性", pArt);
            Func("本命法宝温养 / 祭炼", "", pSig);
            Func("灵宠等阶 / 灵技", "结契 信物 化形", pPet);
            Func("属性果实", "流风果 逐影灵果 任务 前置 吃果子", pSup, 0);
            Func("奇遇副产物", "灵珠 奇遇丹 吃满", pSup, 1);
            Func("属性丹次数 / 当作没吃过", "服用次数 重置 突破丹", pSup, 2);
            Func("丹方图鉴 / 药效词条", "炼丹秘境 补录 神阶", pRecipe);
            Func("炼丹等级 / 丹炉 / 天赋", "", pCraft, 0);
            Func("炼器等级 / 天赋", "天赋点", pCraft, 1);
            Func("灵石 / 贡献", "货币 钱", pRep);
            Func("城镇声望 / 宗门声望", "", pRep);
            Func("地图迷雾全开", "", pWorld);
            Func("游戏难度", "灭世 地狱 简单", pWorld);
            Func("主角头像", "", pWorld);
            Func("存档对比", "差异", pCmp);
            Func("使用教程", "帮助 常见问题", pHelp);

            // ---------- 侧栏 ----------
            var side = new Panel { Dock = DockStyle.Left, Width = 214, BackColor = Ui.Side };
            var brand = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Ui.Side };
            brand.Controls.Add(new Label { Text = "不问凡尘", Location = new Point(16, 9), AutoSize = true, Font = Ui.Title, ForeColor = Color.White });
            brand.Controls.Add(new Label { Text = "存档修改器  v" + AppVersion, Location = new Point(18, 40), AutoSize = true, Font = Ui.Small, ForeColor = Ui.Gold });
            var find = new SearchBox("找功能，例如：魔气", 190, true) { Location = new Point(12, 4) };
            var findHost = new Panel { Dock = DockStyle.Top, Height = 42, BackColor = Ui.Side };
            findHost.Controls.Add(find);
            var navPage = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Side };
            var results = new VStack { BackColor = Ui.Side, Gap = 1, Visible = false, Dock = DockStyle.Fill };
            var navs = new VStack { BackColor = Ui.Side, Gap = 1, Dock = DockStyle.Fill };
            string g = null;
            foreach (var pi in pages)
            {
                if (pi.Group != g) { g = pi.Group; navs.Add(new Label { Text = g, Height = 22, Font = Ui.Small, ForeColor = Color.FromArgb(128, 146, 168), Padding = new Padding(17, 0, 0, 1), TextAlign = ContentAlignment.BottomLeft }); }
                navs.Add(pi.Nav);
            }
            navPage.Controls.Add(navs); navPage.Controls.Add(results);
            // 侧栏不想出现滚动条：按窗口高度调每一项的高度
            Action fitNav = () =>
            {
                int groups = navs.Controls.OfType<Label>().Count();
                int h = Math.Max(20, Math.Min(32, (navPage.Height - 6 - groups * 22 - navs.Controls.Count) / pages.Count));
                foreach (Control c in navs.Controls) c.Height = c is NavBtn ? h : 22;
            };
            navPage.Resize += (s, e) => fitNav();
            Action search = () =>
            {
                var ws = find.Box.Text.Trim().ToLowerInvariant().Split(new[] { ' ', '　' }, StringSplitOptions.RemoveEmptyEntries);
                var old = results.Controls.Cast<Control>().ToList();
                results.Controls.Clear();
                foreach (var o in old) o.Dispose();
                if (ws.Length > 0)
                {
                    var hit = funcs.Where(f => ws.All(w => (f.Name + " " + f.Keys + " " + Pinyin.Initials(f.Name)).ToLowerInvariant().Contains(w))).ToList();
                    foreach (var f in hit) { var go = f.Go; results.Add(new NavBtn(f.Name, () => { go(); find.Box.Text = ""; })); }
                    if (hit.Count == 0) results.Add(new Label { Text = "没找到，换个词试试", Height = 34, Font = Ui.Base, ForeColor = Ui.Faint, Padding = new Padding(17, 6, 0, 0) });
                }
                navs.Visible = ws.Length == 0; results.Visible = ws.Length > 0;
                results.PerformLayout();
            };
            find.Box.TextChanged += (s, e) => search();
            find.Box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; var first = results.Controls.OfType<NavBtn>().FirstOrDefault(); if (first != null) { var f = funcs.First(x => x.Name == first.Text); f.Go(); find.Box.Text = ""; } } };
            DetectInstalledGameVersion();
            bool outdated = installedSteamBuild > 0 && installedSteamBuild != TargetSteamBuild;
            var state = new Panel { Dock = DockStyle.Bottom, Height = outdated ? 84 : 52, BackColor = Color.FromArgb(26, 36, 49) };
            lblGameState = new Label { Location = new Point(16, 8), AutoSize = true, Font = Ui.Bold };
            lblGameVersion = new Label { Location = new Point(16, 28), Size = new Size(192, outdated ? 52 : 18), Font = Ui.Small, UseMnemonic = false, ForeColor = outdated ? Color.FromArgb(255, 196, 120) : Color.FromArgb(128, 146, 168),
                Text = outdated ? "⚠ 游戏已更新到 Build " + installedSteamBuild + "，修改器还没适配，部分功能可能不准" : "适配 Build " + TargetSteamBuild };
            uiTip.SetToolTip(lblGameVersion, VersionHeaderText());
            state.Controls.AddRange(new Control[] { lblGameState, lblGameVersion });
            side.Controls.Add(navPage);
            side.Controls.Add(state);
            side.Controls.Add(findHost);
            side.Controls.Add(brand);

            mainTabs.SelectedIndexChanged += (s, e) => OnPageChanged();
            Controls.Add(mainTabs);
            Controls.Add(bottom);
            Controls.Add(top);
            Controls.Add(side);
            foreach (var pi in pages) if (!subTabsOf.ContainsKey(pi.Page) || pi.Page == npcTabPage) pi.Page.Padding = new Padding(0, 10, 0, 0);
            Ui.Hold = false;
            placeTop();
            Shown += (s, e) => LayoutAll(this);
            OnPageChanged();
            UpdateGameStateIndicator();
        }

        private void OnPageChanged()
        {
            var pi = pages.FirstOrDefault(x => x.Page == mainTabs.SelectedTab) ?? pages[0];
            foreach (var p in pages) p.Nav.On = p == pi;
            lblPageTitle.Text = pi.Name; lblPageDesc.Text = pi.Desc;
            LayoutAll(pi.Page);
            if (pi.Page == talentDexPage) RefreshTalentDex();
            if (pi.Page == overviewPage) RefreshOverview();
        }

        private void UpdateGameStateIndicator()
        {
            if (lblGameState == null) return;
            bool running = IsGameRunning();
            lblGameState.Text = running ? "● 游戏正在运行" : "● 游戏未运行";
            lblGameState.ForeColor = running ? Color.FromArgb(255, 196, 120) : Color.FromArgb(140, 220, 170);
        }

        private void UpdateHeaderInfo() { RefreshOverview(); }

        // =========================================================================
        // 总览
        // =========================================================================
        private WrapLabel lblOverview;
        private Card cardOverview;
        private Tile tileQuest, tileEvent, tileStuck, tileDead, tileRecipe, tileSpecial, tileFruit, tilePill, tileSkill, tileSupport;

        private void BuildOverviewTab(TabPage tab, TabPage pQuest, TabPage pComp, TabPage pLearn, TabPage pSup, TabPage pRecipe)
        {
            var pg = new ScrollPage();
            cardOverview = new Card("当前存档");
            lblOverview = Ui.Info("还没有加载存档。请在右上角选一个存档。");
            cardOverview.Add(lblOverview);

            tileQuest = new Tile("主线 · 支线 · 红尘", () => Go(pQuest, 0));
            tileEvent = new Tile("奇遇", () => { barQuest.ClearAll(); barQuest.Set("分类", "奇遇"); Go(pQuest, 1); });
            tileStuck = new Tile("修炼卡住的 NPC", () => { barNpc.ClearAll(); chkOnlyStuck.Checked = true; Go(npcTabPage, 2); });
            tileDead = new Tile("已故的 NPC", () => { barNpc.ClearAll(); chkOnlyDead.Checked = true; Go(npcTabPage, 2); });
            tileFruit = new Tile("属性果实", () => Go(pSup, 0));
            tileSpecial = new Tile("没吃满的奇遇副产物", () => Go(pSup, 1));
            tilePill = new Tile("没吃满的属性丹", () => Go(pSup, 2));
            tileRecipe = new Tile("没收录的丹方", () => { cmbRecipeFilter.SelectedIndex = 2; Go(pRecipe, -1); });
            tileSkill = new Tile("没学的功法心法", () => { barLearn.ClearAll(); barLearn.Set("状态", "未学"); Go(pLearn, 0); });
            tileSupport = new Tile("没学的辅助功法", () => { barSupport.ClearAll(); barSupport.Set("状态", "未学"); Go(pLearn, 1); });
            var tiles = new Columns(220, 4) { EqualRows = true }.Add(tileQuest, tileEvent, tileFruit, tileSpecial, tilePill, tileRecipe, tileStuck, tileDead, tileSkill, tileSupport);

            var how = new Card("怎么用");
            how.Add(Ui.Info("① 关掉游戏　② 在右上角选好存档（推荐手动存档）　③ 在左侧找到功能，改完点绿色按钮，马上写入并自动备份　④ 进游戏读这个档"),
                    Ui.Note("不知道功能在哪一页，就在左上角搜，例如「魔气」「复活」「果实」。改错了点右上角【撤销上一次修改】。"));
            pg.Add(cardOverview, new WrapLabel { Text = "可以处理的事（点一下直接过去）", Font = Ui.CardTitle, ForeColor = Ui.Ink }, tiles, how);
            Put(tab, pg);
        }

        private void RefreshOverview()
        {
            if (lblOverview == null || mainTabs.SelectedTab != null && mainTabs.SelectedTab != overviewPage) return;
            var pm = GetPlayerModelNode();
            if (currentSlot == null || pm == null) { lblOverview.Text = "还没有加载存档。请在右上角选一个存档。"; return; }
            cardOverview.Title = currentSlot.CharacterName + "　·　" + (string.IsNullOrEmpty(currentSlot.RealmText) ? "未知境界" : currentSlot.RealmText);
            var sect = pm.GetMapValue("current_sect_id");
            int sid = sect != null ? sect.AsInt32(0) : 0;
            var ally = GetDaoAllyNode();
            int allies = ReadIdList(ally != null ? ally.GetMapValue("npc_ids") : null).Count, cap = GetDaoAllyCapacity();
            lblOverview.Text = string.Format("存档 {0}　·　游戏时间 {1}　·　存于 {2}\r\n灵石 {3:N0}　·　宗门 {4}　·　同道 {5} / {6}　·　存档里有 {7} 名 NPC",
                currentSlot.SlotName, currentSlot.GameTimeText, currentSlot.SaveTimeText, GetBagItemTotal(50000), sid > 0 ? SectNameOf(sid) : "散修", allies, cap > 0 ? cap.ToString() : "?", saveNpcMap.Count);

            var qs = QuestDatabase.Lines.Select(q => new { q.Category, State = QuestLineState(q) }).ToList();
            Action<Tile, bool> quest = (t, ev) =>
            {
                var l = qs.Where(x => (x.Category == "奇遇") == ev).Select(x => x.State).ToList();
                int can = l.Count(x => x == "可接"), now = l.Count(x => x == "进行中" || x == "待继续"), miss0 = l.Count(x => x == "已错过"), d = l.Count(x => x == "已完成");
                string note = string.Join("，", new[] { now > 0 ? now + " 条正在做" : null, can > 0 ? can + " 条现在能接" : null, miss0 > 0 ? miss0 + " 条已错过" : null }.Where(x => x != null));
                t.Set(d + " / " + l.Count, note != "" ? note : d == l.Count ? "全部做完了" : "剩下的条件还没到", can + now > 0);
            };
            quest(tileQuest, false); quest(tileEvent, true);

            int stuck = StuckNpcIds().Count, dead = saveNpcMap.Keys.Count(id => GetNpcWorldStatus(id) == NpcWorldStatusDead);
            tileStuck.Set(stuck + " 人", stuck > 0 ? "吃不了丹药、传功会失败，可以一键修复" : "没有发现，都正常", stuck > 0);
            tileDead.Set(dead + " 人", dead > 0 ? "可以复活，生前的关系会一起恢复" : "没有", false);

            int fruitDone = PillDatabase.Fruits.Count(f => f.QuestId > 0 && QuestState(f.QuestId) >= 3), fruitAll = PillDatabase.Fruits.Count(f => f.QuestId > 0);
            int inBag = PillDatabase.Fruits.Count(f => GetBagItemTotal(f.ItemId) > 0);
            tileFruit.Set(fruitDone + " / " + fruitAll, (fruitDone < fruitAll ? "还有 " + (fruitAll - fruitDone) + " 条任务线能拿果实" : "有来源的果实任务都做完了") + (inBag > 0 ? "；背包里有 " + inBag + " 种没吃" : ""), fruitDone < fruitAll || inBag > 0);
            int sp = GetRefiningNode() == null ? 0 : PillDatabase.Specials.Count(x => SpecialPillEaten(x) < x.Limit);
            tileSpecial.Set(sp + " 种", sp > 0 ? "可以补到背包，或直接记成吃满" : "全部吃满了", sp > 0);
            string bn; int bonus = AttributePillUseBonus(out bn);
            var use = GetRefiningNode() != null ? GetRefiningNode().GetMapValue("rp_pill_use_count") : null;
            var pills = PillDatabase.Recipes.Where(r => r.Enabled && PillDatabase.IsAttributePill(r) && PillDatabase.SpecialOf(r.ItemId) == null).ToList();
            int notFull = pills.Count(r => { var n = use != null && use.Kind == MsgPackKind.Map ? use.GetMapValueByInt(r.ItemId) : null; return (n != null ? n.AsInt64(0) : 0) < r.MaxUse + bonus; });
            tilePill.Set(notFull + " / " + pills.Count, notFull > 0 ? "还能继续吃，每种上限 " + (pills.Count > 0 ? pills.Max(r => r.MaxUse) + bonus : 0) + " 次" : "全部吃满了", notFull > 0);
            var ent = GetRecipeManualMap(false);
            var recs = PillDatabase.Recipes.Where(r => r.Enabled).ToList();
            int miss = recs.Count(r => ent == null || ent.GetMapValueByInt(r.Id) == null);
            tileRecipe.Set(miss + " 个", miss > 0 ? "共 " + recs.Count + " 个，可以看去哪找，或直接补录" : recs.Count + " 个全部收录了", miss > 0);
            var ls = GetLearnedSkillIds(); var lp = GetLearnedPassiveIds();
            int un = MiscDatabase.Passives.Values.Count(x => x.BookItemId > 0 && !lp.Contains(x.Id)) + MiscDatabase.Skills.Values.Count(x => x.BookItemId > 0 && !ls.Contains(x.Id));
            tileSkill.Set(un + " 门", un > 0 ? "有秘籍的功法和心法" : "全部学会了", un > 0);
            var c = GetCombatNode();
            var sup = c != null ? c.GetMapValue("learned_support_skills") : null;
            int us = MiscDatabase.SupportSkills.Count(x => sup == null || sup.Kind != MsgPackKind.Map || sup.GetMapValueByInt(x.Id) == null);
            tileSupport.Set(us + " 门", us > 0 ? "和同道共鸣得到的功法" : "全部学会了", us > 0);
        }

        // 修炼结算卡住的在世 NPC
        private HashSet<int> StuckNpcIds()
        {
            var set = new HashSet<int>();
            long u, m;
            if (currentSlot == null || !TryGetCurrentGrowthPoint(out u, out m)) return set;
            foreach (var kv in saveNpcMap)
                if (GetNpcWorldStatus(kv.Key) == NpcWorldStatusAlive && DescribeNpcGrowthFix(kv.Value, u).Count > 0) set.Add(kv.Key);
            return set;
        }

        // =========================================================================
        // NPC 编辑
        // =========================================================================
        private FilterBar barNpc;
        private CheckBox chkOnlyStuck;
        private readonly PickField[] pickSlot = new PickField[MaxTalentSlots];
        private readonly WrapLabel[] lblSlotHead = new WrapLabel[MaxTalentSlots];
        private HashSet<int> stuckNpcs = new HashSet<int>();

        private void BuildNpcTab(TabPage tab)
        {
            lvNpcs = new SmartList("姓名:122", "称号:88", "境界:102", "好感:48>", "天赋（✔ 已解锁）:180*", "可结缘:54", "ID:70") { EmptyText = "没有 NPC。请先选择存档。" };
            lvNpcs.SelectedIndexChanged += (s, e) => { if (lvNpcs.SelectedItems.Count > 0) SelectNpc((int)lvNpcs.SelectedItems[0].Tag); };
            barNpc = new FilterBar(lvNpcs, "搜姓名、天赋、ID、拼音首字母", 250);
            barNpc.ExtraText = it => { NpcConfigInfo n; return GameDatabase.Npcs.TryGetValue((int)it.Tag, out n) ? n.SheetSlotsSummary : ""; };
            txtSearchNpc = barNpc.Search;
            barNpc.By("境界", it => new[] { GetNpcRealm((int)it.Tag) > 0 ? RealmNameOf(GetNpcRealm((int)it.Tag)) : "没有境界" });
            barNpc.By("关系", it => NpcRelations((int)it.Tag));
            barNpc.Toggle("存档里有的", it => saveNpcMap.ContainsKey((int)it.Tag), out chkOnlyInSave, true);
            barNpc.Toggle("可结缘", it => it.SubItems[5].Text == "是", out chkOnlyCompanion);
            barNpc.Toggle("已故", it => GetNpcWorldStatus((int)it.Tag) == NpcWorldStatusDead, out chkOnlyDead);
            barNpc.Toggle("修炼卡住", it => stuckNpcs.Contains((int)it.Tag), out chkOnlyStuck);

            // ---- 天赋与好感 ----
            var pgT = new ScrollPage(); pgT.Body.Padding = new Padding(0, 0, 4, 8); pgT.Body.Gap = 8;
            numNpcIntimacy = Ui.Num(90, -9999, MaxIntimacy);
            var like = new Card { Padding = new Padding(14, 9, 14, 9) };
            like.Add(Ui.Row("好感度", numNpcIntimacy, Ui.Btn("满好感 (500)", () => numNpcIntimacy.Value = MaxIntimacy)));
            pgT.Add(like);
            for (int i = 0; i < MaxTalentSlots; i++)
            {
                int n = i;
                lblSlotHead[i] = new WrapLabel { Text = "天赋槽 " + (i + 1), Font = Ui.Bold, ForeColor = Ui.Ink };
                chkSlotEnabled[i] = Ui.Check("启用此槽", true);
                chkSlotEnabled[i].CheckedChanged += (s, e) => { bool en = chkSlotEnabled[n].Checked; cmbSlotTalent[n].Enabled = en && !slotFixed[n]; chkSlotUnlocked[n].Enabled = en; pickSlot[n].Invalidate(); UpdateSlotDescLabel(n); };
                chkSlotUnlocked[i] = Ui.Check("已解锁生效", true);
                cmbSlotTalent[i] = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
                cmbSlotTalent[i].SelectedIndexChanged += (s, e) => UpdateSlotDescLabel(n);
                lblSlotDesc[i] = Ui.Note("");
                pickSlot[i] = new PickField(cmbSlotTalent[i], o => chkSlotEnabled[n].Checked || slotFixed[n] ? ((TalentInfo)o).Name + "　" + ((TalentInfo)o).QualityText : "没启用", o => TalentQualityColor(((TalentInfo)o).Quality), () => PickTalent(n));
                var c = new Card { Padding = new Padding(14, 10, 14, 10), Gap = 6 };
                c.Add(new HRow().AddStretch(lblSlotHead[i]).Add(chkSlotEnabled[i], chkSlotUnlocked[i]), pickSlot[i], lblSlotDesc[i]);
                pgT.Add(c);
            }
            txtNpcSheetRef = Ui.Note("");
            chkAutoLockEdits = Ui.Check("后台锁定 NPC 天赋");
            var adv = new Card("参考与高级") { Padding = new Padding(14, 10, 14, 12) };
            adv.Add(txtNpcSheetRef, chkAutoLockEdits, Ui.Note("锁定：游戏开着时，如果游戏重新写入了当前选中的存档，自动把已改的 NPC 天赋再写回去。不动道途、灵根、好感，也不碰其他存档。"));
            pgT.Add(adv);
            btnUnlockAllSlots = Ui.Btn("全部解锁并写入", () =>
            {
                for (int i = 0; i < MaxTalentSlots; i++) if (chkSlotEnabled[i].Checked) chkSlotUnlocked[i].Checked = true;
                ApplyCurrentNpcEditsAndWriteDisk(true);
            });
            btnRestoreDefaultSlots = Ui.Btn("恢复默认配置", RestoreSelectedNpcDefaultSlots);
            btnApplyNpc = Ui.Primary("写入天赋和好感", () => ApplyCurrentNpcEditsAndWriteDisk(true));
            var tTalent = new VStack { BackColor = Ui.Page, Gap = 8 };
            tTalent.AddFill(pgT);
            tTalent.Add(new HRow { AlignRight = true }.Add(btnRestoreDefaultSlots, btnUnlockAllSlots, btnApplyNpc));

            // ---- 境界与寿元 ----
            cmbNpcLayer = Ui.Combo(200);
            foreach (var li in MiscDatabase.Layers) cmbNpcLayer.Items.Add(li);
            numNpcLifespan = Ui.Num(110, -9999, 99999);
            var cRealm = new Card("境界和寿元");
            cRealm.Add(Ui.Row("境界", cmbNpcLayer), Ui.Row("寿元加成", numNpcLifespan, Ui.Tag("年")), Ui.Line2(Ui.Primary("写入境界和寿元", SetNpcRealmAndWrite)), Ui.Note("只改这个 NPC 的境界和寿元，天赋和好感不动。"));
            var pgR = new ScrollPage(); pgR.Body.Padding = new Padding(0, 0, 4, 8); pgR.Add(cRealm);

            // ---- 复活与修复 ----
            lblNpcAlive = Ui.Info("—"); lblNpcAlive.Font = Ui.Bold;
            chkReviveLifespan = Ui.Check("同时寿元加成 +100（免得马上又老死）", true);
            btnReviveNpc = Ui.DangerBtn("复活此 NPC 并写入", ReviveSelectedNpcAndWrite); btnReviveNpc.Enabled = false;
            var cLive = new Card("生死状态");
            cLive.Add(lblNpcAlive, chkReviveLifespan, Ui.Line2(btnReviveNpc));
            lblNpcGrowth = Ui.Info("—");
            btnFixNpcGrowth = Ui.Primary("修复此 NPC", () => FixNpcGrowthAndWrite(false)); btnFixNpcGrowth.Enabled = false;
            var cGrow = new Card("修炼结算", "吃不了丹药、开悟助道 / 传功点不了时用。");
            cGrow.Add(lblNpcGrowth, Ui.Line2(btnFixNpcGrowth, Ui.Btn("检查并修复全部卡住的 NPC", () => FixNpcGrowthAndWrite(true))));
            var pgF = new ScrollPage(); pgF.Body.Padding = new Padding(0, 0, 4, 8); pgF.Add(cLive, cGrow);

            var tabs = new HeadlessTabs { Dock = DockStyle.None };
            var parts = new Control[] { tTalent, pgR, pgF };
            var names = new[] { "天赋与好感", "境界与寿元", "复活与修复" };
            for (int i = 0; i < 3; i++) { var tp = new TabPage(names[i]) { BackColor = Ui.Page, Padding = new Padding(0) }; Put(tp, parts[i]); tabs.TabPages.Add(tp); }
            subTabsOf[tab] = tabs;
            lblNpcTitle = Ui.Head("在左边选一个 NPC");
            var bar = SubBar(tabs, 0); bar.Dock = DockStyle.None;
            var right = new VStack { BackColor = Ui.Page, Gap = 4 };
            right.Add(lblNpcTitle, bar); right.AddFill(tabs);
            Put(tab, new ListDetail(ListCard(lvNpcs, barNpc), right, 500));
            RebuildTalentDropdowns();
        }

        private IEnumerable<string> NpcRelations(int id)
        {
            if (relationCache == null)
            {
                var c = new Dictionary<long, List<string>>();
                Action<IEnumerable<long>, string> add = (ids, name) => { foreach (var x in ids) { List<string> l; if (!c.TryGetValue(x, out l)) c[x] = l = new List<string>(); if (!l.Contains(name)) l.Add(name); } };
                var ally = GetDaoAllyNode(); var rel = GetRelationNode();
                add(ReadIdList(ally != null ? ally.GetMapValue("npc_ids") : null), "同道");
                if (rel != null)
                {
                    add(ReadIdList(rel.GetMapValue("dao_companion_npc_ids")), "道侣");
                    var mn = rel.GetMapValue("dao_companion_npc_id"); if (mn != null && mn.AsInt64(0) > 0) add(new[] { mn.AsInt64(0) }, "道侣");
                    add(ReadIdList(rel.GetMapValue("friend_npc_ids")), "好友");
                    add(ReadIdList(rel.GetMapValue("disciple_npc_ids")), "徒弟");
                    var ms = rel.GetMapValue("master_npc_id"); if (ms != null && ms.AsInt64(0) > 0) add(new[] { ms.AsInt64(0) }, "师父");
                }
                relationCache = c;
            }
            List<string> r;
            return relationCache.TryGetValue(id, out r) ? r : NoRelation;
        }
        private static readonly List<string> NoRelation = new List<string> { "没有关系" };
        private Dictionary<long, List<string>> relationCache;

        private void PickTalent(int slot)
        {
            RefreshTalentDex();   // 「同道里」要用最新的数据
            using (var d = new PickerDialog("天赋槽 " + (slot + 1) + "：选一个天赋", "搜名称、效果、ID、拼音首字母", o => ((TalentInfo)o).Name + "：" + ((TalentInfo)o).Desc, "天赋:116", "品质:78#", "类别:84", "来源:72", "同道里:58>", "效果:360*", "ID:70"))
            {
                CheckBox hide;
                d.Bar.By("品质", 1).By("类别", 2).By("来源", 3).Toggle("隐藏未实装的", it => !((TalentInfo)it.Tag).PreviewOnly, out hide, true);
                var cur = cmbSlotTalent[slot].SelectedItem;
                d.Fill(cmbSlotTalent[slot].Items.Cast<TalentInfo>().OrderByDescending(t => t.Quality).Select(t =>
                {
                    var it = new ListViewItem(t.Name) { Tag = t, ForeColor = Ui.Ink };
                    int n = HoldersOf(t.Id).Count(h => h.Ally);
                    it.SubItems.AddRange(new[] { t.QualityText, t.CategoryText, t.PoolText, n > 0 ? n + " 人" : "", t.Desc, t.Id.ToString() });
                    return it;
                }), cur);
                if (d.ShowDialog(this) == DialogResult.OK) SelectTalentInCombo(cmbSlotTalent[slot], ((TalentInfo)d.Picked).Id);
            }
        }

        // =========================================================================
        // 同道 · 道侣 · 洞府
        // =========================================================================
        private WrapLabel lblCompName;
        private FilterBar barComp;

        private void BuildCompanionTab(TabPage tab)
        {
            cmbRelFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
            cmbRelFilter.Items.AddRange(new object[] { "同道", "道侣（结缘）", "洞府住客", "师徒", "好友", "全部有关系的人", "可结同道的人（好感≥100）", BondVideoFilter });
            cmbRelFilter.SelectedIndex = 0;
            cmbRelFilter.SelectedIndexChanged += (s, e) => RefreshCompanionList();
            lvCompanions = new SmartList("姓名:84", "称号:92", "关系:150", "好感:48>", "境界:104", "结缘动画:0", "现在在哪:140", "当前天赋（✔ 已解锁）:160*", "ID:70") { EmptyText = "这一类里还没有人" };
            lvCompanions.SelectedIndexChanged += (s, e) =>
            {
                if (lvCompanions.SelectedItems.Count == 0) return;
                int id = (int)lvCompanions.SelectedItems[0].Tag;
                numCompIntimacy.Value = Math.Max(numCompIntimacy.Minimum, Math.Min(numCompIntimacy.Maximum, GetNpcSaveIntimacy(id)));
                lblCompName.Text = NpcName(id);
            };
            lvCompanions.DoubleClick += (s, e) => JumpToNpcEditor();
            barComp = new FilterBar(lvCompanions, "搜姓名、天赋、位置…", 220);
            barComp.By("境界", it => new[] { GetNpcRealm((int)it.Tag) > 0 ? RealmNameOf(GetNpcRealm((int)it.Tag)) : "没有境界" });
            lblCompSummary = Ui.Info();
            var left = new Card { Padding = new Padding(12, 12, 12, 10) };
            left.Add(SegBar.For(cmbRelFilter), lblCompSummary, barComp); left.AddFill(lvCompanions);

            var pg = new ScrollPage(); pg.Body.Padding = new Padding(0, 0, 4, 8); pg.Body.Gap = 10;
            lblCompName = Ui.Head("在左边选一个人");
            numCompIntimacy = Ui.Num(90, -9999, MaxIntimacy);
            var c1 = new Card("好感");
            c1.Add(Ui.Line2(numCompIntimacy, Ui.Btn("满好感 (500)", () => numCompIntimacy.Value = MaxIntimacy), Ui.Primary("写入好感", SetCompanionIntimacyAndWrite)),
                   Ui.Line2(Ui.Btn("去编辑天赋和境界（双击列表也可以）", JumpToNpcEditor)));
            var c2 = new Card("关系", "NPC 天赋要结为同道才生效；道侣是结缘关系，两者互不影响。");
            c2.Add(Ui.Line2(Ui.Btn("结为同道", () => SetDaoAllyAndWrite(true)), Ui.Btn("解除同道", () => SetDaoAllyAndWrite(false))),
                   Ui.Line2(Ui.Btn("结缘", () => SetDaoCompanionAndWrite(true)), Ui.Btn("解除结缘", () => SetDaoCompanionAndWrite(false)), Ui.Btn("设为主道侣", SetMainCompanionAndWrite)),
                   Ui.Note("想看专属结缘动画：只把好感写到 500，再进游戏对这位角色用【结缘】。在这里直接结缘不会播放。"));
            cmbHouseRoom = Ui.Combo(200);
            var c3 = new Card("洞府住处");
            c3.Add(Ui.Line2(cmbHouseRoom, Ui.Btn("入住这间", () => SetHousingAndWrite(true)), Ui.Btn("请离洞府", () => SetHousingAndWrite(false))));
            var c4 = new Card("批量", "作用于左边列表里现在显示的所有人（筛掉的不算）。");
            c4.Add(Ui.Line2(Ui.Btn("全部满好感", () => BatchAndWrite(true, false)), Ui.Btn("全部天赋槽解锁", () => BatchAndWrite(false, true))));
            pg.Add(lblCompName, c1, c2, c3, c4);
            Put(tab, new ListDetail(left, pg, 390));
        }

        // =========================================================================
        // 天赋图鉴
        // =========================================================================
        private FilterBar barDex;

        private void BuildTalentDexTab(TabPage tab)
        {
            lvTalentDex = new SmartList("天赋:112", "品质:78#", "类别:80", "来源:72", "世界上限:70", "同道里:62", "存档里:58", "效果:240*");
            lvTalentDex.SelectedIndexChanged += (s, e) => { if (lvTalentDex.SelectedItems.Count > 0) ShowTalentDetail((int)lvTalentDex.SelectedItems[0].Tag); };
            barDex = new FilterBar(lvTalentDex, "搜天赋、效果、人名、拼音首字母", 250);
            barDex.ExtraText = it => string.Join(" ", HoldersOf((int)it.Tag).Select(h => NpcName(h.NpcId))) + " " + string.Join(" ", TalentGroupOf((int)it.Tag).Select(x => x.Id));
            txtTalentSearch = barDex.Search;
            barDex.By("品质", 1).By("类别", 2).By("来源", it => TalentGroupOf((int)it.Tag).Select(x => x.PoolText).Distinct());
            barDex.Toggle("同道身上有的", it => HoldersOf((int)it.Tag).Any(h => h.Ally), out chkTalentAllyOnly);
            barDex.Toggle("隐藏未实装的", it => !GameDatabase.Talents[(int)it.Tag].PreviewOnly, out chkTalentHidePreview, true);
            lblTalentAllySummary = Ui.Info();
            lblTalentCount = Ui.Note("绿底 = 同道身上有　橙底 = 两名以上同道都有　「世界上限」是随机生成时全世界最多几人抽到，不是同道叠加上限");

            var right = new Card { Gap = 8 };
            lblTalentTitle = Ui.Head("在左边选一个天赋");
            txtTalentInfo = Ui.Reader();
            txtTalentInfo.Height = 250;
            lvTalentHolders = new SmartList("名字:84", "关系:84", "槽位:100", "状态:100*") { EmptyText = "存档里没有人带着这个天赋" };
            lvTalentHolders.DoubleClick += (s, e) => { if (lvTalentHolders.SelectedItems.Count > 0) JumpToNpcById((int)lvTalentHolders.SelectedItems[0].Tag); };
            right.Add(lblTalentTitle, txtTalentInfo, new WrapLabel { Text = "存档里带着它的人（双击去编辑）", Font = Ui.Bold, ForeColor = Ui.Ink });
            right.AddFill(lvTalentHolders);
            Put(tab, new ListDetail(ListCard(lvTalentDex, barDex, lblTalentAllySummary, lblTalentCount), right, 420));
        }

        // =========================================================================
        // 境界 · 属性
        // =========================================================================
        private void BuildAttrTab(TabPage tab)
        {
            // ---- 境界 · 修为 ----
            cmbPlayerLayer = Ui.Combo(220);
            foreach (var li in MiscDatabase.Layers) cmbPlayerLayer.Items.Add(li);
            lblPLayerInfo = Ui.Note("");
            var c1 = new Card("主角境界", "高难度突破卡住时用。");
            c1.Add(Ui.Row("境界", cmbPlayerLayer), Ui.Line2(Ui.Primary("只改境界（属性不变）", SetPlayerLayerAndWrite)), lblPLayerInfo);

            numCultExp = Ui.Num(130, 0, 99999999); numCultReserve = Ui.Num(130, 0, 99999999);
            lblCultMax = Ui.Tag(""); lblCultInfo = Ui.Note(""); lblCultInfo.ForeColor = Ui.Warn;
            var c2 = new Card("修为");
            c2.Add(Ui.Row("本层修为", numCultExp, lblCultMax, Ui.Btn("本层填满", () => { if (cultLayerExp > 0) numCultExp.Value = Math.Min(numCultExp.Maximum, cultLayerExp); })),
                   Ui.Row("储备修为", numCultReserve), Ui.Line2(Ui.Primary("写入修为", SetCultivationAndWrite)), lblCultInfo);

            numEnergy = Ui.Num(130, 0, 99999); lblEnergyInfo = Ui.Note("");
            var c3 = new Card("精力");
            c3.Add(Ui.Row("当前精力", numEnergy, Ui.Primary("写入精力", SetEnergyAndWrite)), lblEnergyInfo);

            numSoul = Ui.Num(130, 0, 9999); lblSoulInfo = Ui.Note("");
            var c4 = new Card("魂幡");
            c4.Add(Ui.Row("灵魂数", numSoul, Ui.Btn("填满", () => { int cap = SoulBannerCap(); if (cap > 0) numSoul.Value = Math.Min(numSoul.Maximum, cap); }), Ui.Primary("写入魂数", SetSoulCountAndWrite)), lblSoulInfo);
            var pg = new ScrollPage(); pg.Add(new Columns(420, 2).Add(c1, c2, c3, c4));

            // ---- 属性加成 ----
            lvAttrs = new SmartList("属性:140*", "ID:56", "基础:84>", "成长:84>", "永久加成:92>", "本工具加成:92>", "合计:92>") { EmptyText = "没有属性数据。请先选择存档。" };
            lvAttrs.SelectedIndexChanged += (s, e) =>
            {
                if (lvAttrs.SelectedItems.Count == 0) return;
                int id = (int)lvAttrs.SelectedItems[0].Tag;
                var b = GetAttrBreakdown(id);
                if (b != null) numAttrMod.Value = (decimal)Math.Max(-99999, Math.Min(99999, Math.Round(b[3], 3)));
                lblAttrSel.Text = GameDatabase.AttrName(id);
                lblAttrHint.Text = PercentAttrs.Contains(id) ? "这是百分比属性：0.1 = 10%" : "";
            };
            var bar = new FilterBar(lvAttrs, "搜属性名", 200);
            CheckBox mine;
            bar.Toggle("只看本工具加过的", it => it.SubItems[5].Text != "0", out mine);
            lblAttrSel = Ui.Head("在左边选一个属性");
            numAttrMod = Ui.Num(130, -99999, 99999, 3);
            lblAttrHint = Ui.Note(""); lblAttrHint.ForeColor = Ui.Warn;
            var right = new Card();
            right.Add(lblAttrSel, Ui.Row("本工具加成", numAttrMod), lblAttrHint, Ui.Line2(Ui.Primary("写入加成", SetSelectedAttrModAndWrite)),
                Ui.Note("这里只增删一条叫「存档修改器」的加成，不动你真实获得的。\r\n\r\n合计 = 基础 + 成长 + 永久加成（果实、丹药、突破材料等）+ 本工具加成。道途、天赋、装备的加成由游戏实时计算，不在存档里。"),
                Ui.Line2(Ui.Btn("清除全部本工具加成", ClearAllEditorAttrModsAndWrite)));
            SubTabs(tab, new[] { "境界 · 修为 · 精力", "属性加成" }, new Control[] { pg, new ListDetail(ListCard(lvAttrs, bar), right, 380) });
        }
        private WrapLabel lblAttrSel;

        // =========================================================================
        // 道途 · 灵根 · 善恶 · 探索
        // =========================================================================
        private void BuildDaoTab(TabPage tab)
        {
            // ---- 道途 ----
            lblPlayerSummary = Ui.Info("请先选择存档。"); lblPlayerSummary.Font = Ui.Bold;
            lvDaoNodes = new SmartList("道途:100", "节点:130", "消耗:56>", "效果:300*", "ID:60") { EmptyText = "还没有点亮任何道途节点" };
            var barN = new FilterBar(lvDaoNodes, "搜节点、效果", 220).By("道途", 0);
            numPathPoints = Ui.Num(130, 0, 99999);
            btnResetDaoPath = Ui.DangerBtn("一键重置道途", ResetPlayerDaoPath);
            var r1 = new Card("道途点");
            r1.Add(lblPlayerSummary, Ui.Row("可用道途点", numPathPoints), Ui.Line2(Ui.Primary("修改道途点", UpdatePlayerPathPointsOnly)));
            var r2 = new Card("重置", "清空全部已点亮的节点，并把花掉的道途点全部退还。");
            r2.Add(Ui.Line2(btnResetDaoPath));
            var rs = new VStack { BackColor = Ui.Page, Gap = 12 }; rs.Add(r1, r2);
            var p1 = new ListDetail(ListCard(lvDaoNodes, barN), rs, 380);

            // ---- 灵根 ----
            lblSpiritSummary = Ui.Info("请先选择存档。");
            numSpiritPoints = Ui.Num(130, 0, 99999);
            btnResetSpiritRoots = Ui.DangerBtn("一键重置五系灵根", ResetPlayerSpiritRoots);
            var s1 = new Card("灵根点");
            s1.Add(lblSpiritSummary, Ui.Row("剩余灵根点", numSpiritPoints, Ui.Primary("修改灵根点", UpdatePlayerSpiritPointsOnly)), Ui.Line2(btnResetSpiritRoots), Ui.Note("重置：清空已加的点数，全部退还。"));
            lvAwaken = new SmartList("宗门:100", "灵根:70", "通玄加成:220*", "NPC:70", "需要的道具:90", "存档里:76") { CheckBoxes = true, Height = 340 };
            lblAwakenInfo = Ui.Info();
            var s2 = new Card("灵根通玄", "勾上 = 已通玄。加成只在你是该宗门弟子时生效；这里勾选不扣宗门道具。");
            s2.Add(lblAwakenInfo, lvAwaken, Ui.Line2(Ui.Btn("全部勾选", () => { foreach (ListViewItem it in lvAwaken.Items) it.Checked = true; }), Ui.Btn("全部取消", () => { foreach (ListViewItem it in lvAwaken.Items) it.Checked = false; }), Ui.Primary("写入灵根通玄", SetSpiritRootAwakeningAndWrite)));
            var p2 = new ScrollPage(); p2.Add(s1, s2);

            // ---- 善恶 · 魅力 · 魔气 ----
            numAlignment = Ui.Num(130, -999999, 999999); lblAlignmentInfo = Ui.Note("");
            numAlignment.ValueChanged += (s, e) =>
            {
                long g, ev; GetAlignmentParts(out g, out ev);
                if ((long)numAlignment.Value == g + ev) return;
                lblAlignmentInfo.Text = string.Format("当前 {0}（善值 {1} + 恶值 {2}）→ 改为 {3}，对应称号：{4}", g + ev, g, ev, (long)numAlignment.Value, AlignmentTitle((long)numAlignment.Value));
            };
            var m1 = new Card("善恶值", "正数为善，负数为恶。");
            m1.Add(Ui.Row("善恶值", numAlignment, Ui.Primary("修改善恶值", SetAlignmentAndWrite)), lblAlignmentInfo);
            numCharm = Ui.Num(130, -99999, 99999); lblCharmInfo = Ui.Note("");
            var m2 = new Card("魅力值");
            m2.Add(Ui.Row("魅力值", numCharm, Ui.Primary("修改魅力值", SetCharmAndWrite)), lblCharmInfo);
            numDemonQi = Ui.Num(130, 0, 0); lblDemonQiInfo = Ui.Note("");
            chkDemonQiForce = Ui.Check("我知道风险：没学【吞魄入魔】也强行修改（最多 249）"); chkDemonQiForce.ForeColor = Ui.Danger; chkDemonQiForce.Visible = false;
            chkDemonQiForce.CheckedChanged += (s, e) => RefreshAlignmentCharmUI();
            var m3 = new Card("魔气值");
            m3.Add(Ui.Row("魔气（层）", numDemonQi, Ui.Primary("修改魔气值", SetDemonQiAndWrite)), chkDemonQiForce, lblDemonQiInfo);
            var p3 = new ScrollPage(); p3.Add(new Columns(420, 2).Add(m1, m2, m3));

            // ---- 探索属性 ----
            var x1 = new Card("五项探索属性", "填的是累计经验值，右边是对应的等级。很多奇遇和支线要求其中一项达到某个等级。");
            for (int i = 0; i < 5; i++)
            {
                numExplore[i] = Ui.Num(110, 0, 99999);
                numExplore[i].ValueChanged += (s, e) => UpdateExploreInfo();
                lblExploreLv[i] = Ui.Tag("Lv.1"); lblExploreLv[i].ForeColor = Ui.Accent; lblExploreLv[i].Font = Ui.Bold;
                x1.Add(Ui.Row(ExploreNames[i], numExplore[i], lblExploreLv[i]));
            }
            lblExploreInfo = Ui.Note("");
            x1.Add(lblExploreInfo, Ui.Line2(Ui.Btn("全部填 5700（满级）", () => { for (int i = 0; i < 5; i++) numExplore[i].Value = ExploreLevelExp[ExploreLevelExp.Length - 1]; }), Ui.Primary("写入五项属性", SetExploreAndWrite)));
            var p4 = new ScrollPage(); p4.Add(new Columns(460, 2).Add(x1));
            SubTabs(tab, new[] { "道途", "灵根与通玄", "善恶 · 魅力 · 魔气", "探索属性" }, new Control[] { p1, p2, p3, p4 });
        }

        // =========================================================================
        // 功法心法
        // =========================================================================
        private FilterBar barLearn, barSupport;

        private void BuildLearnTab(TabPage tab)
        {
            lvLearn = new SmartList("名称:200*", "类型:80", "阶:60", "ID:90", "状态:84#") { MultiSelect = true };
            barLearn = new FilterBar(lvLearn, "搜功法、心法、拼音首字母", 240).By("类型", 1).By("阶", 2).By("状态", 4);
            var f1 = new HRow().Add(Ui.Primary("学会选中的", () => LearnAndWrite(false)), Ui.Btn("学会列表里全部未学的", () => LearnAndWrite(true)));
            var left1 = ListCard(lvLearn, barLearn, f1, Ui.Note("按住 Ctrl / Shift 可以多选。学心法时会和游戏一样：同时学会它的初始功法，并建好技能槽。比较稳妥的做法仍是在【背包 → 添加物品】里加秘籍，进游戏使用。"));
            var host1 = new Panel { Padding = new Padding(16, 4, 16, 14), BackColor = Ui.Page }; Put(host1, left1);

            lvSupport = new SmartList("辅助功法:120", "阶:96", "五行:50", "同道:80", "同道境界:90", "状态:70#", "共鸣境界:100*") { MultiSelect = true };
            lvSupport.SelectedIndexChanged += (s, e) => ShowSupportDesc();
            barSupport = new FilterBar(lvSupport, "搜功法、同道", 200).By("阶", it => new[] { it.SubItems[1].Text.Split('（')[0] }).By("五行", 2).By("状态", 5);
            var f2 = new HRow().Add(Ui.Primary("学会选中的", () => LearnSupportAndWrite(false)), Ui.Btn("学会列表里全部的", () => LearnSupportAndWrite(true)));
            txtSupportDesc = Ui.Reader();
            cmbSupportRealm = Ui.Combo(180, "跟同道境界一致", "炼气（无共鸣加成）", "筑基", "结丹");
            var right = new Card("说明");
            right.AddFill(txtSupportDesc);
            right.Add(new WrapLabel { Text = "把选中的共鸣境界改为", Font = Ui.Bold, ForeColor = Ui.Ink }, Ui.Line2(cmbSupportRealm, Ui.Primary("写入共鸣境界", SetSupportRealmAndWrite)));
            SubTabs(tab, new[] { "功法 · 心法", "辅助功法（同道共鸣）" }, new Control[] { host1, new ListDetail(ListCard(lvSupport, barSupport, f2), right, 400) });
        }

        // =========================================================================
        // 背包
        // =========================================================================
        private WrapLabel lblBagSel, lblBagSelInfo, lblAddSel;

        private void BuildBagTab(TabPage tab)
        {
            // ---- 我的背包 ----
            lvBag = new SmartList("名称:130*", "阶数:50", "境界:56", "品级:62#", "类型:76", "数量:84>", "每格上限:74>", "ID:72", "格式:50") { EmptyText = "背包是空的，或还没有选择存档" };
            lvBag.SelectedIndexChanged += (s, e) =>
            {
                if (lvBag.SelectedItems.Count == 0) return;
                var it = lvBag.SelectedItems[0];
                var tag = (long[])it.Tag;
                numBagCount.Maximum = Math.Max(1, tag[2]);
                numBagCount.Value = Math.Max(1, Math.Min(tag[2], tag[1]));
                lblBagSel.Text = it.Text;
                ItemInfo info; int id; int.TryParse(it.SubItems[7].Text, out id);
                lblBagSelInfo.Text = string.Join("　·　", new[] { it.SubItems[1].Text, it.SubItems[2].Text, it.SubItems[3].Text, it.SubItems[4].Text }.Where(x => x != "—" && x != "?").Distinct())
                    + (GameDatabase.Items.TryGetValue(id, out info) && !string.IsNullOrEmpty(info.Desc) ? "\r\n" + info.Desc : "");
            };
            var bar = new FilterBar(lvBag, "搜名称、拼音首字母、ID", 220).By("类型", 4).By("阶数", 1).By("境界", 2).By("品级", 3);
            lblBagSummary = Ui.Info(); lblBagSummary.Font = Ui.Bold;
            lblBagSel = Ui.Head("在左边选一格物品"); lblBagSelInfo = Ui.Note("");
            numBagCount = Ui.Num(130, 1, 999999999);
            var r1 = new Card();
            r1.Add(lblBagSel, lblBagSelInfo, Ui.Row("这一格的数量", numBagCount), Ui.Line2(Ui.Primary("写入数量", SetSelectedBagStackCount), Ui.DangerBtn("删除这一格", DeleteSelectedBagStack)),
                Ui.Note("灰色的是法宝、功法、璞石，每件带有自己的数据，不能改数量。改法宝词条请到【法宝】页。"));

            // ---- 添加物品 ----
            lvAddItems = new SmartList("名称:140*", "阶数:50", "境界:56", "ID:72", "类型:92", "品质:62", "每格上限:80>", "状态:76#");
            lvAddItems.SelectedIndexChanged += (s, e) =>
            {
                var it = GetSelectedAddItem();
                string extra = "";
                if (it != null)
                {
                    if (it.Addable == 2) extra = "\r\n\r\n⚠ 未验证：这一类物品在你的存档里没出现过，添加后游戏能否正常识别无法保证。";
                    else if (it.Addable == 3) extra = "\r\n\r\n任务物品：凭空加出来可能让相关任务提前满足条件或出现异常。";
                    else if (it.Format == 2) extra = "\r\n\r\n会以【未炼制】的法宝加入，没有词条。";
                    else if (it.Format == 4) extra = "\r\n\r\n会以【未鉴定】的璞石加入。";
                    else if (it.Format == 5) extra = "\r\n\r\n功法 / 心法书，加入后在背包里使用即可学习。";
                }
                lblAddSel.Text = it == null ? "在左边选要加的物品" : it.Name;
                lblItemDesc.Text = it == null ? "" : it.Desc + extra;
                rowPillGrade.Visible = it != null && it.Format == 3;
            };
            var bar2 = new FilterBar(lvAddItems, "搜名称、拼音首字母、ID", 220).By("类型", 4).By("阶数", 1).By("境界", 2).By("品质", 5);
            txtSearchItem = bar2.Search;
            chkShowUnverified = Ui.Check("也显示未验证的");
            bar2.With(chkShowUnverified);
            bar2.Also = it => chkShowUnverified.Checked || GameDatabase.Items[(int)it.Tag].Addable != 2;
            chkShowUnverified.CheckedChanged += (s, e) => lvAddItems.Apply();
            barAdd = bar2;
            lblAddSel = Ui.Head("在左边选要加的物品"); lblItemDesc = Ui.Info();
            numAddCount = Ui.Num(130, 1, 999999999);
            // 游戏现在的丹药品级叫法：存档 grade 1/2/3 = 玄阶 / 地阶 / 天阶（以前叫凡品 / 仙品 / 神品）。
            // 神阶 = 4（游戏代码 PillGrade：Failed 0 / Xuan 1 / Di 2 / Tian 3 / God 4）；游戏里要林砚泉的天赋「凝结神丹」才能炼出来
            cmbPillGrade = Ui.Combo(110, "玄阶", "地阶", "天阶", "神阶");
            rowPillGrade = Ui.Row("丹药品级", cmbPillGrade); rowPillGrade.Visible = false;
            var r2 = new Card();
            r2.Add(lblAddSel, lblItemDesc, Ui.Row("数量", numAddCount), rowPillGrade, Ui.Line2(Ui.Primary("添加到背包并写入", () =>
            {
                var it = GetSelectedAddItem();
                if (it == null) { MessageBox.Show(this, "请先在列表里选一个物品。", "提示"); return; }
                AddItemAndWrite(it, (long)numAddCount.Value);
            })));
            var r3 = new Card("快速加灵石");
            r3.Add(Ui.Line2(Ui.Btn("+10 万", () => AddItemAndWrite(GameDatabase.Items[50000], 100000)), Ui.Btn("+100 万", () => AddItemAndWrite(GameDatabase.Items[50000], 1000000))));
            var rs = new VStack { BackColor = Ui.Page, Gap = 12 };
            rs.Add(r1);
            var rs2 = new VStack { BackColor = Ui.Page, Gap = 12 };
            rs2.Add(r2, r3, Ui.Note("不能添加的：已炼制的法宝（带词条）、本命法宝、虚拟物品、机关道具，以及没有学习效果的功法、没有丹方的丹药。"));
            SubTabs(tab, new[] { "我的背包", "添加物品" }, new Control[] { new ListDetail(ListCard(lvBag, bar, lblBagSummary), rs, 340), new ListDetail(ListCard(lvAddItems, bar2), rs2, 360) });
            RefreshAddItemList();
        }
        private FilterBar barAdd;
        private HRow rowPillGrade;

        // =========================================================================
        // 法宝
        // =========================================================================
        private readonly PickField[] pickAffix = new PickField[MaxArtifactAffixes];
        private readonly HRow[] rowArtAttr = new HRow[3];

        private void BuildArtifactTab(TabPage tab)
        {
            lvArtifacts = new SmartList("名称:120", "品阶:66#", "评分:56>", "装备中:58", "词条:200*") { EmptyText = "背包里没有法宝" };
            lvArtifacts.SelectedIndexChanged += (s, e) => { if (lvArtifacts.SelectedItems.Count > 0) SelectArtifact((long)lvArtifacts.SelectedItems[0].Tag); };
            var bar = new FilterBar(lvArtifacts, "搜法宝、词条", 200).By("品阶", 1);
            CheckBox eq; bar.Toggle("装备中", it => it.SubItems[3].Text == "是", out eq);

            var pg = new ScrollPage(); pg.Body.Padding = new Padding(0, 0, 4, 8); pg.Body.Gap = 10;
            lblArtTitle = Ui.Head("请在左边选一件法宝");
            var cA = new Card("主属性") { Gap = 6 };
            for (int i = 0; i < 3; i++)
            {
                lblArtAttr[i] = Ui.Tag("", 130); numArtAttr[i] = Ui.Num(110, 0, 999999);
                rowArtAttr[i] = Ui.Line2(lblArtAttr[i], numArtAttr[i]);
                cA.Add(rowArtAttr[i]);
            }
            var cB = new Card("词条", "点词条名更换；数值要在它的范围内。");
            for (int i = 0; i < MaxArtifactAffixes; i++)
            {
                int n = i;
                cmbArtAffix[i] = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
                foreach (var a in GameDatabase.AffixList) cmbArtAffix[i].Items.Add(a);
                cmbArtAffix[i].SelectedIndexChanged += (s, e) => UpdateAffixRangeLabel(n);
                pickAffix[i] = new PickField(cmbArtAffix[i], o => { var a = (AffixInfo)o; return string.Format("[{0}·{1}] {2}", a.Realm, a.QualityText, a.DescTemplate.Replace("{0}", "")); }, o => Ui.BadgeColor(((AffixInfo)o).QualityText), () => PickAffix(n)) { EmptyText = "没有这条词条", MinimumSize = new Size(170, 0) };
                numArtAffix[i] = Ui.Num(84, -9999, 9999, 2); numArtAffix[i].Increment = 0.1m;
                lblArtAffixRange[i] = Ui.Tag("", 112); lblArtAffixRange[i].Font = Ui.Small;
                cB.Add(new HRow().AddStretch(pickAffix[i]).Add(numArtAffix[i], lblArtAffixRange[i]));
            }
            chkArtAllowOutOfRange = Ui.Check("允许数值超出游戏正常范围（不推荐）");
            lblArtPending = Ui.Note(""); lblArtPending.ForeColor = Ui.Warn;
            chkArtClearPending = Ui.Check("同时清除「洗练后还没确认」的词条", true);
            cB.Add(chkArtAllowOutOfRange, lblArtPending, chkArtClearPending, Ui.Line2(Ui.Primary("写入这件法宝的修改", ApplyArtifactEdits)),
                Ui.Note("标「⚠未实装」的是游戏自己标注还没启用的词条，选了可能没效果。改词条不会重算评分。"));
            cmbArtTier = Ui.Combo(100, TierNames.Skip(1).Cast<object>().ToArray());
            var cC = new Card("品阶和词条槽", "这两个按钮各自单独写入。改品阶会按炼制原型重设主属性和评分。");
            cC.Add(Ui.Line2(cmbArtTier, Ui.Btn("改品阶", SetArtifactTierAndWrite), Ui.Btn("加一条词条槽", AddArtifactAffixSlotAndWrite)), Ui.Note("词条槽上限：炼气 2 条，筑基 3 条，结丹 4 条。"));
            pg.Add(lblArtTitle, cA, cB, cC);
            Put(tab, new ListDetail(ListCard(lvArtifacts, bar), pg, 540));
            SetArtifactEditorEnabled(false);
        }

        private void PickAffix(int slot)
        {
            using (var d = new PickerDialog("词条 " + (slot + 1) + "：选一个词条", "搜词条、ID", null, "词条:260*", "境界:70", "品质:58#", "最小:70>", "最大:70>", "说明:110", "ID:70"))
            {
                d.Bar.By("境界", 1).By("品质", 2).By("属性", it => new[] { GameDatabase.AttrName(((AffixInfo)it.Tag).AttrId) });
                CheckBox hide; d.Bar.Toggle("隐藏未实装的", it => !((AffixInfo)it.Tag).Disabled, out hide, true);
                d.Fill(GameDatabase.AffixList.Select(a =>
                {
                    var it = new ListViewItem(a.DescTemplate.Replace("{0}", "")) { Tag = a, ForeColor = Ui.Ink };
                    it.SubItems.AddRange(new[] { a.Realm, a.QualityText, a.Min.ToString(), a.Max.ToString(), a.Disabled ? "⚠ 未实装" : "", a.Id.ToString() });
                    return it;
                }), cmbArtAffix[slot].SelectedItem);
                if (d.ShowDialog(this) == DialogResult.OK) cmbArtAffix[slot].SelectedItem = d.Picked;
            }
        }

        // =========================================================================
        // 本命法宝
        // =========================================================================
        private void BuildSigTab(TabPage tab)
        {
            var pg = new ScrollPage();
            txtSigArt = Ui.Reader(); txtSigArt.Height = 190;
            var c0 = new Card("现在的情况"); c0.Add(txtSigArt);
            var cols = new Columns(430, 2);
            foreach (var a in SelectableSigArtifacts())
            {
                var c = new Card(a.Name + "「" + a.NurtureName + "」");
                grpSigArt[a.Id] = c;
                AddSigRow(c, a.G1Metric, a.G1Desc, GameDatabase.AttrName(a.G1Attr), a.G1TotalCount);
                AddSigRow(c, a.G2Metric, a.G2Desc, GameDatabase.AttrName(a.G2Attr), a.G2TotalCount);
                cols.Add(c);
            }
            btnSigWrite = Ui.Primary("写入温养次数", WriteSigCountsAndWrite);
            var act = new Card("温养次数", "选本命法宝之前就开始累计，换法宝也不清零。每项分两段：结丹期只算第一段，元婴期起累计次数继续往上算。填的是游戏算的总次数，有的来源修改器不改（见每行说明）。");
            act.Add(Ui.Line2(Ui.Btn("八项都填到第一段满", () => FillSigCounts(false)), Ui.Btn("八项都填到满", () => FillSigCounts(true)), Ui.Btn("恢复成存档里的值", RefreshSignatureArtifactUI), btnSigWrite));

            // 祭炼：勾上 = 已获得（存档 signature_refine_ids）；要求的境界高于你现在的境界就不能勾
            lvSigRefine = new SmartList("祭炼:120", "效果:300*", "游戏里的解锁条件:260", "需要境界:80", "存档里:140") { CheckBoxes = true, Height = 300, EmptyText = "还没选本命法宝" };
            lvSigRefine.ItemCheck += (s, e) =>
            {
                if (sigLoading) return;
                var r = lvSigRefine.Items[e.Index].Tag as SigRefineInfo;
                if (r != null && e.NewValue == CheckState.Checked && r.RequiredRealm > GetPlayerRealm())
                {
                    e.NewValue = e.CurrentValue;
                    lblStatus.Text = string.Format("「{0}」要{1}才能祭炼，你现在是{2}，不能解锁。", r.Name, RealmNameOf(r.RequiredRealm), RealmNameOf(GetPlayerRealm()));
                }
            };
            lblSigRefine = Ui.Note("灰色的条目要更高境界，现在不能勾。直接解锁不用满足游戏里的条件；取消勾选会把已获得的祭炼去掉。");
            btnSigRefineWrite = Ui.Primary("写入祭炼", WriteSigRefinesAndWrite);
            var cr = new Card("祭炼（当前本命法宝，勾上 = 已获得）");
            cr.Add(lvSigRefine, lblSigRefine, Ui.Line2(Ui.Btn("能解锁的全部勾上", () => { foreach (ListViewItem it in lvSigRefine.Items) { var r = it.Tag as SigRefineInfo; if (r != null && r.RequiredRealm <= GetPlayerRealm()) it.Checked = true; } }), btnSigRefineWrite));
            pg.Add(c0, act, cols, cr);
            Put(tab, pg);
        }

        private void AddSigRow(Card c, int metric, string desc, string attrName, long total)
        {
            var num = Ui.Num(100, 0, Math.Max(1, total)); num.Tag = metric;
            var st = Ui.Note("");
            num.ValueChanged += (s, e) => { if (!sigLoading) UpdateSigStageLabel(metric); };
            numSigCount[metric] = num; lblSigStage[metric] = st;
            c.Add(new HRow().AddStretch(new WrapLabel { Text = desc + "（" + attrName + "）", ForeColor = Ui.Ink, Font = Ui.Base }).Add(num, Ui.Tag("次")), st);
        }

        // =========================================================================
        // 灵宠
        // =========================================================================
        private void BuildPetTab(TabPage tab)
        {
            lvPets = new SmartList("名字:96", "品质:60#", "种族:56", "五行:50", "结契信物:140*", "存档里:110");
            lvPets.SelectedIndexChanged += (s, e) => { if (lvPets.SelectedItems.Count > 0) SelectPet((int)lvPets.SelectedItems[0].Tag); };
            var bar = new FilterBar(lvPets, "搜灵宠、信物", 180).By("品质", 1).By("种族", 2).By("五行", 3);
            CheckBox own; bar.Toggle("已结契", it => petRanksInSave.ContainsKey((int)it.Tag), out own);
            bar.ExtraText = it => { var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == (int)it.Tag); return p != null ? p.Location : ""; };
            lblPetSave = Ui.Note("");

            var right = new Card();
            lblPetTitle = Ui.Head("在左边选一只灵宠");
            txtPetInfo = Ui.Reader();
            btnPetContractItems = Ui.Btn("把结契信物补齐到背包", () => { var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == selectedPetId); if (p != null) TopUpItemsAndWrite(PetContractNeeds(p), "结契【" + p.Name + "】"); });
            btnPetGrowItems = Ui.Btn("把培养材料补齐到背包", () => { var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == selectedPetId); if (p != null) TopUpItemsAndWrite(PetGrowNeeds(p), "把【" + p.Name + "】培养到" + MiscDatabase.PetRankName(PetMaxRank(p))); });
            cmbPetRank = Ui.Combo(160);
            btnPetRank = Ui.Primary("写入等阶", SetPetRankAndWrite);
            btnPetPassive = Ui.Primary("写入被动", SetPetPassivesAndWrite);
            var passive = new HRow();
            passive.Add(Ui.Tag("被动灵技", 76));
            for (int i = 0; i < 3; i++) { cmbPetPassive[i] = Ui.Combo(134); passive.Add(cmbPetPassive[i]); }
            passive.Add(btnPetPassive);
            foreach (var c in new Control[] { btnPetContractItems, btnPetGrowItems, cmbPetRank, btnPetRank, btnPetPassive, cmbPetPassive[0], cmbPetPassive[1], cmbPetPassive[2] }) c.Enabled = false;
            right.Add(lblPetTitle); right.AddFill(txtPetInfo);
            right.Add(Ui.Line2(btnPetContractItems, btnPetGrowItems), Ui.Line2(Ui.Tag("等阶", 76), cmbPetRank, btnPetRank), passive);
            Put(tab, new ListDetail(ListCard(lvPets, bar, lblPetSave), right, 640));
        }

        // =========================================================================
        // 任务进度：主线、支线、红尘、奇遇。只有「强行去接」会写存档
        // =========================================================================
        private SmartList lvQuests, lvQuestSteps;
        private FilterBar barQuest;
        private WrapLabel lblQuestTitle, lblQuestState, lblQuestNow, lblQuestWhere, lblQuestHow, lblQuestPrereq, lblQuestNpc, lblQuestStepNote;
        private Card cardQuestNow, cardQuestHow, cardQuestSteps, cardQuestGo;
        private FlatBtn btnQuestGo;
        private WrapLabel lblQuestGo;
        private HRow questLegend;
        private readonly Dictionary<string, Card> questCards = new Dictionary<string, Card>();
        private readonly Dictionary<string, ProgressMap> questMaps = new Dictionary<string, ProgressMap>();
        private readonly Dictionary<string, Label> questLegends = new Dictionary<string, Label>();
        private QuestLineInfo shownQuest;
        private bool questPicking;

        private void BuildQuestTab(TabPage tab)
        {
            // ---- 预览图 ----
            var map = new ScrollPage(); map.Body.Padding = new Padding(0, 0, 6, 8); map.Body.Gap = 10;
            questLegend = new HRow { Gap = 6 };
            foreach (var s in ProgressMap.States)
            {
                Color fill, border, ink; ProgressMap.Colors(s, out fill, out border, out ink);
                var l = new Label { Text = s, AutoSize = true, BackColor = fill, ForeColor = ink, Font = Ui.SmallBold, Padding = new Padding(6, 3, 6, 3), UseMnemonic = false };
                questLegends[s] = l; questLegend.Add(l);
            }
            map.Add(questLegend, Ui.Note("点一格，右边会显示去哪里接、条件满足没有、做到哪一步。"));
            foreach (var c in QuestDatabase.Categories)
            {
                var pm = new ProgressMap { Linked = c == "主线", CellWidth = c == "主线" ? 168 : 140 };
                pm.Picked += t => PickQuest((QuestLineInfo)t);
                var card = new Card(c); card.Add(pm);
                questMaps[c] = pm; questCards[c] = card;
                map.Add(card);
            }

            // ---- 列表 ----
            lvQuests = new SmartList("分类:56", "分组:72", "任务:190", "人物:84", "状态:80#", "在哪接:150*");
            lvQuests.SelectedIndexChanged += (s, e) => { if (!questPicking && lvQuests.SelectedItems.Count > 0) ShowQuest((QuestLineInfo)lvQuests.SelectedItems[0].Tag); };
            barQuest = new FilterBar(lvQuests, "搜任务、人物、地点", 190).By("分类", 0).By("分组", 1).By("状态", 4);
            CheckBox undone; barQuest.Toggle("只看没做完的", it => it.SubItems[4].Text != "已完成", out undone);
            barQuest.ExtraText = it => string.Join(" ", ((QuestLineInfo)it.Tag).Steps.Select(x => x.Name));
            var list = ListCard(lvQuests, barQuest, Ui.Note("也能搜任务里每一步的名字。入宗和晋升任务不在这里（一次只能在一个宗门），委托、日常类的小任务也不算。"));

            var tabs = new HeadlessTabs();
            var p1 = new TabPage("预览图") { BackColor = Ui.Page, Padding = new Padding(0) }; Put(p1, map);
            var p2 = new TabPage("列表") { BackColor = Ui.Page, Padding = new Padding(0) }; Put(p2, list);
            tabs.TabPages.Add(p1); tabs.TabPages.Add(p2);
            var left = new Panel { BackColor = Ui.Page };
            left.Controls.Add(tabs); left.Controls.Add(SubBar(tabs, 0));
            subTabsOf[tab] = tabs;

            // ---- 详情 ----
            var pg = new ScrollPage(); pg.Body.Padding = new Padding(0, 0, 4, 8); pg.Body.Gap = 10;
            lblQuestTitle = Ui.Head("点一条任务看详情"); lblQuestState = Ui.Info(); lblQuestState.Font = Ui.Bold;
            cardQuestNow = new Card("现在做到") { Visible = false };
            lblQuestNow = Ui.Info(); cardQuestNow.Add(lblQuestNow);
            cardQuestHow = new Card("去哪里接") { Visible = false };
            lblQuestWhere = Ui.Info(); lblQuestWhere.Font = Ui.Bold; lblQuestHow = Ui.Info(); lblQuestNpc = Ui.Note(""); lblQuestPrereq = Ui.Info();
            cardQuestHow.Add(lblQuestWhere, lblQuestHow, lblQuestNpc, new WrapLabel { Text = "前置条件", Font = Ui.Small, ForeColor = Ui.Sub }, lblQuestPrereq);
            cardQuestGo = new Card("强行去接") { Visible = false };
            btnQuestGo = Ui.Primary("送我过去", ForceQuestAndWrite); lblQuestGo = Ui.Note("");
            cardQuestGo.Add(Ui.Line2(btnQuestGo), lblQuestGo);
            lvQuestSteps = new SmartList("步骤:120", "进度:76#", "要做什么:200*") { Height = 330 };
            lblQuestStepNote = Ui.Note("有些步骤是分支，看你怎么选，不一定都会出现。");
            cardQuestSteps = new Card("任务步骤") { Visible = false };
            cardQuestSteps.Add(lvQuestSteps, lblQuestStepNote);
            pg.Add(lblQuestTitle, lblQuestState, cardQuestNow, cardQuestHow, cardQuestGo, cardQuestSteps);
            tab.Controls.Add(new ListDetail(left, pg, 400));
        }

        // 正在做的步骤；对话选项分支（编号 = 步骤编号后面多一位）算在那一步上
        private List<QuestStepInfo> ActiveSteps(QuestLineInfo q, HashSet<int> active)
        {
            return q.Steps.Where(s => active.Contains(s.Id) || s.Id < 100000 && active.Any(a => a >= 100000 && a < 1000000 && a / 10 == s.Id)).ToList();
        }
        private HashSet<int> ActiveQuestIds()
        {
            var set = new HashSet<int>();
            var pm = GetPlayerModelNode();
            var qc = pm != null ? pm.GetMapValue("questComponent") : null;
            var qs = qc != null && qc.Kind == MsgPackKind.Map ? qc.GetMapValue("quests") : null;
            if (qs == null || qs.Kind != MsgPackKind.Map) return set;
            foreach (var kv in qs.MapEntries)
            {
                var st = kv.Value.Kind == MsgPackKind.Map ? kv.Value.GetMapValue("state") : null;
                int v = st != null ? st.AsInt32(0) : 0;
                if (v == 1 || v == 2) set.Add(kv.Key.AsInt32(0));
            }
            return set;
        }

        private string QuestLineState(QuestLineInfo q, HashSet<int> active = null)
        {
            if (q.Ends.Any(x => QuestState(x) >= 3)) return "已完成";
            if (ActiveSteps(q, active ?? ActiveQuestIds()).Count > 0) return "进行中";
            bool begun = q.Steps.Any(x => QuestState(x.Id) >= 3);
            // 主线一章接一章：后面的章节已经开始，这一章就是做完了
            if (q.Category == "主线" && QuestDatabase.Lines.SkipWhile(x => x != q).Skip(1).Any(x => x.Category == "主线" && x.Steps.Any(s => QuestState(s.Id) > 0))) return "已完成";
            if (begun) return "待继续";
            int r = GetPlayerRealm();
            if (q.Realms.Count > 0 && r > q.Realms.Max()) return "已错过";
            if (q.Realms.Count > 0 && !q.Realms.Contains(r)) return "条件未到";
            if (q.Prereq.Split(';').Select(x => x.Split(':')).Any(x => x[0] == "choice" && QuestState(int.Parse(x[1])) == 0 && QuestState(int.Parse(x[2])) > 0)) return "已错过";   // 对话二选一，选了另一个
            return QuestPrereqs(q).All(x => x.Key) ? "可接" : "条件未到";
        }

        // 前置条件逐条检查：满足没有 → 说明
        private List<KeyValuePair<bool, string>> QuestPrereqs(QuestLineInfo q)
        {
            var list = new List<KeyValuePair<bool, string>>();
            foreach (var all in q.Prereq.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                bool ok = false; var texts = new List<string>();
                foreach (var one in all.Split('|')) { string t; if (CheckQuestPrereq(one, out t)) ok = true; texts.Add(t); }
                list.Add(new KeyValuePair<bool, string>(ok, string.Join("，或者 ", texts)));
            }
            if (q.Ends.Any(x => QuestState(x) >= 3)) return list;
            foreach (var id in QuestPeople(q).Where(x => GetNpcWorldStatus(x) == NpcWorldStatusDead))
                list.Add(new KeyValuePair<bool, string>(false, NpcName(id) + "在世（现在已故）"));
            if (q.SpaceId > 0 && SpaceClosed(q.SpaceId))
            {
                var dead = SpaceResidents(q.SpaceId).Select(NpcName).ToList();
                list.Add(new KeyValuePair<bool, string>(false, "地点还开着（现在关了" + (dead.Count > 0 ? "：常驻的" + string.Join("、", dead) + "都已故，游戏就把这里关掉" : "") + "）"));
            }
            return list;
        }
        // 接这条线要找的人 + 要涨好感的人
        private List<int> QuestPeople(QuestLineInfo q)
        {
            var ids = q.Prereq.Split(';').Where(x => x.StartsWith("favor:")).Select(x => int.Parse(x.Split(':')[1])).ToList();
            if (q.NpcId > 0) ids.Insert(0, q.NpcId);
            return ids.Distinct().ToList();
        }
        // 支线 / 红尘：只差「人已故」「好感不够」时，可以帮忙备好。返回要复活的人和要写的好感；别的条件没满足返回 null
        private bool QuestHelpPlan(QuestLineInfo q, List<int> revive, List<KeyValuePair<int, int>> favor)
        {
            string t;
            foreach (var all in q.Prereq.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (all.Split('|').Any(x => CheckQuestPrereq(x, out t))) continue;
                var p = all.Split(':');
                if (p[0] != "favor" || !saveNpcMap.ContainsKey(int.Parse(p[1]))) return false;
                // 「好感达到 N」是涨到 N 的那一刻触发的：留 1 点给玩家在游戏里涨，直接写满反而不触发
                bool onReach = q.Steps.Count > 0 && q.Steps[0].Trigger.Contains("好感到");
                int want = int.Parse(p[2]) - (onReach ? 1 : 0);
                favor.Add(new KeyValuePair<int, int>(int.Parse(p[1]), want));
            }
            revive.AddRange(QuestPeople(q).Where(x => GetNpcWorldStatus(x) == NpcWorldStatusDead));
            favor.RemoveAll(x => { var v = saveNpcMap[x.Key].GetMapValue("intimacy"); return v != null && v.AsInt32(0) == x.Value && !revive.Contains(x.Key); });
            return revive.Count + favor.Count > 0;
        }
        private string QuestHelpNext(QuestLineInfo q)
        {
            return q.Steps.Count > 0 && q.Steps[0].Trigger.Contains("好感到") ? "读档后去和对方聊天或送礼，涨 1 点好感就会触发。" : q.Where == "自动" ? "读档后会自动接到。" : "读档后按上面写的地方去接。";
        }
        private void HelpQuestAndWrite(QuestLineInfo q)
        {
            var revive = new List<int>(); var favor = new List<KeyValuePair<int, int>>();
            if (!QuestHelpPlan(q, revive, favor)) { MessageBox.Show(this, "现在没有能帮忙备好的条件。", "提示"); ShowQuest(q); return; }
            var plan = revive.Select(x => "复活【" + NpcName(x) + "】并打开寿元保护").Concat(favor.Select(x => "把【" + NpcName(x.Key) + "】的好感写成 " + x.Value)).ToList();
            if (MessageBox.Show(this, string.Format("帮你备好「{0}」的条件吗？\n\n会做这些修改：\n• {1}\n\n{2}", q.Title, string.Join("\n• ", plan), QuestHelpNext(q)), "帮我备好条件", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            foreach (var id in revive)
            {
                ReviveNpcCore(id, saveNpcMap[id], true, new List<string>(), new List<string>());
                saveNpcMap[id].SetMapValue("lifespan_protected_override", MsgPackNode.CreateBool(true));
            }
            foreach (var x in favor) SetNpcIntimacyNode(saveNpcMap[x.Key], x.Value);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshNpcListView();
            RefreshQuests();
            lblStatus.Text = string.Format("✅ 已备好「{0}」的条件，并写入 [{1}]。{2}", q.Title, currentSlot.SlotName, QuestHelpNext(q));
        }

        // ---- 地点开没开 ----
        // 根节点 residentSpaceUuids[场景 id] → spaces[uuid]。worldStatus：0 开放，1 境界没到，2 关闭。
        // 二级场景的常驻人物（npcSlotEntries）全部已故时，游戏把它关掉；有一个活着，读档时就重新开放。
        private MsgPackNode FindResidentSpace(int spaceId)
        {
            var ids = rootNode != null ? rootNode.GetMapValue("residentSpaceUuids") : null;
            var spaces = rootNode != null ? rootNode.GetMapValue("spaces") : null;
            if (ids == null || ids.Kind != MsgPackKind.Map || spaces == null) return null;
            var u = ids.GetMapValueByInt(spaceId);
            return u != null && u.Kind == MsgPackKind.String ? spaces.GetMapValue(u.AsString()) : null;
        }
        private bool SpaceClosed(int spaceId)
        {
            var sp = FindResidentSpace(spaceId); var ws = sp != null ? sp.GetMapValue("worldStatus") : null;
            return ws != null && ws.AsInt32(0) == 2;
        }
        private List<int> SpaceResidents(int spaceId)
        {
            var res = new List<int>();
            var sp = FindResidentSpace(spaceId); var slots = sp != null ? sp.GetMapValue("npcSlotEntries") : null;
            var npcs = rootNode != null ? rootNode.GetMapValue("npcs") : null;
            if (slots == null || slots.Kind != MsgPackKind.Map || npcs == null) return res;
            foreach (var kv in slots.MapEntries)
            {
                var n = kv.Value.Kind == MsgPackKind.String ? npcs.GetMapValue(kv.Value.AsString()) : null;
                var id = n != null ? n.GetMapValue("npcCfgId") : null;
                if (id != null && saveNpcMap.ContainsKey(id.AsInt32(0))) res.Add(id.AsInt32(0));
            }
            return res;
        }

        // 能不能强行去接：进不去的原因只是地点关了 / 不是本宗弟子时才行；层数、月份、前置任务没满足的，到了那里也接不到
        private string WhyCannotForce(QuestLineInfo q)
        {
            if (q.Prereq.Contains("closed:")) return "这个地方在游戏现在的版本里没有开放，存档里也没有这个场景，送不过去。等游戏更新。";
            if (FindResidentSpace(q.SpaceId) == null) return "存档里没有这个场景，送不过去。";
            string t;
            foreach (var all in q.Prereq.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                if (!all.StartsWith("sect:") && !all.Split('|').Any(x => CheckQuestPrereq(x, out t))) return "上面还有别的条件没满足，送过去也接不到。先把那些条件做到。";
            var cur = rootNode.GetMapValue("currentSavedSpaceUuid");
            var at = cur != null && cur.Kind == MsgPackKind.String ? rootNode.GetMapValue("spaces").GetMapValue(cur.AsString()) : null;
            var kind = at != null ? at.GetMapValue("kind") : null;
            int k = kind != null ? kind.AsInt32(0) : 0;
            if (k != 1 && k != 2 && k != 3 && k != 14) return "这个存档存在副本或特殊场景里。先在游戏里回到城镇、宗门或洞府，再存一次档。";
            return null;
        }

        // 奇遇是点场景里的按钮触发的，光把任务写成「已接」没有用，地点关着时游戏还会把它判失败。所以是把人送过去，由玩家自己点。
        private void ForceQuestAndWrite()
        {
            if (currentSlot == null || shownQuest == null) return;
            var q = shownQuest;
            ReloadIfDiskChanged();
            if (q.SpaceId == 0) { HelpQuestAndWrite(q); return; }
            string why = WhyCannotForce(q);
            if (why != null || QuestLineState(q) == "已完成") { MessageBox.Show(this, why ?? "这件奇遇已经做完了。", "提示"); ShowQuest(q); return; }
            var plan = new List<string>();
            int revive = 0;
            if (SpaceClosed(q.SpaceId))
            {
                var dead = SpaceResidents(q.SpaceId).Where(x => GetNpcWorldStatus(x) == NpcWorldStatusDead).ToList();
                if (dead.Count == 0) { MessageBox.Show(this, "这个地点关了，但查不到是因为谁，没法重新打开。", "提示"); return; }
                revive = dead.OrderBy(x => GetDeceasedRelationTypes(x).Count).First();
                plan.Add("复活【" + NpcName(revive) + "】并打开寿元保护（常驻的人都没了，这里才关的；有一个人在就会重新开放）");
            }
            plan.Add("把读档位置改到【" + q.Where + "】");
            if (MessageBox.Show(this, string.Format("确定送你去接「{0}」吗？\n\n会做这些修改：\n• {1}\n\n写完后在游戏里读取 [{2}] 这个存档（不要点「继续游戏」），人就在那里，点场景里的奇遇就行。",
                    q.Title, string.Join("\n• ", plan), currentSlot.SlotName), "强行去接", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            var sp = FindResidentSpace(q.SpaceId);
            if (revive > 0)
            {
                var npc = saveNpcMap[revive];
                ReviveNpcCore(revive, npc, true, new List<string>(), new List<string>());
                npc.SetMapValue("lifespan_protected_override", MsgPackNode.CreateBool(true));
                sp.GetMapValue("worldStatus").SetIntValue(0);
            }
            rootNode.SetMapValue("currentSavedSpaceUuid", MsgPackNode.CreateString(rootNode.GetMapValue("residentSpaceUuids").GetMapValueByInt(q.SpaceId).AsString()));
            if (!WriteCurrentSaveImmediately(false)) return;
            if (revive > 0) RefreshNpcListView();
            RefreshQuests();
            lblStatus.Text = string.Format("✅ 已把读档位置改到【{0}】{1}，并写入 [{2}]。在游戏里读取这个存档就能接「{3}」。", q.Where, revive > 0 ? "，复活了【" + NpcName(revive) + "】" : "", currentSlot.SlotName, q.Title);
        }

        private bool CheckQuestPrereq(string one, out string text)
        {
            var p = one.Split(':');
            if (p[0] == "closed") { text = p[1]; return false; }
            if (p[0] == "sect")
            {
                var pm = GetPlayerModelNode(); var v = pm != null ? pm.GetMapValue("current_sect_id") : null;
                bool ok = v != null && v.AsInt32(0) == int.Parse(p[1]);
                text = "是" + p[2] + "弟子，才进得去" + (ok ? "（是）" : "（现在不是）");
                return ok;
            }
            if (p[0] == "quest")
            {
                int st = QuestState(int.Parse(p[1]));
                text = "做完「" + p[2] + "」" + (st >= 3 ? "（已完成）" : st > 0 ? "（正在做）" : "（还没做）");
                return st >= 3;
            }
            if (p[0] == "choice")
            {
                bool ok = QuestState(int.Parse(p[1])) > 0, other = QuestState(int.Parse(p[2])) > 0;
                text = "主线里选过「" + p[3] + "」" + (ok ? "（选了）" : other ? "（当时选了另一个，这个存档遇不到了）" : "（还没选到）");
                return ok;
            }
            if (p[0] == "disciple")
            {
                var pm = GetPlayerModelNode();
                var ar = pm != null ? pm.GetMapValue("sect_disciple_archive") : null;
                var ow = ar != null && ar.Kind == MsgPackKind.Map ? ar.GetMapValue("story_owners_by_tier") : null;
                var v = ow != null && ow.Kind == MsgPackKind.Map ? ow.GetMapValueByInt(int.Parse(p[1])) : null;
                int id = v != null ? v.AsInt32(0) : 0;
                NpcConfigInfo cfg;
                text = "已经收了徒弟" + (id > 0 ? "（" + (GameDatabase.Npcs.TryGetValue(id, out cfg) ? cfg.Name : "NPC " + id) + "）" : "（还没收）");
                return id > 0;
            }
            if (p[0] == "favor")
            {
                int need = int.Parse(p[2]), cur = 0;
                MsgPackNode npc;
                if (saveNpcMap.TryGetValue(int.Parse(p[1]), out npc)) { var v = npc.GetMapValue("intimacy"); if (v != null) cur = v.AsInt32(0); }
                text = string.Format("{0}好感到 {1}（现在 {2}）", p[3], need, cur);
                return cur >= need;
            }
            if (p[0] == "month")
            {
                var r = p[1].Split('-'); int from = int.Parse(r[0]), to = int.Parse(r[r.Length - 1]);
                var m = System.Text.RegularExpressions.Regex.Match(currentSlot != null ? currentSlot.GameTimeText ?? "" : "", @"(\d+)\s*月");
                int cur = m.Success ? int.Parse(m.Groups[1].Value) : 0;
                text = "游戏里的 " + (from == to ? from + " 月" : from + "～" + to + " 月") + "（现在 " + (cur > 0 ? cur + " 月" : "未知") + "）";
                return cur >= from && cur <= to;
            }
            return CheckFruitPrereq(one, out text);
        }

        private void RefreshQuests()
        {
            if (lvQuests == null) return;
            bool ready = currentSlot != null && GetPlayerModelNode() != null;
            var active = ActiveQuestIds();
            var states = new Dictionary<QuestLineInfo, string>();
            if (ready) foreach (var q in QuestDatabase.Lines) states[q] = QuestLineState(q, active);
            foreach (var s in ProgressMap.States) questLegends[s].Text = ProgressMap.Mark(s) + s + "  " + states.Values.Count(x => x == s);
            questLegend.PerformLayout();
            foreach (var c in QuestDatabase.Categories)
            {
                var all = states.Keys.Where(q => q.Category == c).ToList();
                int done = all.Count(q => states[q] == "已完成");
                questCards[c].Title = ready ? string.Format("{0}　{1} / {2}", c == "主线" ? "主线剧情" : c == "红尘" ? "红尘（人物感情线）" : c, done, all.Count) : c;
                var map = questMaps[c];
                map.Clear();
                foreach (var g in all.GroupBy(q => q.Group))
                    map.Add(g.Key, g.Select(q => new ProgressMap.Node { Text = q.Title, State = states[q], Tag = q }));
                map.Done();
            }
            lvQuests.BeginUpdate();
            lvQuests.Items.Clear();
            foreach (var q in QuestDatabase.Lines)
            {
                if (!ready) break;
                string s = states[q];
                var it = new ListViewItem(q.Category) { Tag = q, ForeColor = s == "已完成" ? Ui.Sub : Ui.Ink };
                it.SubItems.AddRange(new[] { q.Group, q.Title, q.Person, s, q.Where });
                if (s == "进行中" || s == "待继续") it.BackColor = Color.FromArgb(255, 246, 228);
                lvQuests.Items.Add(it);
            }
            lvQuests.EndUpdate();
            if (!ready) return;
            ShowQuest(shownQuest ?? states.Where(x => x.Value == "进行中").Select(x => x.Key).FirstOrDefault() ?? QuestDatabase.Lines[0]);
        }

        private void PickQuest(QuestLineInfo q)
        {
            questPicking = true;   // 列表里跟着选中同一条，不重复刷新详情
            try { foreach (ListViewItem it in lvQuests.Items) if (it.Selected != (it.Tag == q)) { it.Selected = it.Tag == q; if (it.Selected && lvQuests.IsHandleCreated) it.EnsureVisible(); } }
            finally { questPicking = false; }
            ShowQuest(q);
        }

        private void ShowQuest(QuestLineInfo q)
        {
            shownQuest = q;
            foreach (var m in questMaps.Values) m.Selected = q;
            var active = ActiveQuestIds();
            string state = QuestLineState(q, active);
            bool done = state == "已完成", open = state == "可接" || state == "条件未到" || state == "已错过";
            lblQuestTitle.Text = q.Title;
            Color fill, border, ink; ProgressMap.Colors(state, out fill, out border, out ink);
            lblQuestState.ForeColor = state == "可接" ? Ui.Accent : ink;
            lblQuestState.Text = q.Category + "　·　" + q.Group + "　·　" + state + (q.Person != "" ? "　·　人物：" + q.Person : "");

            // 现在做到哪
            var now = ActiveSteps(q, active);
            QuestStepInfo next = null;
            if (state == "待继续") { int last = q.Steps.FindLastIndex(x => QuestState(x.Id) >= 3); if (last + 1 < q.Steps.Count) next = q.Steps[last + 1]; }
            cardQuestNow.Visible = now.Count > 0 || state == "待继续";
            if (now.Count > 0)
                lblQuestNow.Text = string.Join("\r\n", now.Select(x => "「" + x.Name + "」" + (x.Goal != "" ? "\r\n" + x.Goal : "") + (x.NpcId > 0 && saveNpcMap.ContainsKey(x.NpcId) ? "\r\n" + NpcPlaceText(x.NpcId) : "")));
            else if (state == "待继续")
                lblQuestNow.Text = "做过一部分，现在手上没有这条线的任务。" + (next != null ? "\r\n下一步大概是「" + next.Name + "」" + (next.Trigger != "" ? "：" + next.Trigger : next.Goal != "" ? "：" + next.Goal : "") : "");

            // 去哪接
            cardQuestHow.Visible = true;
            cardQuestHow.Title = done ? "当时在哪里接的" : open ? "去哪里接" : "这条线的起点";
            lblQuestWhere.Text = q.Where == "自动" ? "不用找人，自动接到" : q.Where;
            lblQuestHow.Text = q.How;
            lblQuestNpc.Text = open && q.NpcId > 0 && q.Where != "自动" && saveNpcMap.ContainsKey(q.NpcId) ? NpcPlaceText(q.NpcId) : "";
            var pre = QuestPrereqs(q);
            if (q.Realms.Count > 0)
            {
                int r = GetPlayerRealm(); bool ok = q.Realms.Contains(r);
                pre.Insert(0, new KeyValuePair<bool, string>(ok, "只有" + string.Join("、", q.Realms.Where(x => MiscDatabase.Realms.ContainsKey(x)).Select(RealmNameOf)) + "能接（现在 " + RealmNameOf(r) + "）" + (state == "已错过" ? "。境界已经过了，这个存档接不到了" : "")));
            }
            lblQuestPrereq.Text = pre.Count == 0 ? "没有前置条件" : done ? string.Join("\r\n", pre.Select(x => "· " + System.Text.RegularExpressions.Regex.Replace(x.Value, "（[^（）]*）", ""))) : string.Join("\r\n", pre.Select(x => (x.Key ? "✔ " : "✘ ") + x.Value));
            lblQuestPrereq.ForeColor = done || !open ? Ui.InfoInk : pre.All(x => x.Key) ? Ui.Green : state == "已错过" ? Ui.Danger : Ui.Warn;

            // 强行去接（奇遇有固定的点）/ 帮我备好条件（其他任务只差人已故、好感不够时）
            var hr = new List<int>(); var hf = new List<KeyValuePair<int, int>>();
            bool help = open && state != "已错过" && q.SpaceId == 0 && QuestHelpPlan(q, hr, hf);
            bool go = open && state != "已错过" && q.SpaceId > 0;
            cardQuestGo.Visible = go || help;
            cardQuestGo.Title = go ? "强行去接" : "帮我备好条件";
            btnQuestGo.Text = go ? "送我过去" : "备好条件";
            if (help)
            {
                btnQuestGo.Enabled = true;
                lblQuestGo.Text = string.Join("，", hr.Select(x => "复活" + NpcName(x)).Concat(hf.Select(x => NpcName(x.Key) + "好感写成 " + x.Value))) + "。" + QuestHelpNext(q);
            }
            if (go)
            {
                string why = WhyCannotForce(q);
                btnQuestGo.Enabled = why == null;
                lblQuestGo.Text = why ?? "把读档位置改到这个地方" + (SpaceClosed(q.SpaceId) ? "，并复活一名常驻的人让它重新开放" : "") + "。读档后点场景里的奇遇来接" + (q.Prereq.Contains("sect:") ? "，不是本宗弟子也能进去。" : "。");
            }

            // 步骤
            cardQuestSteps.Visible = q.Steps.Count > 1;
            int nDone = 0;
            lvQuestSteps.BeginUpdate();
            lvQuestSteps.Items.Clear();
            foreach (var s in q.Steps)
            {
                int st = QuestState(s.Id);
                bool on = now.Contains(s);
                if (st >= 3 && !on) nDone++;
                var it = new ListViewItem(s.Name) { Tag = s.Id, ForeColor = (st >= 3 || done) && !on ? Ui.Sub : Ui.Ink };
                it.SubItems.Add(on ? "进行中" : st >= 3 ? "已完成" : done ? "没走这条" : "—");
                it.SubItems.Add(s.Goal);
                if (on) it.BackColor = Color.FromArgb(255, 246, 228);
                lvQuestSteps.Items.Add(it);
            }
            lvQuestSteps.EndUpdate();
            lvQuestSteps.Height = Math.Min(330, 62 + q.Steps.Count * 31);
            cardQuestSteps.Title = string.Format("任务步骤（做过 {0} / {1}）", nDone, q.Steps.Count);
        }
        private string NpcPlaceText(int npcId)
        {
            MsgPackNode n; string name = null;
            NpcConfigInfo cfg; if (GameDatabase.Npcs.TryGetValue(npcId, out cfg)) name = cfg.Name;
            if (name == null && saveNpcMap.TryGetValue(npcId, out n)) name = "对方";
            return GetNpcWorldStatus(npcId) == NpcWorldStatusDead ? "⚠ " + name + "已故，可能要先到【NPC 编辑】复活。" : name + "现在在：" + GetNpcLocationText(npcId, 0);
        }

        // =========================================================================
        // 果实 · 副产物 · 属性丹
        // =========================================================================
        private SmartList lvFruits, lvFruitSteps;
        private WrapLabel lblFruitTitle, lblFruitEffect, lblFruitPrereq, lblFruitStart, lblFruitWhere, lblFruitStepNote;
        private Card cardFruitHow, cardFruitSteps;
        private NumericUpDown numFruit;
        private FlatBtn btnFruitBag, btnFruitEat;

        private void BuildSupplementTab(TabPage tab)
        {
            // ---- 属性果实 ----
            lvFruits = new SmartList("果实:92", "境界:52", "每颗加:180*", "来源任务:114", "人物:62", "状态:80#", "已吃:48>", "背包:48>");
            lvFruits.SelectedIndexChanged += (s, e) => { if (lvFruits.SelectedItems.Count > 0) ShowFruit((FruitInfo)lvFruits.SelectedItems[0].Tag); };
            var bar = new FilterBar(lvFruits, "搜果实、属性、人物", 200).By("境界", 1).By("状态", 5);
            CheckBox src; bar.Toggle("只看有来源的", it => ((FruitInfo)it.Tag).QuestId > 0, out src);
            var left = ListCard(lvFruits, bar, Ui.Note("果实没有服用上限。这个版本只查到 8 种果实有来源，各由一条人物支线给 1 颗；其余 17 种在游戏数据里没找到发放的地方。"));
            var pg = new ScrollPage(); pg.Body.Padding = new Padding(0, 0, 4, 8); pg.Body.Gap = 10;
            lblFruitTitle = Ui.Head("在左边选一种果实"); lblFruitEffect = Ui.Info();
            lblFruitPrereq = Ui.Info(); lblFruitPrereq.Font = Ui.Bold; lblFruitStart = Ui.Info(); lblFruitWhere = Ui.Note("");
            cardFruitHow = new Card("怎么拿到") { Visible = false };
            cardFruitHow.Add(new WrapLabel { Text = "前置条件", Font = Ui.Small, ForeColor = Ui.Sub }, lblFruitPrereq, new WrapLabel { Text = "怎么开始", Font = Ui.Small, ForeColor = Ui.Sub }, lblFruitStart, lblFruitWhere);
            lvFruitSteps = new SmartList("步骤:120", "进度:86#", "要做什么:200*") { Height = 300 };
            lblFruitStepNote = Ui.Note("");
            cardFruitSteps = new Card("任务步骤") { Visible = false };
            cardFruitSteps.Add(lvFruitSteps, lblFruitStepNote);
            numFruit = Ui.Num(80, 1, 999);
            btnFruitBag = Ui.Primary("加到背包", AddFruitAndWrite);
            btnFruitEat = Ui.DangerBtn("直接吃下（写属性）", EatFruitAndWrite);
            btnFruitBag.Enabled = btnFruitEat.Enabled = false;
            var act = new Card("不想做任务", "加到背包：进游戏自己吃。直接吃下：马上按游戏的写法记上永久属性，不经过背包，任务进度不变。");
            act.Add(Ui.Line2(Ui.Tag("数量"), numFruit, btnFruitBag, btnFruitEat));
            pg.Add(lblFruitTitle, lblFruitEffect, cardFruitHow, act, cardFruitSteps);
            var p1 = new ListDetail(left, pg, 440);

            // ---- 奇遇副产物 ----
            lvSpecial = new SmartList("名称:150", "每颗加:220*", "已吃:64>", "上限:64>", "还差:64>", "背包:64>") { CheckBoxes = true };
            lvSpecial.ItemCheck += (s, e) =>
            {
                if (specialRefreshing) return;
                var sp = (SpecialPillInfo)lvSpecial.Items[e.Index].Tag;
                if (SpecialPillEaten(sp) >= sp.Limit) { e.NewValue = CheckState.Unchecked; return; }   // 吃满的不用选
                if (e.NewValue == CheckState.Checked) specialUnticked.Remove(sp.ItemId); else specialUnticked.Add(sp.ItemId);
            };
            lblSpecial = Ui.Info();
            var pickRow = new HRow().Add(Ui.Btn("没吃满的全勾上", () => { specialUnticked.Clear(); RefreshSpecialPills(); }), Ui.Btn("全不选", () => { foreach (var sp in PillDatabase.Specials) specialUnticked.Add(sp.ItemId); RefreshSpecialPills(); }));
            var r2 = new Card("处理勾选的");
            r2.Add(lblSpecial, Ui.Line2(Ui.Primary("把缺的加到背包", () => FillSpecialPillsAndWrite(false))), Ui.Note("补到刚好够吃满，背包里已有的会扣掉。进游戏自己吃。"),
                Ui.Line2(Ui.DangerBtn("直接吃满（写次数和属性）", () => FillSpecialPillsAndWrite(true))), Ui.Note("不经过背包，马上记成吃满并加上永久属性。"));
            var p2 = new ListDetail(ListCard(lvSpecial, null, pickRow), r2, 380);

            // ---- 属性丹次数 ----
            lvPillUse = new SmartList("丹药:120", "类别:60", "已服用:64>", "上限:56>", "已加属性:170*", "说明:200*", "物品ID:70") { MultiSelect = true, EmptyText = "还没有服用记录" };
            var bar3 = new FilterBar(lvPillUse, "搜丹药、属性", 200).By("类别", 1);
            CheckBox full; bar3.Toggle("已吃满的", it => it.SubItems[5].Text.StartsWith("已吃满"), out full);
            lblPillUseInfo = Ui.Info(); lblPermAttr = Ui.Note("");
            btnPurge1 = Ui.DangerBtn("选中的当作没吃过", () => PurgeAttributePillsAndWrite(false));
            btnPurgeAll = Ui.Btn("列表里的全部当作没吃过", () => PurgeAttributePillsAndWrite(true));
            var r3 = new Card("当作没吃过", "次数清零，并扣掉这些丹加的永久属性。适合想重新吃更高品质的。");
            r3.Add(Ui.Line2(btnPurge1), Ui.Line2(btnPurgeAll));
            var r4 = new Card("只重置次数", "已经加的属性留着，之后可以继续吃。");
            r4.Add(Ui.Line2(Ui.Primary("重置选中的次数", () => ResetPillUseAndWrite(false))), Ui.Line2(Ui.Btn("重置列表里全部的次数", () => ResetPillUseAndWrite(true))));
            var r5 = new Card("累计"); r5.Add(lblPermAttr);
            var pg3 = new ScrollPage(); pg3.Body.Padding = new Padding(0, 0, 4, 8); pg3.Add(r3, r4, r5);
            var p3 = new ListDetail(ListCard(lvPillUse, bar3, lblPillUseInfo), pg3, 380);
            SubTabs(tab, new[] { "属性果实", "奇遇副产物", "属性丹 · 突破丹次数" }, new Control[] { p1, p2, p3 });
        }

        // questComponent.quests[任务 id].state：0 没接过，1 进行中，2 可交付，3 已完成
        private int QuestState(int id)
        {
            var pm = GetPlayerModelNode();
            var qc = pm != null ? pm.GetMapValue("questComponent") : null;
            var qs = qc != null && qc.Kind == MsgPackKind.Map ? qc.GetMapValue("quests") : null;
            var q = qs != null && qs.Kind == MsgPackKind.Map ? qs.GetMapValueByInt(id) : null;
            var st = q != null && q.Kind == MsgPackKind.Map ? q.GetMapValue("state") : null;
            return st != null ? st.AsInt32(0) : 0;
        }

        // 前置条件：现在满足没有，以及给人看的说法
        private bool CheckFruitPrereq(string prereq, out string text)
        {
            var p = prereq.Split(':');
            int id = int.Parse(p[1]);
            switch (p[0])
            {
                case "quest":
                    {
                        int st = QuestState(id);
                        text = "主线做完「" + p[2] + "」" + (st >= 3 ? "（已完成）" : st > 0 ? "（正在做）" : "（还没做到）");
                        return st >= 3;
                    }
                case "explore":
                    {
                        int need = int.Parse(p[2]), k = Array.IndexOf(ExploreIds, id);
                        var n = GetExploreNode();
                        var v = n != null ? n.GetMapValueByInt(id) : null;
                        int lv = ExploreLevel(v != null ? v.AsInt64(0) : 0);
                        text = string.Format("探索属性「{0}」到 {1} 级（现在 {2} 级）", k >= 0 ? ExploreNames[k] : p[1], need, lv);
                        return lv >= need;
                    }
                case "layer":
                    {
                        var c = GetCombatNode();
                        var ln = c != null ? c.GetMapValue("cultivate_layer_id") : null;
                        int cur = ln != null ? ln.AsInt32(0) : 0;
                        text = "境界到「" + MiscDatabase.LayerName(id) + "」（现在 " + (cur > 0 ? MiscDatabase.LayerName(cur) : "未知") + "）";
                        return cur >= id;
                    }
                case "realm":
                    {
                        int r = GetPlayerRealm();
                        text = "境界到「" + RealmNameOf(id) + "」（现在 " + (r > 0 ? RealmNameOf(r) : "未知") + "）";
                        return r >= id;
                    }
                case "town":
                    {
                        long need = long.Parse(p[2]);
                        var bv = GetBehaviorValueNode();
                        var m = bv != null ? bv.GetMapValue("city_reputes") : null;
                        var v = m != null && m.Kind == MsgPackKind.Map ? m.GetMapValueByInt(id) : null;
                        long cur = v != null ? v.AsInt64(0) : 0;
                        string tn; if (!MiscDatabase.Towns.TryGetValue(id, out tn)) tn = "城镇" + id;
                        text = string.Format("{0}声望到 {1:N0}（现在 {2:N0}）", tn, need, cur);
                        return cur >= need;
                    }
            }
            text = prereq;
            return false;
        }

        private string FruitStatus(FruitInfo f)
        {
            if (f.QuestId == 0) return "没有来源";
            if (GetPlayerModelNode() == null) return "—";
            if (QuestState(f.QuestId) >= 3) return "已完成";
            if (PillDatabase.FruitSteps.Any(s => s.RewardQuestId == f.QuestId && QuestState(s.QuestId) > 0)) return "进行中";
            string t;
            return CheckFruitPrereq(PillDatabase.FruitLines[f.QuestId].Prereq, out t) ? "可接" : "条件未到";
        }

        // 吃过几颗：permanent_attrs 里 来源 = item:<果实 id> 的不同实例数。修改器的魅力加成借用了石衣果的来源，要排除
        private int FruitEaten(int itemId)
        {
            var c = GetCombatNode();
            var pa = c != null ? c.GetMapValue("permanent_attrs") : null;
            if (pa == null || pa.Kind != MsgPackKind.Map) return 0;
            var seen = new HashSet<string>();
            foreach (var kv in pa.MapEntries)
            {
                if (kv.Value.Kind != MsgPackKind.Array || kv.Value.ArrayItems == null) continue;
                foreach (var e in kv.Value.ArrayItems)
                {
                    if (e.Kind != MsgPackKind.Array || e.ArrayItems == null || e.ArrayItems.Count < 5 || e.ArrayItems[0].AsInt32(0) != 5 || IsEditorModifier(e)) continue;
                    if (e.ArrayItems[1].Kind == MsgPackKind.String && e.ArrayItems[1].StrVal == "item:" + itemId && e.ArrayItems[2].Kind == MsgPackKind.String) seen.Add(e.ArrayItems[2].StrVal);
                }
            }
            return seen.Count;
        }

        private static SortedDictionary<int, double> FruitAttrs(FruitInfo f, long n)
        {
            var d = new SortedDictionary<int, double>();
            foreach (var e in f.Effects) d[e.Key] = e.Value * n;
            return d;
        }

        private void RefreshFruits()
        {
            if (lvFruits == null) return;
            lvFruits.BeginUpdate();
            lvFruits.Items.Clear();
            foreach (var f in PillDatabase.Fruits.OrderBy(x => x.QuestId > 0 ? 0 : 1).ThenBy(x => x.ItemId))
            {
                FruitLineInfo ln; PillDatabase.FruitLines.TryGetValue(f.QuestId, out ln);
                var it = new ListViewItem(f.Name) { Tag = f, ForeColor = f.QuestId > 0 ? Ui.Ink : Ui.Sub };
                int eaten = FruitEaten(f.ItemId); long bag = GetBagItemTotal(f.ItemId);
                it.SubItems.AddRange(new[] { RealmShort(f.Realm), f.Effects.Count > 0 ? AttrSumText(FruitAttrs(f, 1)) : "游戏里还没配置效果", ln != null ? ln.LineName : "—", ln != null ? ln.Person : "—", FruitStatus(f), eaten > 0 ? eaten.ToString() : "", bag > 0 ? bag.ToString() : "" });
                if (bag > 0) it.BackColor = Color.FromArgb(255, 246, 228);
                lvFruits.Items.Add(it);
            }
            lvFruits.EndUpdate();
            if (lvFruits.SelectedItems.Count > 0) ShowFruit((FruitInfo)lvFruits.SelectedItems[0].Tag);
        }

        private void ShowFruit(FruitInfo f)
        {
            FruitLineInfo ln; PillDatabase.FruitLines.TryGetValue(f.QuestId, out ln);
            int eaten = FruitEaten(f.ItemId); long bag = GetBagItemTotal(f.ItemId);
            string status = FruitStatus(f);
            bool ready = currentSlot != null && GetPlayerModelNode() != null;
            lblFruitTitle.Text = f.Name + "　" + RealmNameOf(f.Realm);
            lblFruitEffect.Text = (f.Effects.Count > 0 ? "每颗永久增加：" + AttrSumText(FruitAttrs(f, 1)) : "游戏里还没给它配置效果，吃了不加属性。") +
                (ready ? string.Format("\r\n已吃 {0} 颗，背包里 {1} 颗{2}", eaten, bag, bag > 0 ? "，记得进游戏吃掉" : "") : "");
            btnFruitBag.Enabled = ready; btnFruitEat.Enabled = ready && f.Effects.Count > 0;
            cardFruitHow.Visible = true;
            cardFruitSteps.Visible = ln != null;
            lblFruitWhere.Text = "";
            if (ln == null)
            {
                cardFruitHow.Title = "怎么拿到";
                lblFruitPrereq.Text = "没查到来源"; lblFruitPrereq.ForeColor = Ui.Sub;
                lblFruitStart.Text = "游戏数据里有这种果实，但没找到发放它的任务、商店或掉落。可能是以后的版本才开放。想要的话可以用下面的按钮。";
                return;
            }
            cardFruitHow.Title = "怎么拿到：" + ln.LineName + "（人物：" + ln.Person + "，一次性）";
            string t; bool ok = CheckFruitPrereq(ln.Prereq, out t);
            bool done = status == "已完成";
            lblFruitPrereq.Text = (ok ? "✔ " : "✘ ") + t;
            lblFruitPrereq.ForeColor = ok ? Ui.Green : Ui.Warn;
            lblFruitStart.Text = done ? "这条线已经做完，果实已经发过了。\r\n（当时的开始方法：" + ln.Start + "）" : ln.Start + "。";
            if (ln.NpcId > 0 && saveNpcMap.ContainsKey(ln.NpcId))
                lblFruitWhere.Text = GetNpcWorldStatus(ln.NpcId) == NpcWorldStatusDead ? "⚠ " + ln.Person + "已故，可能要先到【NPC 编辑】复活。" : ln.Person + "现在在：" + GetNpcLocationText(ln.NpcId, 0);

            var steps = PillDatabase.FruitSteps.Where(x => x.RewardQuestId == f.QuestId).ToList();
            int nDone = 0;
            lvFruitSteps.BeginUpdate();
            lvFruitSteps.Items.Clear();
            foreach (var s in steps)
            {
                int st = QuestState(s.QuestId);
                if (st >= 3) nDone++;
                var it = new ListViewItem(s.Name + (s.QuestId == f.QuestId ? " ★" : "")) { Tag = s.QuestId, ForeColor = st >= 3 ? Ui.Sub : Ui.Ink };
                it.SubItems.Add(st >= 3 ? "已完成" : st > 0 ? "进行中" : done ? "没走这条" : "—");
                it.SubItems.Add(s.Goals);
                if (st > 0 && st < 3) it.BackColor = Color.FromArgb(255, 246, 228);
                lvFruitSteps.Items.Add(it);
            }
            lvFruitSteps.EndUpdate();
            cardFruitSteps.Title = string.Format("任务步骤（做过 {0} / {1}）", nDone, steps.Count);
            lblFruitStepNote.Text = "★ = 发果实的那一步。有些步骤是分支，看你怎么选，不一定都会出现。";
        }

        private FruitInfo SelectedFruit()
        {
            if (currentSlot != null && lvFruits.SelectedItems.Count > 0) return (FruitInfo)lvFruits.SelectedItems[0].Tag;
            MessageBox.Show(this, "请先在列表里选一种果实。", "提示");
            return null;
        }

        private void AddFruitAndWrite()
        {
            var f = SelectedFruit();
            if (f != null) AddItemAndWrite(GameDatabase.Items[f.ItemId], (long)numFruit.Value);
        }

        // 和游戏吃果实一样：每颗按属性各加一条 permanent_attrs（同一颗的实例键相同）。果实没有次数限制，游戏不记次数，也不进丹药累计
        private void EatFruitAndWrite()
        {
            var f = SelectedFruit();
            if (f == null || f.Effects.Count == 0) return;
            int n = (int)numFruit.Value;
            string sum = AttrSumText(FruitAttrs(f, n));
            if (MessageBox.Show(this, string.Format("直接吃下【{0}】×{1}：\n\n{2}\n\n属性会永久加上，不消耗背包里的果实。\n（写入前会自动备份）\n\n确定吗？", f.Name, n, sum), "直接吃下", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            if (c == null) { MessageBox.Show(this, "存档里没找到属性数据。", "错误"); return; }
            var pa = c.GetMapValue("permanent_attrs");
            if (pa == null || pa.Kind != MsgPackKind.Map) { pa = MsgPackNode.CreateMap(); c.SetMapValue("permanent_attrs", pa); }
            for (int i = 0; i < n; i++)
            {
                string inst = "item:0:" + Guid.NewGuid().ToString("N");
                foreach (var ef in f.Effects)
                {
                    var list = pa.GetMapValueByInt(ef.Key);
                    if (list == null || list.Kind != MsgPackKind.Array) { list = MsgPackNode.CreateArray(); SetIntKeyValue(pa, ef.Key, list); }
                    var e = MsgPackNode.CreateArray(new List<MsgPackNode>
                    {
                        MsgPackNode.CreateInt(5), MsgPackNode.CreateString("item:" + f.ItemId), MsgPackNode.CreateString(inst),
                        MsgPackNode.CreateInt(ef.Key), MsgPackNode.CreateFloat((float)ef.Value), MsgPackNode.CreateInt(DateTime.UtcNow.Ticks), MsgPackNode.CreateString(f.Name)
                    });
                    e.Parent = list; list.ArrayItems.Add(e); list.MarkModified();
                }
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已直接吃下【{0}】×{1}（{2}），并写入 [{3}]。", f.Name, n, sum, currentSlot.SlotName);
        }

        // =========================================================================
        // 丹方图鉴
        // =========================================================================
        private readonly PickField[] pickEffect = new PickField[MaxPillEffects];

        private void BuildRecipeTab(TabPage tab)
        {
            cmbRecipeFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
            cmbRecipeFilter.Items.AddRange(new object[] { "全部已开放丹方", "只看炼丹秘境的丹方", "未收录（全部）", "未收录 · 炼丹秘境能找到", "未收录 · 其他途径（奇遇等）", "已收录", "游戏未开放" });
            cmbRecipeFilter.SelectedIndex = 0;
            cmbRecipeFilter.SelectedIndexChanged += (s, e) => RefreshRecipeList();
            lvRecipes = new SmartList("丹方:104", "阶:38>", "五行:48", "类别:52", "来源:78", "状态:140#", "最佳品级:72#", "药效词条:140*", "获取方向:180*") { EmptyText = "这一类里没有丹方" };
            lvRecipes.SelectedIndexChanged += (s, e) => { if (lvRecipes.SelectedItems.Count > 0) SelectRecipe((int)lvRecipes.SelectedItems[0].Tag); };
            var bar = new FilterBar(lvRecipes, "搜丹方、药效、获取方向", 230).By("阶", it => new[] { it.SubItems[1].Text + " 阶" }).By("五行", 2).By("类别", 3).By("来源", 4).By("品级", 6);
            lblRecipeSummary = Ui.Info();
            var left = new Card { Padding = new Padding(12, 12, 12, 10) };
            left.Add(SegBar.For(cmbRecipeFilter), lblRecipeSummary, bar); left.AddFill(lvRecipes);

            var pg = new ScrollPage(); pg.Body.Padding = new Padding(0, 0, 4, 8); pg.Body.Gap = 10;
            lblRecipeSel = Ui.Info("选一个丹方，可以改它的药效词条和最佳品级；没收录的可以补录进图鉴。"); lblRecipeSel.Font = Ui.Bold;
            var c0 = new Card(); c0.Add(lblRecipeSel);
            var c1 = new Card("药效词条", "最多 " + MaxPillEffects + " 条，同一个药效可以重复。");
            cmbPillEffectSlots = new ComboBox[MaxPillEffects];
            for (int i = 0; i < MaxPillEffects; i++)
            {
                int n = i;
                var cb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
                cb.Items.Add(PillSlotEmpty);
                foreach (var ef in PillDatabase.Effects) cb.Items.Add(ef);
                cb.SelectedIndex = 0;
                cmbPillEffectSlots[i] = cb;
                pickEffect[i] = new PickField(cb, o => { var e = o as PillEffectInfo; return e == null ? PillSlotEmpty : e.Name + "　" + e.Desc; }, o => o is PillEffectInfo ? Ui.Ink : Ui.Faint, () => PickPillEffect(n));
                c1.Add(pickEffect[i]);
            }
            lblPillEffectNote = Ui.Note(""); lblPillEffectNote.ForeColor = Ui.Danger;
            c1.Add(lblPillEffectNote, Ui.Line2(Ui.Btn("清空药效", () => { foreach (var cb in cmbPillEffectSlots) cb.SelectedIndex = 0; })));
            cmbRecipeGrade = Ui.Combo(150, "玄阶", "地阶", "天阶", "神阶");
            btnRecipeWrite = Ui.Primary("写入", WriteRecipeEntry);
            var c2 = new Card();
            c2.Add(Ui.Row("最佳品级", cmbRecipeGrade), Ui.Line2(btnRecipeWrite), Ui.Note("只改药效词条和最佳品级；药材记录、丹毒、炼制次数保持原样。补录的丹方：炼制次数记 1、丹毒 0、没有药材记录。"));
            pg.Add(c0, c1, c2);
            Put(tab, new ListDetail(left, pg, 400));
        }

        private void PickPillEffect(int slot)
        {
            using (var d = new PickerDialog("药效 " + (slot + 1) + "：选一个药效", "搜药效、说明", null, "药效:130", "阶:50>", "五行:60", "说明:400*"))
            {
                d.Bar.By("阶", it => new[] { it.SubItems[1].Text }).By("五行", 2);
                var none = new ListViewItem(PillSlotEmpty) { Tag = PillSlotEmpty, ForeColor = Ui.Sub };
                none.SubItems.AddRange(new[] { "", "", "这一槽不放药效" });
                d.Fill(new[] { none }.Concat(PillDatabase.Effects.Select(e =>
                {
                    var it = new ListViewItem(e.Name) { Tag = e, ForeColor = Ui.Ink };
                    it.SubItems.AddRange(new[] { e.Tier.ToString(), PillDatabase.ElementName(e.Element), e.Desc });
                    return it;
                })), cmbPillEffectSlots[slot].SelectedItem);
                if (d.ShowDialog(this) == DialogResult.OK) cmbPillEffectSlots[slot].SelectedItem = d.Picked;
            }
        }

        // =========================================================================
        // 炼丹 · 炼器
        // =========================================================================
        private SmartList lvForgeTalents;
        private WrapLabel lblPillTalentSel;

        private void BuildCraftTab(TabPage tab)
        {
            lvPillTalents = new SmartList("天赋:110", "阶段:84", "效果:240*", "当前等级:74>", "最高:54>", "满级效果:80", "满级需炼丹等级:110>");
            lvPillTalents.SelectedIndexChanged += (s, e) =>
            {
                if (lvPillTalents.SelectedItems.Count == 0) return;
                var t = (PillTalentInfo)lvPillTalents.SelectedItems[0].Tag;
                numPillTalentRank.Maximum = t.Levels.Count;
                int cur; int.TryParse(lvPillTalents.SelectedItems[0].SubItems[3].Text, out cur);
                numPillTalentRank.Value = Math.Max(0, Math.Min(t.Levels.Count, cur));
                lblPillTalentSel.Text = t.Name + "（最高 " + t.Levels.Count + " 级）";
            };
            var bar1 = new FilterBar(lvPillTalents, "搜天赋、效果", 200).By("阶段", 1);
            CheckBox notMax; bar1.Toggle("没满级的", it => it.SubItems[3].Text != it.SubItems[4].Text, out notMax);
            cmbPillLevel = Ui.Combo(230); foreach (var pl in MiscDatabase.PillLevels) cmbPillLevel.Items.Add(pl);
            cmbFurnace = Ui.Combo(230); foreach (var f in MiscDatabase.Furnaces) cmbFurnace.Items.Add(f);
            lblPillInfo = Ui.Note("");
            var a1 = new Card("炼丹等级和丹炉");
            a1.Add(Ui.Row("炼丹等级", cmbPillLevel), Ui.Row("已解锁丹炉", cmbFurnace), Ui.Line2(Ui.Primary("写入炼丹等级和丹炉", SetPillLevelAndWrite)), lblPillInfo);
            numPillTalentRank = Ui.Num(80, 0, 5);
            lblPillTalentSel = Ui.Info("在左边选一个天赋"); lblPillTalentSel.Font = Ui.Bold;
            var a2 = new Card("炼丹天赋");
            a2.Add(lblPillTalentSel, Ui.Row("等级", numPillTalentRank, Ui.Primary("写入", () => SetPillTalentAndWrite(false))), Ui.Line2(Ui.Btn("全部天赋满级", () => SetPillTalentAndWrite(true))));
            var ra = new VStack { BackColor = Ui.Page, Gap = 12 }; ra.Add(a1, a2);

            lvForgeTalents = new SmartList("炼器天赋:130", "效果:260*", "需要等级:74>", "消耗点数:74>") { CheckBoxes = true };
            cmbForgeLevel = Ui.Combo(230); foreach (var fl in MiscDatabase.ForgeLevels) cmbForgeLevel.Items.Add(fl);
            numForgePoints = Ui.Num(100, 0, 99999); lblForgeInfo = Ui.Note("");
            var b1 = new Card("炼器");
            b1.Add(Ui.Row("炼器等级", cmbForgeLevel), Ui.Row("天赋点", numForgePoints), Ui.Line2(Ui.Primary("写入等级、天赋点和勾选的天赋", SetForgeAndWrite)), lblForgeInfo);
            var rb = new VStack { BackColor = Ui.Page, Gap = 12 }; rb.Add(b1);
            var foot = new HRow().Add(Ui.Btn("全部勾上", () => { foreach (ListViewItem it in lvForgeTalents.Items) it.Checked = true; }), Ui.Tag("打勾 = 已学"));
            SubTabs(tab, new[] { "炼丹", "炼器" }, new Control[] { new ListDetail(ListCard(lvPillTalents, bar1), ra, 400), new ListDetail(ListCard(lvForgeTalents, null, foot), rb, 400) });
        }

        // =========================================================================
        // 货币 · 声望   /   迷雾 · 难度 · 头像
        // =========================================================================
        private WrapLabel lblRepSel;

        private void BuildRepTab(TabPage tab)
        {
            lvRep = new SmartList("类别:110", "名称:180*", "当前值:140>", "范围:180>");
            lvRep.SelectedIndexChanged += (s, e) =>
            {
                if (lvRep.SelectedItems.Count == 0) return;
                var tag = (object[])lvRep.SelectedItems[0].Tag;
                long min = (long)tag[2], max = (long)tag[3], cur = (long)tag[4];
                numRep.Minimum = min; numRep.Maximum = max;
                numRep.Value = Math.Max(min, Math.Min(max, cur));
                lblRepSel.Text = lvRep.SelectedItems[0].SubItems[1].Text + "　" + lvRep.SelectedItems[0].Text;
            };
            var bar = new FilterBar(lvRep, "搜城镇、宗门", 180) { PinyinCols = new[] { 1 } }.By("类别", 0);
            lblRepSel = Ui.Head("在左边选一行");
            numRep = Ui.Num(160, -999999999, 999999999);
            var right = new Card();
            right.Add(lblRepSel, Ui.Row("新数值", numRep), Ui.Line2(Ui.Primary("写入", SetSelectedRepAndWrite)), Ui.Note("双击列表里的行也可以直接跳到数值框。"));
            lvRep.DoubleClick += (s, e) => { numRep.Focus(); numRep.Select(0, 20); };
            Put(tab, new ListDetail(ListCard(lvRep, bar), right, 340));
        }

        private void BuildWorldTab(TabPage tab)
        {
            lblFogInfo = Ui.Info();
            var c1 = new Card("地图迷雾"); c1.Add(lblFogInfo, Ui.Line2(Ui.Primary("地图迷雾全开", RevealFogAndWrite)));

            cmbDifficulty = Ui.Combo(170);
            for (int i = 1; i <= 5; i++) cmbDifficulty.Items.Add(i + " · " + DifficultyNames[i]);
            lblDifficultyInfo = Ui.Info();
            cmbDifficulty.SelectedIndexChanged += (s, e) =>
            {
                int id = cmbDifficulty.SelectedIndex + 1;
                if (id >= 1 && id <= 5) lblDifficultyInfo.Text = DifficultyDescs[id];
                lblDifficultyInfo.ForeColor = id == 5 ? Ui.Danger : Ui.InfoInk;
            };
            var c2 = new Card("游戏难度", "五个难度内容与奖励一致，只是挑战强度与失败条件不同。会同时改读档列表里显示的难度。");
            c2.Add(Ui.Row("难度", cmbDifficulty, Ui.Primary("写入难度", SetDifficultyAndWrite)), lblDifficultyInfo);

            // playerModel.player_avatar = { current_avatar_id, acquired: { 头像id: { unseen: bool } } }；unseen = true 时游戏里显示红点
            lvAvatars = new SmartList("头像:140", "游戏里怎么获得:200*", "状态:84#") { CheckBoxes = true, Height = 420 };
            lvAvatars.ItemCheck += (s, e) =>
            {
                if (avatarRefreshing) return;
                var a = lvAvatars.Items[e.Index].Tag as AvatarInfo;
                if (a != null && e.NewValue != CheckState.Checked && AcquiredAvatarIds().Contains(a.Id)) e.NewValue = CheckState.Checked;   // 已有的不能去掉
            };
            lblAvatarInfo = Ui.Info();
            var c3 = new Card("主角头像", "只能添加，不能删掉已有的。新加的头像进游戏后带红点，和正常获得一样。");
            c3.Add(lblAvatarInfo, lvAvatars, Ui.Line2(Ui.Btn("全部勾上", () => { foreach (ListViewItem it in lvAvatars.Items) it.Checked = true; }), Ui.Primary("写入勾选的头像", AddAvatarsAndWrite), Ui.Btn("把选中的设为当前头像", SetCurrentAvatarAndWrite)));
            var left = new VStack { BackColor = Ui.Page, Gap = 12 }; left.Add(c1, c2);
            var pg = new ScrollPage(); pg.Add(new Columns(430, 2).Add(left, c3));
            Put(tab, pg);
        }

        // =========================================================================
        // 存档对比
        // =========================================================================
        private void BuildCompareTab(TabPage tab)
        {
            cmbCmpA = Ui.Combo(460); cmbCmpB = Ui.Combo(460);
            chkCmpIgnoreNoise = Ui.Check("忽略杂项（聊天、时间、冷却、迷雾、浏览记录等）", true);
            var c1 = new Card(null, "在游戏里做一件事前后各存一次档，拿来一比，就知道它改了存档的哪里。");
            c1.Add(Ui.Row("A（之前）", cmbCmpA, Ui.Btn("浏览…", () => BrowseCompareFile(cmbCmpA))), Ui.Row("B（之后）", cmbCmpB, Ui.Btn("浏览…", () => BrowseCompareFile(cmbCmpB))),
                   Ui.Line2(Ui.Primary("开始对比", RunCompare), chkCmpIgnoreNoise));
            lvCmp = new SmartList("变化:64", "位置:360*", "A（之前）:200", "B（之后）:200") { EmptyText = "选好两个存档，点【开始对比】", MultiSelect = true };
            var bar = new FilterBar(lvCmp, "搜位置、数值", 240).By("变化", 0);
            lblCmpSummary = Ui.Info();
            var pg = new VStack { BackColor = Ui.Page, Padding = new Padding(16, 4, 16, 14), Gap = 12 };
            pg.Add(c1); pg.AddFill(ListCard(lvCmp, bar, lblCmpSummary));
            Put(tab, pg);
            tab.Enter += (s, e) => FillCompareCombos();
        }

        // =========================================================================
        // 支持作者
        // =========================================================================
        private void BuildDonateTab(TabPage tab)
        {
            // 收款码只认编译时打包进 exe 的 donate_qr.png，不读外部文件，防止被人换图
            Image img = null;
            try
            {
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("donate_qr.png"))
                    if (s != null) img = Image.FromStream(new MemoryStream(ReadAllStream(s)));
            }
            catch { img = null; }
            var pic = new PictureBox { Size = new Size(300, 300), SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.White, Image = img };
            var c1 = new Card("请作者喝杯茶");
            c1.Add(Ui.Info("这个修改器免费使用。如果它帮到了你，可以扫下面的码请作者喝杯茶，完全自愿。\r\n修改器与《不问凡尘》官方无关，请支持正版游戏。"), Ui.Line2(pic),
                Ui.Note(img != null ? "这是马来西亚国家二维码（DuitNow），用 Touch 'n Go 或马来西亚任何银行 / 电子钱包 App 都能扫，谢谢支持！" : "（这个版本没有打包收款码）"));
            var c2 = new Card("怎么确认是原版");
            c2.Add(Ui.Info(string.Format("作者：{0}\r\n官方发布地址：{1}", AuthorName, OfficialUrl)), Ui.Note("只有从上面这个地址下载的才是原版。如果你是花钱买到的，或者这里的收款码、地址跟官方页面不一样，说明被人改过。"));
            var pg = new ScrollPage(); pg.Add(new Columns(430, 2).Add(c1, c2));
            Put(tab, pg);
        }

        // =========================================================================
        // 使用教程
        // =========================================================================
        private void BuildHelpTab(TabPage tab)
        {
            var pg = new ScrollPage();
            Action<string, string[]> sec = (title, kv) =>
            {
                var c = new Card(title) { Gap = 10 };
                for (int i = 0; i + 1 < kv.Length; i += 2)
                {
                    var k = new WrapLabel { Text = kv[i], Font = Ui.Bold, ForeColor = Ui.Ink };
                    var v = new WrapLabel { Text = kv[i + 1], Font = Ui.Base, ForeColor = Color.FromArgb(64, 76, 92) };
                    c.Add(new HelpRow(k, v));
                }
                pg.Add(c);
            };
            pg.Add(Ui.Info("这个工具直接修改《不问凡尘》的本地存档文件，不会注入游戏。每次写入前都会自动备份，改坏了可以随时还原。"));
            sec("上手", new[] {
                "① 关掉游戏", "最稳妥。游戏开着时，它下次自动存档可能会把你的修改覆盖掉。",
                "② 选一个存档", "在右上角【当前存档】里选。推荐手动存档（manual_xx），自动存档（auto）会被游戏轮流覆盖。",
                "③ 修改并写入", "左侧选一页，改完点绿色按钮。点一下就已经写入并备份好了，不需要再另外保存。",
                "④ 进游戏读档", "读取你刚才改的那个存档，就能看到效果。" });
            sec("怎么找东西", new[] {
                "找功能", "左上角的搜索框输入想改什么，例如「魔气」「复活」「灵石」，回车直接过去。",
                "列表排序", "点表头：第一下从小到大，第二下从大到小，第三下恢复原来的顺序。境界、品级、阶数都按高低排，不是按字排。",
                "列表搜索", "空格隔开几个词，全都符合才显示，例如「结丹 金」。名字可以打拼音首字母，例如 lsc。按 Esc 清空。",
                "列表筛选", "点「类型 ▾」这类按钮，可以同时勾几项，后面的数字是选了会剩多少。点【清除筛选】一次还原。",
                "看全文", "格子里的字显示不全时，鼠标停在上面。右键可以复制整行。中间的分隔处可以左右拖。" });
            sec("安全", new[] {
                "自动备份", "每次写入前，原存档会备份到【文档\\WorldApartSaveEditor_Backups】。第一次修改前的原档永久保留，另外保留最近 20 份。",
                "撤销", "右上角【撤销上一次修改】把存档退回到最近一次修改之前，可以连续点（只记这次打开修改器后的修改）。",
                "还原备份", "【存档操作 → 还原备份…】，选一个备份里的 gameworld.msgpack。",
                "只写一个存档", "只会写入右上角选中的那一个，不会动其他存档。",
                "游戏开着时", "左下角会显示「游戏正在运行」，写入会先提醒；写完要马上在游戏里读取这个存档。" });
            sec("各页说明", new[] {
                "任务进度", "主线、支线、红尘、奇遇做到哪了。蓝色的现在就能接，点一下看去哪里、找谁、选哪个选项；灰色的看右边还差什么条件；红色的是过了境界或当时选了别的分支，这个存档接不到了。奇遇的地点关了或只准本宗弟子进时，用「强行去接」把人送过去。",
                "NPC 编辑", "天赋槽、好感（满好感 500）、境界和寿元。已故的标红，可以复活并恢复生前关系。某人吃不了丹药、开悟助道 / 传功点不了时，用「复活与修复」里的修炼结算修复。标「固定天赋」的槽位是游戏设定，不能更换。",
                "同道 · 道侣 · 洞府", "同道有人数上限（炼气 3 / 筑基 5 / 结丹 10 / 元婴 15 / 化神 20），天赋要结为同道才生效；道侣是结缘关系。选【有专属结缘动画的女角色】能看进度和现在在哪；想看动画就只把好感写到 500，进游戏再结缘。",
                "果实 · 副产物 · 属性丹", "属性果实：哪种果实由哪条任务给、前置条件你满足没有、做到了哪一步。奇遇副产物和属性丹：吃了几颗、上限多少，可以补到背包、直接吃满，或当作没吃过重新吃。",
                "丹方图鉴", "哪些丹方还没收录、去哪里找；可以改药效词条和最佳品级，或直接补录。来源取自游戏配置，标「炼丹秘境」的在炼丹地图里找。",
                "本命法宝", "改温养次数（决定加多少生命和攻击）和祭炼。",
                "境界 · 属性", "只改主角境界时属性、寿元保持不变，适合高难度突破卡住时用。属性加成只增删一条叫「存档修改器」的，可以随时清除。",
                "存档对比", "想知道某件事改了存档哪里：做之前之后各存一次档，拿来一比。" });
            sec("常见问题", new[] {
                "改了没生效？", "确认改的是你在游戏里读取的那个存档；游戏开着时要重新读档。道途、天赋、装备的加成是游戏实时算的，这里看不到。",
                "「未验证」是什么？", "这类物品在你的存档里没出现过，无法保证格式一定对，添加前会提醒，出问题可以还原备份。",
                "魔气值不能改？", "要先在道途里学会魔修【吞魄入魔】。魔气到上限会走火入魔、进入【堕入魔界】结局，所以最多只能设到上限减 1。",
                "存档时间显示 1970 年？", "那是很早的版本造成的，在游戏里重新存一次档即可。",
                "游戏更新后", string.Format("这个版本按 Steam Build {0}（{1}）制作。游戏更新后左下角会提示，新增的物品、丹方不会出现在列表里，个别功能可能不准，改之前记得备份。", TargetSteamBuild, TargetGameDate) });
            Put(tab, pg);
        }

        // 教程里的一行：左边短标题，右边说明
        private class HelpRow : Panel, IMeasured
        {
            private readonly WrapLabel k, v;
            private const int KeyWidth = 170;
            public HelpRow(WrapLabel k, WrapLabel v) { this.k = k; this.v = v; Controls.Add(k); Controls.Add(v); Margin = new Padding(0); }
            private int TextWidth(int w) { return Math.Min(820, Math.Max(100, w - KeyWidth - 10)); }
            public int HeightFor(int w) { return Math.Max(k.HeightFor(KeyWidth), v.HeightFor(TextWidth(w))); }
            protected override void OnLayout(LayoutEventArgs e)
            {
                if (Ui.Hold) return;
                k.SetBounds(0, 0, KeyWidth, k.HeightFor(KeyWidth));
                int tw = TextWidth(Width);
                v.SetBounds(KeyWidth + 10, 0, tw, v.HeightFor(tw));
            }
        }
    }
}
