using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

// 界面基础件：和存档无关，只管「好看、好找、好用」。
//   Ui          颜色、字体、测量、常用小控件
//   VStack / HRow / Columns / Card / ScrollPage / ListDetail   自动排版（文字换行、窗口变宽变窄都会重排）
//   SmartList   点表头排序、支持筛选的列表
//   FilterBar   搜索 + 多选分类 + 勾选项 + 计数
//   PickField / PickerDialog   带搜索的选择框（代替几百项的下拉框）
namespace WorldApartSaveEditor
{
    public interface IMeasured { int HeightFor(int width); }

    public static class Ui
    {
        public static readonly Color Ink = Color.FromArgb(31, 41, 55);
        public static readonly Color Sub = Color.FromArgb(96, 108, 124);
        public static readonly Color Faint = Color.FromArgb(146, 156, 170);
        public static readonly Color Page = Color.FromArgb(243, 245, 248);
        public static readonly Color CardBack = Color.White;
        public static readonly Color Line = Color.FromArgb(222, 227, 234);
        public static readonly Color LineSoft = Color.FromArgb(237, 240, 244);
        public static readonly Color Side = Color.FromArgb(31, 43, 58);
        public static readonly Color SideHover = Color.FromArgb(45, 61, 81);
        public static readonly Color SideOn = Color.FromArgb(56, 76, 101);
        public static readonly Color Gold = Color.FromArgb(214, 173, 108);
        public static readonly Color Green = Color.FromArgb(30, 122, 84);
        public static readonly Color Accent = Color.FromArgb(38, 103, 178);
        public static readonly Color AccentSoft = Color.FromArgb(229, 239, 251);
        public static readonly Color Danger = Color.FromArgb(181, 64, 38);
        public static readonly Color Warn = Color.FromArgb(158, 92, 10);
        public static readonly Color InfoInk = Color.FromArgb(52, 76, 106);

        private const string Family = "Microsoft YaHei UI";
        public static readonly Font Base = new Font(Family, 9.5f);
        public static readonly Font Bold = new Font(Family, 9.5f, FontStyle.Bold);
        public static readonly Font Small = new Font(Family, 8.75f);
        public static readonly Font SmallBold = new Font(Family, 8.75f, FontStyle.Bold);
        public static readonly Font CardTitle = new Font(Family, 10.5f, FontStyle.Bold);
        public static readonly Font Heading = new Font(Family, 13f, FontStyle.Bold);
        public static readonly Font Title = new Font(Family, 15f, FontStyle.Bold);
        public static readonly Font Big = new Font(Family, 20f, FontStyle.Bold);

        // 建界面期间先不排版，建完统一排一次
        public static bool Hold;

        private static readonly MethodInfo getState = typeof(Control).GetMethod("GetState", BindingFlags.Instance | BindingFlags.NonPublic);
        // Control.Visible 在父页签没显示时也是 false，排版要看控件自己的设置
        public static bool Shown(Control c)
        {
            return getState == null ? c.Visible : (bool)getState.Invoke(c, new object[] { 2 });
        }

        public static int TextHeight(string text, Font font, int width)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            return TextRenderer.MeasureText(text, font, new Size(Math.Max(20, width), int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
        }

        public static int Measure(Control c, int width)
        {
            var m = c as IMeasured;
            return m != null ? m.HeightFor(width) : c.Height;
        }

        // 内容高度变了：从最外层的自动排版容器开始重排
        public static void Reflow(Control c)
        {
            if (Hold) return;
            Control top = null;
            for (var p = c.Parent; p != null; p = p.Parent)
            {
                if (p is IMeasured || p is ScrollPage) top = p;
                if (p is ScrollPage || p is TabPage) break;
            }
            if (top != null) top.PerformLayout();
        }

        public static GraphicsPath Round(Rectangle r, int rad)
        {
            int d = rad * 2;
            var p = new GraphicsPath();
            if (d <= 0 || r.Width <= d || r.Height <= d) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        public static void FillRound(Graphics g, Rectangle r, int rad, Color fill, Color? border)
        {
            var old = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var path = Round(new Rectangle(r.X, r.Y, r.Width - 1, r.Height - 1), rad))
            {
                using (var b = new SolidBrush(fill)) g.FillPath(b, path);
                if (border.HasValue) using (var p = new Pen(border.Value)) g.DrawPath(p, path);
            }
            g.SmoothingMode = old;
        }

        // ---- 常用小控件 ----
        public static FlatBtn Btn(string text, Action click, BtnKind kind = BtnKind.Normal)
        {
            var b = new FlatBtn { Text = text, Kind = kind };
            if (click != null) b.Click += (s, e) => click();
            return b;
        }
        public static FlatBtn Primary(string text, Action click) { return Btn(text, click, BtnKind.Primary); }
        public static FlatBtn DangerBtn(string text, Action click) { return Btn(text, click, BtnKind.Danger); }

        // 会自动换行的说明文字
        public static WrapLabel Note(string text) { return new WrapLabel { Text = text, ForeColor = Sub, Font = Small }; }
        public static WrapLabel Info(string text = "") { return new WrapLabel { Text = text, ForeColor = InfoInk, Font = Base }; }
        public static WrapLabel Head(string text) { return new WrapLabel { Text = text, ForeColor = Ink, Font = Heading }; }
        public static Label Tag(string text, int width = 0)
        {
            var l = new Label { Text = text, ForeColor = Sub, Font = Base, AutoSize = width == 0, UseMnemonic = false, TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(0) };
            if (width > 0) { l.Width = width; l.Height = 26; }
            return l;
        }
        public static NumericUpDown Num(int width, decimal min, decimal max, int decimals = 0)
        {
            return new NumericUpDown { Width = width, Minimum = min, Maximum = max, DecimalPlaces = decimals, Font = Base, BorderStyle = BorderStyle.FixedSingle, ThousandsSeparator = max >= 100000 && decimals == 0 };
        }
        public static ComboBox Combo(int width, params object[] items)
        {
            var c = new ComboBox { Width = width, DropDownStyle = ComboBoxStyle.DropDownList, Font = Base, MaxDropDownItems = 20 };
            if (items.Length > 0) { c.Items.AddRange(items); c.SelectedIndex = 0; }
            return c;
        }
        public static CheckBox Check(string text, bool on = false)
        {
            return new CheckBox { Text = text, Checked = on, AutoSize = true, Font = Base, ForeColor = Ink, UseMnemonic = false };
        }
        // 只读长文字（可以选中复制）
        public static TextBox Reader()
        {
            return new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None, BackColor = CardBack, ForeColor = Ink, Font = Base };
        }
        // 一行：左边固定宽度的名称，右边是控件
        public static HRow Row(string label, params Control[] cs)
        {
            var r = new HRow();
            r.Add(Tag(label, 104));
            r.Add(cs);
            return r;
        }
        public static HRow Line2(params Control[] cs) { var r = new HRow(); r.Add(cs); return r; }

        // 品质 / 品级 / 状态的小标签颜色
        public static Color BadgeColor(string t)
        {
            if (string.IsNullOrEmpty(t)) return Faint;
            if (t.Contains("红") || t.StartsWith("仙品") || t.StartsWith("神阶")) return Color.FromArgb(190, 45, 45);
            if (t.Contains("金") || t.StartsWith("极品") || t.StartsWith("天阶") || t.StartsWith("天品") || t.Contains("橙")) return Color.FromArgb(166, 110, 6);
            if (t.Contains("紫") || t.StartsWith("上品") || t.StartsWith("地阶") || t.StartsWith("地品")) return Color.FromArgb(122, 62, 172);
            if (t.Contains("蓝") || t.StartsWith("良品") || t.StartsWith("玄阶") || t.StartsWith("玄品")) return Color.FromArgb(35, 94, 176);
            if (t.StartsWith("未收录") || t.StartsWith("❗") || t.StartsWith("未学") || t.StartsWith("可接") || t.StartsWith("进行")) return Color.FromArgb(176, 88, 12);
            if (t.StartsWith("已收录") || t.StartsWith("已学") || t.StartsWith("已完成") || t.StartsWith("已验证") || t.StartsWith("已获得") || t.StartsWith("★") || t.Contains("绿") || t.StartsWith("凡品")) return Color.FromArgb(34, 122, 72);
            return Color.FromArgb(92, 104, 120);
        }
    }

    public enum BtnKind { Normal, Primary, Danger, Ghost, On }

    public class FlatBtn : Button
    {
        private BtnKind kind;
        private bool hover, down;
        public BtnKind Kind { get { return kind; } set { kind = value; Invalidate(); } }
        public Font LabelFont { get { return kind == BtnKind.Primary ? Ui.Bold : Ui.Base; } }
        public FlatBtn()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            FlatStyle = FlatStyle.Flat; Height = 32; UseMnemonic = false; Cursor = Cursors.Hand; Font = Ui.Base; Margin = new Padding(0);
        }
        protected override void OnTextChanged(EventArgs e)
        {
            base.OnTextChanged(e);
            Width = TextRenderer.MeasureText(Text, Ui.Bold, Size.Empty, TextFormatFlags.NoPrefix).Width + 22;
            Invalidate();
            Ui.Reflow(this);
        }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { down = true; Invalidate(); base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Cursor = Enabled ? Cursors.Hand : Cursors.Default; Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Color back = Parent != null ? Parent.BackColor : Ui.Page;
            e.Graphics.Clear(back);
            if (!Enabled && kind == BtnKind.Ghost) return;   // 用不上时不显示，但位置留着
            Color fill = Color.White, ink = Ui.Ink, border = Color.FromArgb(200, 208, 219);
            bool solid = kind == BtnKind.Primary || kind == BtnKind.Danger;
            if (!Enabled) { fill = Color.FromArgb(238, 240, 243); ink = Color.FromArgb(158, 166, 177); border = Color.FromArgb(224, 228, 233); }
            else if (solid)
            {
                Color f = kind == BtnKind.Primary ? Ui.Green : Ui.Danger;
                fill = down ? ControlPaint.Dark(f, 0.02f) : hover ? ControlPaint.Light(f, 0.18f) : f;
                ink = Color.White; border = fill;
            }
            else if (kind == BtnKind.On) { fill = hover ? Color.FromArgb(214, 230, 249) : Ui.AccentSoft; border = Ui.Accent; ink = Ui.Accent; }
            else if (kind == BtnKind.Ghost) { fill = hover ? Ui.AccentSoft : back; border = fill; ink = Ui.Accent; }
            else if (down) { fill = Color.FromArgb(213, 228, 246); border = Ui.Accent; }
            else if (hover) { fill = Ui.AccentSoft; border = Ui.Accent; }
            Ui.FillRound(e.Graphics, ClientRectangle, 5, fill, border);
            if (Focused && ShowFocusCues) Ui.FillRound(e.Graphics, new Rectangle(2, 2, Width - 4, Height - 4), 4, fill, solid ? Color.White : Ui.Accent);
            TextRenderer.DrawText(e.Graphics, Text, LabelFont, ClientRectangle, ink, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }

    // 宽度由容器决定、高度跟着文字走的标签；空文字不占地方
    public class WrapLabel : Label, IMeasured
    {
        public WrapLabel() { AutoSize = false; UseMnemonic = false; Margin = new Padding(0); }
        public int HeightFor(int width) { return Text.Length == 0 ? 0 : Ui.TextHeight(Text, Font, width) + 2; }
        protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); Ui.Reflow(this); }
        protected override void OnFontChanged(EventArgs e) { base.OnFontChanged(e); Ui.Reflow(this); }
        protected override void OnPaint(PaintEventArgs e) { TextRenderer.DrawText(e.Graphics, Text, Font, new Rectangle(-3, 0, Width + 6, Height), ForeColor, TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix); }
    }

    // 从上到下排列，子控件和容器一样宽；FillChild 吃掉剩下的高度
    public class VStack : Panel, IMeasured
    {
        public int Gap = 8;
        public Control FillChild;
        private bool busy;
        public VStack() { DoubleBuffered = true; Margin = new Padding(0); }
        protected virtual int HeadHeight(int innerWidth) { return 0; }
        public VStack Add(params Control[] cs) { Controls.AddRange(cs); return this; }
        public VStack AddFill(Control c) { FillChild = c; Controls.Add(c); return this; }
        private static bool Counts(Control c, int h) { return !(c is WrapLabel) || h > 0; }
        public int HeightFor(int width)
        {
            int iw = Math.Max(20, width - Padding.Horizontal), h = Padding.Vertical, n = 0;
            int hd = HeadHeight(iw);
            if (hd > 0) h += hd;
            foreach (Control c in Controls)
            {
                if (!Ui.Shown(c)) continue;
                int ch = c == FillChild ? Math.Max(c.MinimumSize.Height, 160) : Ui.Measure(c, iw);
                if (!Counts(c, ch)) continue;
                h += ch; n++;
            }
            return h + Math.Max(0, n - 1) * Gap;
        }
        protected override void OnLayout(LayoutEventArgs e)
        {
            if (Ui.Hold || busy) return;
            busy = true;
            try
            {
                int iw = Math.Max(20, ClientSize.Width - Padding.Horizontal), y = Padding.Top + HeadHeight(iw);
                int rest = 0;
                if (FillChild != null)
                {
                    int used = Padding.Vertical + HeadHeight(iw), n = 0;
                    foreach (Control c in Controls) { if (!Ui.Shown(c)) continue; if (c == FillChild) { n++; continue; } int ch = Ui.Measure(c, iw); if (!Counts(c, ch)) continue; used += ch; n++; }
                    rest = Math.Max(Math.Max(60, FillChild.MinimumSize.Height), ClientSize.Height - used - Math.Max(0, n - 1) * Gap);
                }
                foreach (Control c in Controls)
                {
                    if (!Ui.Shown(c)) continue;
                    int ch = c == FillChild ? rest : Ui.Measure(c, iw);
                    c.SetBounds(Padding.Left, y, iw, ch);
                    if (c is IMeasured) c.PerformLayout();
                    if (Counts(c, ch)) y += ch + Gap;
                }
            }
            finally { busy = false; }
            if (e != null && e.AffectedProperty == "Visible") Ui.Reflow(this);
        }
    }

    // 白底圆角卡片，可以带标题和一句说明
    public class Card : VStack
    {
        private string title, hint;
        private Color titleColor = Ui.Ink;
        public string Title { get { return title; } set { if (title == value) return; title = value; Invalidate(); Ui.Reflow(this); } }
        public string Hint { get { return hint; } set { if (hint == value) return; hint = value; Invalidate(); Ui.Reflow(this); } }
        public Color TitleColor { get { return titleColor; } set { titleColor = value; Invalidate(); } }
        public Card(string title = null, string hint = null)
        {
            this.title = title; this.hint = hint;
            BackColor = Ui.CardBack; Padding = new Padding(16, 14, 16, 14); Gap = 9;
            ResizeRedraw = true;
        }
        protected override int HeadHeight(int iw)
        {
            int h = 0;
            if (!string.IsNullOrEmpty(title)) h += Ui.TextHeight(title, Ui.CardTitle, iw) + 8;
            if (!string.IsNullOrEmpty(hint)) h += Ui.TextHeight(hint, Ui.Small, iw) + 8;
            return h;
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(Parent != null ? Parent.BackColor : Ui.Page);
            Ui.FillRound(e.Graphics, ClientRectangle, 7, BackColor, Ui.Line);
            int iw = Width - Padding.Horizontal, y = Padding.Top;
            if (!string.IsNullOrEmpty(title))
            {
                int h = Ui.TextHeight(title, Ui.CardTitle, iw);
                TextRenderer.DrawText(e.Graphics, title, Ui.CardTitle, new Rectangle(Padding.Left - 3, y, iw + 6, h), titleColor, TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                y += h + 6;
            }
            if (!string.IsNullOrEmpty(hint))
                TextRenderer.DrawText(e.Graphics, hint, Ui.Small, new Rectangle(Padding.Left - 2, y, iw + 4, Height), Ui.Sub, TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
        }
    }

    // 从左到右排列，放不下就换行；Stretch 指定的控件占满这一行剩余宽度
    public class HRow : Panel, IMeasured
    {
        public int Gap = 8, RowGap = 6;
        public Control Stretch;
        public bool AlignRight;
        private bool busy;
        public HRow() { DoubleBuffered = true; Margin = new Padding(0); }
        public HRow Add(params Control[] cs) { Controls.AddRange(cs); return this; }
        public HRow AddStretch(Control c) { Stretch = c; Controls.Add(c); return this; }
        private readonly Dictionary<Control, KeyValuePair<int, int>> squeezed = new Dictionary<Control, KeyValuePair<int, int>>();   // 控件 → 压缩后的宽度、原来的宽度
        private int WidthOf(Control c)
        {
            if (c.AutoSize) return c.PreferredSize.Width;
            KeyValuePair<int, int> q;
            return squeezed.TryGetValue(c, out q) && q.Key == c.Width ? q.Value : c.Width;
        }
        private int Arrange(int width, bool apply)
        {
            int y = 0, i = 0;
            var vis = Controls.Cast<Control>().Where(Ui.Shown).ToList();
            while (i < vis.Count)
            {
                int x = 0, j = i;
                while (j < vis.Count)
                {
                    int w = vis[j] == Stretch ? Math.Max(120, vis[j].MinimumSize.Width) : WidthOf(vis[j]);
                    if (j > i && x + w > width) break;
                    x += w + Gap; j++;
                }
                int spare = Math.Max(0, width - (x - Gap)), rowH = 0;
                var ws = new int[j - i]; var hs = new int[j - i];
                for (int k = i; k < j; k++)
                {
                    int w = vis[k] == Stretch ? Math.Max(120, vis[k].MinimumSize.Width) + spare : WidthOf(vis[k]);
                    ws[k - i] = Math.Min(w, Math.Max(40, width));
                    hs[k - i] = vis[k].AutoSize ? vis[k].PreferredSize.Height : Ui.Measure(vis[k], ws[k - i]);
                    rowH = Math.Max(rowH, hs[k - i]);
                }
                if (apply)
                {
                    int px = AlignRight ? spare : 0;
                    for (int k = i; k < j; k++)
                    {
                        int full = vis[k] == Stretch ? 0 : WidthOf(vis[k]);
                        if (full > ws[k - i]) squeezed[vis[k]] = new KeyValuePair<int, int>(ws[k - i], full); else squeezed.Remove(vis[k]);
                        vis[k].SetBounds(px, y + (rowH - hs[k - i]) / 2, ws[k - i], hs[k - i]);
                        if (vis[k] is IMeasured) vis[k].PerformLayout();
                        px += ws[k - i] + Gap;
                    }
                }
                y += rowH + RowGap;
                i = j;
            }
            return Math.Max(0, y - RowGap);
        }
        public int HeightFor(int width) { return Arrange(width, false); }
        protected override void OnLayout(LayoutEventArgs e)
        {
            if (Ui.Hold || busy) return;
            if (ClientSize.Width < 60) return;
            busy = true;
            try { Arrange(ClientSize.Width, true); } finally { busy = false; }
            if (e != null && e.AffectedProperty == "Visible") Ui.Reflow(this);
        }
    }

    // 响应式多列：每列至少 MinColumn 宽，卡片依次放进当前最矮的一列
    public class Columns : Panel, IMeasured
    {
        public int MinColumn, MaxColumns, Gap = 12;
        public bool EqualRows;   // 同一行的卡片一样高
        private bool busy;
        public Columns(int minColumn, int maxColumns) { MinColumn = minColumn; MaxColumns = maxColumns; DoubleBuffered = true; Margin = new Padding(0); }
        public Columns Add(params Control[] cs) { Controls.AddRange(cs); return this; }
        private int Arrange(int width, bool apply)
        {
            var vis = Controls.Cast<Control>().Where(Ui.Shown).ToList();
            if (vis.Count == 0) return 0;
            int n = Math.Max(1, Math.Min(Math.Min(MaxColumns, vis.Count), (width + Gap) / (MinColumn + Gap)));
            int cw = (width - Gap * (n - 1)) / n;
            var ys = new int[n];
            for (int i = 0; i < vis.Count; i++)
            {
                int h = Ui.Measure(vis[i], cw), col;
                if (EqualRows)
                {
                    col = i % n;
                    if (col == 0) { int m = ys.Max(); for (int k = 0; k < n; k++) ys[k] = m; }
                    for (int k = i - col; k < Math.Min(vis.Count, i - col + n); k++) h = Math.Max(h, Ui.Measure(vis[k], cw));
                }
                else { col = 0; for (int k = 1; k < n; k++) if (ys[k] < ys[col]) col = k; }
                if (apply) { vis[i].SetBounds(col * (cw + Gap), ys[col], cw, h); if (vis[i] is IMeasured) vis[i].PerformLayout(); }
                ys[col] += h + Gap;
            }
            return ys.Max() - Gap;
        }
        public int HeightFor(int width) { return Arrange(width, false); }
        protected override void OnLayout(LayoutEventArgs e)
        {
            if (Ui.Hold || busy) return;
            if (ClientSize.Width < 60) return;
            busy = true;
            try { Arrange(ClientSize.Width, true); } finally { busy = false; }
            if (e != null && e.AffectedProperty == "Visible") Ui.Reflow(this);
        }
    }

    // 整页滚动：里面放一个 VStack
    public class ScrollPage : Panel
    {
        public readonly VStack Body = new VStack { Gap = 12 };
        private bool busy;
        public ScrollPage()
        {
            AutoScroll = true; DoubleBuffered = true; BackColor = Ui.Page; Dock = DockStyle.Fill;
            Body.BackColor = Ui.Page; Body.Padding = new Padding(16, 4, 12, 20);
            Controls.Add(Body);
        }
        public ScrollPage Add(params Control[] cs) { Body.Add(cs); return this; }
        protected override void OnLayout(LayoutEventArgs e)
        {
            if (Ui.Hold || busy) return;
            busy = true;
            try
            {
                int w = Math.Max(300, Width);
                if (Body.HeightFor(w) > Height) w = Math.Max(300, Width - SystemInformation.VerticalScrollBarWidth);   // 放不下才给滚动条留位置
                Body.SetBounds(AutoScrollPosition.X, AutoScrollPosition.Y, w, Body.HeightFor(w));
                Body.PerformLayout();
                base.OnLayout(e);
            }
            finally { busy = false; }
        }
        // 点到里面的控件时不要自动跳滚动位置
        protected override Point ScrollToControl(Control activeControl) { return DisplayRectangle.Location; }
    }

    // 左列表 + 右详情，中间可以拖
    public class ListDetail : Panel
    {
        private readonly Control left, right;
        private int rightWidth;
        private readonly double maxShare;
        private int dragFrom = -1, dragWidth;
        public ListDetail(Control left, Control right, int rightWidth, double maxShare = 0.6)
        {
            this.left = left; this.right = right; this.rightWidth = rightWidth; this.maxShare = maxShare;
            DoubleBuffered = true; BackColor = Ui.Page; Dock = DockStyle.Fill; Padding = new Padding(16, 4, 16, 14);
            Controls.Add(left); Controls.Add(right);
            Cursor = Cursors.VSplit;
            left.Cursor = right.Cursor = Cursors.Default;
        }
        protected override void OnLayout(LayoutEventArgs e)
        {
            if (Ui.Hold) return;
            int w = ClientSize.Width - Padding.Horizontal, h = ClientSize.Height - Padding.Vertical;
            if (w < 100 || h < 50) return;
            int rw = Math.Max(300, Math.Min(rightWidth, (int)(w * maxShare)));
            left.SetBounds(Padding.Left, Padding.Top, w - rw - 10, h);
            right.SetBounds(Padding.Left + w - rw, Padding.Top, rw, h);
        }
        protected override void OnMouseDown(MouseEventArgs e) { dragFrom = e.X; dragWidth = right.Width; base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { dragFrom = -1; base.OnMouseUp(e); }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            if (dragFrom >= 0) { rightWidth = Math.Max(300, dragWidth + dragFrom - e.X); PerformLayout(); }
            base.OnMouseMove(e);
        }
    }

    // 不显示页签头的 TabControl，由导航或分段按钮切换
    public class HeadlessTabs : TabControl
    {
        public HeadlessTabs() { Dock = DockStyle.Fill; Multiline = true; SizeMode = TabSizeMode.Fixed; ItemSize = new Size(1, 1); }   // 多行 = 不出现左右翻页箭头
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x1328 && !DesignMode) { m.Result = (IntPtr)1; return; }   // TCM_ADJUSTRECT
            base.WndProc(ref m);
        }
        protected override void OnKeyDown(KeyEventArgs e) { if (e.Control && e.KeyCode == Keys.Tab) return; base.OnKeyDown(e); }
    }

    // 分段按钮：页内子页切换，或当单选筛选用
    public class SegBar : Control, IMeasured
    {
        private readonly List<string> items = new List<string>();
        private readonly List<Rectangle> rects = new List<Rectangle>();
        private int selected, hover = -1;
        private readonly bool underline;
        public event EventHandler Changed;
        public SegBar(bool underline = false)
        {
            this.underline = underline;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Font = Ui.Base; Height = underline ? 38 : 30; Margin = new Padding(0); BackColor = underline ? Ui.Page : Ui.CardBack;
        }
        public void SetItems(IEnumerable<string> src) { items.Clear(); items.AddRange(src); Place(Math.Max(Width, 50)); Invalidate(); }
        public int Selected { get { return selected; } set { if (selected == value) return; selected = value; Invalidate(); if (Changed != null) Changed(this, EventArgs.Empty); } }
        private int Place(int width)
        {
            rects.Clear();
            int x = 0, y = 0, h = underline ? 34 : 28;
            foreach (var t in items)
            {
                int w = TextRenderer.MeasureText(t, Ui.Bold, Size.Empty, TextFormatFlags.NoPrefix).Width + (underline ? 14 : 16);
                if (x > 0 && x + w > width) { x = 0; y += h + 4; }
                rects.Add(new Rectangle(x, y, w, h));
                x += w + (underline ? 10 : 6);
            }
            return y + h + 2;
        }
        public int HeightFor(int width) { return Place(width); }
        protected override void OnMouseMove(MouseEventArgs e) { int i = rects.FindIndex(r => r.Contains(e.Location)); if (i != hover) { hover = i; Cursor = i >= 0 ? Cursors.Hand : Cursors.Default; Invalidate(); } base.OnMouseMove(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = -1; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { int i = rects.FindIndex(r => r.Contains(e.Location)); if (i >= 0) Selected = i; base.OnMouseDown(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Place(Width);
            e.Graphics.Clear(Parent != null ? Parent.BackColor : BackColor);
            if (underline) using (var p = new Pen(Ui.Line)) e.Graphics.DrawLine(p, 0, Height - 3, Width, Height - 3);
            for (int i = 0; i < items.Count; i++)
            {
                bool on = i == selected; var r = rects[i];
                if (underline) { if (on) using (var b = new SolidBrush(Ui.Accent)) e.Graphics.FillRectangle(b, r.X, Height - 5, r.Width, 3); }
                else Ui.FillRound(e.Graphics, r, 13, on ? Ui.Accent : hover == i ? Ui.AccentSoft : Color.FromArgb(241, 244, 248), on ? Ui.Accent : (Color?)Ui.Line);
                Color ink = underline ? (on ? Ui.Accent : hover == i ? Ui.Ink : Ui.Sub) : (on ? Color.White : Ui.Ink);
                TextRenderer.DrawText(e.Graphics, items[i], on ? Ui.Bold : Ui.Base, r, ink, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            }
        }
        // 把一个下拉框的选项铺成一排按钮（下拉框本身藏起来，逻辑照旧）
        public static SegBar For(ComboBox model)
        {
            var s = new SegBar();
            model.Visible = false;
            s.Controls.Add(model);
            s.SetItems(model.Items.Cast<object>().Select(x => x.ToString()));
            s.selected = Math.Max(0, model.SelectedIndex);
            s.Changed += (o, e) => { if (model.SelectedIndex != s.selected) model.SelectedIndex = s.selected; };
            model.SelectedIndexChanged += (o, e) => { s.selected = model.SelectedIndex; s.Invalidate(); };
            return s;
        }
    }

    // =========================================================================
    // 排序：把单元格文字变成能比较的值
    // =========================================================================
    public struct SortKey
    {
        public int Class;      // 0 数字 / 已知等级   1 文字   2 空
        public double Num;
        public string Text;
        private static readonly Dictionary<string, double> known = new Dictionary<string, double>();
        private static readonly CompareInfo zh = CultureInfo.GetCultureInfo("zh-CN").CompareInfo;
        public static void Know(string text, double order) { known[text] = order; }
        public static void KnowAll(params string[] texts) { for (int i = 0; i < texts.Length; i++) known[texts[i]] = i; }

        public static SortKey Of(string s)
        {
            s = (s ?? "").Trim();
            var k = new SortKey { Text = s };
            if (s.Length == 0 || s == "—" || s == "?" || s == "-") { k.Class = 2; return k; }
            double v;
            if (known.TryGetValue(s, out v)) { k.Num = v; return k; }
            if (s == "无上限" || s == "不限") { k.Num = double.MaxValue; return k; }
            int i = 0; if (s[0] == '-' || s[0] == '+') i = 1;
            int st = i;
            while (i < s.Length && (char.IsDigit(s[i]) || ((s[i] == ',' || s[i] == '.') && i > st))) i++;
            if (i > st && double.TryParse(s.Substring(0, i).Replace(",", ""), NumberStyles.Float, CultureInfo.InvariantCulture, out v)) { k.Num = v; return k; }
            // 「筑基期·自动」「★ 当前」这类：按最长的已知前缀
            for (int n = Math.Min(s.Length - 1, 9); n >= 2; n--) if (known.TryGetValue(s.Substring(0, n), out v)) { k.Num = v; return k; }
            k.Class = 1;
            if (s.Any(char.IsDigit)) k.Text = System.Text.RegularExpressions.Regex.Replace(s, @"\d+", m => m.Value.PadLeft(9, '0'));
            return k;
        }
        public static int Compare(SortKey a, SortKey b, bool desc)
        {
            if (a.Class == 2 || b.Class == 2) return a.Class == b.Class ? 0 : a.Class == 2 ? 1 : -1;   // 空的永远放最后
            int r = a.Class != b.Class ? a.Class.CompareTo(b.Class) : 0;
            if (r == 0 && a.Class == 0) r = a.Num.CompareTo(b.Num);
            if (r == 0) r = zh.Compare(a.Text, b.Text);
            return desc ? -r : r;
        }
    }

    // 拼音首字母：靠系统的拼音排序，找出字落在哪两个声母之间
    public static class Pinyin
    {
        private static readonly CompareInfo zh = CultureInfo.GetCultureInfo("zh-CN").CompareInfo;
        private const string Letters = "abcdefghjklmnopqrstwxyz";
        private const string Bounds = "吖八嚓咑妸发旮铪丌咔垃嘸拏噢妑七呥仨他屲夕丫帀";
        private static readonly Dictionary<char, char> cache = new Dictionary<char, char>();
        public static char Initial(char c)
        {
            if (c < 0x4e00 || c > 0x9fff) return char.ToLowerInvariant(c);
            char r;
            if (cache.TryGetValue(c, out r)) return r;
            r = 'a';
            string s = c.ToString();
            for (int i = 0; i < Bounds.Length; i++) if (zh.Compare(s, Bounds.Substring(i, 1)) >= 0) r = Letters[i]; else break;
            return cache[c] = r;
        }
        public static string Initials(string s) { var sb = new StringBuilder(s.Length); foreach (char c in s) sb.Append(Initial(c)); return sb.ToString(); }
    }

    // =========================================================================
    // 列表：点表头排序（升序 → 降序 → 恢复原顺序），支持外部筛选
    //   原来的刷新代码不用改：BeginUpdate / Items.Clear / Items.Add / EndUpdate 之后自动套用筛选和排序，选中项和滚动位置也会保留
    // =========================================================================
    public class SmartList : ListView
    {
        private class ColSpec { public int Width; public bool Fill, Badge; }
        private readonly List<ColSpec> specs = new List<ColSpec>();
        private List<ListViewItem> all = new List<ListViewItem>();
        private int sortCol = -1, updating;
        private bool sortDesc, muted;
        private object[] keepKeys;
        private object keepTop;
        private ListViewItem hoverItem;
        private readonly ToolTip tip = new ToolTip { InitialDelay = 350, ReshowDelay = 80, AutoPopDelay = 20000 };
        private string tipText = "";
        private readonly ImageList rowSizer;

        public Func<ListViewItem, bool> Filter;
        public Func<ListViewItem, object> KeyOf = DefaultKey;
        public Func<ListViewItem, int, string> SortText;     // 某列要按别的内容排时用；返回 null = 按显示的文字
        public string EmptyText = "没有内容";
        public event EventHandler ViewChanged;               // 重新筛选 / 排序 / 刷新之后

        public SmartList(params string[] cols)
        {
            View = View.Details; FullRowSelect = true; HideSelection = false; MultiSelect = false; GridLines = false;
            BorderStyle = BorderStyle.None; OwnerDraw = true; DoubleBuffered = true; Font = Ui.Base; BackColor = Color.White; ForeColor = Ui.Ink;
            AllowColumnReorder = false; ShowItemToolTips = false; MinimumSize = new Size(0, 120);
            rowSizer = new ImageList { ImageSize = new Size(1, 30) };   // 用图片高度撑开行高
            SmallImageList = rowSizer;
            // 写法：「名称:120」；后缀 * = 占满剩余宽度，> = 右对齐，# = 彩色小标签
            foreach (var c in cols)
            {
                int k = c.LastIndexOf(':');
                string opt = c.Substring(k + 1);
                var sp = new ColSpec { Fill = opt.Contains("*"), Badge = opt.Contains("#"), Width = int.Parse(new string(opt.Where(char.IsDigit).ToArray())) };
                specs.Add(sp);
                Columns.Add(new ColumnHeader { Text = c.Substring(0, k), Width = sp.Width, TextAlign = opt.Contains(">") ? HorizontalAlignment.Right : HorizontalAlignment.Left });
            }
            var menu = new ContextMenuStrip();
            menu.Items.Add("复制选中的行", null, (s, e) => CopyRows());
            menu.Items.Add("恢复原来的顺序", null, (s, e) => SortBy(-1, false));
            menu.Opening += (s, e) => { menu.Items[0].Enabled = SelectedItems.Count > 0; menu.Items[1].Enabled = sortCol >= 0; };
            ContextMenuStrip = menu;
        }

        private static object DefaultKey(ListViewItem it)
        {
            var la = it.Tag as long[]; if (la != null && la.Length > 0) return la[0];
            var oa = it.Tag as object[]; if (oa != null && oa.Length > 1) return oa[0] + ":" + oa[1];
            return it.Tag;
        }

        // 全部行（包括被筛掉的）
        public List<ListViewItem> AllItems { get { return all; } }

        public new void BeginUpdate()
        {
            if (updating++ == 0)
            {
                keepKeys = SelectedItems.Cast<ListViewItem>().Select(KeyOf).ToArray();
                keepTop = null;
                try { if (IsHandleCreated && TopItem != null && TopItem.Index > 0) keepTop = KeyOf(TopItem); } catch { }
            }
            base.BeginUpdate();
        }

        public new void EndUpdate()
        {
            if (updating > 0 && --updating == 0)
            {
                // 批量更新时 WinForms 把新加的行先缓存着，读一下 Count 才会真正放进 Items
                int n = Items.Count;
                all = new List<ListViewItem>(n);
                foreach (ListViewItem it in Items) all.Add(it);
                foreach (var it in all) it.UseItemStyleForSubItems = true;
                Rebuild();
                if (SelectedItems.Count == 0 && keepKeys != null && keepKeys.Length > 0)
                {
                    var set = new HashSet<object>(keepKeys.Where(k => k != null));
                    foreach (ListViewItem it in Items) { var k = KeyOf(it); if (k != null && set.Contains(k)) it.Selected = true; }
                }
                if (keepTop != null) ScrollTo(keepTop);
            }
            base.EndUpdate();
            FitColumns();
        }

        private void ScrollTo(object key)
        {
            foreach (ListViewItem it in Items) if (key.Equals(KeyOf(it))) { try { TopItem = it; } catch { } break; }
        }

        // 筛选条件变了：重新算显示哪些行
        public void Apply()
        {
            if (updating > 0) return;
            base.BeginUpdate();
            Rebuild();
            base.EndUpdate();
            FitColumns();
        }

        private string CellSort(ListViewItem it, int col)
        {
            if (SortText != null) { var t = SortText(it, col); if (t != null) return t; }
            return col < it.SubItems.Count ? it.SubItems[col].Text : "";
        }

        private void Rebuild()
        {
            IEnumerable<ListViewItem> q = all;
            if (Filter != null) q = q.Where(Filter);
            var view = q.ToList();
            if (sortCol >= 0)
            {
                var keyed = view.Select((it, i) => new { it, i, k = SortKey.Of(CellSort(it, sortCol)) }).ToList();
                keyed.Sort((a, b) => { int r = SortKey.Compare(a.k, b.k, sortDesc); return r != 0 ? r : a.i.CompareTo(b.i); });
                view = keyed.Select(x => x.it).ToList();
            }
            if (!(view.Count == Items.Count && view.SequenceEqual(Items.Cast<ListViewItem>())))
            {
                muted = true;
                try
                {
                    var sel = new HashSet<ListViewItem>(Items.Cast<ListViewItem>().Where(x => x.Selected));   // 窗口还没显示时 SelectedItems 是空的
                    var chk = CheckBoxes ? new HashSet<ListViewItem>(Items.Cast<ListViewItem>().Where(x => x.Checked)) : null;
                    var foc = FocusedItem;
                    Items.Clear();
                    Items.AddRange(view.ToArray());
                    if (Items.Count != view.Count) throw new InvalidOperationException("列表行数不对");   // 同上：读 Count 让缓存的行落地
                    foreach (var it in view)
                    {
                        if (it.Selected != sel.Contains(it)) it.Selected = sel.Contains(it);
                        if (chk != null && it.Checked != chk.Contains(it)) it.Checked = chk.Contains(it);
                    }
                    if (foc != null && foc.ListView == this) foc.Focused = true;
                }
                finally { muted = false; }
            }
            if (ViewChanged != null) ViewChanged(this, EventArgs.Empty);
            Invalidate();
        }

        public void SortBy(int col, bool desc)
        {
            sortCol = col; sortDesc = desc;
            Apply();
            if (IsHandleCreated) InvalidateHeader();
            if (SelectedItems.Count > 0) SelectedItems[0].EnsureVisible(); else if (Items.Count > 0) Items[0].EnsureVisible();
        }

        protected override void OnColumnClick(ColumnClickEventArgs e)
        {
            base.OnColumnClick(e);
            if (e.Column != sortCol) SortBy(e.Column, false);
            else if (!sortDesc) SortBy(e.Column, true);
            else SortBy(-1, false);
        }
        protected override void OnSelectedIndexChanged(EventArgs e) { if (!muted) base.OnSelectedIndexChanged(e); }
        protected override void OnItemSelectionChanged(ListViewItemSelectionChangedEventArgs e) { if (!muted) base.OnItemSelectionChanged(e); }
        protected override void OnItemCheck(ItemCheckEventArgs e) { if (!muted) base.OnItemCheck(e); }
        protected override void OnItemChecked(ItemCheckedEventArgs e) { if (!muted) base.OnItemChecked(e); }

        private void CopyRows()
        {
            var lines = SelectedItems.Cast<ListViewItem>().Select(it => string.Join("\t", it.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(x => x.Text)));
            try { Clipboard.SetText(string.Join("\r\n", lines)); } catch { }
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.Control && e.KeyCode == Keys.C && SelectedItems.Count > 0) CopyRows();
            if (e.Control && e.KeyCode == Keys.A && MultiSelect) { base.BeginUpdate(); foreach (ListViewItem it in Items) it.Selected = true; base.EndUpdate(); }
            base.OnKeyDown(e);
        }

        // ---- 外观 ----
        private bool fitting;
        public void FitColumns()
        {
            if (fitting || !IsHandleCreated || ClientSize.Width < 80) return;
            fitting = true;
            try
            {
                int fixedW = 0, fills = 0;
                for (int i = 0; i < specs.Count; i++) if (specs[i].Fill) fills++; else fixedW += Columns[i].Width;
                if (fills == 0) return;
                int fillBase = specs.Where(s => s.Fill).Sum(s => s.Width), spare = ClientSize.Width - fixedW - 1;
                for (int i = 0; i < specs.Count; i++)
                    if (specs[i].Fill)
                    {
                        int w = Math.Max(specs[i].Width * 6 / 10, spare * specs[i].Width / fillBase);   // 不够宽时最多缩到六成，再不够才横向滚动
                        if (Columns[i].Width != w) Columns[i].Width = w;
                    }
            }
            finally { fitting = false; }
        }
        protected override void OnClientSizeChanged(EventArgs e) { base.OnClientSizeChanged(e); FitColumns(); }
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            var h = SendMessage(Handle, 0x101F, IntPtr.Zero, IntPtr.Zero);   // LVM_GETHEADER
            if (h != IntPtr.Zero) SetWindowTheme(h, "", "");
            if (IsHandleCreated) BeginInvoke(new Action(FitColumns));
        }
        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowTheme(IntPtr h, string app, string id);
        [DllImport("user32.dll")] private static extern bool InvalidateRect(IntPtr h, IntPtr r, bool erase);
        private void InvalidateHeader() { var h = SendMessage(Handle, 0x101F, IntPtr.Zero, IntPtr.Zero); if (h != IntPtr.Zero) InvalidateRect(h, IntPtr.Zero, true); }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
        {
            var g = e.Graphics; var r = e.Bounds;
            using (var b = new SolidBrush(Color.FromArgb(247, 249, 251))) g.FillRectangle(b, r);
            using (var p = new Pen(Ui.Line)) { g.DrawLine(p, r.Left, r.Bottom - 1, r.Right, r.Bottom - 1); g.DrawLine(p, r.Right - 1, r.Top + 6, r.Right - 1, r.Bottom - 7); }
            bool on = e.ColumnIndex == sortCol;
            var tr = new Rectangle(r.X + 5, r.Y, r.Width - 9 - (on ? 11 : 0), r.Height);
            var fl = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | (e.Header.TextAlign == HorizontalAlignment.Right ? TextFormatFlags.Right : TextFormatFlags.Left);
            TextRenderer.DrawText(g, e.Header.Text, on ? Ui.SmallBold : Ui.Small, tr, on ? Ui.Accent : Ui.Sub, fl);
            if (on)
            {
                int cx = r.Right - 11, cy = r.Y + r.Height / 2;
                var pts = sortDesc ? new[] { new Point(cx - 4, cy - 2), new Point(cx + 4, cy - 2), new Point(cx, cy + 3) } : new[] { new Point(cx - 4, cy + 2), new Point(cx + 4, cy + 2), new Point(cx, cy - 3) };
                using (var b = new SolidBrush(Ui.Accent)) g.FillPolygon(b, pts);
            }
        }
        protected override void OnDrawItem(DrawListViewItemEventArgs e) { }
        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            var g = e.Graphics; var it = e.Item; var r = e.Bounds;
            if (e.ColumnIndex == 0) r.Width = Columns[0].Width;
            Color bg = it.Selected ? Color.FromArgb(214, 230, 249) : it.BackColor.ToArgb() != BackColor.ToArgb() ? it.BackColor : it == hoverItem ? Color.FromArgb(244, 248, 253) : BackColor;
            if (!Enabled) bg = Color.FromArgb(249, 250, 251);
            using (var b = new SolidBrush(bg)) g.FillRectangle(b, r);
            using (var p = new Pen(Ui.LineSoft)) g.DrawLine(p, r.Left, r.Bottom - 1, r.Right, r.Bottom - 1);
            if (it.Selected && e.ColumnIndex == 0) using (var b = new SolidBrush(Ui.Accent)) g.FillRectangle(b, r.X, r.Y, 3, r.Height - 1);
            string t = e.SubItem.Text;
            int left = r.X + 6;
            if (e.ColumnIndex == 0 && CheckBoxes)
            {
                CheckBoxRenderer.DrawCheckBox(g, new Point(r.X + 5, r.Y + (r.Height - 14) / 2), it.Checked ? System.Windows.Forms.VisualStyles.CheckBoxState.CheckedNormal : System.Windows.Forms.VisualStyles.CheckBoxState.UncheckedNormal);
                left += 18;
            }
            if (t.Length == 0) return;
            var tr = new Rectangle(left, r.Y, Math.Max(4, r.Right - left - 4), r.Height);
            // 彩色只用在名字上，其余列保持黑字好读；灰色（不可用）整行都灰
            var fc = it.ForeColor;
            bool gray = Math.Max(fc.R, Math.Max(fc.G, fc.B)) - Math.Min(fc.R, Math.Min(fc.G, fc.B)) < 40;
            Color ink = !Enabled ? Ui.Faint : e.ColumnIndex == 0 || gray ? fc : Ui.Ink;
            if (specs[e.ColumnIndex].Badge && t != "—" && t != "?")
            {
                Color bc = Ui.BadgeColor(t);
                int w = Math.Min(tr.Width, TextRenderer.MeasureText(t, Ui.Small, Size.Empty, TextFormatFlags.NoPrefix).Width + 8);
                var br = new Rectangle(tr.X - 1, r.Y + (r.Height - 20) / 2, w, 20);
                Ui.FillRound(g, br, 5, Mix(bc, bg, 0.12), Mix(bc, bg, 0.30));
                TextRenderer.DrawText(g, t, Ui.Small, br, bc, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
                return;
            }
            var fl = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | (Columns[e.ColumnIndex].TextAlign == HorizontalAlignment.Right ? TextFormatFlags.Right : TextFormatFlags.Left);
            TextRenderer.DrawText(g, t, e.ColumnIndex == 0 ? Ui.Bold : it.Font, tr, ink, fl);
        }
        private static Color Mix(Color a, Color b, double k) { return Color.FromArgb((int)(a.R * k + b.R * (1 - k)), (int)(a.G * k + b.G * (1 - k)), (int)(a.B * k + b.B * (1 - k))); }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            var ht = HitTest(e.Location);
            if (ht.Item != hoverItem)
            {
                var old = hoverItem; hoverItem = ht.Item;
                try { if (old != null && old.ListView == this) Invalidate(old.Bounds); if (hoverItem != null) Invalidate(hoverItem.Bounds); } catch { }
            }
            // 显示不全的格子，停一下就看到全文
            string want = "";
            if (ht.Item != null && ht.SubItem != null)
            {
                int c = ht.Item.SubItems.IndexOf(ht.SubItem);
                if (c >= 0 && c < Columns.Count && TextRenderer.MeasureText(ht.SubItem.Text, c == 0 ? Ui.Bold : ht.Item.Font, Size.Empty, TextFormatFlags.NoPrefix).Width > Columns[c].Width - 8) want = ht.SubItem.Text;
            }
            if (want != tipText) { tipText = want; tip.SetToolTip(this, WrapTip(want)); }
        }
        private static string WrapTip(string s)
        {
            if (s.Length <= 46) return s;
            var sb = new StringBuilder();
            for (int i = 0; i < s.Length; i += 46) { if (i > 0) sb.Append('\n'); sb.Append(s.Substring(i, Math.Min(46, s.Length - i))); }
            return sb.ToString();
        }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); if (hoverItem != null) { hoverItem = null; Invalidate(); } }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == 0x000F && Items.Count == 0 && ClientSize.Height > 60)   // WM_PAINT
                using (var g = Graphics.FromHwnd(Handle))
                {
                    string t = all.Count > 0 ? "没有符合条件的内容，试试清除筛选" : EmptyText;
                    TextRenderer.DrawText(g, t, Ui.Base, new Rectangle(10, 30, ClientSize.Width - 20, ClientSize.Height - 40), Ui.Faint, Color.White, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                }
        }
        protected override void Dispose(bool disposing) { if (disposing) { tip.Dispose(); rowSizer.Dispose(); } base.Dispose(disposing); }
    }

    // =========================================================================
    // 搜索框：灰色提示字 + 一键清空
    // =========================================================================
    public class SearchBox : Panel
    {
        public readonly TextBox Box = new TextBox { BorderStyle = BorderStyle.None, Font = Ui.Base, ForeColor = Ui.Ink };
        private readonly string hint;
        private bool dark;
        public SearchBox(string hint, int width, bool dark = false)
        {
            this.hint = hint; this.dark = dark;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Size = new Size(width, 30); Margin = new Padding(0); BackColor = dark ? Ui.SideHover : Color.White;
            Box.BackColor = BackColor; if (dark) Box.ForeColor = Color.White;
            Controls.Add(Box);
            Box.TextChanged += (s, e) => { PlaceBox(); Invalidate(); };
            Box.GotFocus += (s, e) => { PlaceBox(); Invalidate(); };
            Box.LostFocus += (s, e) => { PlaceBox(); Invalidate(); };
            Box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Escape && Box.TextLength > 0) { Box.Text = ""; e.SuppressKeyPress = true; } };
            Cursor = Cursors.IBeam;
        }
        protected override void OnLayout(LayoutEventArgs e) { PlaceBox(); }
        private bool ShowHint { get { return Box.TextLength == 0 && !Box.Focused; } }
        private void PlaceBox() { Box.SetBounds(28, (Height - Box.PreferredHeight) / 2 + 1, ShowHint ? 1 : Math.Max(20, Width - 52), Box.PreferredHeight); }
        private Rectangle ClearRect { get { return new Rectangle(Width - 24, 0, 24, Height); } }
        protected override void OnMouseMove(MouseEventArgs e) { Cursor = Box.TextLength > 0 && ClearRect.Contains(e.Location) ? Cursors.Hand : Cursors.IBeam; base.OnMouseMove(e); }
        protected override void OnMouseDown(MouseEventArgs e) { if (Box.TextLength > 0 && ClearRect.Contains(e.Location)) Box.Text = ""; Box.Focus(); base.OnMouseDown(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent != null ? Parent.BackColor : Color.White);
            Ui.FillRound(g, ClientRectangle, 6, BackColor, Box.Focused ? Ui.Accent : dark ? Ui.SideHover : Color.FromArgb(200, 208, 219));
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var p = new Pen(Ui.Faint, 1.6f)) { int cy = Height / 2; g.DrawEllipse(p, 10, cy - 6, 9, 9); g.DrawLine(p, 18, cy + 2, 22, cy + 6); }
            if (ShowHint) TextRenderer.DrawText(g, hint, Ui.Base, new Rectangle(25, 0, Width - 32, Height), dark ? Color.FromArgb(150, 166, 186) : Ui.Faint, TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            if (Box.TextLength > 0) using (var p = new Pen(Ui.Faint, 1.6f)) { int cx = Width - 13, cy = Height / 2; g.DrawLine(p, cx - 4, cy - 4, cx + 4, cy + 4); g.DrawLine(p, cx + 4, cy - 4, cx - 4, cy + 4); }
        }
    }

    // =========================================================================
    // 筛选栏
    //   搜索：空格隔开多个词，全部命中才显示；搜所有列，名字还能用拼音首字母（ljq → 灵机泉）
    //   分类：可以同时勾几项，后面有数量
    // =========================================================================
    public class FilterBar : HRow
    {
        private class Facet
        {
            public string Name; public Func<ListViewItem, IEnumerable<string>> Get; public FlatBtn Button;
            public readonly HashSet<string> On = new HashSet<string>();
        }
        private readonly SmartList list;
        private readonly List<Facet> facets = new List<Facet>();
        private readonly List<KeyValuePair<CheckBox, bool>> checks = new List<KeyValuePair<CheckBox, bool>>();
        private readonly Dictionary<ListViewItem, string> blobs = new Dictionary<ListViewItem, string>();
        private List<ListViewItem> blobSource;
        private readonly Label count = new Label { AutoSize = true, ForeColor = Ui.Sub, Font = Ui.Small, UseMnemonic = false };
        private readonly FlatBtn clear;
        private string[] words = new string[0];
        public readonly SearchBox SearchPanel;
        public TextBox Search { get { return SearchPanel.Box; } }
        public Func<ListViewItem, string> ExtraText;       // 列里没显示、但也想搜到的文字
        public int[] PinyinCols = { 0 };
        public Func<ListViewItem, bool> Also;              // 另外必须满足的条件

        public FilterBar(SmartList list, string hint, int searchWidth = 230)
        {
            this.list = list;
            SearchPanel = new SearchBox(hint, searchWidth);
            Add(SearchPanel);
            clear = Ui.Btn("清除筛选", ClearAll, BtnKind.Ghost); clear.Width -= 14;
            clear.Height = 28; clear.Enabled = false;
            Add(count, clear);
            Search.TextChanged += (s, e) => { words = Search.Text.Trim().ToLowerInvariant().Split(new[] { ' ', '　' }, StringSplitOptions.RemoveEmptyEntries); list.Apply(); };
            list.Filter = it => Match(it, null);
            list.ViewChanged += (s, e) => UpdateCount();
        }

        private void AddBeforeCount(Control c)
        {
            Controls.Add(c);
            Controls.SetChildIndex(count, Controls.Count - 1);
            Controls.SetChildIndex(clear, Controls.Count - 1);
        }

        // 按某一列的文字分类
        public FilterBar By(string name, int col) { return By(name, it => new[] { it.SubItems[col].Text }); }
        public FilterBar By(string name, Func<ListViewItem, IEnumerable<string>> get)
        {
            var f = new Facet { Name = name, Get = get };
            f.Button = Ui.Btn(name + "  ▾", null);
            f.Button.Height = 30;
            f.Button.Click += (s, e) => Open(f);
            facets.Add(f);
            AddBeforeCount(f.Button);
            return this;
        }
        // 已有的勾选框：勾选逻辑由调用方处理，这里只负责排版和「清除筛选」时还原
        public FilterBar With(CheckBox cb) { checks.Add(new KeyValuePair<CheckBox, bool>(cb, cb.Checked)); cb.CheckedChanged += (s, e) => UpdateCount(); AddBeforeCount(cb); return this; }
        public FilterBar Toggle(string text, Func<ListViewItem, bool> test, out CheckBox box, bool on = false)
        {
            var cb = Ui.Check(text, on); box = cb;
            tests.Add(new KeyValuePair<CheckBox, Func<ListViewItem, bool>>(cb, test));
            cb.CheckedChanged += (s, e) => list.Apply();
            return With(cb);
        }
        private readonly List<KeyValuePair<CheckBox, Func<ListViewItem, bool>>> tests = new List<KeyValuePair<CheckBox, Func<ListViewItem, bool>>>();

        private string Blob(ListViewItem it)
        {
            if (blobSource != list.AllItems) { blobs.Clear(); blobSource = list.AllItems; }
            string b;
            if (blobs.TryGetValue(it, out b)) return b;
            var sb = new StringBuilder();
            foreach (ListViewItem.ListViewSubItem s in it.SubItems) sb.Append(s.Text).Append('\n');
            if (ExtraText != null) sb.Append(ExtraText(it)).Append('\n');
            foreach (int c in PinyinCols) if (c < it.SubItems.Count) sb.Append(Pinyin.Initials(it.SubItems[c].Text)).Append('\n');
            return blobs[it] = sb.ToString().ToLowerInvariant();
        }

        private bool Match(ListViewItem it, Facet except)
        {
            if (Also != null && !Also(it)) return false;
            foreach (var t in tests) if (t.Key.Checked && !t.Value(it)) return false;
            foreach (var f in facets) if (f != except && f.On.Count > 0 && !f.Get(it).Any(f.On.Contains)) return false;
            if (words.Length > 0) { string b = Blob(it); foreach (var w in words) if (b.IndexOf(w, StringComparison.Ordinal) < 0) return false; }
            return true;
        }

        public bool Active { get { return words.Length > 0 || facets.Any(f => f.On.Count > 0) || checks.Any(c => c.Key.Checked != c.Value); } }

        public void ClearAll()
        {
            foreach (var f in facets) { f.On.Clear(); PaintFacet(f); }
            foreach (var c in checks) c.Key.Checked = c.Value;
            if (Search.TextLength > 0) Search.Text = ""; else list.Apply();
        }

        // 直接指定某个分类（从别的页跳过来时用）
        public void Set(string name, params string[] values)
        {
            var f = facets.First(x => x.Name == name);
            f.On.Clear(); foreach (var v in values) f.On.Add(v);
            PaintFacet(f); list.Apply();
        }

        private void PaintFacet(Facet f)
        {
            f.Button.Text = f.On.Count == 0 ? f.Name + "  ▾" : f.On.Count <= 2 ? f.Name + "：" + string.Join("、", f.On) + "  ▾" : f.Name + "：" + f.On.Count + " 项  ▾";
            f.Button.Kind = f.On.Count == 0 ? BtnKind.Normal : BtnKind.On;
        }

        private void UpdateCount()
        {
            int a = list.AllItems.Count, v = list.Items.Count;
            string t = a == v ? "共 " + a + " 项" : "显示 " + v + " / " + a + " 项";
            if (count.Text != t) count.Text = t;
            clear.Enabled = Active;
            if (!Ui.Hold) Ui.Reflow(this);
        }

        private void Open(Facet f)
        {
            // 数量按「其它条件都算上」来数，选了就知道能剩多少
            var cnt = new Dictionary<string, int>();
            foreach (var it in list.AllItems)
            {
                bool m = Match(it, f);
                foreach (var v in f.Get(it).Distinct()) { if (v.Length == 0) continue; int n; cnt.TryGetValue(v, out n); cnt[v] = n + (m ? 1 : 0); }
            }
            foreach (var v in f.On) if (!cnt.ContainsKey(v)) cnt[v] = 0;
            var vals = cnt.Keys.OrderBy(SortKey.Of, Comparer<SortKey>.Create((x, y) => SortKey.Compare(x, y, false))).ToList();
            var clb = new CheckedListBox { CheckOnClick = true, BorderStyle = BorderStyle.None, Font = Ui.Base, IntegralHeight = false, ForeColor = Ui.Ink };
            foreach (var v in vals) clb.Items.Add(v + "　(" + cnt[v] + ")", f.On.Contains(v));
            int w = Math.Max(150, vals.Count == 0 ? 0 : clb.Items.Cast<string>().Max(x => TextRenderer.MeasureText(x, Ui.Base).Width) + 44);
            clb.Size = new Size(Math.Min(360, w), Math.Min(420, Math.Max(1, vals.Count) * (clb.ItemHeight + 1) + 6));
            clb.ItemCheck += (s, e) =>
            {
                string v = vals[e.Index];
                if (e.NewValue == CheckState.Checked) f.On.Add(v); else f.On.Remove(v);
                PaintFacet(f); list.Apply();
            };
            var pop = new ToolStripDropDown { Padding = new Padding(6), BackColor = Color.White, DropShadowEnabled = true };
            pop.Items.Add(new ToolStripControlHost(clb) { AutoSize = false, Size = clb.Size, Margin = Padding.Empty, Padding = Padding.Empty });
            var none = new ToolStripMenuItem("不限（全部显示）");
            none.Click += (s, e) => { f.On.Clear(); PaintFacet(f); list.Apply(); };
            pop.Items.Add(new ToolStripSeparator());
            pop.Items.Add(none);
            pop.Closed += (s, e) => BeginInvoke(new Action(pop.Dispose));
            pop.Show(f.Button, new Point(0, f.Button.Height + 2));
            clb.Focus();
        }
    }

    // =========================================================================
    // 选择框：看起来像下拉框，点开是可以搜索、排序、筛选的窗口。选中结果写回原来的 ComboBox，逻辑不变
    // =========================================================================
    public class PickField : Control, IMeasured
    {
        public readonly ComboBox Model;
        private readonly Func<object, string> text;
        private readonly Func<object, Color> color;
        private bool hover;
        public string EmptyText = "点这里选择…";
        public PickField(ComboBox model, Func<object, string> text, Func<object, Color> color, Action open)
        {
            Model = model; this.text = text; this.color = color;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            Height = 32; Cursor = Cursors.Hand; Margin = new Padding(0); TabStop = true;
            model.Visible = false; Controls.Add(model);
            model.SelectedIndexChanged += (s, e) => Invalidate();
            model.EnabledChanged += (s, e) => { Cursor = model.Enabled ? Cursors.Hand : Cursors.Default; Invalidate(); };
            Click += (s, e) => { if (Model.Enabled) open(); };
            KeyDown += (s, e) => { if (Model.Enabled && (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space || e.KeyCode == Keys.F4)) open(); };
        }
        public int HeightFor(int width) { return 32; }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; bool on = Model.Enabled;
            g.Clear(Parent != null ? Parent.BackColor : Color.White);
            Ui.FillRound(g, ClientRectangle, 5, on ? (hover ? Color.FromArgb(250, 252, 255) : Color.White) : Color.FromArgb(244, 246, 248), on && (hover || Focused) ? Ui.Accent : Color.FromArgb(200, 208, 219));
            var v = Model.SelectedItem;
            string t = v == null ? EmptyText : text(v);
            string act = on ? "更换" : "";
            int aw = on ? 44 : 6;
            TextRenderer.DrawText(g, t, v == null ? Ui.Base : Ui.Bold, new Rectangle(8, 0, Width - 12 - aw, Height), !on ? Ui.Sub : v == null ? Ui.Faint : color(v), TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            TextRenderer.DrawText(g, act, Ui.Small, new Rectangle(Width - aw - 2, 0, aw, Height), Ui.Accent, TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter | TextFormatFlags.SingleLine);
        }
    }

    public class PickerDialog : Form
    {
        public readonly SmartList List;
        public readonly FilterBar Bar;
        public object Picked;
        private readonly WrapLabel detail = Ui.Info("");
        private readonly FlatBtn ok;
        public PickerDialog(string title, string hint, Func<object, string> describe, params string[] cols)
        {
            Text = title; Font = Ui.Base; BackColor = Ui.Page; Size = new Size(980, 680); MinimumSize = new Size(680, 460);
            StartPosition = FormStartPosition.CenterParent; ShowInTaskbar = false; MinimizeBox = false; ShowIcon = false; KeyPreview = true;
            List = new SmartList(cols);
            Bar = new FilterBar(List, hint, 260);
            ok = Ui.Primary("选这个", Accept);
            ok.Enabled = false;
            var cancel = Ui.Btn("取消", () => DialogResult = DialogResult.Cancel);
            var foot = new HRow { AlignRight = true }.Add(cancel, ok);
            var card = new Card { Dock = DockStyle.Fill };
            card.Add(Bar); card.AddFill(List); card.Add(detail, foot);
            var host = new Panel { Dock = DockStyle.Fill, Padding = new Padding(12), BackColor = Ui.Page };
            host.Controls.Add(card);
            Controls.Add(host);
            Action upd = () =>
            {
                ok.Enabled = List.SelectedItems.Count > 0;
                detail.Text = List.SelectedItems.Count > 0 && describe != null ? describe(List.SelectedItems[0].Tag) : "";
            };
            List.SelectedIndexChanged += (s, e) => upd();
            List.DoubleClick += (s, e) => Accept();
            KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Escape && Bar.Search.TextLength == 0) DialogResult = DialogResult.Cancel;
                else if (e.KeyCode == Keys.Enter) { if (List.SelectedItems.Count == 0 && List.Items.Count > 0) List.Items[0].Selected = true; Accept(); e.SuppressKeyPress = true; }
                else if (e.KeyCode == Keys.Down && Bar.Search.Focused && List.Items.Count > 0) { List.Focus(); if (List.SelectedItems.Count == 0) List.Items[0].Selected = true; e.SuppressKeyPress = true; }
            };
            Shown += (s, e) => { Bar.Search.Focus(); upd(); if (List.SelectedItems.Count > 0) List.SelectedItems[0].EnsureVisible(); };
        }
        public void Fill(IEnumerable<ListViewItem> items, object current)
        {
            List.BeginUpdate();
            List.Items.Clear();
            foreach (var it in items) { List.Items.Add(it); if (current != null && it.Tag == current) it.Selected = true; }
            List.EndUpdate();
        }
        private void Accept()
        {
            if (List.SelectedItems.Count == 0) return;
            Picked = List.SelectedItems[0].Tag;
            DialogResult = DialogResult.OK;
        }
    }

    // 首页的数字卡片：点一下跳到对应页面
    public class Tile : Control, IMeasured
    {
        private readonly string caption;
        private string number = "—", note = "";
        private bool alert, hover;
        public Tile(string caption, Action go)
        {
            this.caption = caption;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Height = 104; Cursor = Cursors.Hand; Margin = new Padding(0);
            Click += (s, e) => go();
        }
        public string Caption { get { return caption; } }
        public string Number { get { return number; } }
        public void Set(string number, string note, bool alert) { this.number = number; this.note = note; this.alert = alert; Invalidate(); Ui.Reflow(this); }
        public int HeightFor(int width) { return 74 + Math.Max(20, Ui.TextHeight(note, Ui.Small, width - 30)); }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent != null ? Parent.BackColor : Ui.Page);
            Ui.FillRound(g, ClientRectangle, 7, hover ? Color.FromArgb(249, 252, 255) : Color.White, hover ? Ui.Accent : Ui.Line);
            TextRenderer.DrawText(g, caption, Ui.Bold, new Point(14, 12), Ui.Sub, TextFormatFlags.NoPrefix);
            TextRenderer.DrawText(g, "›", Ui.Heading, new Rectangle(Width - 30, 6, 20, 26), hover ? Ui.Accent : Ui.Faint, TextFormatFlags.HorizontalCenter);
            TextRenderer.DrawText(g, number, Ui.Big, new Point(11, 30), alert ? Ui.Warn : Ui.Green, TextFormatFlags.NoPrefix);
            TextRenderer.DrawText(g, note, Ui.Small, new Rectangle(14, 68, Width - 28, Height - 70), Ui.Sub, TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
        }
    }

    // 完成预览图：按组排的小格子，颜色表示状态，点一格看详情
    public class ProgressMap : Control, IMeasured
    {
        public class Node { public string Text; public string State; public object Tag; }
        private class Band { public string Name; public List<Node> Nodes; }
        private readonly List<Band> bands = new List<Band>();
        private readonly Dictionary<Node, Rectangle> rects = new Dictionary<Node, Rectangle>();
        private readonly ToolTip tip = new ToolTip();
        private Node hover;
        private object selected;
        public int CellWidth = 150;
        public bool Linked;   // 前后有顺序：格子之间连线
        public event Action<object> Picked;
        private const int CellHeight = 30, GapX = 12, GapY = 8, HeadH = 26, BandGap = 12;
        public static readonly string[] States = { "已完成", "进行中", "待继续", "可接", "条件未到", "已错过" };
        public ProgressMap()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Margin = new Padding(0); BackColor = Ui.CardBack;
        }
        public object Selected { get { return selected; } set { if (selected == value) return; selected = value; Invalidate(); } }
        public IEnumerable<Node> Nodes { get { return bands.SelectMany(b => b.Nodes); } }
        public void Clear() { bands.Clear(); hover = null; }
        public void Add(string name, IEnumerable<Node> nodes) { bands.Add(new Band { Name = name, Nodes = nodes.ToList() }); }
        public void Done() { Invalidate(); Ui.Reflow(this); }
        // 填充、边框、文字
        public static void Colors(string state, out Color fill, out Color border, out Color ink)
        {
            switch (state)
            {
                case "已完成": fill = Color.FromArgb(226, 243, 234); border = Color.FromArgb(150, 205, 176); ink = Ui.Green; return;
                case "进行中": case "待继续": fill = Color.FromArgb(255, 240, 214); border = Color.FromArgb(226, 170, 92); ink = Ui.Warn; return;
                case "可接": fill = Ui.Accent; border = Ui.Accent; ink = Color.White; return;
                case "已错过": fill = Color.FromArgb(252, 236, 231); border = Color.FromArgb(226, 176, 162); ink = Ui.Danger; return;
                default: fill = Color.FromArgb(245, 247, 250); border = Ui.Line; ink = Ui.Sub; return;
            }
        }
        public static string Mark(string state) { switch (state) { case "已完成": return "✔ "; case "进行中": case "待继续": return "▶ "; case "已错过": return "✘ "; default: return ""; } }
        private int Columns(int width) { return Math.Max(1, (width + GapX) / (CellWidth + GapX)); }
        private int Place(int width)
        {
            rects.Clear();
            int n = Columns(width), cw = (width - GapX * (n - 1)) / n, y = 0;
            foreach (var b in bands)
            {
                y += HeadH;
                for (int i = 0; i < b.Nodes.Count; i++) rects[b.Nodes[i]] = new Rectangle(i % n * (cw + GapX), y + i / n * (CellHeight + GapY), cw, CellHeight);
                y += (b.Nodes.Count + n - 1) / n * (CellHeight + GapY) - GapY + BandGap;
            }
            return Math.Max(20, y - BandGap + 2);
        }
        public int HeightFor(int width) { return Place(width); }
        private Node At(Point p) { foreach (var kv in rects) if (kv.Value.Contains(p)) return kv.Key; return null; }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            var n = At(e.Location);
            if (n != hover) { hover = n; Cursor = n != null ? Cursors.Hand : Cursors.Default; tip.SetToolTip(this, n != null ? n.Text + "：" + n.State : ""); Invalidate(); }
            base.OnMouseMove(e);
        }
        protected override void OnMouseLeave(EventArgs e) { hover = null; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { var n = At(e.Location); if (n != null && Picked != null) Picked(n.Tag); base.OnMouseDown(e); }
        protected override void Dispose(bool disposing) { if (disposing) tip.Dispose(); base.Dispose(disposing); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Place(Width);
            var g = e.Graphics; g.Clear(BackColor);
            foreach (var b in bands)
            {
                if (b.Nodes.Count == 0) continue;
                int top = rects[b.Nodes[0]].Y - HeadH, done = b.Nodes.Count(x => x.State == "已完成");
                string cnt = done + " / " + b.Nodes.Count;
                TextRenderer.DrawText(g, b.Name, Ui.Bold, new Point(-3, top), Ui.Ink, TextFormatFlags.NoPrefix);
                int x0 = TextRenderer.MeasureText(b.Name, Ui.Bold, Size.Empty, TextFormatFlags.NoPrefix).Width + 4;
                var bar = new Rectangle(x0, top + 7, Math.Max(20, Math.Min(180, Width - x0 - 80)), 7);
                Ui.FillRound(g, bar, 3, Ui.LineSoft, null);
                if (done > 0) Ui.FillRound(g, new Rectangle(bar.X, bar.Y, Math.Max(8, bar.Width * done / b.Nodes.Count), bar.Height), 3, Ui.Green, null);
                TextRenderer.DrawText(g, cnt, Ui.Small, new Point(bar.Right + 6, top + 1), Ui.Sub, TextFormatFlags.NoPrefix);
                for (int i = 0; i < b.Nodes.Count; i++)
                {
                    var n = b.Nodes[i]; var r = rects[n];
                    if (Linked && i + 1 < b.Nodes.Count && rects[b.Nodes[i + 1]].Y == r.Y)
                        using (var p = new Pen(n.State == "已完成" ? Color.FromArgb(150, 205, 176) : Ui.Line, 2)) g.DrawLine(p, r.Right, r.Y + r.Height / 2, r.Right + GapX, r.Y + r.Height / 2);
                    Color fill, border, ink; Colors(n.State, out fill, out border, out ink);
                    bool sel = selected != null && n.Tag == selected;
                    Ui.FillRound(g, r, 5, fill, sel || n == hover ? Ui.Ink : border);
                    if (sel) Ui.FillRound(g, new Rectangle(r.X + 1, r.Y + 1, r.Width - 2, r.Height - 2), 5, fill, Ui.Ink);
                    TextRenderer.DrawText(g, Mark(n.State) + n.Text, n.State == "已完成" || n.State == "条件未到" ? Ui.Small : Ui.SmallBold, new Rectangle(r.X + 5, r.Y, r.Width - 8, r.Height), ink, TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                }
            }
        }
    }

    // 侧栏导航按钮
    public class NavBtn : Control
    {
        private bool on, hover;
        public bool On { get { return on; } set { if (on != value) { on = value; Invalidate(); } } }
        public NavBtn(string text, Action go)
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Text = text; Height = 30; Cursor = Cursors.Hand; Margin = new Padding(0);
            Click += (s, e) => go();
        }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(Ui.Side);
            if (on || hover) Ui.FillRound(e.Graphics, new Rectangle(8, 0, Width - 16, Height - 1), 5, on ? Ui.SideOn : Ui.SideHover, null);
            if (on) using (var b = new SolidBrush(Ui.Gold)) e.Graphics.FillRectangle(b, 8, 6, 3, Height - 13);
            TextRenderer.DrawText(e.Graphics, Text, on ? Ui.Bold : Ui.Base, new Rectangle(20, 0, Width - 28, Height), on ? Color.White : Color.FromArgb(206, 215, 226), TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }

    // 滚轮：没有点进去的数字框 / 下拉框不会被滚轮改掉数值，改为滚动页面
    public class WheelGuard : IMessageFilter
    {
        [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
        public bool PreFilterMessage(ref Message m)
        {
            if (m.Msg != 0x020A) return false;   // WM_MOUSEWHEEL
            Control c = Control.FromChildHandle(m.HWnd), hit = null;
            for (var p = c; p != null && hit == null; p = p.Parent) if (p is NumericUpDown || (p is ComboBox && !((ComboBox)p).DroppedDown)) hit = p;
            if (hit == null) return false;
            for (var p = hit.Parent; p != null; p = p.Parent)
            {
                var sc = p as ScrollableControl;
                if (sc != null && sc.AutoScroll && sc.VerticalScroll.Visible) { SendMessage(sc.Handle, m.Msg, m.WParam, m.LParam); return true; }
            }
            return true;
        }
    }
}
