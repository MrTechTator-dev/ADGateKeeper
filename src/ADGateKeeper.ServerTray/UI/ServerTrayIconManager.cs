using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ADGateKeeper.ServerTray.UI;

public sealed class ServerTrayIconManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _okIcon;
    private readonly Icon _warnIcon;
    private readonly Icon _errIcon;

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool DestroyIcon(IntPtr handle);

    public ServerTrayIconManager(
        Action onShowWidget,
        Action onOpenDashboard,
        Action onStartService,
        Action onRestartService,
        Action onStopService,
        Action onOpenDataFolder,
        Action onExit)
    {
        _okIcon = CreateServerShieldIcon(Color.FromArgb(16, 185, 129));
        _warnIcon = CreateServerShieldIcon(Color.FromArgb(245, 158, 11));
        _errIcon = CreateServerShieldIcon(Color.FromArgb(239, 68, 68));

        var menu = new ContextMenuStrip();
        menu.Items.Add("Show Server Status Widget", null, (_, _) => onShowWidget());
        menu.Items.Add("Open Web Command Center", null, (_, _) => onOpenDashboard());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Start Server Service", null, (_, _) => onStartService());
        menu.Items.Add("Restart Server Service", null, (_, _) => onRestartService());
        menu.Items.Add("Stop Server Service", null, (_, _) => onStopService());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open Server Data Folder", null, (_, _) => onOpenDataFolder());
        menu.Items.Add("Exit Server Tray Monitor", null, (_, _) => onExit());

        _notifyIcon = new NotifyIcon
        {
            Icon = _warnIcon,
            Text = "ADGateKeeper Central Server — Checking...",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => onShowWidget();
    }

    public void SetState(string tone, string tooltip)
    {
        _notifyIcon.Icon = tone switch
        {
            "ok" => _okIcon,
            "err" => _errIcon,
            _ => _warnIcon
        };
        _notifyIcon.Text = tooltip.Length > 63 ? tooltip[..63] : tooltip;
    }

    public void ShowBalloon(string title, string message, ToolTipIcon icon = ToolTipIcon.Info)
    {
        try { _notifyIcon.ShowBalloonTip(4000, title, message, icon); } catch { }
    }

    private static Icon CreateServerShieldIcon(Color accent)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        var shieldPoints = new[]
        {
            new PointF(16, 2),
            new PointF(28, 7),
            new PointF(26, 20),
            new PointF(16, 30),
            new PointF(6, 20),
            new PointF(4, 7)
        };

        using var bgBrush = new SolidBrush(Color.FromArgb(15, 23, 42));
        using var borderPen = new Pen(accent, 3f);
        g.FillPolygon(bgBrush, shieldPoints);
        g.DrawPolygon(borderPen, shieldPoints);

        // Draw mini server rack bars inside shield to distinguish from endpoint agent icon
        using var barBrush = new SolidBrush(accent);
        g.FillRectangle(barBrush, 10, 10, 12, 3);
        g.FillRectangle(barBrush, 10, 15, 12, 3);
        g.FillRectangle(barBrush, 10, 20, 12, 3);

        var hIcon = bmp.GetHicon();
        try
        {
            return (Icon)Icon.FromHandle(hIcon).Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public void Dispose()
    {
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _okIcon.Dispose();
        _warnIcon.Dispose();
        _errIcon.Dispose();
    }
}
