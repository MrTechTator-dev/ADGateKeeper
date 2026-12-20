using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ADGateKeeper.Agent.UI;

public sealed class TrayIconManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _okIcon;
    private readonly Icon _warnIcon;
    private readonly Icon _errIcon;

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool DestroyIcon(IntPtr handle);

    public TrayIconManager(Action onShowStatus, Action onVerifyNow, Action onConfigureAdmin, Action? onExitDebug = null)
    {
        _okIcon = CreateShieldIcon(Color.FromArgb(16, 185, 129));
        _warnIcon = CreateShieldIcon(Color.FromArgb(245, 158, 11));
        _errIcon = CreateShieldIcon(Color.FromArgb(239, 68, 68));

        var menu = new ContextMenuStrip();
        menu.Items.Add("Session Status & Details", null, (_, _) => onShowStatus());
        menu.Items.Add("Verify Connection Now", null, (_, _) => onVerifyNow());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Configure Server & API Key (Admin)...", null, (_, _) => onConfigureAdmin());

        if (onExitDebug is not null)
        {
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit Agent (Simulation Mode)", null, (_, _) => onExitDebug());
        }

        _notifyIcon = new NotifyIcon
        {
            Icon = _warnIcon,
            Text = "ADGateKeeper Agent — Connecting...",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => onShowStatus();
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
        try
        {
            _notifyIcon.ShowBalloonTip(5000, title, message, icon);
        }
        catch
        {
        }
    }

    private static Icon CreateShieldIcon(Color accent)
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

        using var checkPen = new Pen(accent, 3f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        g.DrawLines(checkPen, new[] { new PointF(10, 16), new PointF(14.5f, 20.5f), new PointF(22, 12) });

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
