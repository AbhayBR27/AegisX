using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using System;
using Windows.Graphics;

namespace AegisX.Helpers;

public static class DpiScalingHelper
{
    /// <summary>
    /// Sizes and centers the WinUI 3 AppWindow using Device-Independent Pixels (DIPs)
    /// multiplied by XamlRoot.RasterizationScale so 4K monitors (150%–250% DPI) remain crisp
    /// and never clip or render microscopic.
    /// </summary>
    public static void ConfigureHighDpiWindow(Window window, double dipWidth = 1360, double dipHeight = 860)
    {
        var appWindow = window.AppWindow;
        if (appWindow is null) return;

        var displayArea = DisplayArea.GetFromWindowId(appWindow.Id, DisplayAreaFallback.Primary);
        double scale = window.Content?.XamlRoot?.RasterizationScale ?? 1.0;

        int physicalWidth = (int)Math.Round(dipWidth * scale);
        int physicalHeight = (int)Math.Round(dipHeight * scale);

        int maxW = (int)(displayArea.WorkArea.Width * 0.92);
        int maxH = (int)(displayArea.WorkArea.Height * 0.92);
        physicalWidth = Math.Min(physicalWidth, maxW);
        physicalHeight = Math.Min(physicalHeight, maxH);

        appWindow.Resize(new SizeInt32(physicalWidth, physicalHeight));

        int centerX = displayArea.WorkArea.X + (displayArea.WorkArea.Width - physicalWidth) / 2;
        int centerY = displayArea.WorkArea.Y + (displayArea.WorkArea.Height - physicalHeight) / 2;
        appWindow.Move(new PointInt32(centerX, centerY));
    }

    /// <summary>
    /// Computes crisp physical-pixel hairline border thickness on fractional DPI (125%, 150%, 175%)
    /// to prevent subpixel blur on 4K displays.
    /// </summary>
    public static double SnapHairlineToPixel(double rasterizationScale)
        => rasterizationScale <= 0 ? 1.0 : 1.0 / rasterizationScale;
}
