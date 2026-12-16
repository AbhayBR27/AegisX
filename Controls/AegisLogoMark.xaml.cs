using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace AegisX.Controls;

/// <summary>
/// Light-variant borderless AegisX shield emblem (#E4EBE4 sage-tinted interior,
/// #5F856D perimeter, #1B231E + #557B64 X) kept crisp across both Light and Dark app surfaces.
/// </summary>
public sealed partial class AegisLogoMark : UserControl
{
    public static readonly DependencyProperty MarkSizeProperty =
        DependencyProperty.Register(
            nameof(MarkSize),
            typeof(double),
            typeof(AegisLogoMark),
            new PropertyMetadata(28.0, OnMarkSizeChanged));

    public double MarkSize
    {
        get => (double)GetValue(MarkSizeProperty);
        set => SetValue(MarkSizeProperty, value);
    }

    public AegisLogoMark()
    {
        InitializeComponent();
        ApplySizeMetrics();
        ApplyLightBrushes();

        Loaded += (_, _) =>
        {
            ApplySizeMetrics();
            ApplyLightBrushes();
        };
    }

    private static void OnMarkSizeChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is AegisLogoMark control)
        {
            control.ApplySizeMetrics();
        }
    }

    private void ApplySizeMetrics()
    {
        double size = MarkSize > 0 ? MarkSize : 28.0;
        Width = size;
        Height = size;
        LogoViewbox.Width = size;
        LogoViewbox.Height = size;

        bool isCompact = size <= 20.0;
        double hintBoost = isCompact ? 1.38 : 1.0;

        InnerShieldPath.Visibility = isCompact ? Visibility.Collapsed : Visibility.Visible;
        OuterShieldPath.StrokeThickness = 6.8 * hintBoost;
        XSlashPrimary.StrokeThickness = 8.6 * hintBoost;
        XSlashAccent.StrokeThickness = 8.6 * hintBoost;
    }

    private void ApplyLightBrushes()
    {
        // Light sage-tinted translucent interior (#E4EBE4 @ ~92%) so it never darkens on Dark surfaces
        OuterShieldPath.Fill = new SolidColorBrush(Color.FromArgb(235, 0xE4, 0xEB, 0xE4));
        OuterShieldPath.Stroke = new SolidColorBrush(Color.FromArgb(255, 0x5F, 0x85, 0x6D));
        InnerShieldPath.Stroke = new SolidColorBrush(Color.FromArgb(96, 0x71, 0x97, 0x7F));
        XSlashPrimary.Stroke = new SolidColorBrush(Color.FromArgb(255, 0x1B, 0x23, 0x1E));
        XSlashAccent.Stroke = new SolidColorBrush(Color.FromArgb(255, 0x55, 0x7B, 0x64));
    }
}
