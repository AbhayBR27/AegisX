using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace AegisX.Controls;

/// <summary>
/// Canonical "AegisX" typography wordmark ("Aegis" primary + 0.5px + "X" signature sage)
/// matching aegisx_center_logo_definition.html (Plus Jakarta Sans 800, -0.025em, kern 0).
/// </summary>
public sealed partial class AegisWordmark : UserControl
{
    public static readonly DependencyProperty WordSizeProperty =
        DependencyProperty.Register(
            nameof(WordSize),
            typeof(double),
            typeof(AegisWordmark),
            new PropertyMetadata(18.0, OnWordSizeChanged));

    public double WordSize
    {
        get => (double)GetValue(WordSizeProperty);
        set => SetValue(WordSizeProperty, value);
    }

    public AegisWordmark()
    {
        InitializeComponent();
        ApplyWordMetrics();
        ApplyThemeBrushes();

        Loaded += (_, _) =>
        {
            ApplyWordMetrics();
            ApplyThemeBrushes();
        };
        ActualThemeChanged += (_, _) => ApplyThemeBrushes();
    }

    private static void OnWordSizeChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is AegisWordmark control)
        {
            control.ApplyWordMetrics();
        }
    }

    private void ApplyWordMetrics()
    {
        double size = WordSize > 0 ? WordSize : 18.0;
        AegisPartText.FontSize = size;
        XPartText.FontSize = size;
    }

    private void ApplyThemeBrushes()
    {
        bool isDark = ActualTheme != ElementTheme.Light;

        AegisPartText.Foreground = new SolidColorBrush(
            isDark ? Color.FromArgb(255, 0xED, 0xF2, 0xEE) : Color.FromArgb(255, 0x1B, 0x23, 0x1E));
        XPartText.Foreground = new SolidColorBrush(
            isDark ? Color.FromArgb(255, 0x91, 0xB6, 0x9A) : Color.FromArgb(255, 0x71, 0x97, 0x7F));
    }
}
