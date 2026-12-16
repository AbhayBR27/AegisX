using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Numerics;
using Microsoft.UI;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.UI;

namespace AegisX.Controls;

/// <summary>
/// Full-window GPU-composited launch intro overlay matching the AegisX Solid Sage palette.
/// Supports Fresh Launch (4.06s with 3px Boot Rail), Reopen (3.02s without Boot Rail),
/// dynamic Light/Dark sync, and 0% idle CPU/GPU teardown after hand-off.
/// </summary>
public sealed partial class LaunchSplashOverlay : UserControl
{
    private const double SpeedMultiplier = 1.0;

    // Exact path lengths computed from SVG shield geometry (ViewBox 0 0 92 102)
    private static readonly double OuterShieldLength = ComputeShieldPathLength(
        new Vector2(46, 7), new Vector2(81, 20.5f), new Vector2(81, 49.5f),
        new Vector2(81, 72.5f), new Vector2(65.8f, 88.2f), new Vector2(46, 95));

    private static readonly double InnerHairlineLength = ComputeShieldPathLength(
        new Vector2(46, 13.5f), new Vector2(74.5f, 24.6f), new Vector2(74.5f, 49.2f),
        new Vector2(74.5f, 68.5f), new Vector2(61.9f, 81.9f), new Vector2(46, 88));

    // Exact segment length sqrt((58-34)^2 + (61.5-36.5)^2) = 34.6554
    private static readonly double XStrokeLength = Math.Sqrt((24.0 * 24.0) + (25.0 * 25.0));

    private readonly Stopwatch _clock = new();
    private readonly List<ParticleState> _particles = new(78);
    private readonly Random _rng = new();

    private (TextBlock Glyph, CompositeTransform Transform, double StartSec, double DurationSec)[]? _charSpecs;

    private Compositor? _compositor;
    private ShapeVisual? _particleShapeVisual;
    private CompositionVisualSurface? _wordmarkVisualSurface;
    private CompositionSurfaceBrush? _wordmarkMaskBrush;
    private CompositionMaskBrush? _shimmerMaskBrush;
    private CompositionLinearGradientBrush? _shimmerGradientBrush;
    private SpriteVisual? _shimmerSpriteVisual;
    private DropShadow? _shimmerDropShadow;

    private bool _isPlaying;
    private bool _isFreshLaunch;
    private bool _isDarkTheme = true;
    private bool _dissolveRaised;
    private double _lastTickSec;
    private double _viewportW = 1360;
    private double _viewportH = 860;
    private Color _particleBaseColor = Color.FromArgb(255, 145, 182, 154);

    public event EventHandler? DissolveStarting;
    public event EventHandler? Completed;

    public LaunchSplashOverlay()
    {
        InitializeComponent();

        _charSpecs = new[]
        {
            (CharA, CharATransform, 0.460, 0.78),
            (CharE, CharETransform, 0.525, 0.78),
            (CharG, CharGTransform, 0.590, 0.78),
            (CharI, CharITransform, 0.655, 0.78),
            (CharS, CharSTransform, 0.720, 0.78),
            (CharX, CharXTransform, 0.790, 0.84)
        };

        ConfigureDashArrays();

        SizeChanged += OnOverlaySizeChanged;
        WordmarkRow.SizeChanged += OnWordmarkSizeChanged;
        Unloaded += (_, _) => StopAndCleanup(hideOverlay: true);
    }

    public void Start(bool isFreshLaunch, ElementTheme effectiveTheme)
    {
        StopAndCleanup(hideOverlay: false);

        _isFreshLaunch = isFreshLaunch;
        _dissolveRaised = false;
        _isPlaying = true;
        _lastTickSec = 0;

        Visibility = Visibility.Visible;
        IsHitTestVisible = true;
        SplashLayer.IsHitTestVisible = true;
        SplashLayer.Opacity = 1.0;

        ApplyTheme(effectiveTheme);
        ResetVisualState();

        double width = ActualWidth > 1 ? ActualWidth : 1360;
        double height = ActualHeight > 1 ? ActualHeight : 860;
        _viewportW = width;
        _viewportH = height;

        InitializeParticleField(width, height);
        InitializeShimmerComposition();

        _clock.Restart();
        CompositionTarget.Rendering -= OnRendering;
        CompositionTarget.Rendering += OnRendering;
    }

    public void ApplyTheme(ElementTheme requestedOrEffectiveTheme)
    {
        bool isDark = requestedOrEffectiveTheme switch
        {
            ElementTheme.Dark => true,
            ElementTheme.Light => false,
            _ => ActualTheme == ElementTheme.Dark
        };

        bool themeChanged = _isDarkTheme != isDark;
        _isDarkTheme = isDark;

        // Solid Sage Design Tokens (aegisx_launch_intro_animation_specification.md)
        Color bgCanvas = isDark ? Color.FromArgb(255, 25, 30, 26) : Color.FromArgb(255, 245, 247, 243);
        Color textPrimary = isDark ? Color.FromArgb(255, 237, 242, 238) : Color.FromArgb(255, 27, 35, 30);
        Color accent = isDark ? Color.FromArgb(255, 145, 182, 154) : Color.FromArgb(255, 113, 151, 127);
        Color shieldFill = isDark ? Color.FromArgb(31, 145, 182, 154) : Color.FromArgb(33, 113, 151, 127);
        Color shieldStroke = isDark ? Color.FromArgb(255, 145, 182, 154) : Color.FromArgb(255, 95, 133, 109);
        Color shieldX = isDark ? Color.FromArgb(255, 237, 242, 238) : Color.FromArgb(255, 27, 35, 30);
        Color railTrack = isDark ? Color.FromArgb(23, 237, 242, 238) : Color.FromArgb(23, 27, 35, 30);
        Color railStart = isDark ? Color.FromArgb(255, 124, 164, 134) : Color.FromArgb(255, 126, 163, 139);
        Color railEnd = isDark ? Color.FromArgb(255, 182, 216, 190) : Color.FromArgb(255, 85, 123, 100);
        _particleBaseColor = accent;

        SplashLayer.Background = new SolidColorBrush(bgCanvas);
        ShieldFillPath.Fill = new SolidColorBrush(shieldFill);
        InnerHairlinePath.Stroke = new SolidColorBrush(accent);
        OuterShieldPath.Stroke = new SolidColorBrush(shieldStroke);
        XStroke1.Stroke = new SolidColorBrush(shieldX);
        XStroke2.Stroke = new SolidColorBrush(accent);

        var primaryBrush = new SolidColorBrush(textPrimary);
        CharA.Foreground = primaryBrush;
        CharE.Foreground = primaryBrush;
        CharG.Foreground = primaryBrush;
        CharI.Foreground = primaryBrush;
        CharS.Foreground = primaryBrush;
        CharX.Foreground = new SolidColorBrush(accent);

        BootRailWrap.Background = new SolidColorBrush(railTrack);
        var railGrad = new LinearGradientBrush
        {
            StartPoint = new Point(0, 0.5),
            EndPoint = new Point(1, 0.5)
        };
        railGrad.GradientStops.Add(new GradientStop { Offset = 0.0, Color = railStart });
        railGrad.GradientStops.Add(new GradientStop { Offset = 1.0, Color = railEnd });
        BootRailFill.Background = railGrad;

        if (_isPlaying && themeChanged)
        {
            ConfigureShimmerStops();
        }
    }

    public void StopAndCleanup(bool hideOverlay = true)
    {
        CompositionTarget.Rendering -= OnRendering;
        _clock.Reset();
        _isPlaying = false;

        DisposeParticleVisuals();
        DisposeShimmerVisuals();

        if (hideOverlay)
        {
            Visibility = Visibility.Collapsed;
            IsHitTestVisible = false;
            SplashLayer.IsHitTestVisible = false;
            SplashLayer.Opacity = 0;
        }
    }

    private void ConfigureDashArrays()
    {
        double outerNorm = OuterShieldLength / OuterShieldPath.StrokeThickness;
        OuterShieldPath.StrokeDashArray = new DoubleCollection { outerNorm, outerNorm + 8.0 };
        OuterShieldPath.StrokeDashOffset = outerNorm;

        double innerNorm = InnerHairlineLength / InnerHairlinePath.StrokeThickness;
        InnerHairlinePath.StrokeDashArray = new DoubleCollection { innerNorm, innerNorm + 8.0 };
        InnerHairlinePath.StrokeDashOffset = innerNorm;

        double xNorm = XStrokeLength / XStroke1.StrokeThickness;
        XStroke1.StrokeDashArray = new DoubleCollection { xNorm, xNorm + 4.0 };
        XStroke1.StrokeDashOffset = xNorm;
        XStroke2.StrokeDashArray = new DoubleCollection { xNorm, xNorm + 4.0 };
        XStroke2.StrokeDashOffset = xNorm;
    }

    private void ResetVisualState()
    {
        SplashCoreTransform.TranslateY = 0;

        CrestContainer.Opacity = 0;
        CrestTransform.TranslateY = 14;
        CrestTransform.ScaleX = 0.93;
        CrestTransform.ScaleY = 0.93;

        ShieldFillPath.Opacity = 0;
        InnerHairlinePath.Opacity = 0.28;
        OuterShieldPath.StrokeDashOffset = OuterShieldLength / OuterShieldPath.StrokeThickness;
        InnerHairlinePath.StrokeDashOffset = InnerHairlineLength / InnerHairlinePath.StrokeThickness;

        double xNorm = XStrokeLength / XStroke1.StrokeThickness;
        XStroke1.Opacity = 0;
        XStroke1.StrokeDashOffset = xNorm;
        XStroke2.Opacity = 0;
        XStroke2.StrokeDashOffset = xNorm;

        if (_charSpecs is not null)
        {
            foreach (var (glyph, transform, _, _) in _charSpecs)
            {
                glyph.Opacity = 0;
                transform.TranslateY = 40;
                transform.ScaleX = 0.96;
                transform.ScaleY = 0.96;
            }
        }

        BootRailWrap.Visibility = _isFreshLaunch ? Visibility.Visible : Visibility.Collapsed;
        BootRailWrap.Opacity = 0;
        BootRailFillScale.ScaleX = 0;
    }

    private void OnOverlaySizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!_isPlaying || e.NewSize.Width <= 1 || e.NewSize.Height <= 1)
        {
            return;
        }

        _viewportW = e.NewSize.Width;
        _viewportH = e.NewSize.Height;

        if (_particleShapeVisual is not null)
        {
            _particleShapeVisual.Size = new Vector2((float)_viewportW, (float)_viewportH);
        }

        int targetCount = ComputeParticleCount(_viewportW, _viewportH);
        if (Math.Abs(targetCount - _particles.Count) >= 8)
        {
            InitializeParticleField(_viewportW, _viewportH);
        }
    }

    private void OnWordmarkSizeChanged(object sender, SizeChangedEventArgs e)
    {
        double w = e.NewSize.Width;
        double h = e.NewSize.Height;
        if (w <= 0 || h <= 0)
        {
            return;
        }

        // Clip below glyph baseline so upward letter reveal emerges cleanly without cutting ascenders
        WordmarkClipRect.Rect = new Rect(-8, -8, w + 16, h + 12);
        UpdateShimmerSurfaceSize((float)w, (float)h);
    }

    private void OnRendering(object? sender, object e)
    {
        if (!_isPlaying)
        {
            return;
        }

        double t = _clock.Elapsed.TotalSeconds / SpeedMultiplier;
        double dt = Math.Clamp(t - _lastTickSec, 0.001, 0.05);
        _lastTickSec = t;

        // 1. Crest Entrance (0.06s -> 1.10s)
        double crestP = Progress(t, 0.06, 1.04);
        double crestEase = EaseOutExpoish(crestP);
        CrestContainer.Opacity = crestEase;
        CrestTransform.TranslateY = 14.0 * (1.0 - crestEase);
        double crestScale = 0.93 + (0.07 * crestEase);
        CrestTransform.ScaleX = crestScale;
        CrestTransform.ScaleY = crestScale;

        // 2. Outer Shield & Inner Hairline TrimEnd (0.10s / 0.22s)
        double outerTrim = CubicBezier(Progress(t, 0.10, 0.92), 0.32, 0.04, 0.14, 1.0);
        OuterShieldPath.StrokeDashOffset = (OuterShieldLength / OuterShieldPath.StrokeThickness) * (1.0 - outerTrim);

        double innerTrim = CubicBezier(Progress(t, 0.22, 0.86), 0.26, 0.06, 0.16, 1.0);
        InnerHairlinePath.StrokeDashOffset = (InnerHairlineLength / InnerHairlinePath.StrokeThickness) * (1.0 - innerTrim);

        // Soft Shield Fill Fade (0.36s -> 1.14s)
        ShieldFillPath.Opacity = EaseOutExpoish(Progress(t, 0.36, 0.78));

        // Geometric X Strokes (0.38s & 0.54s)
        UpdateXStroke(XStroke1, Progress(t, 0.38, 0.76));
        UpdateXStroke(XStroke2, Progress(t, 0.54, 0.76));

        // 3. Staggered Per-Character Wordmark Reveal
        if (_charSpecs is not null)
        {
            for (int i = 0; i < _charSpecs.Length; i++)
            {
                var (glyph, transform, start, dur) = _charSpecs[i];
                double rawP = Progress(t, start, dur);
                double motionEase = EaseOutExpoish(rawP);
                double opacityP = Math.Clamp(rawP / 0.55, 0.0, 1.0);
                glyph.Opacity = EaseOutCubic(opacityP);
                transform.TranslateY = 40.0 * (1.0 - motionEase);
                double s = 0.96 + (0.04 * motionEase);
                transform.ScaleX = s;
                transform.ScaleY = s;
            }
        }

        // 4. Glyph-Clipped 106deg Specular Shimmer (starts 1.04s)
        UpdateShimmerFrame(t);

        // 5. Minimal 3px Boot Rail (Fresh Launch ONLY)
        if (_isFreshLaunch)
        {
            double railOpacity = EaseOutExpoish(Progress(t, 2.38, 0.60));
            BootRailWrap.Opacity = railOpacity;
            double fillEase = EaseInOutQuart(Progress(t, 2.48, 1.32));
            BootRailFillScale.ScaleX = fillEase;
        }

        // 6. Smooth Hand-Off Dissolve (4.06s Fresh / 3.02s Reopen)
        double handoffStart = _isFreshLaunch ? 4.06 : 3.02;
        double splashOpacityFactor = 1.0;

        if (t >= handoffStart)
        {
            if (!_dissolveRaised)
            {
                _dissolveRaised = true;
                IsHitTestVisible = false;
                SplashLayer.IsHitTestVisible = false;
                DissolveStarting?.Invoke(this, EventArgs.Empty);
            }

            double exitEase = EaseOutExpoish(Progress(t, handoffStart, 0.68));
            splashOpacityFactor = 1.0 - exitEase;
            SplashLayer.Opacity = splashOpacityFactor;
            SplashCoreTransform.TranslateY = -6.0 * exitEase;
        }

        // Update Particle Field while visible
        UpdateParticles(t, dt, splashOpacityFactor);

        if (t >= handoffStart && splashOpacityFactor <= 0.005)
        {
            StopAndCleanup(hideOverlay: true);
            Completed?.Invoke(this, EventArgs.Empty);
        }
    }

    private static void UpdateXStroke(Microsoft.UI.Xaml.Shapes.Line line, double rawP)
    {
        double trim = CubicBezier(rawP, 0.32, 0.04, 0.14, 1.0);
        line.StrokeDashOffset = (XStrokeLength / line.StrokeThickness) * (1.0 - trim);
        line.Opacity = Math.Clamp(rawP / 0.12, 0.0, 1.0);
    }

    private void InitializeShimmerComposition()
    {
        DisposeShimmerVisuals();

        _compositor = ElementCompositionPreview.GetElementVisual(this).Compositor;
        _wordmarkVisualSurface = _compositor.CreateVisualSurface();
        _wordmarkVisualSurface.SourceVisual = ElementCompositionPreview.GetElementVisual(WordmarkRow);

        double w = WordmarkRow.ActualWidth > 0 ? WordmarkRow.ActualWidth : 140;
        double h = WordmarkRow.ActualHeight > 0 ? WordmarkRow.ActualHeight : 44;
        _wordmarkVisualSurface.SourceSize = new Vector2((float)w, (float)h);

        _wordmarkMaskBrush = _compositor.CreateSurfaceBrush(_wordmarkVisualSurface);
        _wordmarkMaskBrush.Stretch = CompositionStretch.Fill;

        _shimmerGradientBrush = _compositor.CreateLinearGradientBrush();
        _shimmerGradientBrush.MappingMode = CompositionMappingMode.Relative;
        _shimmerGradientBrush.ExtendMode = CompositionGradientExtendMode.Clamp;

        _shimmerMaskBrush = _compositor.CreateMaskBrush();
        _shimmerMaskBrush.Mask = _wordmarkMaskBrush;
        _shimmerMaskBrush.Source = _shimmerGradientBrush;

        _shimmerSpriteVisual = _compositor.CreateSpriteVisual();
        _shimmerSpriteVisual.Size = new Vector2((float)w, (float)h);
        _shimmerSpriteVisual.Brush = _shimmerMaskBrush;
        _shimmerSpriteVisual.Opacity = 0f;

        ShimmerHost.Width = w;
        ShimmerHost.Height = h;

        ConfigureShimmerStops();
        ElementCompositionPreview.SetElementChildVisual(ShimmerHost, _shimmerSpriteVisual);
    }

    private void ConfigureShimmerStops()
    {
        if (_compositor is null || _shimmerGradientBrush is null || _shimmerSpriteVisual is null)
        {
            return;
        }

        _shimmerGradientBrush.ColorStops.Clear();

        if (_isDarkTheme)
        {
            // Dark Mode Shimmer (37% -> 63% Gaussian-Feathered Beam)
            AddMirroredStop(0.00f, 0);
            AddMirroredStop(0.37f, 0);
            AddMirroredStop(0.405f, 0.12);
            AddMirroredStop(0.440f, 0.46);
            AddMirroredStop(0.470f, 0.84);
            AddMirroredStop(0.488f, 0.98);
            _shimmerGradientBrush.ColorStops.Add(_compositor.CreateColorGradientStop(0.50f, Color.FromArgb(255, 255, 255, 255)));

            _shimmerDropShadow ??= _compositor.CreateDropShadow();
            _shimmerDropShadow.Mask = _wordmarkMaskBrush;
            _shimmerDropShadow.BlurRadius = 4f;
            _shimmerDropShadow.Offset = Vector3.Zero;
            _shimmerDropShadow.Color = Color.FromArgb(148, 255, 255, 255);
            _shimmerSpriteVisual.Shadow = _shimmerDropShadow;
        }
        else
        {
            // Light Mode Shimmer (32% -> 68% Ultra-Smooth Bell-Curve Sheen, Zero DropShadow)
            AddMirroredStop(0.00f, 0);
            AddMirroredStop(0.32f, 0);
            AddMirroredStop(0.355f, 0.02);
            AddMirroredStop(0.390f, 0.07);
            AddMirroredStop(0.425f, 0.16);
            AddMirroredStop(0.455f, 0.28);
            AddMirroredStop(0.478f, 0.40);
            AddMirroredStop(0.492f, 0.49);
            _shimmerGradientBrush.ColorStops.Add(_compositor.CreateColorGradientStop(0.50f, Color.FromArgb((byte)Math.Round(0.52 * 255), 255, 255, 255)));

            _shimmerSpriteVisual.Shadow = null;
        }
    }

    private void AddMirroredStop(float offset, double alpha)
    {
        if (_compositor is null || _shimmerGradientBrush is null)
        {
            return;
        }

        byte a = (byte)Math.Clamp(Math.Round(alpha * 255.0), 0, 255);
        Color color = Color.FromArgb(a, 255, 255, 255);
        _shimmerGradientBrush.ColorStops.Add(_compositor.CreateColorGradientStop(offset, color));
        _shimmerGradientBrush.ColorStops.Add(_compositor.CreateColorGradientStop(1.0f - offset, color));
    }

    private void UpdateShimmerSurfaceSize(float w, float h)
    {
        ShimmerHost.Width = w;
        ShimmerHost.Height = h;

        if (_wordmarkVisualSurface is not null)
        {
            _wordmarkVisualSurface.SourceSize = new Vector2(w, h);
        }

        if (_shimmerSpriteVisual is not null)
        {
            _shimmerSpriteVisual.Size = new Vector2(w, h);
        }
    }

    private void UpdateShimmerFrame(double t)
    {
        if (_shimmerSpriteVisual is null || _shimmerGradientBrush is null)
        {
            return;
        }

        double dur = _isDarkTheme ? 1.82 : 2.08;
        double rawP = Progress(t, 1.04, dur);

        if (rawP <= 0.0 || rawP >= 1.0)
        {
            _shimmerSpriteVisual.Opacity = 0f;
            if (_shimmerDropShadow is not null)
            {
                _shimmerDropShadow.Opacity = 0f;
            }
            return;
        }

        double sweepEase = _isDarkTheme
            ? CubicBezier(rawP, 0.42, 0.0, 0.58, 1.0)
            : CubicBezier(rawP, 0.37, 0.0, 0.63, 1.0);

        // Opacity envelope: 0 -> peak (24..76 Dark / 30..70 Light) -> 0
        double fadeEdge = _isDarkTheme ? 0.24 : 0.30;
        double peakOpacity = _isDarkTheme ? 1.0 : 0.96;
        double env;
        if (rawP < fadeEdge)
        {
            env = (rawP / fadeEdge) * peakOpacity;
        }
        else if (rawP > 1.0 - fadeEdge)
        {
            env = ((1.0 - rawP) / fadeEdge) * peakOpacity;
        }
        else
        {
            env = peakOpacity;
        }

        _shimmerSpriteVisual.Opacity = (float)env;
        if (_shimmerDropShadow is not null && _isDarkTheme)
        {
            _shimmerDropShadow.Opacity = (float)env;
        }

        // 106deg tilted beam sweeping left -> right across 300%-wide span
        const float dx = 0.96126f; // sin(106deg)
        const float dy = 0.27564f; // -cos(106deg)
        float centerX = -0.65f + ((float)sweepEase * 2.30f);
        _shimmerGradientBrush.StartPoint = new Vector2(centerX - (1.5f * dx), 0.5f - (1.5f * dy));
        _shimmerGradientBrush.EndPoint = new Vector2(centerX + (1.5f * dx), 0.5f + (1.5f * dy));
    }

    private void InitializeParticleField(double width, double height)
    {
        DisposeParticleVisuals();

        _compositor ??= ElementCompositionPreview.GetElementVisual(this).Compositor;
        _particleShapeVisual = _compositor.CreateShapeVisual();
        _particleShapeVisual.Size = new Vector2((float)width, (float)height);

        int count = ComputeParticleCount(width, height);
        _particles.Clear();

        for (int i = 0; i < count; i++)
        {
            double depth = 0.42 + (_rng.NextDouble() * 0.88);
            double vx = (_rng.NextDouble() - 0.5) * 7.5 * depth;
            double vy = (-3.2 - (_rng.NextDouble() * 8.5)) * depth;
            double swayAmp = (3.5 + (_rng.NextDouble() * 6.5)) * depth;
            double swaySpeed = 0.38 + (_rng.NextDouble() * 0.55);
            double swayPhase = _rng.NextDouble() * Math.PI * 2.0;
            double radius = (1.0 + (_rng.NextDouble() * 1.9)) * depth;
            double baseAlpha = 0.12 + (_rng.NextDouble() * 0.30);
            double twinkleSpeed = 0.55 + (_rng.NextDouble() * 1.15);
            double phase = _rng.NextDouble() * Math.PI * 2.0;

            double x = (_rng.NextDouble() * (width + 24.0)) - 12.0;
            double y = (_rng.NextDouble() * (height + 24.0)) - 12.0;

            var ellipse = _compositor.CreateEllipseGeometry();
            ellipse.Radius = new Vector2((float)radius, (float)radius);

            var brush = _compositor.CreateColorBrush(Color.FromArgb(0, _particleBaseColor.R, _particleBaseColor.G, _particleBaseColor.B));
            var shape = _compositor.CreateSpriteShape(ellipse);
            shape.FillBrush = brush;
            shape.Offset = new Vector2((float)x, (float)y);

            _particleShapeVisual.Shapes.Add(shape);
            _particles.Add(new ParticleState(x, y, vx, vy, swayAmp, swaySpeed, swayPhase, baseAlpha, twinkleSpeed, phase, shape, brush));
        }

        ElementCompositionPreview.SetElementChildVisual(ParticleHost, _particleShapeVisual);
    }

    private void UpdateParticles(double t, double dt, double splashOpacityFactor)
    {
        if (_particles.Count == 0)
        {
            return;
        }

        double introFade = EaseOutCubic(Progress(t, 0.0, 0.95));
        double width = _viewportW;
        double height = _viewportH;

        for (int i = 0; i < _particles.Count; i++)
        {
            var p = _particles[i];
            p.X += (p.Vx + (Math.Cos((t * p.SwaySpeed) + p.SwayPhase) * p.SwayAmp)) * dt;
            p.Y += p.Vy * dt;

            if (p.X < -12.0) p.X = width + 12.0;
            else if (p.X > width + 12.0) p.X = -12.0;

            if (p.Y < -12.0) p.Y = height + 12.0;
            else if (p.Y > height + 12.0) p.Y = -12.0;

            double edgeX = Math.Clamp(Math.Min(p.X, width - p.X) / 42.0, 0.0, 1.0);
            double edgeY = Math.Clamp(Math.Min(p.Y, height - p.Y) / 42.0, 0.0, 1.0);
            double edgeFade = edgeX * edgeY;

            double twinkle = 0.64 + (0.36 * Math.Sin((t * p.TwinkleSpeed) + p.Phase));
            double alpha = p.BaseAlpha * twinkle * introFade * edgeFade * splashOpacityFactor;
            byte a = (byte)Math.Clamp(Math.Round(alpha * 255.0), 0, 255);

            p.Shape.Offset = new Vector2((float)p.X, (float)p.Y);
            p.Brush.Color = Color.FromArgb(a, _particleBaseColor.R, _particleBaseColor.G, _particleBaseColor.B);
        }
    }

    private void DisposeParticleVisuals()
    {
        ElementCompositionPreview.SetElementChildVisual(ParticleHost, null);

        foreach (var p in _particles)
        {
            p.Brush.Dispose();
            p.Shape.Dispose();
        }
        _particles.Clear();

        _particleShapeVisual?.Dispose();
        _particleShapeVisual = null;
    }

    private void DisposeShimmerVisuals()
    {
        ElementCompositionPreview.SetElementChildVisual(ShimmerHost, null);

        _shimmerDropShadow?.Dispose();
        _shimmerDropShadow = null;

        _shimmerSpriteVisual?.Dispose();
        _shimmerSpriteVisual = null;

        _shimmerMaskBrush?.Dispose();
        _shimmerMaskBrush = null;

        _shimmerGradientBrush?.Dispose();
        _shimmerGradientBrush = null;

        _wordmarkMaskBrush?.Dispose();
        _wordmarkMaskBrush = null;

        _wordmarkVisualSurface?.Dispose();
        _wordmarkVisualSurface = null;
    }

    private static int ComputeParticleCount(double width, double height) =>
        Math.Clamp((int)Math.Round((width * height) / 11500.0), 46, 78);

    private static double Progress(double t, double start, double duration) =>
        duration <= 0 ? 1.0 : Math.Clamp((t - start) / duration, 0.0, 1.0);

    private static double EaseOutCubic(double x)
    {
        double inv = 1.0 - x;
        return 1.0 - (inv * inv * inv);
    }

    private static double EaseInOutQuart(double x) =>
        x < 0.5 ? 8.0 * x * x * x * x : 1.0 - (Math.Pow((-2.0 * x) + 2.0, 4.0) / 2.0);

    // Matches cubic-bezier(0.16, 1, 0.3, 1) cleanly without Newton overhead per frame
    private static double EaseOutExpoish(double x) => CubicBezier(x, 0.16, 1.0, 0.3, 1.0);

    private static double CubicBezier(double x, double x1, double y1, double x2, double y2)
    {
        if (x <= 0.0) return 0.0;
        if (x >= 1.0) return 1.0;

        // Solve x(u) = x with binary search (12 iterations -> < 0.00025 error)
        double lo = 0.0;
        double hi = 1.0;
        double u = x;
        for (int i = 0; i < 12; i++)
        {
            u = 0.5 * (lo + hi);
            double xu = SampleBezier(u, x1, x2);
            if (xu < x) lo = u;
            else hi = u;
        }

        return SampleBezier(u, y1, y2);
    }

    private static double SampleBezier(double u, double p1, double p2)
    {
        double inv = 1.0 - u;
        return (3.0 * inv * inv * u * p1) + (3.0 * inv * u * u * p2) + (u * u * u);
    }

    private static double ComputeShieldPathLength(
        Vector2 top,
        Vector2 cornerTopRight,
        Vector2 cornerMidRight,
        Vector2 c1,
        Vector2 c2,
        Vector2 bottom)
    {
        double seg1 = Vector2.Distance(top, cornerTopRight);
        double seg2 = Vector2.Distance(cornerTopRight, cornerMidRight);

        double curve = 0.0;
        Vector2 prev = cornerMidRight;
        const int steps = 80;
        for (int i = 1; i <= steps; i++)
        {
            float t = i / (float)steps;
            float inv = 1.0f - t;
            Vector2 pt = (inv * inv * inv * cornerMidRight)
                       + (3f * inv * inv * t * c1)
                       + (3f * inv * t * t * c2)
                       + (t * t * t * bottom);
            curve += Vector2.Distance(prev, pt);
            prev = pt;
        }

        return 2.0 * (seg1 + seg2 + curve);
    }

    private sealed class ParticleState
    {
        public double X;
        public double Y;
        public readonly double Vx;
        public readonly double Vy;
        public readonly double SwayAmp;
        public readonly double SwaySpeed;
        public readonly double SwayPhase;
        public readonly double BaseAlpha;
        public readonly double TwinkleSpeed;
        public readonly double Phase;
        public readonly CompositionSpriteShape Shape;
        public readonly CompositionColorBrush Brush;

        public ParticleState(
            double x,
            double y,
            double vx,
            double vy,
            double swayAmp,
            double swaySpeed,
            double swayPhase,
            double baseAlpha,
            double twinkleSpeed,
            double phase,
            CompositionSpriteShape shape,
            CompositionColorBrush brush)
        {
            X = x;
            Y = y;
            Vx = vx;
            Vy = vy;
            SwayAmp = swayAmp;
            SwaySpeed = swaySpeed;
            SwayPhase = swayPhase;
            BaseAlpha = baseAlpha;
            TwinkleSpeed = twinkleSpeed;
            Phase = phase;
            Shape = shape;
            Brush = brush;
        }
    }
}
