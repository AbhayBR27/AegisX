using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisX.Controls;

public enum ContentAlignment
{
    Right,
    Left,
    Vertical
}

/// <summary>
/// Zero-dependency WinUI 3 settings row card supporting Header, Description,
/// HeaderIcon, Content, and responsive Right/Vertical alignment without preview triggers.
/// </summary>
[TemplatePart(Name = PartHeaderIconPresenter, Type = typeof(ContentPresenter))]
[TemplatePart(Name = PartDescriptionPresenter, Type = typeof(ContentPresenter))]
[TemplateVisualState(GroupName = AlignmentStatesGroup, Name = RightLayoutState)]
[TemplateVisualState(GroupName = AlignmentStatesGroup, Name = LeftLayoutState)]
[TemplateVisualState(GroupName = AlignmentStatesGroup, Name = VerticalLayoutState)]
public sealed partial class SettingsCard : ContentControl
{
    private const string PartHeaderIconPresenter = "PART_HeaderIconPresenter";
    private const string PartDescriptionPresenter = "PART_DescriptionPresenter";
    private const string AlignmentStatesGroup = "ContentAlignmentStates";
    private const string RightLayoutState = "RightLayout";
    private const string LeftLayoutState = "LeftLayout";
    private const string VerticalLayoutState = "VerticalLayout";

    public static readonly DependencyProperty HeaderProperty = DependencyProperty.Register(
        nameof(Header),
        typeof(object),
        typeof(SettingsCard),
        new PropertyMetadata(null));

    public static readonly DependencyProperty DescriptionProperty = DependencyProperty.Register(
        nameof(Description),
        typeof(object),
        typeof(SettingsCard),
        new PropertyMetadata(null, OnVisualDependencyPropertyChanged));

    public static readonly DependencyProperty HeaderIconProperty = DependencyProperty.Register(
        nameof(HeaderIcon),
        typeof(object),
        typeof(SettingsCard),
        new PropertyMetadata(null, OnVisualDependencyPropertyChanged));

    public static readonly DependencyProperty ContentAlignmentProperty = DependencyProperty.Register(
        nameof(ContentAlignment),
        typeof(ContentAlignment),
        typeof(SettingsCard),
        new PropertyMetadata(ContentAlignment.Right, OnVisualDependencyPropertyChanged));

    private ContentPresenter? _headerIconPresenter;
    private ContentPresenter? _descriptionPresenter;

    public SettingsCard()
    {
        DefaultStyleKey = typeof(SettingsCard);
    }

    public object? Header
    {
        get => GetValue(HeaderProperty);
        set => SetValue(HeaderProperty, value);
    }

    public object? Description
    {
        get => GetValue(DescriptionProperty);
        set => SetValue(DescriptionProperty, value);
    }

    public object? HeaderIcon
    {
        get => GetValue(HeaderIconProperty);
        set => SetValue(HeaderIconProperty, value);
    }

    public ContentAlignment ContentAlignment
    {
        get => (ContentAlignment)GetValue(ContentAlignmentProperty);
        set => SetValue(ContentAlignmentProperty, value);
    }

    protected override void OnApplyTemplate()
    {
        base.OnApplyTemplate();
        _headerIconPresenter = GetTemplateChild(PartHeaderIconPresenter) as ContentPresenter;
        _descriptionPresenter = GetTemplateChild(PartDescriptionPresenter) as ContentPresenter;
        UpdateVisualStates();
    }

    private static void OnVisualDependencyPropertyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is SettingsCard card)
        {
            card.UpdateVisualStates();
        }
    }

    private void UpdateVisualStates()
    {
        if (_headerIconPresenter is not null)
        {
            _headerIconPresenter.Visibility = HeaderIcon is not null
                ? Visibility.Visible
                : Visibility.Collapsed;
        }

        if (_descriptionPresenter is not null)
        {
            bool hasDescription = Description switch
            {
                null => false,
                string text => !string.IsNullOrWhiteSpace(text),
                _ => true
            };
            _descriptionPresenter.Visibility = hasDescription
                ? Visibility.Visible
                : Visibility.Collapsed;
        }

        string targetState = ContentAlignment switch
        {
            ContentAlignment.Vertical => VerticalLayoutState,
            ContentAlignment.Left => LeftLayoutState,
            _ => RightLayoutState
        };

        _ = VisualStateManager.GoToState(this, targetState, false);
    }
}
