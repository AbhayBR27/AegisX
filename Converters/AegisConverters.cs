using AegisX.Models;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Media;
using System;

namespace AegisX.Converters;

public sealed class BadgeKeyToTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        return (value as string) switch
        {
            "ASK_APPROVED" => "ASK → ALLOWED",
            "ALLOWED" => "ALLOWED",
            "APPROVED" => "APPROVED",
            _ => "BLOCKED"
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BadgeKeyToBackgroundBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = (value as string) switch
        {
            "ASK_APPROVED" => "AskContainerBrush",
            "ALLOWED" => "AllowedContainerBrush",
            "APPROVED" => "ApprovedContainerBrush",
            _ => "BlockedContainerBrush"
        };
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BadgeKeyToForegroundBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = (value as string) switch
        {
            "ASK_APPROVED" => "OnAskContainerBrush",
            "ALLOWED" => "OnAllowedContainerBrush",
            "APPROVED" => "OnApprovedContainerBrush",
            _ => "OnBlockedContainerBrush"
        };
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BadgeKeyToBorderBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = value as string == "BLOCKED" ? "BlockedBorderBrush" : "AegisBorderBrush";
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class DecisionToArgumentBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = value is TelemetryDecision d && d == TelemetryDecision.Blocked
            ? "OnBlockedContainerBrush"
            : "OnSurfaceVariantBrush";
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        bool flag = value is bool b && b;
        if (parameter as string == "Invert") flag = !flag;
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class IntZeroToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        bool isZero = value is int count && count == 0;
        if (parameter as string == "NonZero") isZero = !isZero;
        return isZero ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BoolToAllowedOrBlockedBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = value is bool b && b ? "AllowedBrush" : "BlockedBrush";
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class PolicyDecisionBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is PolicyRuleDecision decision && parameter is string target &&
            Enum.TryParse<PolicyRuleDecision>(target, out var expected) && decision == expected)
        {
            var key = expected switch
            {
                PolicyRuleDecision.Allow => "AllowedContainerBrush",
                PolicyRuleDecision.Ask => "AskContainerBrush",
                _ => "BlockedContainerBrush"
            };
            return App.GetThemeBrush(key);
        }
        return new SolidColorBrush(Colors.Transparent);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class PolicyDecisionForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is PolicyRuleDecision decision && parameter is string target &&
            Enum.TryParse<PolicyRuleDecision>(target, out var expected) && decision == expected)
        {
            var key = expected switch
            {
                PolicyRuleDecision.Allow => "OnAllowedContainerBrush",
                PolicyRuleDecision.Ask => "OnAskContainerBrush",
                _ => "OnBlockedContainerBrush"
            };
            return App.GetThemeBrush(key);
        }
        return App.GetThemeBrush("OnSurfaceVariantBrush");
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class PolicyDecisionBorderConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is PolicyRuleDecision decision && parameter is string target &&
            Enum.TryParse<PolicyRuleDecision>(target, out var expected) && decision == expected)
        {
            var key = expected == PolicyRuleDecision.Block ? "BlockedBorderBrush" : "AegisBorderBrush";
            return App.GetThemeBrush(key);
        }
        return new SolidColorBrush(Colors.Transparent);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BoolToGuardedBackgroundBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        App.GetThemeBrush(value is true ? "AllowedContainerBrush" : "AskContainerBrush");

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BoolToGuardedForegroundBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        App.GetThemeBrush(value is true ? "OnAllowedContainerBrush" : "OnAskContainerBrush");

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BoolToGuardedDotBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        App.GetThemeBrush(value is true ? "AllowedBrush" : "AskBrush");

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class ArchetypeToBackgroundBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = (value as string) switch
        {
            "Agentic IDE" => "ApprovedContainerBrush",
            "Agentic App" => "AskContainerBrush",
            _ => "SurfaceContainerHighBrush"
        };
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class ArchetypeToForegroundBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = (value as string) switch
        {
            "Agentic IDE" => "OnApprovedContainerBrush",
            "Agentic App" => "OnAskContainerBrush",
            _ => "AegisTextBrush"
        };
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class ArchetypeToBorderBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = (value as string) switch
        {
            "Agentic IDE" or "Agentic App" => "AegisBorderBrush",
            _ => "OutlineVariantBrush"
        };
        return App.GetThemeBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}
