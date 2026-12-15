using System;
using System.IO;
using AegisX.Models;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Media;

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

public sealed class AgentsSummaryToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not string summary || string.IsNullOrWhiteSpace(summary))
        {
            return Visibility.Collapsed;
        }

        return string.Equals(summary.Trim(), "No per-agent overrides configured", StringComparison.OrdinalIgnoreCase)
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class BoolToGuardStatusTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        value is true ? "Guard Active" : "Paused / Reconnecting";

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class ToolNameToGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var tool = (value as string ?? string.Empty).Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(tool))
        {
            return "\uEA18";
        }

        if (tool == "cli.launch" || tool.Contains("launch", StringComparison.Ordinal))
        {
            return "\uE945";
        }

        if (tool is "execute_command" or "run_command" || tool.Contains("shell", StringComparison.Ordinal) || tool.Contains("command", StringComparison.Ordinal))
        {
            return "\uE756";
        }

        if (tool is "write_file" or "edit_file" or "create_file" or "replace_file_content" or "multi_replace_file_content" ||
            tool.Contains("write", StringComparison.Ordinal) || tool.Contains("edit", StringComparison.Ordinal))
        {
            return "\uE70F";
        }

        if (tool is "delete_file" or "remove_file" || tool.Contains("delete", StringComparison.Ordinal) || tool.Contains("remove", StringComparison.Ordinal))
        {
            return "\uE74D";
        }

        if (tool is "read_file" or "list_directory" or "search_file" or "grep_search" or "find_by_name" or "env_read" or "database_query" ||
            tool.Contains("read", StringComparison.Ordinal) || tool.Contains("list", StringComparison.Ordinal) || tool.Contains("search", StringComparison.Ordinal))
        {
            return "\uE8A5";
        }

        if (tool is "fetch_url" || tool.Contains("url", StringComparison.Ordinal) || tool.Contains("network", StringComparison.Ordinal) || tool.Contains("http", StringComparison.Ordinal))
        {
            return "\uE774";
        }

        return "\uEA18";
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}

public sealed class TelemetryCallToCompactLineConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not TelemetryCall call)
        {
            return string.Empty;
        }

        string action = string.IsNullOrWhiteSpace(call.Tool) ? "event" : call.Tool.Trim();
        string shortTarget = ExtractShortTarget(call.Arguments);
        if (string.IsNullOrWhiteSpace(shortTarget) ||
            string.Equals(shortTarget, action, StringComparison.OrdinalIgnoreCase))
        {
            return action;
        }

        return $"{action} · {shortTarget}";
    }

    private static string ExtractShortTarget(string? rawArgs)
    {
        if (string.IsNullOrWhiteSpace(rawArgs))
        {
            return string.Empty;
        }

        string text = rawArgs.Trim();

        // Try quoted token first (common for Windows paths with spaces).
        if (text.StartsWith('"'))
        {
            int endQuote = text.IndexOf('"', 1);
            if (endQuote > 1)
            {
                text = text[1..endQuote];
            }
            else
            {
                text = text.Trim('"');
            }
        }
        else
        {
            var tokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            text = tokens.FirstOrDefault(t => !t.StartsWith("-", StringComparison.Ordinal)) ?? tokens[0];
            text = text.Trim('"', '\'', ',');
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        if (Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            return uri.Host;
        }

        if (text.Contains('\\') || text.Contains('/'))
        {
            var trimmedPath = text.TrimEnd('\\', '/');
            var fileName = Path.GetFileName(trimmedPath);
            if (!string.IsNullOrWhiteSpace(fileName))
            {
                return fileName;
            }

            return trimmedPath;
        }

        return text;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language)
        => throw new NotSupportedException();
}
