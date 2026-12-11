using System.Globalization;
using AegisX.Daemon.Contracts;

namespace AegisX.Daemon.Services;

internal static class TelemetryMapper
{
    public static TelemetryCallDto ToDto(TelemetryCallRecord record, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var elapsed = now - record.TimestampUtc;
        string relative = elapsed.TotalSeconds < 60
            ? "just now"
            : elapsed.TotalMinutes < 60
                ? $"{Math.Max(1, (int)elapsed.TotalMinutes)}m ago"
                : elapsed.TotalHours < 24
                    ? $"{Math.Max(1, (int)elapsed.TotalHours)}h ago"
                    : $"{Math.Max(1, (int)elapsed.TotalDays)}d ago";

        return new TelemetryCallDto(
            Id: record.Id,
            TimestampUtc: record.TimestampUtc,
            Timestamp: record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture),
            Decision: record.Decision,
            IsFromAskPrompt: record.IsFromAskPrompt,
            WorkspaceId: record.WorkspaceId,
            AgentId: record.AgentId,
            AgentName: record.AgentName,
            ProjectName: record.ProjectName,
            Tool: record.Tool,
            Arguments: record.Arguments,
            TriggeredRule: record.TriggeredRule,
            ArgumentLabel: record.ArgumentLabel,
            RelativeTimeLabel: relative);
    }
}
