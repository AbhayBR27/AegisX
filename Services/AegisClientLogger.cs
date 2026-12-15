using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace AegisX.Services;

/// <summary>
/// Lightweight, thread-safe local diagnostic file logger for the WinUI 3 client.
/// Never throws on I/O failures so error handling paths remain safe.
/// </summary>
public static class AegisClientLogger
{
    private static readonly object SyncRoot = new();
    private static readonly string LogDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "AegisX",
        "logs");

    public static void Info(string category, string message) => Write("INF", category, message, null);

    public static void Warn(string category, string message, Exception? exception = null) => Write("WRN", category, message, exception);

    public static void Error(string category, string message, Exception? exception = null) => Write("ERR", category, message, exception);

    /// <summary>
    /// Synchronously writes and flushes full exception details (including inner exceptions
    /// and stack traces) to <c>%LOCALAPPDATA%\AegisX\logs\crash.log</c> and the daily client log.
    /// </summary>
    public static void WriteCrashLog(string source, string summary, Exception? exception)
    {
        Write("ERR", source, summary, exception);

        try
        {
            var timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff 'UTC'", CultureInfo.InvariantCulture);
            var sb = new StringBuilder()
                .AppendLine("================================================================================")
                .Append('[').Append(timestamp).Append("] [CRASH] [").Append(source).Append("] ").AppendLine(summary)
                .Append("PID: ").Append(Environment.ProcessId)
                .Append(" | ProcessPath: ").AppendLine(Environment.ProcessPath ?? "unknown");

            if (exception is not null)
            {
                AppendExceptionDetails(sb, exception, depth: 0);
            }
            else
            {
                sb.AppendLine("Exception: <null>");
            }

            var entry = sb.ToString();
            Debug.WriteLine(entry);

            lock (SyncRoot)
            {
                Directory.CreateDirectory(LogDirectory);
                var crashPath = Path.Combine(LogDirectory, "crash.log");
                using var stream = new FileStream(crashPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                using var writer = new StreamWriter(stream, Encoding.UTF8);
                writer.Write(entry);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }
        }
        catch
        {
            // Crash logging must never throw or recurse into exception handlers.
        }
    }

    private static void AppendExceptionDetails(StringBuilder sb, Exception ex, int depth)
    {
        var indent = depth == 0 ? string.Empty : new string(' ', depth * 2);
        sb.Append(indent)
          .Append(depth == 0 ? "Exception: " : "InnerException: ")
          .Append(ex.GetType().FullName)
          .Append(" (HResult=0x")
          .Append(ex.HResult.ToString("X8", CultureInfo.InvariantCulture))
          .Append("): ")
          .AppendLine(ex.Message);

        if (!string.IsNullOrWhiteSpace(ex.StackTrace))
        {
            sb.Append(indent).AppendLine("StackTrace:");
            foreach (var line in ex.StackTrace.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                sb.Append(indent).Append("  ").AppendLine(line);
            }
        }

        if (ex is AggregateException agg)
        {
            for (int i = 0; i < agg.InnerExceptions.Count; i++)
            {
                AppendExceptionDetails(sb, agg.InnerExceptions[i], depth + 1);
            }
        }
        else if (ex.InnerException is not null)
        {
            AppendExceptionDetails(sb, ex.InnerException, depth + 1);
        }
    }

    private static void Write(string level, string category, string message, Exception? exception)
    {
        try
        {
            var timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff 'UTC'", CultureInfo.InvariantCulture);
            var sb = new StringBuilder()
                .Append('[').Append(timestamp).Append("] [").Append(level).Append("] [")
                .Append(category).Append("] ").Append(message);

            if (exception is not null)
            {
                sb.AppendLine().Append(exception);
            }

            var line = sb.ToString();
            Debug.WriteLine(line);

            lock (SyncRoot)
            {
                Directory.CreateDirectory(LogDirectory);
                var filePath = Path.Combine(
                    LogDirectory,
                    $"client-{DateTime.UtcNow.ToString("yyyyMMdd", CultureInfo.InvariantCulture)}.log");
                File.AppendAllText(filePath, line + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch
        {
            // Logging must never crash the caller or recurse into exception handlers.
        }
    }
}
