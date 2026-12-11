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
