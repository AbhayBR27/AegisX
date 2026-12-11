using AegisX.Daemon.Contracts;

namespace AegisX.Daemon.Infrastructure;

/// <summary>
/// Acquires a Windows User-SID-scoped local Mutex so each signed-in user runs at most one AegisX.Daemon instance.
/// </summary>
public sealed class UserSingleInstanceMutex : IDisposable
{
    private Mutex? _mutex;
    private bool _hasHandle;

    public string MutexName { get; }

    public UserSingleInstanceMutex(string baseName = "AegisX.Daemon", string? sidOverride = null)
    {
        MutexName = PipeEndpointHelper.BuildUserSidScopedMutexName(baseName, sidOverride);
    }

    public bool TryAcquire()
    {
        if (_mutex is not null)
        {
            return _hasHandle;
        }

        var mutex = new Mutex(initiallyOwned: false, name: MutexName);
        try
        {
            try
            {
                _hasHandle = mutex.WaitOne(0, exitContext: false);
            }
            catch (AbandonedMutexException)
            {
                // Previous daemon terminated abnormally; ownership safely recovered.
                _hasHandle = true;
            }

            if (!_hasHandle)
            {
                mutex.Dispose();
                return false;
            }

            _mutex = mutex;
            return true;
        }
        catch
        {
            mutex.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        var mutex = Interlocked.Exchange(ref _mutex, null);
        if (mutex is null)
        {
            return;
        }

        if (_hasHandle)
        {
            try
            {
                mutex.ReleaseMutex();
            }
            catch
            {
            }
            _hasHandle = false;
        }

        mutex.Dispose();
    }
}
