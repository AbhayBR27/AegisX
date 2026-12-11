using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AegisX.Daemon.Native;

internal sealed record TcpConnectionSample(
    int Pid,
    uint State,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort);

/// <summary>
/// Captures IPv4 and IPv6 TCP ownership tables using <c>GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)</c>
/// for listening port detection and outbound cloud AI API attribution.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class TcpTableReader
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int ErrorInsufficientBuffer = 122;

    public const uint TcpStateListen = 2;
    public const uint TcpStateSynSent = 3;
    public const uint TcpStateEstablished = 5;

    public static bool IsListeningSocket(TcpConnectionSample sock) =>
        sock.State == TcpStateListen ||
        ((sock.RemoteAddress.Equals(IPAddress.Any) || sock.RemoteAddress.Equals(IPAddress.IPv6Any)) &&
         sock.RemotePort == 0 &&
         sock.LocalPort > 0);

    public static IReadOnlyList<TcpConnectionSample> CaptureExtendedTcpTableSafe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        var samples = new List<TcpConnectionSample>(128);
        ReadTcpV4TableSafe(samples);
        ReadTcpV6TableSafe(samples);
        return samples;
    }

    private static void ReadTcpV4TableSafe(List<TcpConnectionSample> output)
    {
        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, sort: false, AfInet, TcpTableOwnerPidAll, 0);
        if (bufferSize <= 0)
        {
            return;
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint status = GetExtendedTcpTable(buffer, ref bufferSize, sort: false, AfInet, TcpTableOwnerPidAll, 0);
                if (status == ErrorInsufficientBuffer)
                {
                    continue;
                }

                if (status != 0)
                {
                    return;
                }

                int rowCount = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = buffer + sizeof(int);
                int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                    rowPtr += rowSize;

                    int localPort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.LocalPort);
                    int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.RemotePort);

                    output.Add(new TcpConnectionSample(
                        Pid: unchecked((int)row.OwningPid),
                        State: row.State,
                        LocalAddress: new IPAddress(row.LocalAddr),
                        LocalPort: localPort,
                        RemoteAddress: new IPAddress(row.RemoteAddr),
                        RemotePort: remotePort));
                }

                return;
            }
            catch
            {
                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static void ReadTcpV6TableSafe(List<TcpConnectionSample> output)
    {
        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, sort: false, AfInet6, TcpTableOwnerPidAll, 0);
        if (bufferSize <= 0)
        {
            return;
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint status = GetExtendedTcpTable(buffer, ref bufferSize, sort: false, AfInet6, TcpTableOwnerPidAll, 0);
                if (status == ErrorInsufficientBuffer)
                {
                    continue;
                }

                if (status != 0)
                {
                    return;
                }

                int rowCount = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = buffer + sizeof(int);
                int rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();

                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(rowPtr);
                    rowPtr += rowSize;

                    int localPort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.LocalPort);
                    int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.RemotePort);

                    output.Add(new TcpConnectionSample(
                        Pid: unchecked((int)row.OwningPid),
                        State: row.State,
                        LocalAddress: new IPAddress(row.LocalAddr),
                        LocalPort: localPort,
                        RemoteAddress: new IPAddress(row.RemoteAddr),
                        RemotePort: remotePort));
                }

                return;
            }
            catch
            {
                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int dwOutBufLen,
        [MarshalAs(UnmanagedType.Bool)] bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }
}
