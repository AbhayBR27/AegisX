using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Infrastructure;

public sealed class PipeSecurityFactory
{
    public const int DefaultPipeBufferSize = 65536;

    private readonly AegisOptions _options;

    public PipeSecurityFactory(IOptions<AegisOptions> options)
    {
        _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
    }

    public NamedPipeServerStream CreateServerStream(
        string? endpointOverride = null,
        int? maxServerInstances = null)
    {
        var resolvedEndpoint = ResolveConfiguredEndpoint(endpointOverride);
        var pipeName = PipeEndpointHelper.ExtractPipeName(resolvedEndpoint);
        int instances = maxServerInstances ?? NamedPipeServerStream.MaxAllowedServerInstances;

        if (_options.NamedPipe.RequireCurrentUserSidAcl && OperatingSystem.IsWindows())
        {
            var pipeSecurity = BuildCurrentUserPipeSecurity();
            return NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                instances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: DefaultPipeBufferSize,
                outBufferSize: DefaultPipeBufferSize,
                pipeSecurity);
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            instances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: DefaultPipeBufferSize,
            outBufferSize: DefaultPipeBufferSize);
    }

    public string ResolveConfiguredEndpoint(string? endpointOverride = null)
    {
        if (!string.IsNullOrWhiteSpace(endpointOverride))
        {
            return PipeEndpointHelper.NormalizeEndpoint(endpointOverride);
        }

        return PipeEndpointHelper.ResolveEndpoint(
            _options.NamedPipe.Endpoint,
            _options.NamedPipe.ScopeEndpointByUserSid);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static PipeSecurity BuildCurrentUserPipeSecurity()
    {
        var security = new PipeSecurity();

        // Explicitly block remote network access (NETWORK SID) in addition to omitting Everyone/Users/AuthenticatedUsers.
        var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        security.AddAccessRule(new PipeAccessRule(
            networkSid,
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null)
        {
            security.AddAccessRule(new PipeAccessRule(
                identity.User,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        var localSystemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        if (identity.User is null || !identity.User.Equals(localSystemSid))
        {
            // Permit LocalSystem if running alongside a Windows Service host; omit Everyone/Users/AuthenticatedUsers.
            security.AddAccessRule(new PipeAccessRule(
                localSystemSid,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        return security;
    }
}
