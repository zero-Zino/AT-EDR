using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MyEDR.Infrastructure.Services;

/// <summary>
/// Opens the backend named pipe with only the access rights the backend's
/// pipe DACL grants to the user (0x12019b: no FILE_CREATE_PIPE_INSTANCE),
/// and with Identification-level impersonation so a rogue pipe server cannot
/// impersonate this client.
/// .NET 8 has no NamedPipeClientStream constructor taking PipeAccessRights,
/// so the handle is opened with CreateFileW and wrapped in a stream.
/// </summary>
internal static class RestrictedPipeConnector
{
    // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES |
    // FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE  (subset of 0x12019b)
    private const uint DesiredAccess = 0x0001 | 0x0002 | 0x0008 | 0x0080 | 0x0100 | 0x00020000 | 0x00100000;

    private const uint OpenExisting = 3;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint SecuritySqosPresent = 0x00100000;
    private const uint SecurityIdentification = 0x00010000;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPipeBusy = 231;

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateFile(
        string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", EntryPoint = "WaitNamedPipeW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WaitNamedPipe(string name, uint timeoutMs);

    public static async Task<NamedPipeClientStream> ConnectAsync(
        string serverName, string pipeName, int timeoutMs, bool isAsync, CancellationToken ct)
    {
        string path = $@"\\{serverName}\pipe\{pipeName}";
        uint flags = SecuritySqosPresent | SecurityIdentification | (isAsync ? FileFlagOverlapped : 0);
        var clock = Stopwatch.StartNew();

        while (true)
        {
            ct.ThrowIfCancellationRequested();

            SafePipeHandle handle = CreateFile(path, DesiredAccess, 0, IntPtr.Zero, OpenExisting, flags, IntPtr.Zero);
            if (!handle.IsInvalid)
            {
                return new NamedPipeClientStream(PipeDirection.InOut, isAsync, isConnected: true, handle);
            }

            int error = Marshal.GetLastWin32Error();
            handle.Dispose();

            int remaining = timeoutMs - (int)clock.ElapsedMilliseconds;
            if (remaining <= 0)
            {
                throw new TimeoutException($"Timed out connecting to {path} (last error {error}).");
            }

            if (error == ErrorPipeBusy)
            {
                uint wait = (uint)Math.Min(remaining, 500);
                await Task.Run(() => WaitNamedPipe(path, wait), ct);
            }
            else if (error == ErrorFileNotFound)
            {
                await Task.Delay(Math.Min(remaining, 100), ct);   // backend not listening yet
            }
            else
            {
                throw new Win32Exception(error, $"Cannot open {path}");
            }
        }
    }
}
