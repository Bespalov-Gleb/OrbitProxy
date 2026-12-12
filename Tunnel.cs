using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace OrbitProxy;

internal sealed class Tunnel : IDisposable
{
    // With no surviving job handle Windows terminates the child even after a UI crash.
    [StructLayout(LayoutKind.Sequential)]
    private struct JobLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinMemory, MaxMemory;
        public uint ProcessLimit;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }
    [DllImport("kernel32", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string? name);
    [DllImport("kernel32", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JobLimits limits, uint size);
    [DllImport("kernel32", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    [DllImport("kernel32")] private static extern bool AttachConsole(uint processId);
    [DllImport("kernel32")] private static extern bool FreeConsole();
    [DllImport("kernel32")] private static extern uint GetConsoleProcessList([Out] uint[] processes, uint count);
    [DllImport("kernel32")] private static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32")] private static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);

    private readonly Process process = new();
    private readonly SafeFileHandle job = CreateJobObject(IntPtr.Zero, null);
    private bool started;

    public void Start(string config, Action<string> report, Action exited)
    {
        var limits = new JobLimits { Flags = 0x2000 };
        if (job.IsInvalid || !SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<JobLimits>()))
            throw new Win32Exception();
        var dir = Path.Combine(AppContext.BaseDirectory, "engine");
        process.StartInfo = new ProcessStartInfo(Path.Combine(dir, "sing-box.exe"), "run --disable-color -c stdin") {
            WorkingDirectory = dir, UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
        DataReceivedEventHandler line = (_, e) => { if (e.Data is string data) report(data); };
        process.OutputDataReceived += line;
        process.ErrorDataReceived += line;
        process.Exited += (_, _) => exited();
        process.EnableRaisingEvents = true;
        started = process.Start();
        // Core reads the entire config from stdin before it can install routes.
        if (!AssignProcessToJobObject(job, process.Handle)) throw new Win32Exception();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        process.StandardInput.Write(config);
        process.StandardInput.Close();
    }

    public void Dispose()
    {
        try {
            if (started && !process.HasExited) {
                // Give the core time to release routes, DNS and its adapter normally.
                if (AttachConsole((uint)process.Id)) {
                    try {
                        var owners = new uint[2];
                        if (GetConsoleProcessList(owners, 2) == 2 &&
                            Array.IndexOf(owners, (uint)process.Id) >= 0 &&
                            Array.IndexOf(owners, (uint)Environment.ProcessId) >= 0 &&
                            SetConsoleCtrlHandler(IntPtr.Zero, true) && GenerateConsoleCtrlEvent(0, 0))
                            process.WaitForExit(2500);
                    } finally { FreeConsole(); }
                }
                if (!process.HasExited) process.Kill();
                process.WaitForExit(2500);
            }
        } catch (InvalidOperationException) { /* exited concurrently */ }
        finally { job.Dispose(); process.Dispose(); }
    }
}
