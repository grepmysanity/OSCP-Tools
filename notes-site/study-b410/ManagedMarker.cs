// CC0-1.0. Original managed-runtime probe. No shell, policy change or networking.
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
class ManagedMarker {
    [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
    static int Main(string[] args) {
        if(args.Length!=1 || args[0]!="TEACH-42") { Console.WriteLine("input-rejected"); return 2; }
        using(Process p=Process.GetCurrentProcess())
        using(SHA256 hash=SHA256.Create()) {
            string digest=BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(args[0]))).Replace("-","").ToLowerInvariant();
            bool windows=Environment.OSVersion.Platform==PlatformID.Win32NT;
            Console.WriteLine("marker=42 pid="+p.Id+" pointer_bytes="+IntPtr.Size+" platform="+Environment.OSVersion.Platform+" sha256="+digest);
            Console.WriteLine(windows ? "win32_pid="+GetCurrentProcessId() : "win32_api=unexecuted-on-this-platform");
        }
        return 0;
    }
}
