// VODKA Simulation Step Patch - standalone portable Windows x64 tool.
// Detects the GTA VI Xbox Series 1.0.2.1 timing code by signature, so it works
// with signed or unsigned host images at any install path or under any filename.
// RAM-only patch; no game or runner files are modified.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

internal static class VodkaNative
{
    public const uint CapOffset = 0x06159EC0;
    public const long RateSite1 = 0x01E0FC62;
    public const long RateSite2 = 0x0224359A;
    public const long RateSite3 = 0x02241FDB;
    public const float StockCap = 0.0666666701f;

    private const uint TH32CS_SNAPMODULE = 0x00000008;
    private const uint TH32CS_SNAPMODULE32 = 0x00000010;
    private const uint PAGE_READWRITE = 0x40;
    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint PROCESS_VM_WRITE = 0x0020;
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MODULEENTRY32
    {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExePath;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", EntryPoint = "Module32FirstW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Module32First(IntPtr snapshot, ref MODULEENTRY32 entry);

    [DllImport("kernel32.dll", EntryPoint = "Module32NextW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Module32Next(IntPtr snapshot, ref MODULEENTRY32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, int size, out IntPtr bytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteProcessMemory(IntPtr process, IntPtr address, byte[] buffer, int size, out IntPtr bytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualProtectEx(IntPtr process, IntPtr address, UIntPtr size, uint newProtection, out uint oldProtection);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetConsoleWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("kernel32.dll")]
    private static extern bool AllocConsole();

    public static void HideConsole()
    {
        IntPtr hwnd = GetConsoleWindow();
        if (hwnd != IntPtr.Zero) ShowWindow(hwnd, 0);
    }

    public static void ShowConsole()
    {
        if (GetConsoleWindow() == IntPtr.Zero) AllocConsole();
    }

    public static IntPtr OpenTarget(uint processId, bool write)
    {
        uint access = PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        if (write) access |= PROCESS_VM_WRITE;
        return OpenProcess(access, false, processId);
    }

    public static void Close(IntPtr handle)
    {
        if (handle != IntPtr.Zero) CloseHandle(handle);
    }

    public static byte[] Read(IntPtr process, long address, int length)
    {
        byte[] buffer = new byte[length];
        IntPtr bytesRead;
        if (!ReadProcessMemory(process, new IntPtr(address), buffer, length, out bytesRead) || bytesRead.ToInt64() != length)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read the selected process memory.");
        return buffer;
    }

    public static void Write(IntPtr process, long address, byte[] data)
    {
        IntPtr location = new IntPtr(address);
        uint oldProtection;
        if (!VirtualProtectEx(process, location, new UIntPtr((uint)data.Length), PAGE_READWRITE, out oldProtection))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not change memory protection for the selected process.");

        try
        {
            byte[] original = Read(process, address, data.Length);
            IntPtr bytesWritten;
            bool ok = WriteProcessMemory(process, location, data, data.Length, out bytesWritten);
            if (!ok || bytesWritten.ToInt64() != data.Length)
            {
                int error = Marshal.GetLastWin32Error();
                IntPtr ignored;
                WriteProcessMemory(process, location, original, original.Length, out ignored);
                throw new Win32Exception(error, "Could not write the simulation-step setting; the previous bytes were restored where possible.");
            }
        }
        finally
        {
            uint ignored;
            VirtualProtectEx(process, location, new UIntPtr((uint)data.Length), oldProtection, out ignored);
        }
    }

    public static List<TargetInfo> FindTargets(bool includeUnsigned)
    {
        var found = new List<TargetInfo>();
        foreach (Process process in Process.GetProcesses())
        {
            try
            {
                foreach (TargetInfo target in InspectProcess((uint)process.Id, process.ProcessName))
                {
                    if (!includeUnsigned && !target.IsUnsigned) continue;
                    found.Add(target);
                }
            }
            catch
            {
                // Processes that cannot be inspected are skipped.
            }
            finally
            {
                process.Dispose();
            }
        }

        found.Sort(delegate(TargetInfo a, TargetInfo b)
        {
            int name = StringComparer.OrdinalIgnoreCase.Compare(a.ProcessName, b.ProcessName);
            return name != 0 ? name : a.Pid.CompareTo(b.Pid);
        });
        return found;
    }

    private static IEnumerable<TargetInfo> InspectProcess(uint pid, string processName)
    {
        IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snapshot == IntPtr.Zero || snapshot.ToInt64() == -1)
            snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
        if (snapshot == IntPtr.Zero || snapshot.ToInt64() == -1) yield break;

        IntPtr handle = IntPtr.Zero;
        try
        {
            MODULEENTRY32 entry = new MODULEENTRY32();
            entry.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32));
            if (!Module32First(snapshot, ref entry)) yield break;

            do
            {
                // The title image is mapped as a ~180 MB executable/DLL; skip small modules.
                if (entry.modBaseSize < 0x08000000u) continue;

                string path = entry.szExePath ?? String.Empty;
                long baseAddress = entry.modBaseAddr.ToInt64();
                bool compatible = false;

                if (handle == IntPtr.Zero) handle = OpenTarget(pid, false);
                if (handle != IntPtr.Zero)
                {
                    try { compatible = MatchesTitleImage(handle, baseAddress, entry.modBaseSize); }
                    catch { compatible = false; }
                }

                if (!compatible) continue;

                yield return new TargetInfo
                {
                    Pid = (int)pid,
                    ProcessName = processName,
                    ModuleName = entry.szModule ?? String.Empty,
                    ModulePath = path,
                    BaseAddress = baseAddress,
                    ImageSize = entry.modBaseSize,
                    IsUnsigned = HasNoAuthenticodeCertificate(path)
                };
            }
            while (Module32Next(snapshot, ref entry));
        }
        finally
        {
            Close(handle);
            Close(snapshot);
        }
    }

    // Signature-based identification: independent of executable name, image size,
    // and Authenticode signature status.
    public static bool MatchesTitleImage(IntPtr handle, long baseAddress, uint mappedSize)
    {
        byte[] dos = Read(handle, baseAddress, 64);
        if (dos[0] != (byte)'M' || dos[1] != (byte)'Z') return false;
        int peOffset = BitConverter.ToInt32(dos, 0x3C);
        if (peOffset < 0x40 || peOffset > 0x1000) return false;

        byte[] pe = Read(handle, baseAddress + peOffset, 26);
        if (pe[0] != (byte)'P' || pe[1] != (byte)'E' || pe[2] != 0 || pe[3] != 0) return false;
        if (BitConverter.ToUInt16(pe, 4) != 0x8664) return false; // x64
        if (BitConverter.ToUInt16(pe, 24) != 0x020B) return false; // PE32+

        byte[] sizeBytes = Read(handle, baseAddress + peOffset + 24 + 56, 4);
        uint sizeOfImage = BitConverter.ToUInt32(sizeBytes, 0);
        if (sizeOfImage < 0x08000000u || sizeOfImage > 0x40000000u) return false;
        if (mappedSize != 0 && (mappedSize < sizeOfImage - 0x1000u || mappedSize > sizeOfImage + 0x100000u)) return false;
        if (CapOffset + 4u > sizeOfImage || RateSite3 + 7 > sizeOfImage) return false;

        byte[] capBytes = Read(handle, baseAddress + CapOffset, 4);
        float cap = BitConverter.ToSingle(capBytes, 0);
        if (Single.IsNaN(cap) || Single.IsInfinity(cap) || cap < 0.03f || cap > 1.0f) return false;

        return CheckRateSite1(Read(handle, baseAddress + RateSite1, 6))
            && CheckRateSite2(Read(handle, baseAddress + RateSite2, 6))
            && CheckRateSite3(Read(handle, baseAddress + RateSite3, 7));
    }

    public static bool IsValidCapValue(float cap)
    {
        return !Single.IsNaN(cap) && !Single.IsInfinity(cap) && cap >= 0.03f && cap <= 1.0f;
    }

    private static bool CheckRateSite1(byte[] b)
    {
        if (b[0] == 0x8B && b[1] == 0x87 && b[2] == 0x10 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00) return true;
        return b[0] == 0xB8 && b[5] == 0x90 && IsPlausibleRate(BitConverter.ToUInt32(b, 1));
    }

    private static bool CheckRateSite2(byte[] b)
    {
        if (b[0] == 0x8B && b[1] == 0x86 && b[2] == 0x10 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00) return true;
        return b[0] == 0xB8 && b[5] == 0x90 && IsPlausibleRate(BitConverter.ToUInt32(b, 1));
    }

    private static bool CheckRateSite3(byte[] b)
    {
        if (b[0] == 0x83 && b[1] == 0xB8 && b[2] == 0x10 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00 && b[6] == 0x00) return true;
        return b[0] == 0xB8 && b[5] == 0xEB && b[6] == 0x0D && IsPlausibleRate(BitConverter.ToUInt32(b, 1));
    }

    private static bool IsPlausibleRate(uint rate)
    {
        return rate >= 1 && rate <= 240;
    }

    // Reads the PE certificate table directory from the image file (header only).
    // A zero-sized security directory means the executable has no Authenticode signature.
    public static bool HasNoAuthenticodeCertificate(string path)
    {
        if (String.IsNullOrEmpty(path)) return true;
        try
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                byte[] header = new byte[0x1000];
                int read = stream.Read(header, 0, header.Length);
                if (read < 0x40 || header[0] != (byte)'M' || header[1] != (byte)'Z') return true;
                int peOffset = BitConverter.ToInt32(header, 0x3C);
                if (peOffset < 0x40 || peOffset > read - 24) return true;
                if (header[peOffset] != (byte)'P' || header[peOffset + 1] != (byte)'E') return true;
                int optOffset = peOffset + 24;
                ushort magic = BitConverter.ToUInt16(header, optOffset);
                int certDirectory = optOffset + (magic == 0x020B ? 144 : 128);
                if (certDirectory + 8 > read) return true;
                return BitConverter.ToUInt32(header, certDirectory + 4) == 0;
            }
        }
        catch
        {
            return true; // If the file cannot be inspected, do not block it.
        }
    }

    // Offline check of any PE executable on disk; never modifies the file.
    public static string CheckFile(string path)
    {
        try
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long fileLength = fs.Length;
                byte[] header = new byte[0x1000];
                int headRead = fs.Read(header, 0, header.Length);
                if (headRead < 0x40 || header[0] != (byte)'M' || header[1] != (byte)'Z')
                    return "Not a PE executable.";

                int peOffset = BitConverter.ToInt32(header, 0x3C);
                if (peOffset < 0x40 || peOffset > headRead - 24) return "Invalid PE header.";
                fs.Position = peOffset;
                byte[] pe = new byte[24];
                if (fs.Read(pe, 0, pe.Length) != pe.Length || pe[0] != (byte)'P' || pe[1] != (byte)'E')
                    return "Invalid PE signature.";
                if (BitConverter.ToUInt16(pe, 4) != 0x8664) return "Not an x64 PE image.";

                ushort optSize = BitConverter.ToUInt16(pe, 20);
                ushort sectionCount = BitConverter.ToUInt16(pe, 6);
                if (optSize < 144) return "Invalid optional header.";

                byte[] opt = new byte[optSize];
                fs.Position = peOffset + 24;
                if (fs.Read(opt, 0, optSize) != optSize) return "Truncated optional header.";
                if (BitConverter.ToUInt16(opt, 0) != 0x020B) return "Not a PE32+ image.";

                uint sizeOfImage = BitConverter.ToUInt32(opt, 56);
                bool unsigned = BitConverter.ToUInt32(opt, 144 + 4) == 0;

                byte[] sections = new byte[sectionCount * 40];
                fs.Position = peOffset + 24 + optSize;
                if (fs.Read(sections, 0, sections.Length) != sections.Length) return "Truncated section table.";

                long CapOffset = 0x06159EC0;
                if (CapOffset + 4 > sizeOfImage || RateSite3 + 7 > sizeOfImage)
                    return "Not a compatible GTA VI 1.0.2.1 timing image (unexpected image size 0x" + sizeOfImage.ToString("X8") + ").";

                byte[] capBytes = ReadRva(fs, sections, sectionCount, fileLength, (uint)CapOffset, 4);
                byte[] s1 = ReadRva(fs, sections, sectionCount, fileLength, (uint)RateSite1, 6);
                byte[] s2 = ReadRva(fs, sections, sectionCount, fileLength, (uint)RateSite2, 6);
                byte[] s3 = ReadRva(fs, sections, sectionCount, fileLength, (uint)RateSite3, 7);
                if (capBytes == null || s1 == null || s2 == null || s3 == null)
                    return "Not a compatible GTA VI 1.0.2.1 timing image (code offsets not mapped).";

                float cap = BitConverter.ToSingle(capBytes, 0);
                bool sigOk = CheckRateSite1(s1) && CheckRateSite2(s2) && CheckRateSite3(s3) && IsValidCapValue(cap);
                if (!sigOk)
                    return "Not a compatible GTA VI 1.0.2.1 timing image (signatures do not match).";

                return String.Format(CultureInfo.InvariantCulture,
                    "Compatible GTA VI 1.0.2.1 timing image ({0}, image 0x{1:X8}, stock/patched cap {2:F2} ms).",
                    unsigned ? "unsigned" : "signed", sizeOfImage, cap * 1000.0);
            }
        }
        catch (Exception ex)
        {
            return "Could not inspect file: " + ex.Message;
        }
    }

    private static byte[] ReadRva(FileStream fs, byte[] sections, ushort sectionCount, long fileLength, uint rva, int length)
    {
        for (int i = 0; i < sectionCount; i++)
        {
            int o = i * 40;
            uint virtualSize = BitConverter.ToUInt32(sections, o + 8);
            uint virtualAddress = BitConverter.ToUInt32(sections, o + 12);
            uint rawSize = BitConverter.ToUInt32(sections, o + 16);
            uint rawPointer = BitConverter.ToUInt32(sections, o + 20);
            uint span = Math.Max(virtualSize, rawSize);
            if (rva >= virtualAddress && (long)rva + length <= (long)virtualAddress + span)
            {
                long fileOffset = (long)rawPointer + (rva - virtualAddress);
                if (fileOffset < 0 || fileOffset + length > fileLength || (long)rva - virtualAddress + length > rawSize)
                    return null;
                byte[] buffer = new byte[length];
                fs.Position = fileOffset;
                return fs.Read(buffer, 0, length) == length ? buffer : null;
            }
        }
        return null;
    }

    public static float ReadCap(IntPtr handle, long baseAddress)
    {
        return BitConverter.ToSingle(Read(handle, baseAddress + CapOffset, 4), 0);
    }

    public static void ApplyCap(IntPtr handle, long baseAddress, float newCap)
    {
        if (!IsValidCapValue(newCap)) throw new ArgumentOutOfRangeException("newCap");
        if (!MatchesTitleImage(handle, baseAddress, 0))
            throw new InvalidOperationException("The game timing signatures do not match the supported GTA VI 1.0.2.1 image. No memory was changed.");

        long address = baseAddress + CapOffset;
        byte[] original = Read(handle, address, 4);
        float before = BitConverter.ToSingle(original, 0);
        if (!IsValidCapValue(before))
            throw new InvalidOperationException("The simulation-cap value is outside the expected range. No memory was changed.");

        byte[] replacement = BitConverter.GetBytes(newCap);
        Write(handle, address, replacement);
        float verify = BitConverter.ToSingle(Read(handle, address, 4), 0);
        if (Math.Abs((verify - newCap) * 1000.0f) > 0.05f)
        {
            try { Write(handle, address, original); } catch { }
            throw new InvalidOperationException("The value did not read back correctly; the previous value was restored.");
        }
    }
}

internal sealed class TargetInfo
{
    public int Pid;
    public string ProcessName;
    public string ModuleName;
    public string ModulePath;
    public long BaseAddress;
    public uint ImageSize;
    public bool IsUnsigned;

    public string Display
    {
        get
        {
            return String.Format(CultureInfo.InvariantCulture, "{0}.exe{1} | PID {2} | {3} | image {4}",
                ProcessName,
                IsUnsigned ? " [unsigned]" : " [signed]",
                Pid,
                ModuleName,
                ("0x" + ImageSize.ToString("X8")));
        }
    }
}

internal static class Program
{
    internal const string AppTitle = "VODKA Simulation Patch";

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            VodkaNative.ShowConsole();
            return RunCli(args);
        }

        VodkaNative.HideConsole();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new PatchForm());
        return 0;
    }

    private static int RunCli(string[] args)
    {
        string command = args[0].ToLowerInvariant();
        if (command == "--help" || command == "-h" || command == "/?")
        {
            Console.WriteLine(AppTitle + " - portable x64 simulation-step patch (signed or unsigned images)");
            Console.WriteLine();
            Console.WriteLine("  (no arguments)              Launch the graphical interface");
            Console.WriteLine("  --list                      List detected compatible game processes");
            Console.WriteLine("  --status [--pid N]          Read the current simulation-step cap");
            Console.WriteLine("  --apply <ms> [--pid N]      Set the cap in milliseconds (70..250)");
            Console.WriteLine("  --restore [--pid N]         Restore the stock 66.67 ms cap");
            Console.WriteLine("  --check <path>              Offline check of any unsigned/signed exe for compatibility");
            Console.WriteLine("  --signed-only               Restrict detection to signed images");
            Console.WriteLine();
            Console.WriteLine("Runs at the same privilege level as the game. RAM-only, no files modified.");
            return 0;
        }

        if (command == "--check")
        {
            if (args.Length < 2)
            {
                Console.Error.WriteLine("Usage: VodkaSimulationPatch.exe --check <path-to-exe>");
                return 1;
            }
            string result = VodkaNative.CheckFile(args[1]);
            Console.WriteLine(result);
            return result.StartsWith("Compatible", StringComparison.Ordinal) ? 0 : 1;
        }

        bool includeUnsigned = true;
        int pid = 0;
        double applyMs = 0;
        for (int i = 1; i < args.Length; i++)
        {
            string a = args[i];
            if (a == "--signed-only") { includeUnsigned = false; continue; }
            if ((a == "--pid" || a == "-p") && i + 1 < args.Length)
            {
                if (!Int32.TryParse(args[++i], out pid)) { Console.Error.WriteLine("Invalid --pid value."); return 1; }
                continue;
            }
            if (command == "--apply" && applyMs == 0)
            {
                if (!Double.TryParse(a, NumberStyles.Float, CultureInfo.InvariantCulture, out applyMs))
                {
                    Console.Error.WriteLine("Invalid cap value; expected milliseconds (70..250).");
                    return 1;
                }
                continue;
            }
            Console.Error.WriteLine("Unknown argument: " + a);
            return 1;
        }

        if (command == "--list")
        {
            List<TargetInfo> targets = VodkaNative.FindTargets(includeUnsigned);
            if (targets.Count == 0)
            {
                Console.WriteLine("No compatible GTA VI 1.0.2.1 timing image found. Start the game and retry.");
                return 1;
            }
            foreach (TargetInfo t in targets)
            {
                IntPtr handle = VodkaNative.OpenTarget((uint)t.Pid, false);
                string capText = "?";
                if (handle != IntPtr.Zero)
                {
                    try { capText = (VodkaNative.ReadCap(handle, t.BaseAddress) * 1000.0).ToString("F2", CultureInfo.InvariantCulture) + " ms"; }
                    catch { }
                    finally { VodkaNative.Close(handle); }
                }
                Console.WriteLine(String.Format(CultureInfo.InvariantCulture,
                    "PID {0,-7} {1,-22} {2,-24} image {3,-10} {4,-9} cap {5}",
                    t.Pid, t.ProcessName + ".exe", t.ModuleName, "0x" + t.ImageSize.ToString("X8"),
                    t.IsUnsigned ? "unsigned" : "signed", capText));
            }
            return 0;
        }

        if (command != "--status" && command != "--apply" && command != "--restore")
        {
            Console.Error.WriteLine("Unknown command: " + args[0]);
            return 1;
        }

        if (command == "--apply" && (applyMs < 70.0 || applyMs > 250.0))
        {
            Console.Error.WriteLine("Cap must be between 70 and 250 ms.");
            return 1;
        }

        List<TargetInfo> candidates = VodkaNative.FindTargets(includeUnsigned);
        if (pid != 0)
        {
            candidates.RemoveAll(delegate(TargetInfo t) { return t.Pid != pid; });
        }
        if (candidates.Count == 0)
        {
            Console.Error.WriteLine("No compatible game process found" + (pid != 0 ? " for PID " + pid : "") + ". Start the game and retry.");
            return 1;
        }
        if (candidates.Count > 1)
        {
            Console.Error.WriteLine("Multiple compatible processes found; specify --pid:");
            foreach (TargetInfo t in candidates) Console.Error.WriteLine("  " + t.Display);
            return 1;
        }

        TargetInfo target = candidates[0];
        IntPtr h = VodkaNative.OpenTarget((uint)target.Pid, command != "--status");
        if (h == IntPtr.Zero)
        {
            Console.Error.WriteLine("Could not open PID " + target.Pid + ". Run this tool at the same privilege level as the game.");
            return 1;
        }
        try
        {
            if (command == "--status")
            {
                float cap = VodkaNative.ReadCap(h, target.BaseAddress);
                if (!VodkaNative.MatchesTitleImage(h, target.BaseAddress, 0))
                    throw new InvalidOperationException("Game timing signatures no longer match the supported build.");
                Console.WriteLine(String.Format(CultureInfo.InvariantCulture,
                    "PID {0} ({1}, {2}): current simulation-step cap {3:F2} ms",
                    target.Pid, target.ProcessName + ".exe", target.IsUnsigned ? "unsigned" : "signed", cap * 1000.0));
            }
            else if (command == "--apply")
            {
                VodkaNative.ApplyCap(h, target.BaseAddress, (float)(applyMs / 1000.0));
                Console.WriteLine(String.Format(CultureInfo.InvariantCulture, "Applied {0:F0} ms cap to PID {1}.", applyMs, target.Pid));
            }
            else
            {
                VodkaNative.ApplyCap(h, target.BaseAddress, VodkaNative.StockCap);
                Console.WriteLine(String.Format(CultureInfo.InvariantCulture, "Restored stock 66.67 ms cap for PID {0}.", target.Pid));
            }
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
        finally
        {
            VodkaNative.Close(h);
        }
    }
}

internal sealed class PatchForm : Form
{
    private readonly List<TargetInfo> targets = new List<TargetInfo>();
    private readonly Timer watchTimer = new Timer();
    private ComboBox processBox;
    private CheckBox unsignedCheck;
    private CheckBox autoApplyCheck;
    private NumericUpDown capInput;
    private Label capHint;
    private Label statusLabel;
    private string lastSignature = String.Empty;
    private bool watcherStatus;
    private bool refreshing;

    public PatchForm()
    {
        Text = Program.AppTitle;
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = true;
        ClientSize = new Size(650, 382);

        AddControl(new Label
        {
            Text = "VODKA / LARP low-FPS slow-motion patch",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            Location = new Point(20, 10),
            Size = new Size(610, 28)
        });

        AddControl(new Label
        {
            Text = "Raises the title simulation-step cap in memory. Detects compatible signed or unsigned images at any path.",
            Location = new Point(22, 44),
            Size = new Size(610, 24)
        });

        AddControl(new Label
        {
            Text = "Detected game process:",
            Location = new Point(22, 84),
            Size = new Size(150, 22)
        });

        processBox = new ComboBox
        {
            Location = new Point(176, 80),
            Size = new Size(355, 26),
            DropDownStyle = ComboBoxStyle.DropDownList
        };
        AddControl(processBox);

        Button refreshButton = new Button
        {
            Text = "Refresh",
            Location = new Point(542, 79),
            Size = new Size(86, 28)
        };
        refreshButton.Click += delegate(object s, EventArgs e) { UpdateTargetList(false); };
        AddControl(refreshButton);

        unsignedCheck = new CheckBox
        {
            Text = "Include unsigned executables",
            Checked = true,
            Location = new Point(22, 114),
            Size = new Size(520, 24)
        };
        unsignedCheck.CheckedChanged += delegate(object s, EventArgs e) { if (!refreshing) UpdateTargetList(false); };
        AddControl(unsignedCheck);

        autoApplyCheck = new CheckBox
        {
            Text = "Auto-apply cap as soon as the game is detected (or if the value resets)",
            Checked = true,
            Location = new Point(22, 140),
            Size = new Size(560, 24)
        };
        AddControl(autoApplyCheck);

        AddControl(new Label
        {
            Text = "Maximum simulation step (ms):",
            Location = new Point(22, 178),
            Size = new Size(220, 22)
        });

        capInput = new NumericUpDown
        {
            Minimum = 70m,
            Maximum = 250m,
            Increment = 10m,
            Value = 150m,
            Location = new Point(245, 174),
            Size = new Size(90, 26)
        };
        capInput.ValueChanged += delegate(object s, EventArgs e) { UpdateCapHint(); };
        AddControl(capInput);

        capHint = new Label
        {
            Location = new Point(350, 178),
            Size = new Size(278, 24)
        };
        AddControl(capHint);
        UpdateCapHint();

        Button applyButton = new Button
        {
            Text = "Apply simulation patch",
            Location = new Point(22, 220),
            Size = new Size(190, 38)
        };
        applyButton.Click += delegate(object s, EventArgs e) { InvokeCapAction("apply"); };
        AddControl(applyButton);

        Button restoreButton = new Button
        {
            Text = "Restore stock value",
            Location = new Point(224, 220),
            Size = new Size(170, 38)
        };
        restoreButton.Click += delegate(object s, EventArgs e) { InvokeCapAction("restore"); };
        AddControl(restoreButton);

        Button statusButton = new Button
        {
            Text = "Read status",
            Location = new Point(406, 220),
            Size = new Size(130, 38)
        };
        statusButton.Click += delegate(object s, EventArgs e) { InvokeCapAction("status"); };
        AddControl(statusButton);

        statusLabel = new Label
        {
            Location = new Point(22, 274),
            Size = new Size(606, 66),
            BorderStyle = BorderStyle.FixedSingle,
            Padding = new Padding(7)
        };
        AddControl(statusLabel);
        SetStatus("Waiting for the game image to load...", true);

        AddControl(new Label
        {
            Text = "RAM only · GTA VI Xbox Series 1.0.2.1 · Signature-based detection · Close the game to discard the patch",
            Location = new Point(22, 348),
            Size = new Size(606, 24)
        });

        watchTimer.Interval = 2000;
        watchTimer.Tick += delegate(object s, EventArgs e) { UpdateTargetList(true); };
        Shown += delegate(object s, EventArgs e)
        {
            UpdateTargetList(false);
            watchTimer.Start();
        };
        FormClosed += delegate(object s, FormClosedEventArgs e) { watchTimer.Stop(); };
    }

    private void AddControl(Control control)
    {
        Controls.Add(control);
    }

    private void SetStatus(string text, bool fromWatcher)
    {
        statusLabel.Text = text;
        watcherStatus = fromWatcher;
    }

    private void UpdateCapHint()
    {
        capHint.Text = capInput.Value < 100m
            ? "Near stock 66.67 ms; 150 ms is recommended for low FPS."
            : "Default 150 ms; stock is 66.67 ms.";
        capHint.ForeColor = capInput.Value < 100m ? Color.DarkOrange : SystemColors.ControlText;
    }

    private TargetInfo GetSelectedTarget()
    {
        int index = processBox.SelectedIndex;
        if (index < 0 || index >= targets.Count) return null;
        return targets[index];
    }

    private static string SignatureOf(List<TargetInfo> list)
    {
        var sb = new StringBuilder();
        foreach (TargetInfo t in list)
            sb.Append(t.Pid).Append(':').Append(t.BaseAddress.ToString("X")).Append(':').Append(t.ModuleName).Append(';');
        return sb.ToString();
    }

    private void UpdateTargetList(bool fromTimer)
    {
        if (refreshing) return;
        refreshing = true;
        try
        {
            int keepPid = 0;
            TargetInfo current = GetSelectedTarget();
            if (current != null) keepPid = current.Pid;

            List<TargetInfo> found = VodkaNative.FindTargets(unsignedCheck.Checked);
            string nextSignature = SignatureOf(found);
            bool changed = nextSignature != lastSignature;
            lastSignature = nextSignature;

            if (fromTimer && !changed)
            {
                if (autoApplyCheck.Checked) EnsureCapApplied(false);
                return;
            }

            targets.Clear();
            targets.AddRange(found);
            processBox.Items.Clear();
            foreach (TargetInfo target in targets) processBox.Items.Add(target.Display);

            if (targets.Count == 0)
            {
                SetStatus(unsignedCheck.Checked
                    ? "Waiting for the unsigned/signed game image to load. Auto-apply will patch it as soon as it appears."
                    : "No signed compatible image found. Enable 'Include unsigned executables' to include unsigned hosts.", true);
                return;
            }

            int chosen = 0;
            if (keepPid != 0)
            {
                for (int i = 0; i < targets.Count; i++)
                {
                    if (targets[i].Pid == keepPid) { chosen = i; break; }
                }
            }
            processBox.SelectedIndex = chosen;

            if (autoApplyCheck.Checked)
            {
                EnsureCapApplied(true);
            }
            else if (fromTimer && watcherStatus)
            {
                TargetInfo selected = GetSelectedTarget();
                SetStatus(String.Format(CultureInfo.InvariantCulture,
                    "Detected {0}.exe (PID {1}, {2}, image {3}). Click Apply to set the {4:F0} ms cap.",
                    selected.ProcessName, selected.Pid, selected.IsUnsigned ? "unsigned" : "signed",
                    "0x" + selected.ImageSize.ToString("X8"), capInput.Value), true);
            }
            else if (!fromTimer)
            {
                SetStatus("Select the game process. Use Apply to remove low-FPS slow motion; Read status changes nothing.", false);
            }
        }
        finally
        {
            refreshing = false;
        }
    }

    // Called by the watcher. Writes only when the cap differs from the requested value.
    private void EnsureCapApplied(bool newlyDetected)
    {
        TargetInfo target = GetSelectedTarget();
        if (target == null) return;

        float desired = (float)((double)capInput.Value / 1000.0);
        IntPtr handle = VodkaNative.OpenTarget((uint)target.Pid, true);
        if (handle == IntPtr.Zero)
        {
            if (!newlyDetected && watcherStatus)
                SetStatus("Watcher: could not open PID " + target.Pid + " (privilege level mismatch).", true);
            return;
        }
        try
        {
            float current = VodkaNative.ReadCap(handle, target.BaseAddress);
            if (Math.Abs(current - desired) * 1000.0f <= 0.05f)
            {
                if (newlyDetected && watcherStatus)
                    SetStatus(String.Format(CultureInfo.InvariantCulture,
                        "Detected {0}.exe (PID {1}, {2}); cap already {3:F2} ms.",
                        target.ProcessName, target.Pid, target.IsUnsigned ? "unsigned" : "signed", current * 1000.0), true);
                return;
            }
            // Only auto-correct near-stock/invalid caps (66.67 ms stock, or low values
            // like 70 ms that barely help); leave valid custom caps untouched.
            float currentMs = current * 1000.0f;
            if (VodkaNative.IsValidCapValue(current) && currentMs >= 100.0f)
            {
                if (newlyDetected && watcherStatus)
                    SetStatus(String.Format(CultureInfo.InvariantCulture,
                        "Detected {0}.exe (PID {1}, {2}, image {3}); cap {4:F2} ms left unchanged.",
                        target.ProcessName, target.Pid, target.IsUnsigned ? "unsigned" : "signed",
                        "0x" + target.ImageSize.ToString("X8"), currentMs), true);
                return;
            }

            VodkaNative.ApplyCap(handle, target.BaseAddress, desired);
            SetStatus(String.Format(CultureInfo.InvariantCulture,
                "Auto-applied {0:F0} ms cap to {1}.exe (PID {2}, {3}, image {4}, previous {5:F2} ms). Frame-rate setting was left alone.",
                capInput.Value, target.ProcessName, target.Pid, target.IsUnsigned ? "unsigned" : "signed",
                "0x" + target.ImageSize.ToString("X8"), currentMs), true);
        }
        catch (Exception ex)
        {
            if (newlyDetected || watcherStatus) SetStatus("Watcher: " + ex.Message, true);
        }
        finally
        {
            VodkaNative.Close(handle);
        }
    }

    private void InvokeCapAction(string action)
    {
        TargetInfo target = GetSelectedTarget();
        if (target == null)
        {
            SetStatus("Select a detected game process first.", false);
            return;
        }

        IntPtr handle = VodkaNative.OpenTarget((uint)target.Pid, action != "status");
        if (handle == IntPtr.Zero)
        {
            MessageBox.Show("Could not open the selected process. Run this helper at the same permission level as the game.",
                Program.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            SetStatus("Could not open the selected process. Check privilege level.", false);
            return;
        }

        try
        {
            if (action == "status")
            {
                if (!VodkaNative.MatchesTitleImage(handle, target.BaseAddress, 0))
                    throw new InvalidOperationException("The game timing signatures do not match the supported GTA VI 1.0.2.1 image. No memory was changed.");
                float cap = VodkaNative.ReadCap(handle, target.BaseAddress);
                SetStatus(String.Format(CultureInfo.InvariantCulture,
                    "Compatible {0} image detected in {1}.exe (PID {2}, {3}). Current simulation-step cap: {4:F2} ms. No values changed.",
                    target.IsUnsigned ? "unsigned" : "signed", target.ProcessName, target.Pid, target.ModuleName, cap * 1000.0), false);
                return;
            }

            float newCap = action == "apply"
                ? (float)((double)capInput.Value / 1000.0)
                : VodkaNative.StockCap;

            if (action == "restore") autoApplyCheck.Checked = false;
            VodkaNative.ApplyCap(handle, target.BaseAddress, newCap);
            SetStatus(action == "apply"
                ? String.Format(CultureInfo.InvariantCulture,
                    "Applied {0:F0} ms simulation-step cap to {1}.exe (PID {2}, {3}). Frame-rate setting was left alone.",
                    capInput.Value, target.ProcessName, target.Pid, target.IsUnsigned ? "unsigned" : "signed")
                : String.Format(CultureInfo.InvariantCulture,
                    "Restored stock 66.67 ms simulation-step cap for {0}.exe (PID {1}). Auto-apply turned off.", target.ProcessName, target.Pid), false);
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message, false);
            MessageBox.Show(ex.Message, Program.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            VodkaNative.Close(handle);
        }
    }
}
