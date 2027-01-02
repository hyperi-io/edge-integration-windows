// Does one harmless thing that a Sysmon rule looks for, whatever its own name and arguments are.
using System;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

public static class Fire
{
    const string Ask = "HYPERI_DO";
    const int Patience = 10000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct StartupInfo
    {
        public int Size;
        public string Reserved, Desktop, Title;
        public int X, Y, Width, Height, Columns, Rows, Fill, Flags;
        public short Show, MoreSize;
        public IntPtr More, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo
    {
        public IntPtr Process, Thread;
        public int ProcessId, ThreadId;
    }

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string program, StringBuilder line, IntPtr a, IntPtr b, bool inherit, uint flags, IntPtr environment, string folder, ref StartupInfo start, out ProcessInfo info);
    [DllImport("kernel32")]
    static extern uint WaitForSingleObject(IntPtr handle, uint wait);
    [DllImport("kernel32")]
    static extern bool GetExitCodeProcess(IntPtr handle, out int code);
    [DllImport("kernel32")]
    static extern bool TerminateProcess(IntPtr handle, int code);
    [DllImport("kernel32")]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int id);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool DebugBreakProcess(IntPtr process);
    [DllImport("dbghelp", SetLastError = true)]
    static extern bool MiniDumpWriteDump(IntPtr process, int id, IntPtr file, int kind, IntPtr a, IntPtr b, IntPtr c);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr LoadLibraryW(string path);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr security, uint how, uint flags, IntPtr template);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool WriteFile(IntPtr file, byte[] data, int size, out int written, IntPtr overlapped);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateNamedPipeW(string name, uint open, uint mode, uint most, uint sent, uint read, uint wait, IntPtr security);

    static readonly IntPtr Bad = new IntPtr(-1);

    static IntPtr Good(IntPtr handle)
    {
        if (handle == Bad || handle == IntPtr.Zero) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return handle;
    }

    // Starts a program with an exact command line. Returns its exit code, or its id where wait is 0.
    public static int Start(string program, string line, string action, int wait)
    {
        Environment.SetEnvironmentVariable(Ask, action);
        var start = new StartupInfo();
        start.Size = Marshal.SizeOf(start);
        ProcessInfo info;
        bool made = CreateProcessW(program, new StringBuilder(line), IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, null, ref start, out info);
        int error = Marshal.GetLastWin32Error();
        Environment.SetEnvironmentVariable(Ask, null);
        if (!made) { throw new Win32Exception(error, program + ": " + new Win32Exception(error).Message); }
        int code = info.ProcessId;
        if (wait > 0)
        {
            if (WaitForSingleObject(info.Process, (uint)wait) != 0)
            {
                TerminateProcess(info.Process, 258);
                WaitForSingleObject(info.Process, Patience);
            }
            GetExitCodeProcess(info.Process, out code);
        }
        CloseHandle(info.Thread);
        CloseHandle(info.Process);
        return code;
    }

    static RegistryKey Root(ref string path)
    {
        int cut = path.IndexOf('\\');
        string root = path.Substring(0, cut).ToUpperInvariant();
        path = path.Substring(cut + 1);
        switch (root)
        {
            case "HKLM": return Registry.LocalMachine;
            case "HKU": return Registry.Users;
            case "HKCR": path = "SOFTWARE\\Classes\\" + path; return Registry.LocalMachine;
        }
        throw new ArgumentException("no root " + root);
    }

    static string First(string path, int parts)
    {
        return string.Join("\\", path.Split('\\'), 0, parts);
    }

    // How much of a key's path is there.
    static int Had(RegistryKey root, string path)
    {
        for (int n = path.Split('\\').Length; n > 0; n--)
        {
            using (RegistryKey key = root.OpenSubKey(First(path, n))) { if (key != null) { return n; } }
        }
        return 0;
    }

    static void Undo(RegistryKey root, string path, int had)
    {
        for (int n = path.Split('\\').Length; n > had; n--) { root.DeleteSubKey(First(path, n), false); }
    }

    static void MakeKey(string path)
    {
        RegistryKey root = Root(ref path);
        int had = Had(root, path);
        if (had == path.Split('\\').Length) { throw new IOException("the key is there"); }
        root.CreateSubKey(path).Dispose();
        Undo(root, path, had);
    }

    // Writes a value, then puts back what was there.
    static void SetValue(string path, string data)
    {
        RegistryKey root = Root(ref path);
        int cut = path.LastIndexOf('\\');
        string name = path.Substring(cut + 1) == "(Default)" ? "" : path.Substring(cut + 1);
        path = path.Substring(0, cut);
        object value = data;
        RegistryValueKind kind = RegistryValueKind.String;
        if (data.StartsWith("DWORD (")) { value = (int)Convert.ToUInt32(data.Substring(7, 10), 16); kind = RegistryValueKind.DWord; }
        int had = Had(root, path);
        using (RegistryKey key = root.CreateSubKey(path))
        {
            object old = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            RegistryValueKind was = old == null ? kind : key.GetValueKind(name);
            key.SetValue(name, value, kind);
            if (old == null) { key.DeleteValue(name, false); } else { key.SetValue(name, old, was); }
        }
        Undo(root, path, had);
    }

    static void Write(string path, string text)
    {
        IntPtr file = Good(CreateFileW(path, 0x40000000, 7, IntPtr.Zero, 1, 0x80, IntPtr.Zero));
        byte[] data = Encoding.ASCII.GetBytes(text);
        int written;
        WriteFile(file, data, data.Length, out written, IntPtr.Zero);
        CloseHandle(file);
    }

    // Writes a file that is there again with what it has.
    static void MakeFile(string path)
    {
        if (File.Exists(path)) { File.WriteAllBytes(path, File.ReadAllBytes(path)); return; }
        Write(path, "hyperi");
        File.Delete(path);
    }

    static void Connect(string address, int port, int from, bool udp)
    {
        var there = new IPEndPoint(IPAddress.Parse(address), port);
        if (udp)
        {
            using (var client = new UdpClient(from)) { client.Send(new byte[] { 1 }, 1, there); }
            return;
        }
        TcpListener listener = new TcpListener(there);
        try { listener.Start(); } catch (SocketException) { listener = null; }
        using (var client = from == 0 ? new TcpClient() : new TcpClient(new IPEndPoint(there.Address, from)))
        {
            client.Connect(there);
            Thread.Sleep(20);
        }
        if (listener != null) { listener.Stop(); }
    }

    // Connects to a pipe Windows already has, and makes any other. Sysmon doesn't log one that closes at once.
    static void Pipe(string name, bool connect)
    {
        string path = "\\\\.\\pipe" + name;
        IntPtr pipe = CreateNamedPipeW(path, 3, 0, 1, 64, 64, 0, IntPtr.Zero);
        IntPtr client = connect || pipe == Bad ? Good(CreateFileW(path, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) : Bad;
        Thread.Sleep(200);
        if (client != Bad) { CloseHandle(client); }
        if (pipe != Bad) { CloseHandle(pipe); }
    }

    static void Open(string who, uint access)
    {
        int id;
        if (!int.TryParse(who, out id)) { id = System.Diagnostics.Process.GetProcessesByName(who)[0].Id; }
        CloseHandle(Good(OpenProcess(access, false, id)));
    }

    // Saves the memory of a child of ours, which loads the library that reads it.
    static void Dump(int id, string path)
    {
        IntPtr child = Good(OpenProcess(0x1FFFFF, false, id));
        using (var file = File.Create(path)) { MiniDumpWriteDump(child, id, file.SafeFileHandle.DangerousGetHandle(), 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
        CloseHandle(child);
    }

    // Asks Windows to stop a child of ours as a debugger would, which starts a thread in it.
    static void Break(int id)
    {
        IntPtr child = Good(OpenProcess(0x1FFFFF, false, id));
        bool done = DebugBreakProcess(child);
        int error = Marshal.GetLastWin32Error();
        CloseHandle(child);
        if (!done) { throw new Win32Exception(error); }
    }

    static int Do(string[] a)
    {
        switch (a[0])
        {
            case "start": return Start(a[1], a[2], null, Patience);
            case "sleep": Thread.Sleep(int.Parse(a[1])); break;
            case "file": MakeFile(a[1]); break;
            case "program": File.Copy(a[2], a[1]); File.Delete(a[1]); break;
            case "stream": Write(a[1], "hyperi"); Write(a[1] + ":" + a[2], a[3]); File.Delete(a[1]); break;
            case "time": Write(a[1], "hyperi"); File.SetCreationTimeUtc(a[1], new DateTime(2001, 1, 1)); File.Delete(a[1]); break;
            case "key": MakeKey(a[1]); break;
            case "value": SetValue(a[1], a[2]); break;
            case "dns": try { Dns.GetHostEntry(a[1]); } catch (SocketException) { } break;
            case "connect": Connect(a[1], int.Parse(a[2]), int.Parse(a[3]), a[4] == "udp"); break;
            case "pipe": Pipe(a[1], a[2].ToLowerInvariant() == "connectpipe"); break;
            case "load": Good(LoadLibraryW(a[1])); break;
            case "open": Open(a[1], Convert.ToUInt32(a[2], 16)); break;
            case "dump": Dump(int.Parse(a[1]), a[2]); break;
            case "break": Break(int.Parse(a[1])); break;
            default: throw new ArgumentException(a[0]);
        }
        return 0;
    }

    // Each line of a file of actions, for an account that isn't the one this runs as.
    static void All(string path)
    {
        foreach (string line in File.ReadAllLines(path))
        {
            try { Do(line.Split('\t')); } catch (Exception error) { Say(line, error); }
        }
    }

    static void Say(string action, Exception error)
    {
        string path = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "hyperi-fire\\errors.txt");
        File.AppendAllText(path, Environment.UserName + ": " + action.Replace('\t', ' ') + " -> " + error.Message.Trim() + "\r\n");
    }

    public static int Main(string[] arguments)
    {
        if (arguments.Length == 2 && arguments[0] == "--all") { All(arguments[1]); return 0; }
        string action = Environment.GetEnvironmentVariable(Ask);
        Environment.SetEnvironmentVariable(Ask, null);
        if (string.IsNullOrEmpty(action)) { return 0; }
        try { return Do(action.Split('\t')); }
        catch (Exception error) { Say(action, error); return 1; }
    }
}
