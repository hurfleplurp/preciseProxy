using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace PreciseProxy.Core
{
    /// <summary>
    /// Thin wrappers over Win32 for process identity and socket ownership.
    /// </summary>
    internal static class ProcessInfo
    {
        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int UDP_TABLE_OWNER_PID = 1;
        private const int ERROR_INSUFFICIENT_BUFFER = 122;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint TH32CS_SNAPPROCESS = 0x2;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32FirstW(IntPtr snap, ref PROCESSENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32NextW(IntPtr snap, ref PROCESSENTRY32W entry);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }

        public static string GetImagePath(int pid)
        {
            var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
            }
            finally { CloseHandle(h); }
        }

        /// <summary>Process creation time (FILETIME ticks) – used to detect PID reuse. 0 if unknown.</summary>
        public static long GetStartTime(int pid)
        {
            var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return 0;
            try { return GetProcessTimes(h, out var c, out _, out _, out _) ? c : 0; }
            finally { CloseHandle(h); }
        }

        /// <summary>pid → parent pid for every running process.</summary>
        public static Dictionary<int, int> GetParentMap()
        {
            var map = new Dictionary<int, int>();
            var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;
            try
            {
                var e = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W)) };
                if (!Process32FirstW(snap, ref e)) return map;
                do { map[(int)e.th32ProcessID] = (int)e.th32ParentProcessID; }
                while (Process32NextW(snap, ref e));
            }
            finally { CloseHandle(snap); }
            return map;
        }

        private static ushort NetPort(uint dw) => (ushort)(((dw & 0xFF) << 8) | ((dw >> 8) & 0xFF));

        /// <summary>Find the PID owning a local TCP port (0 if not found).</summary>
        public static int FindTcpOwner(ushort localPort, bool preferV6)
        {
            int pid = preferV6 ? ScanTcp(AF_INET6, localPort) : ScanTcp(AF_INET, localPort);
            if (pid == 0) pid = preferV6 ? ScanTcp(AF_INET, localPort) : ScanTcp(AF_INET6, localPort);
            return pid;
        }

        public static int FindUdpOwner(ushort localPort, bool preferV6)
        {
            int pid = preferV6 ? ScanUdp(AF_INET6, localPort) : ScanUdp(AF_INET, localPort);
            if (pid == 0) pid = preferV6 ? ScanUdp(AF_INET, localPort) : ScanUdp(AF_INET6, localPort);
            return pid;
        }

        private static int ScanTcp(int af, ushort port)
        {
            // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid  (24 bytes)
            // MIB_TCP6ROW_OWNER_PID: localAddr[16], scope, localPort, remoteAddr[16], scope, remotePort, state, pid (56 bytes)
            int rowSize = af == AF_INET ? 24 : 56;
            int portOff = af == AF_INET ? 8 : 20;
            int stateOff = af == AF_INET ? 0 : 48;
            int pidOff = af == AF_INET ? 20 : 52;
            return Scan(af, true, rowSize, portOff, stateOff, pidOff, port);
        }

        private static int ScanUdp(int af, ushort port)
        {
            // MIB_UDPROW_OWNER_PID: localAddr, localPort, pid (12 bytes)
            // MIB_UDP6ROW_OWNER_PID: localAddr[16], scope, localPort, pid (28 bytes)
            int rowSize = af == AF_INET ? 12 : 28;
            int portOff = af == AF_INET ? 4 : 20;
            int pidOff = af == AF_INET ? 8 : 24;
            return Scan(af, false, rowSize, portOff, -1, pidOff, port);
        }

        [DllImport("iphlpapi.dll")]
        private static extern int SetTcpEntry(IntPtr row);

        /// <summary>
        /// Tears down existing IPv4 TCP connections owned by matching processes so the app reconnects
        /// (and the new connections get tunnelled). IPv6 connections cannot be reset this way.
        /// </summary>
        public static int ResetTcpConnections(Func<int, bool> pidMatches)
        {
            int size = 0, reset = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (size <= 0) return 0;
            size += 4096;
            IntPtr buf = Marshal.AllocHGlobal(size);
            IntPtr row20 = Marshal.AllocHGlobal(20);
            try
            {
                if (GetExtendedTcpTable(buf, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return 0;
                int count = Marshal.ReadInt32(buf);
                for (int i = 0; i < count; i++)
                {
                    IntPtr row = buf + 4 + i * 24;
                    int state = Marshal.ReadInt32(row, 0);
                    int pid = Marshal.ReadInt32(row, 20);
                    uint remote = (uint)Marshal.ReadInt32(row, 12);
                    if (state != 5 /* ESTABLISHED */ || (remote & 0xFF) == 127 || !pidMatches(pid)) continue;
                    // MIB_TCPROW is the first 20 bytes of MIB_TCPROW_OWNER_PID.
                    for (int b = 4; b < 20; b += 4) Marshal.WriteInt32(row20, b, Marshal.ReadInt32(row, b));
                    Marshal.WriteInt32(row20, 0, 12 /* MIB_TCP_STATE_DELETE_TCB */);
                    if (SetTcpEntry(row20) == 0) reset++;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(row20);
                Marshal.FreeHGlobal(buf);
            }
            return reset;
        }

        private static int Scan(int af, bool tcp, int rowSize, int portOff, int stateOff, int pidOff, ushort port)
        {
            int size = 0;
            int ret = tcp ? GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
                          : GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (size <= 0) return 0;
                size += 4096; // table can grow between calls
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    ret = tcp ? GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
                              : GetExtendedUdpTable(buf, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
                    if (ret == ERROR_INSUFFICIENT_BUFFER) continue;
                    if (ret != 0) return 0;

                    int count = Marshal.ReadInt32(buf);
                    int fallback = 0;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr row = buf + 4 + i * rowSize;
                        if (NetPort((uint)Marshal.ReadInt32(row, portOff)) != port) continue;
                        int pid = Marshal.ReadInt32(row, pidOff);
                        if (stateOff < 0) return pid;
                        int state = Marshal.ReadInt32(row, stateOff);
                        if (state == 3 /* SYN_SENT */) return pid;
                        if (state != 2 /* LISTEN */ && fallback == 0) fallback = pid;
                    }
                    return fallback;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return 0;
        }
    }
}
