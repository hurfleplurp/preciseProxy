using System;
using System.Runtime.InteropServices;

namespace PreciseProxy.Core
{
    internal enum WinDivertLayer
    {
        Network = 0,
        NetworkForward = 1,
        Flow = 2,
        Socket = 3,
        Reflect = 4,
    }

    internal enum WinDivertEvent : byte
    {
        NetworkPacket = 0,
        FlowEstablished = 1,
        FlowDeleted = 2,
        SocketBind = 3,
        SocketConnect = 4,
        SocketListen = 5,
        SocketAccept = 6,
        SocketClose = 7,
    }

    [Flags]
    internal enum WinDivertFlags : ulong
    {
        None = 0,
        Sniff = 0x0001,
        Drop = 0x0002,
        RecvOnly = 0x0004,
        SendOnly = 0x0008,
    }

    /// <summary>
    /// Mirrors WINDIVERT_ADDRESS (80 bytes). Only the fields we use are exposed.
    /// </summary>
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    internal struct WinDivertAddress
    {
        [FieldOffset(0)] public long Timestamp;
        [FieldOffset(8)] public uint Bits;
        [FieldOffset(12)] public uint Reserved2;

        // Network layer union member
        [FieldOffset(16)] public uint IfIdx;
        [FieldOffset(20)] public uint SubIfIdx;

        // Socket / Flow layer union member
        [FieldOffset(16)] public ulong EndpointId;
        [FieldOffset(24)] public ulong ParentEndpointId;
        [FieldOffset(32)] public uint ProcessId;
        [FieldOffset(68)] public ushort LocalPort;   // host byte order
        [FieldOffset(70)] public ushort RemotePort;  // host byte order
        [FieldOffset(72)] public byte Protocol;

        public WinDivertEvent Event => (WinDivertEvent)((Bits >> 8) & 0xFF);

        public bool Outbound
        {
            get => (Bits & (1u << 17)) != 0;
            set => Bits = value ? (Bits | (1u << 17)) : (Bits & ~(1u << 17));
        }

        public bool Loopback => (Bits & (1u << 18)) != 0;
        public bool IPv6
        {
            get => (Bits & (1u << 20)) != 0;
            set => Bits = value ? (Bits | (1u << 20)) : (Bits & ~(1u << 20));
        }
    }

    internal static unsafe class WinDivertNative
    {
        private const string Dll = "WinDivert.dll";
        public static readonly IntPtr InvalidHandle = new IntPtr(-1);
        public const int ShutdownBoth = 3;

        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true, CharSet = CharSet.Ansi, BestFitMapping = false)]
        public static extern IntPtr WinDivertOpen(string filter, WinDivertLayer layer, short priority, WinDivertFlags flags);

        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertRecv(IntPtr handle, byte* packet, uint packetLen, out uint recvLen, WinDivertAddress* addr);

        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertSend(IntPtr handle, byte* packet, uint packetLen, out uint sendLen, WinDivertAddress* addr);

        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertShutdown(IntPtr handle, int how);

        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertClose(IntPtr handle);

        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
        public static extern bool WinDivertHelperCalcChecksums(byte* packet, uint packetLen, WinDivertAddress* addr, ulong flags);

        public static string DescribeOpenError(int err)
        {
            switch (err)
            {
                case 2: return "The WinDivert driver files (WinDivert.dll / WinDivert64.sys) were not found next to PreciseProxy.exe.";
                case 5: return "Access denied. PreciseProxy must be run as Administrator.";
                case 87: return "Invalid WinDivert filter (internal error).";
                case 577: return "Windows refused the WinDivert driver signature. Check Secure Boot / driver signature policy.";
                case 654: return "An incompatible version of the WinDivert driver is already loaded by another program. Close it (or reboot) and try again.";
                case 1060: return "The WinDivert driver service is missing or being uninstalled. Reboot and try again.";
                case 1275: return "The WinDivert driver was blocked (often by antivirus or a 32-bit OS). Allow WinDivert64.sys and try again.";
                case 1753: return "Base Filtering Engine service is not running. Start the 'BFE' service.";
                default: return "WinDivert failed to start (Win32 error " + err + ").";
            }
        }
    }
}
