using System;
using System.Runtime.InteropServices;

namespace BmwIstaBridge
{
    public sealed partial class EdiabasBridge
    {
        // Exact multi-handle EDIABAS 64-bit C API delegates (first arg is always `ref uint handle` or `uint handle`)
        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiInitDelegate(ref uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiInitExtDelegate(ref uint handle, string ifh, string unit, string app, string reserved);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiEndDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiSetConfigDelegate(uint handle, string cfgName, string cfgValue);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiGetConfigDelegate(uint handle, string cfgName, byte[] buf);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiJobDelegate(uint handle, string ecu, string job, string para, string result);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiStateDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiStateExtDelegate(uint handle, int suspendTime);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiBreakDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiErrorCodeDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiErrorTextDelegate(uint handle, byte[] buf, int bufSize);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultSetsDelegate(uint handle, out ushort sets);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultNumberDelegate(uint handle, out ushort count, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultNameDelegate(uint handle, byte[] buf, ushort index, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultFormatDelegate(uint handle, out int fmt, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultCharDelegate(uint handle, out sbyte val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultByteDelegate(uint handle, out byte val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultIntDelegate(uint handle, out short val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultWordDelegate(uint handle, out ushort val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultLongDelegate(uint handle, out int val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultDWordDelegate(uint handle, out uint val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultTextDelegate(uint handle, byte[] buf, byte[] name, ushort set, string format);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultBinaryDelegate(uint handle, byte[] buf, out ushort len, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultBinaryExtDelegate(uint handle, byte[] buf, out uint len, uint bufSize, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultRealDelegate(uint handle, out double val, byte[] name, ushort set);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibrary(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeLibrary(IntPtr hModule);

        private ApiInitDelegate _apiInit;
        private ApiInitExtDelegate _apiInitExt;
        private ApiEndDelegate _apiEnd;
        private ApiSetConfigDelegate _apiSetConfig;
        private ApiGetConfigDelegate _apiGetConfig;
        private ApiJobDelegate _apiJob;
        private ApiStateDelegate _apiState;
        private ApiStateExtDelegate _apiStateExt;
        private ApiBreakDelegate _apiBreak;
        private ApiErrorCodeDelegate _apiErrorCode;
        private ApiErrorTextDelegate _apiErrorText;
        private ApiResultSetsDelegate _apiResultSets;
        private ApiResultNumberDelegate _apiResultNumber;
        private ApiResultNameDelegate _apiResultName;
        private ApiResultFormatDelegate _apiResultFormat;
        private ApiResultCharDelegate _apiResultChar;
        private ApiResultByteDelegate _apiResultByte;
        private ApiResultIntDelegate _apiResultInt;
        private ApiResultWordDelegate _apiResultWord;
        private ApiResultLongDelegate _apiResultLong;
        private ApiResultDWordDelegate _apiResultDWord;
        private ApiResultTextDelegate _apiResultText;
        private ApiResultBinaryDelegate _apiResultBinary;
        private ApiResultBinaryExtDelegate _apiResultBinaryExt;
        private ApiResultRealDelegate _apiResultReal;
    }
}
