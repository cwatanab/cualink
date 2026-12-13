using System.Runtime.InteropServices;

// Restrict all P/Invoke DLL loads (including non-KnownDLLs such as iphlpapi.dll) to System32
// to prevent DLL search-order hijacking when running elevated from portable/user-writable folders.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
