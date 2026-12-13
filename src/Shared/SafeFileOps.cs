using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace CuaLink.Shared
{
    /// <summary>
    /// Windows security helpers: atomic ACL creation, Administrators/SYSTEM-only path verification,
    /// handle-based reparse-safe directory deletion, and TCP listener PID verification.
    /// </summary>
    internal static class SafeFileOps
    {
        private static readonly SecurityIdentifier AdministratorsSid =
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier LocalSystemSid =
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        private static readonly SecurityIdentifier TrustedInstallerSid =
            new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        private static readonly SecurityIdentifier CreatorOwnerSid =
            new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);

        // Windows generic access mask bits preserved unmapped on InheritOnly directory ACEs.
        private const FileSystemRights GenericAllRight = (FileSystemRights)0x10000000;
        private const FileSystemRights GenericWriteRight = (FileSystemRights)0x40000000;
        private const FileSystemRights GenericReadRight = (FileSystemRights)unchecked((int)0x80000000);

        private const FileSystemRights WriteOrModifyRights =
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.WriteAttributes |
            FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership |
            GenericAllRight |
            GenericWriteRight;

        private const FileSystemRights AncestorHijackRights =
            FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership |
            GenericAllRight;

        private const FileSystemRights ReadDataRights =
            FileSystemRights.ReadData |
            FileSystemRights.ReadExtendedAttributes |
            FileSystemRights.ReadAttributes |
            GenericReadRight |
            GenericAllRight;

        public static FileSecurity BuildOwnerOnlyFileSecurity()
        {
            var security = new FileSecurity();
            PopulateOwnerOnlyRules(security, InheritanceFlags.None);
            return security;
        }

        public static DirectorySecurity BuildOwnerOnlyDirectorySecurity()
        {
            var security = new DirectorySecurity();
            PopulateOwnerOnlyRules(security, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
            return security;
        }

        public static DirectorySecurity BuildAdminOnlyDirectorySecurity()
        {
            var security = new DirectorySecurity();
            PopulateAdminOnlyRules(security, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
            return security;
        }

        private static void PopulateOwnerOnlyRules(FileSystemSecurity security, InheritanceFlags inherit)
        {
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            using (var identity = WindowsIdentity.GetCurrent())
            {
                if (identity?.User != null)
                {
                    security.AddAccessRule(new FileSystemAccessRule(
                        identity.User, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                }
            }
            security.AddAccessRule(new FileSystemAccessRule(
                AdministratorsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                LocalSystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        }

        private static void PopulateAdminOnlyRules(FileSystemSecurity security, InheritanceFlags inherit)
        {
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                AdministratorsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                LocalSystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        }

        public static bool RestrictOwnerOnlyAcl(string path, bool isDirectory, out string error)
        {
            return RestrictAcl(path, isDirectory, adminOnly: false, out error);
        }

        public static bool RestrictAdminOnlyAcl(string path, bool isDirectory, out string error)
        {
            return RestrictAcl(path, isDirectory, adminOnly: true, out error);
        }

        private static bool RestrictAcl(string path, bool isDirectory, bool adminOnly, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(path))
            {
                error = "Path is empty.";
                return false;
            }
            try
            {
                if (isDirectory)
                {
                    Directory.SetAccessControl(path, adminOnly ? BuildAdminOnlyDirectorySecurity() : BuildOwnerOnlyDirectorySecurity());
                }
                else
                {
                    var security = new FileSecurity();
                    if (adminOnly)
                        PopulateAdminOnlyRules(security, InheritanceFlags.None);
                    else
                        PopulateOwnerOnlyRules(security, InheritanceFlags.None);
                    File.SetAccessControl(path, security);
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static bool IsAdminOrSystemSid(IdentityReference id)
        {
            var sid = id as SecurityIdentifier;
            if (sid == null) return false;
            return sid.Equals(AdministratorsSid) ||
                   sid.Equals(LocalSystemSid) ||
                   sid.Equals(TrustedInstallerSid);
        }

        /// <summary>
        /// Checks whether <paramref name="dirPath"/> is owned by Administrators/SYSTEM/TrustedInstaller,
        /// has no reparse point on itself or any ancestor, allows write/modify only to Administrators/SYSTEM,
        /// and no ancestor allows non-admin delete/rename/ACL tampering.
        /// </summary>
        public static bool ArePathAndAncestorsAdminOnlyWritable(string dirPath, out string reason)
        {
            reason = null;
            if (string.IsNullOrWhiteSpace(dirPath))
            {
                reason = "path is empty";
                return false;
            }

            string full;
            try
            {
                full = Path.GetFullPath(dirPath).TrimEnd('\\', '/');
            }
            catch (Exception ex)
            {
                reason = "invalid path: " + ex.Message;
                return false;
            }

            if (string.IsNullOrEmpty(full) || !Directory.Exists(full))
            {
                reason = "directory does not exist";
                return false;
            }

            if (!CheckSingleDirectoryAcl(full, requireNoWriteForNonAdmin: true, out reason))
                return false;

            string current = full;
            while (true)
            {
                string parent;
                try { parent = Path.GetDirectoryName(current); }
                catch { break; }
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;

                if (!CheckSingleDirectoryAcl(parent, requireNoWriteForNonAdmin: false, out reason))
                    return false;

                current = parent;
            }

            return true;
        }

        private static bool CheckSingleDirectoryAcl(string dir, bool requireNoWriteForNonAdmin, out string reason)
        {
            reason = null;
            try
            {
                var attrs = File.GetAttributes(dir);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    reason = "directory is a reparse point: " + dir;
                    return false;
                }

                var acl = Directory.GetAccessControl(dir, AccessControlSections.Owner | AccessControlSections.Access);
                var owner = acl.GetOwner(typeof(SecurityIdentifier));
                if (!IsAdminOrSystemSid(owner))
                {
                    reason = "directory is not owned by Administrators/SYSTEM: " + dir;
                    return false;
                }

                var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier));
                if (HasNonAdminDisallowedRule(rules, requireNoWriteForNonAdmin, out string offendingSid))
                {
                    reason = "non-admin write/delete permission (" + offendingSid + ") on: " + dir;
                    return false;
                }

                return true;
            }
            catch (Exception ex)
            {
                reason = "ACL verification failed for " + dir + ": " + ex.Message;
                return false;
            }
        }

        internal static bool HasNonAdminDisallowedRule(AuthorizationRuleCollection rules, bool requireNoWriteForNonAdmin, out string offendingPrincipal)
        {
            offendingPrincipal = null;
            var disallowedMask = requireNoWriteForNonAdmin ? WriteOrModifyRights : AncestorHijackRights;
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.AccessControlType != AccessControlType.Allow)
                    continue;

                bool isInheritOnly = (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0;
                if (isInheritOnly)
                {
                    // On ancestors (e.g. C:\ or C:\ProgramData), InheritOnly rules (such as CREATOR OWNER)
                    // do not grant rights on the ancestor itself. On the target directory itself,
                    // disallow non-admin InheritOnly write rules too so child objects cannot be hijacked.
                    if (!requireNoWriteForNonAdmin)
                        continue;
                    if (rule.IdentityReference is SecurityIdentifier sid && sid.Equals(CreatorOwnerSid))
                        continue;
                }

                if (IsAdminOrSystemSid(rule.IdentityReference))
                    continue;

                if ((rule.FileSystemRights & disallowedMask) != 0)
                {
                    offendingPrincipal = rule.IdentityReference.Value;
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Checks whether <paramref name="filePath"/> is a non-reparse regular file owned by
        /// Administrators/SYSTEM/TrustedInstaller whose DACL grants read/write/modify rights exclusively to
        /// Administrators/SYSTEM/TrustedInstaller (excluding even the current user's non-admin SID under UAC split-token),
        /// and whose parent directory hierarchy is Administrators/SYSTEM-only writable.
        /// Fails closed if ACL inspection is unavailable (e.g. FAT32/exFAT).
        /// </summary>
        public static bool IsFileAndAncestorsAdminOnlyAccessible(string filePath, out string reason)
        {
            reason = null;
            if (string.IsNullOrWhiteSpace(filePath))
            {
                reason = "path is empty";
                return false;
            }

            string full;
            try
            {
                full = Path.GetFullPath(filePath);
            }
            catch (Exception ex)
            {
                reason = "invalid path: " + ex.Message;
                return false;
            }

            if (!File.Exists(full))
            {
                reason = "file does not exist";
                return false;
            }

            try
            {
                var attrs = File.GetAttributes(full);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    reason = "file is a reparse point: " + full;
                    return false;
                }

                var acl = File.GetAccessControl(full, AccessControlSections.Owner | AccessControlSections.Access);
                var owner = acl.GetOwner(typeof(SecurityIdentifier));
                if (!IsAdminOrSystemSid(owner))
                {
                    reason = "file is not owned by Administrators/SYSTEM: " + full;
                    return false;
                }

                var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier));
                var disallowedMask = WriteOrModifyRights | ReadDataRights;
                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType != AccessControlType.Allow)
                        continue;
                    if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                        continue;
                    if (IsAdminOrSystemSid(rule.IdentityReference))
                        continue;
                    if ((rule.FileSystemRights & disallowedMask) != 0)
                    {
                        reason = "non-admin read/write permission (" + rule.IdentityReference.Value + ") on file: " + full;
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                reason = "ACL verification failed (non-NTFS or access denied) for " + full + ": " + ex.Message;
                return false;
            }

            string parentDir;
            try
            {
                parentDir = Path.GetDirectoryName(full);
            }
            catch (Exception ex)
            {
                reason = "invalid parent directory: " + ex.Message;
                return false;
            }

            if (!ArePathAndAncestorsAdminOnlyWritable(parentDir, out reason))
                return false;

            return true;
        }

        /// <summary>
        /// Inspects NTFS ACLs on a secret/config file to detect whether principals other than the current user,
        /// Administrators, SYSTEM, or TrustedInstaller have read or write access.
        /// </summary>
        public static bool CheckConfigFilePermissions(
            string filePath,
            out bool readableByOthers,
            out bool writableByOthers,
            out string detail)
        {
            readableByOthers = false;
            writableByOthers = false;
            detail = null;

            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                detail = "file does not exist";
                return false;
            }

            try
            {
                SecurityIdentifier currentUserSid = null;
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    currentUserSid = identity?.User;
                }

                var acl = File.GetAccessControl(filePath, AccessControlSections.Owner | AccessControlSections.Access);
                var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier));
                var readers = new List<string>();
                var writers = new List<string>();

                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType != AccessControlType.Allow)
                        continue;
                    if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                        continue;

                    var sid = rule.IdentityReference as SecurityIdentifier;
                    if (sid == null) continue;
                    if (IsAdminOrSystemSid(sid)) continue;
                    if (currentUserSid != null && sid.Equals(currentUserSid)) continue;

                    if ((rule.FileSystemRights & WriteOrModifyRights) != 0)
                    {
                        writableByOthers = true;
                        writers.Add(sid.Value);
                    }
                    if ((rule.FileSystemRights & ReadDataRights) != 0)
                    {
                        readableByOthers = true;
                        readers.Add(sid.Value);
                    }
                }

                if (writableByOthers)
                    detail = "writable by other principals (" + string.Join(", ", writers) + ")";
                else if (readableByOthers)
                    detail = "readable by other principals (" + string.Join(", ", readers) + ")";
                return true;
            }
            catch (Exception ex)
            {
                detail = "ACL inspection unavailable (non-NTFS or access denied): " + ex.Message;
                return false;
            }
        }

        public static string GetAdminDataRoot()
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData))
                programData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
            return Path.Combine(programData, "CuaLink");
        }

        public static string GetAdminFallbackDataRoot()
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrWhiteSpace(winDir))
                winDir = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
            return Path.Combine(winDir, @"System32\config\systemprofile\AppData\Local\CuaLink");
        }

        public static string GetAdminRuntimeRoot()
        {
            return Path.Combine(GetAdminDataRoot(), "runtime");
        }

        public static string GetAdminFallbackRuntimeRoot()
        {
            return Path.Combine(GetAdminFallbackDataRoot(), "runtime");
        }

        public static string GetAdminBootRoot()
        {
            return Path.Combine(GetAdminDataRoot(), "boot");
        }

        public static string GetAdminFallbackBootRoot()
        {
            return Path.Combine(GetAdminFallbackDataRoot(), "boot");
        }

        /// <summary>
        /// Ensures an Administrators/SYSTEM-only directory hierarchy exists under %ProgramData%\CuaLink\&lt;subName&gt;,
        /// falling back to %SystemRoot%\System32\config\systemprofile\AppData\Local\CuaLink\&lt;subName&gt; if the primary
        /// %ProgramData% path was squatted by a non-admin user or replaced with a reparse point.
        /// Fails closed if neither hierarchy can be verified as Administrators/SYSTEM-only.
        /// </summary>
        public static string EnsureAdminOnlySubdirectory(string subName)
        {
            try
            {
                return EnsureAdminOnlyHierarchy(GetAdminDataRoot(), subName);
            }
            catch (Exception primaryEx)
            {
                try
                {
                    return EnsureAdminOnlyHierarchy(GetAdminFallbackDataRoot(), subName);
                }
                catch (Exception fallbackEx)
                {
                    throw new UnauthorizedAccessException(
                        "Failed to prepare Administrators/SYSTEM-only directory (primary: " + primaryEx.Message +
                        "; fallback: " + fallbackEx.Message + ").",
                        primaryEx);
                }
            }
        }

        private static string EnsureAdminOnlyHierarchy(string root, string subName)
        {
            EnsureSingleAdminOnlyDirectory(root);
            if (string.IsNullOrEmpty(subName))
                return root;
            var sub = Path.Combine(root, subName);
            EnsureSingleAdminOnlyDirectory(sub);
            return sub;
        }

        private static void EnsureSingleAdminOnlyDirectory(string dir)
        {
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir, BuildAdminOnlyDirectorySecurity());
            }

            if (!ArePathAndAncestorsAdminOnlyWritable(dir, out string reason))
            {
                // Only attempt to harden if the directory is already owned by Administrators/SYSTEM and not a reparse point.
                var attrs = File.GetAttributes(dir);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Refusing to use reparse point as admin directory: " + dir);
                var acl = Directory.GetAccessControl(dir, AccessControlSections.Owner);
                var owner = acl.GetOwner(typeof(SecurityIdentifier));
                if (!IsAdminOrSystemSid(owner))
                    throw new UnauthorizedAccessException("Refusing to use directory not owned by Administrators/SYSTEM (" + reason + "): " + dir);

                if (!RestrictAdminOnlyAcl(dir, isDirectory: true, out string aclErr))
                    throw new UnauthorizedAccessException("Failed to restrict admin directory ACL (" + aclErr + "): " + dir);

                if (!ArePathAndAncestorsAdminOnlyWritable(dir, out string recheckReason))
                    throw new UnauthorizedAccessException("Admin directory failed ACL verification (" + recheckReason + "): " + dir);
            }
        }

        public static bool IsReparsePoint(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                if (!File.Exists(path) && !Directory.Exists(path))
                    return false;
                return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return true;
            }
        }

        public static string ComputeFileSha256Hex(string filePath)
        {
            using (var handle = OpenRegularFileForReadNoReparse(filePath))
            using (var fs = new FileStream(handle, FileAccess.Read, 81920, isAsync: false))
            using (var sha = SHA256.Create())
            {
                return CuaLinkUtil.ToLowerHex(sha.ComputeHash(fs));
            }
        }

        private static SafeFileHandle OpenRegularFileForReadNoReparse(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                throw new ArgumentException("File path must not be empty.", nameof(filePath));

            var extended = ToExtendedPath(Path.GetFullPath(filePath));
            var handle = CreateFileW(
                extended,
                GENERIC_READ,
                FILE_SHARE_READ,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);

            if (handle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                handle.Dispose();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                    throw new FileNotFoundException("File not found: " + filePath, filePath);
                throw new IOException("Failed to open file (" + err + "): " + filePath, new Win32Exception(err));
            }

            try
            {
                if (!GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION info))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new IOException("Failed to inspect file handle (" + err + "): " + filePath, new Win32Exception(err));
                }
                if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                    throw new IOException("Refusing to read reparse point file: " + filePath);
                if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                    throw new IOException("Refusing to read directory as regular file: " + filePath);
                return handle;
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Copies cua-driver.exe (and sibling cua-driver-uia.exe when present and verified) into an
        /// Administrators/SYSTEM-only subdirectory inside <paramref name="runtimeDir"/> so elevated execution never
        /// runs binaries directly from a user-writable folder (mitigating Medium-IL TOCTOU replacement and DLL
        /// search-order hijacking). Source files are opened with FILE_FLAG_OPEN_REPARSE_POINT and hashed during copy
        /// to eliminate check-then-copy TOCTOU windows.
        /// </summary>
        public static string StageDriverBinariesToAdminDir(
            string sourceBaseDir,
            string runtimeDir,
            CuaLinkConfig config,
            bool requireHashes,
            out string stagedDriverPath,
            Action<string> log = null)
        {
            if (string.IsNullOrWhiteSpace(sourceBaseDir))
                throw new ArgumentException("Source directory must not be empty.", nameof(sourceBaseDir));
            if (string.IsNullOrWhiteSpace(runtimeDir))
                throw new ArgumentException("Runtime directory must not be empty.", nameof(runtimeDir));
            if (config == null)
                throw new ArgumentNullException(nameof(config));
            if (!ArePathAndAncestorsAdminOnlyWritable(runtimeDir, out string aclReason))
                throw new UnauthorizedAccessException("Cannot stage elevated driver into non-admin-only runtime directory (" + aclReason + "): " + runtimeDir);

            bool hasExpectedDriver = TunnelTls.IsValidFingerprint(config.ExpectedDriverSha256);
            if (requireHashes && !hasExpectedDriver)
                throw new InvalidOperationException("cua-driver.exe SHA-256 hash (DriverSha256) is required when launching elevated from a non-admin-only folder. Re-run 'CuaLinkHost.exe init' with cua-driver.exe present, use --ephemeral, or pass --allow-insecure-config.");

            var srcUia = Path.Combine(sourceBaseDir, "cua-driver-uia.exe");
            bool uiaExists = File.Exists(srcUia);
            bool hasExpectedUia = TunnelTls.IsValidFingerprint(config.ExpectedDriverUiaSha256);
            if (requireHashes && uiaExists && !hasExpectedUia)
                throw new InvalidOperationException("cua-driver-uia.exe SHA-256 hash (DriverUiaSha256) is required when launching elevated from a non-admin-only folder.");
            if (hasExpectedUia && !uiaExists)
                throw new FileNotFoundException("cua-driver-uia.exe not found for integrity verification: " + srcUia);

            var binDir = Path.Combine(runtimeDir, "bin");
            Directory.CreateDirectory(binDir, BuildAdminOnlyDirectorySecurity());
            if (!ArePathAndAncestorsAdminOnlyWritable(binDir, out string binAclReason))
                throw new UnauthorizedAccessException("Staged driver directory failed ACL verification (" + binAclReason + "): " + binDir);

            var srcDriver = Path.Combine(sourceBaseDir, "cua-driver.exe");
            stagedDriverPath = Path.Combine(binDir, "cua-driver.exe");
            try
            {
                string actualDriverHash = CopyFileStrictNoReparseAndHash(srcDriver, stagedDriverPath);
                if (hasExpectedDriver && !string.Equals(actualDriverHash, config.ExpectedDriverSha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("cua-driver.exe SHA-256 verification failed.");

                if (uiaExists)
                {
                    if (hasExpectedUia)
                    {
                        var stagedUiaPath = Path.Combine(binDir, "cua-driver-uia.exe");
                        string actualUiaHash = CopyFileStrictNoReparseAndHash(srcUia, stagedUiaPath);
                        if (!string.Equals(actualUiaHash, config.ExpectedDriverUiaSha256, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidOperationException("cua-driver-uia.exe SHA-256 verification failed.");
                    }
                    else
                    {
                        // Never copy an unverified UIAccess worker into the admin-only staging directory.
                        log?.Invoke("[WARN] Skipped staging cua-driver-uia.exe because DriverUiaSha256 is not configured in cualink.ini (UIAccess worker disabled).");
                    }
                }
            }
            catch
            {
                try { DeleteDirectoryReparseSafe(binDir); } catch { }
                throw;
            }

            log?.Invoke("Staged driver binaries into admin-only runtime directory: " + binDir);
            return binDir;
        }

        private static string CopyFileStrictNoReparseAndHash(string sourcePath, string destPath)
        {
            using (var srcHandle = OpenRegularFileForReadNoReparse(sourcePath))
            using (var src = new FileStream(srcHandle, FileAccess.Read, 81920, isAsync: false))
            using (var dst = new FileStream(destPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var sha = SHA256.Create())
            {
                var buffer = new byte[81920];
                int read;
                while ((read = src.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sha.TransformBlock(buffer, 0, read, null, 0);
                    dst.Write(buffer, 0, read);
                }
                sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                dst.Flush();
                return CuaLinkUtil.ToLowerHex(sha.Hash);
            }
        }

        public static void VerifyEphemeralDriverHashes(string baseDir, string driverPath, CuaLinkConfig config)
        {
            VerifyDriverHashes(baseDir, driverPath, config, requireHashes: true);
        }

        public static void VerifyDriverHashes(string baseDir, string driverPath, CuaLinkConfig config, bool requireHashes)
        {
            if (config == null) throw new ArgumentNullException(nameof(config));

            bool hasExpectedDriver = TunnelTls.IsValidFingerprint(config.ExpectedDriverSha256);
            if (requireHashes && !hasExpectedDriver)
                throw new InvalidOperationException("cua-driver.exe SHA-256 hash is required in ephemeral mode but was not provided.");

            if (hasExpectedDriver)
            {
                var actual = ComputeFileSha256Hex(driverPath);
                if (!string.Equals(actual, config.ExpectedDriverSha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("cua-driver.exe SHA-256 verification failed.");
            }

            var uiaPath = Path.Combine(baseDir, "cua-driver-uia.exe");
            bool uiaExists = File.Exists(uiaPath);
            bool hasExpectedUia = TunnelTls.IsValidFingerprint(config.ExpectedDriverUiaSha256);

            if (requireHashes && uiaExists && !hasExpectedUia)
                throw new InvalidOperationException("cua-driver-uia.exe SHA-256 hash is required in ephemeral mode but was not provided.");

            if (hasExpectedUia)
            {
                if (!uiaExists)
                    throw new FileNotFoundException("cua-driver-uia.exe not found for integrity verification: " + uiaPath);
                var actualUia = ComputeFileSha256Hex(uiaPath);
                if (!string.Equals(actualUia, config.ExpectedDriverUiaSha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("cua-driver-uia.exe SHA-256 verification failed.");
            }
        }

        /// <summary>
        /// Verifies via GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER) that the IPv4 TCP listener
        /// bound to 127.0.0.1:<paramref name="port"/> or 0.0.0.0:<paramref name="port"/> belongs to <paramref name="expectedPid"/>.
        /// Returns false if no matching listener exists or if a different PID owns the port.
        /// </summary>
        public static bool IsLocalPortOwnedByProcess(int port, int expectedPid, out int? actualOwnerPid)
        {
            actualOwnerPid = null;
            if (!CuaLinkConfig.IsValidPort(port) || expectedPid <= 0)
                return false;

            int bufferSize = 0;
            uint res = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (res != ERROR_INSUFFICIENT_BUFFER && res != 0)
                return false;

            IntPtr buffer = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    if (bufferSize <= 0) return false;
                    buffer = Marshal.AllocHGlobal(bufferSize);
                    res = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
                    if (res == 0) break;
                    Marshal.FreeHGlobal(buffer);
                    buffer = IntPtr.Zero;
                    if (res != ERROR_INSUFFICIENT_BUFFER)
                        return false;
                }
                if (buffer == IntPtr.Zero)
                    return false;

                int count = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                uint targetPortNet = (uint)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));
                const uint LoopbackAddrNet = 0x0100007F; // 127.0.0.1 in network byte order (little-endian uint)

                bool matchedExpected = false;
                bool conflictingOwner = false;
                for (int i = 0; i < count; i++)
                {
                    var row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    uint rowPortNet = row.dwLocalPort & 0xFFFF;
                    if (rowPortNet != targetPortNet)
                        continue;

                    if (row.dwLocalAddr != LoopbackAddrNet && row.dwLocalAddr != 0)
                        continue;

                    int ownerPid = unchecked((int)row.dwOwningPid);
                    if (ownerPid == expectedPid)
                    {
                        matchedExpected = true;
                        if (!conflictingOwner)
                            actualOwnerPid = ownerPid;
                    }
                    else
                    {
                        conflictingOwner = true;
                        actualOwnerPid = ownerPid;
                    }
                }

                return matchedExpected && !conflictingOwner;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }
        }

        /// <summary>
        /// Recursively deletes <paramref name="rootDir"/> using Win32 handles opened with
        /// FILE_FLAG_OPEN_REPARSE_POINT so junctions and symlinks are never traversed or redirected,
        /// and ReadOnly attributes and delete dispositions are applied strictly to verified handles.
        /// </summary>
        public static void DeleteDirectoryReparseSafe(string rootDir)
        {
            if (string.IsNullOrEmpty(rootDir) || !Directory.Exists(rootDir))
                return;

            var extended = ToExtendedPath(Path.GetFullPath(rootDir));
            DeleteEntryByHandle(extended);
        }

        private static string ToExtendedPath(string fullPath)
        {
            if (fullPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                return fullPath;
            if (fullPath.StartsWith(@"\\", StringComparison.Ordinal))
                return @"\\?\UNC\" + fullPath.Substring(2);
            return @"\\?\" + fullPath;
        }

        private static void DeleteEntryByHandle(string extendedPath)
        {
            using (var handle = CreateFileW(
                extendedPath,
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                        return;
                    throw new IOException("Failed to open path for deletion (" + err + "): " + extendedPath, new Win32Exception(err));
                }

                if (!GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION info))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new IOException("Failed to inspect handle (" + err + "): " + extendedPath, new Win32Exception(err));
                }

                bool isDir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                bool isReparse = (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                if (isDir && !isReparse)
                {
                    var children = EnumerateChildNames(extendedPath);
                    for (int i = 0; i < children.Count; i++)
                    {
                        var childPath = extendedPath.EndsWith("\\", StringComparison.Ordinal)
                            ? extendedPath + children[i]
                            : extendedPath + "\\" + children[i];
                        DeleteEntryByHandle(childPath);
                    }
                }

                if ((info.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0)
                {
                    uint newAttrs = info.FileAttributes & ~FILE_ATTRIBUTE_READONLY;
                    if (newAttrs == 0) newAttrs = FILE_ATTRIBUTE_NORMAL;
                    var basic = new FILE_BASIC_INFO { FileAttributes = newAttrs };
                    if (!SetFileInformationByHandle(handle, FileBasicInfo, ref basic, Marshal.SizeOf(typeof(FILE_BASIC_INFO))))
                    {
                        int err = Marshal.GetLastWin32Error();
                        throw new IOException("Failed to clear ReadOnly attribute (" + err + "): " + extendedPath, new Win32Exception(err));
                    }
                }

                var disp = new FILE_DISPOSITION_INFO { DeleteFile = 1 };
                if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disp, Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO))))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new IOException("Failed to mark path for deletion (" + err + "): " + extendedPath, new Win32Exception(err));
                }
            }
        }

        private static List<string> EnumerateChildNames(string extendedDir)
        {
            var names = new List<string>();
            var pattern = extendedDir.EndsWith("\\", StringComparison.Ordinal)
                ? extendedDir + "*"
                : extendedDir + "\\*";

            WIN32_FIND_DATA findData;
            IntPtr hFind = FindFirstFileW(pattern, out findData);
            if (hFind == INVALID_HANDLE_VALUE)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES)
                    return names;
                throw new IOException("Failed to enumerate directory (" + err + "): " + extendedDir, new Win32Exception(err));
            }
            try
            {
                do
                {
                    string name = findData.cFileName;
                    if (name != "." && name != "..")
                        names.Add(name);
                }
                while (FindNextFileW(hFind, out findData));
            }
            finally
            {
                FindClose(hFind);
            }
            return names;
        }

        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
        private const uint ERROR_INSUFFICIENT_BUFFER = 122;
        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;
        private const int ERROR_NO_MORE_FILES = 18;

        private const uint GENERIC_READ = 0x80000000;
        private const uint DELETE = 0x00010000;
        private const uint FILE_READ_ATTRIBUTES = 0x00000080;
        private const uint FILE_WRITE_ATTRIBUTES = 0x00000100;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_ATTRIBUTE_READONLY = 0x00000001;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        private const int FileBasicInfo = 0;
        private const int FileDispositionInfo = 4;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
            public uint dwOwningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public FILETIME CreationTime;
            public FILETIME LastAccessTime;
            public FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_BASIC_INFO
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
            public uint Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_DISPOSITION_INFO
        {
            public byte DeleteFile;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATA
        {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int FileInformationClass,
            ref FILE_BASIC_INFO lpFileInformation,
            int dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int FileInformationClass,
            ref FILE_DISPOSITION_INFO lpFileInformation,
            int dwBufferSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FindClose(IntPtr hFindFile);
    }
}
