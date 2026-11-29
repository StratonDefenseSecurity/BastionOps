using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.ServiceProcess;

namespace CapabilityDenialSystem
{
    public sealed class SignedUpdateManifest
    {
        public int schema_version { get; init; } = 1;
        public string product { get; init; } = "BastionOps";
        public string version { get; init; } = string.Empty;
        public string package_name { get; init; } = string.Empty;
        public string package_sha256 { get; init; } = string.Empty;
        public DateTime issued_utc { get; init; }
        public DateTime expires_utc { get; init; }
        public string signing_key_id { get; init; } = string.Empty;
        public string signature_base64 { get; init; } = string.Empty;

        public string CanonicalPayload() => string.Join("\n", new[]
        {
            schema_version.ToString(System.Globalization.CultureInfo.InvariantCulture),
            product,
            version,
            package_name,
            package_sha256.ToLowerInvariant(),
            issued_utc.ToUniversalTime().ToString("O"),
            expires_utc.ToUniversalTime().ToString("O"),
            signing_key_id
        });
    }

    public sealed class SignedUpdateVerification
    {
        public bool Valid { get; init; }
        public string Reason { get; init; } = string.Empty;
        public string PackageSha256 { get; init; } = string.Empty;
    }

    public sealed class SignedUpdateTransaction
    {
        public string TransactionId { get; init; } = string.Empty;
        public string StagingDirectory { get; init; } = string.Empty;
        public string BackupDirectory { get; init; } = string.Empty;
        public string JournalPath { get; init; } = string.Empty;
        public string Version { get; init; } = string.Empty;
    }

    public static class SignedUpdateManager
    {
        private const long MaxPackageBytes = 1024L * 1024 * 1024;
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

        public static SignedUpdateVerification Verify(
            SignedUpdateManifest manifest,
            string packagePath,
            string trustedPublicKeyPem,
            DateTime? nowUtc = null)
        {
            if (manifest == null)
                return Invalid("El manifiesto está ausente.");
            if (manifest.schema_version != 1 || !string.Equals(manifest.product, "BastionOps", StringComparison.Ordinal))
                return Invalid("El producto o la versión del manifiesto no son compatibles.");
            if (string.IsNullOrWhiteSpace(packagePath) || !File.Exists(packagePath))
                return Invalid("El paquete de actualización no existe.");
            if (string.IsNullOrWhiteSpace(trustedPublicKeyPem))
                return Invalid("No se proporcionó una clave pública de confianza.");

            FileInfo info = new(packagePath);
            if (info.Length <= 0 || info.Length > MaxPackageBytes)
                return Invalid("El tamaño del paquete está fuera del límite permitido.");
            if (!string.Equals(Path.GetFileName(packagePath), manifest.package_name, StringComparison.OrdinalIgnoreCase))
                return Invalid("El nombre del paquete no coincide con el manifiesto.");

            string actualHash = ComputeSha256(packagePath);
            if (!FixedEquals(actualHash, manifest.package_sha256))
                return Invalid("El hash SHA-256 del paquete no coincide.");

            DateTime now = (nowUtc ?? DateTime.UtcNow).ToUniversalTime();
            if (manifest.issued_utc.ToUniversalTime() > now.AddMinutes(10))
                return Invalid("El manifiesto está fechado en el futuro.");
            if (manifest.expires_utc.ToUniversalTime() <= now)
                return Invalid("El manifiesto está expirado.");
            if (!TryVerifySignature(manifest, trustedPublicKeyPem))
                return Invalid("La firma RSA del manifiesto no es válida.");

            return new SignedUpdateVerification { Valid = true, Reason = "verified", PackageSha256 = actualHash };
        }

        public static SignedUpdateTransaction Prepare(
            SignedUpdateManifest manifest,
            string packagePath,
            string trustedPublicKeyPem,
            string installDirectory)
        {
            SignedUpdateVerification verification = Verify(manifest, packagePath, trustedPublicKeyPem);
            if (!verification.Valid)
                throw new InvalidDataException(verification.Reason);
            if (string.IsNullOrWhiteSpace(installDirectory) || !Directory.Exists(installDirectory))
                throw new DirectoryNotFoundException("El directorio de instalación no existe.");

            string transactionId = Guid.NewGuid().ToString("N");
            string updateRoot = Path.Combine(ConfigurationPaths.RootDirectory, "updates");
            string staging = Path.Combine(updateRoot, "staging", transactionId);
            string backup = Path.Combine(updateRoot, "backups", transactionId);
            string journal = Path.Combine(updateRoot, transactionId + ".json");
            Directory.CreateDirectory(staging);
            Directory.CreateDirectory(backup);
            ExtractZipSafely(packagePath, staging);
            CopyDirectory(installDirectory, backup);

            var transaction = new SignedUpdateTransaction
            {
                TransactionId = transactionId,
                StagingDirectory = staging,
                BackupDirectory = backup,
                JournalPath = journal,
                Version = manifest.version
            };
            File.WriteAllText(journal, JsonSerializer.Serialize(transaction, JsonOptions));
            return transaction;
        }

        public static void Apply(SignedUpdateTransaction transaction, string installDirectory)
        {
            if (transaction == null)
                throw new ArgumentNullException(nameof(transaction));
            EnsureServiceStopped();
            string stagedExecutable = Path.Combine(transaction.StagingDirectory, "releases", "win-x64", "CapabilityDenialSystem.exe");
            if (!File.Exists(stagedExecutable))
                throw new FileNotFoundException("El paquete no contiene el ejecutable BastionOps esperado.", stagedExecutable);
            string target = Path.Combine(installDirectory, "CapabilityDenialSystem.exe");
            File.Copy(stagedExecutable, target, true);
            CdsLogger.Audit($"SIGNED_UPDATE_APPLIED transaction={transaction.TransactionId} version={transaction.Version}", "UpdateManager");
        }

        public static void Rollback(SignedUpdateTransaction transaction, string installDirectory)
        {
            if (transaction == null)
                throw new ArgumentNullException(nameof(transaction));
            EnsureServiceStopped();
            string backupExecutable = Path.Combine(transaction.BackupDirectory, "CapabilityDenialSystem.exe");
            if (!File.Exists(backupExecutable))
                throw new FileNotFoundException("No existe un backup válido para rollback.", backupExecutable);
            File.Copy(backupExecutable, Path.Combine(installDirectory, "CapabilityDenialSystem.exe"), true);
            CdsLogger.Audit($"SIGNED_UPDATE_ROLLED_BACK transaction={transaction.TransactionId}", "UpdateManager");
        }

        public static SignedUpdateTransaction ReadTransaction(string journalPath)
        {
            if (string.IsNullOrWhiteSpace(journalPath) || !File.Exists(journalPath))
                throw new FileNotFoundException("No se encontró el journal de actualización.", journalPath);
            SignedUpdateTransaction transaction = JsonSerializer.Deserialize<SignedUpdateTransaction>(File.ReadAllText(journalPath));
            return transaction ?? throw new InvalidDataException("El journal de actualización no es válido.");
        }

        private static bool TryVerifySignature(SignedUpdateManifest manifest, string publicKeyPem)
        {
            try
            {
                byte[] signature = Convert.FromBase64String(manifest.signature_base64 ?? string.Empty);
                using RSA rsa = RSA.Create();
                rsa.ImportFromPem(publicKeyPem);
                return rsa.VerifyData(
                    Encoding.UTF8.GetBytes(manifest.CanonicalPayload()),
                    signature,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pss);
            }
            catch
            {
                return false;
            }
        }

        private static void ExtractZipSafely(string packagePath, string destination)
        {
            using ZipArchive archive = ZipFile.OpenRead(packagePath);
            string root = Path.GetFullPath(destination).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string target = Path.GetFullPath(Path.Combine(destination, entry.FullName));
                if (!target.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("El paquete contiene una ruta de extracción fuera del staging.");
                if (string.IsNullOrEmpty(entry.Name))
                {
                    Directory.CreateDirectory(target);
                    continue;
                }
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                entry.ExtractToFile(target, true);
            }
        }

        private static void CopyDirectory(string source, string destination)
        {
            Directory.CreateDirectory(destination);
            foreach (string directory in Directory.GetDirectories(source, "*", SearchOption.AllDirectories))
                Directory.CreateDirectory(Path.Combine(destination, Path.GetRelativePath(source, directory)));
            foreach (string file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
                File.Copy(file, Path.Combine(destination, Path.GetRelativePath(source, file)), true);
        }

        private static void EnsureServiceStopped()
        {
            if (!OperatingSystem.IsWindows())
                return;
            try
            {
                using ServiceController service = new("CDSDaemon");
                if (service.Status != ServiceControllerStatus.Stopped)
                    throw new InvalidOperationException("Detén CDSDaemon antes de aplicar o revertir una actualización.");
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("no existe", StringComparison.OrdinalIgnoreCase))
            {
                // Portable/test mode has no installed service.
            }
        }

        private static string ComputeSha256(string path)
        {
            using SHA256 sha256 = SHA256.Create();
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return Convert.ToHexString(sha256.ComputeHash(stream)).ToLowerInvariant();
        }

        private static bool FixedEquals(string left, string right) =>
            !string.IsNullOrWhiteSpace(left) && !string.IsNullOrWhiteSpace(right) &&
            CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(left), System.Text.Encoding.UTF8.GetBytes(right));

        private static SignedUpdateVerification Invalid(string reason) => new() { Valid = false, Reason = reason };
    }
}
