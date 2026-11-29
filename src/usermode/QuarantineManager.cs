using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace CapabilityDenialSystem
{
    public sealed class QuarantineItem
    {
        public string quarantine_id { get; init; } = string.Empty;
        public DateTime quarantined_utc { get; init; }
        public string original_path { get; init; } = string.Empty;
        public string stored_path { get; init; } = string.Empty;
        public string sha256 { get; init; } = string.Empty;
        public long size_bytes { get; init; }
        public string reason { get; init; } = string.Empty;
        public string source { get; init; } = "operator";
    }

    public sealed class QuarantineResult
    {
        public bool Success { get; init; }
        public string QuarantineId { get; init; } = string.Empty;
        public string Message { get; init; } = string.Empty;
        public QuarantineItem Item { get; init; }
    }

    public sealed class QuarantineManager
    {
        private const long MaxFileBytes = 512L * 1024 * 1024;
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
        private readonly string _root;

        public QuarantineManager(string root = null)
        {
            _root = Path.GetFullPath(root ?? Path.Combine(ConfigurationPaths.RootDirectory, "quarantine"));
        }

        public QuarantineResult QuarantineFile(string sourcePath, string reason, string source = "operator")
        {
            string sourceFullPath;
            try
            {
                sourceFullPath = Path.GetFullPath(sourcePath ?? string.Empty);
            }
            catch
            {
                return Failure("La ruta de cuarentena no es válida.");
            }

            if (!File.Exists(sourceFullPath))
                return Failure("El archivo indicado no existe.");
            if (!IsAllowedSource(sourceFullPath))
                return Failure("El archivo está en una ruta protegida o el destino es el propio agente.");

            FileInfo info = new(sourceFullPath);
            if (info.Length <= 0 || info.Length > MaxFileBytes)
                return Failure("El tamaño del archivo está fuera del límite permitido.");

            string id = Guid.NewGuid().ToString("N");
            string storagePath = Path.Combine(_root, id + ".bin");
            string metadataPath = Path.Combine(_root, id + ".json");
            QuarantineItem item = new()
            {
                quarantine_id = id,
                quarantined_utc = DateTime.UtcNow,
                original_path = sourceFullPath,
                stored_path = storagePath,
                sha256 = ComputeSha256(sourceFullPath),
                size_bytes = info.Length,
                reason = Clean(reason, 512),
                source = Clean(source, 96)
            };

            try
            {
                Directory.CreateDirectory(_root);
                File.Move(sourceFullPath, storagePath);
                File.WriteAllText(metadataPath, JsonSerializer.Serialize(item, JsonOptions));
                CdsLogger.Audit($"QUARANTINE_CREATED id={id} sha256={item.sha256} source={item.source}", "Quarantine");
                return new QuarantineResult { Success = true, QuarantineId = id, Message = "Archivo aislado de forma reversible.", Item = item };
            }
            catch (Exception ex)
            {
                try
                {
                    if (File.Exists(storagePath) && !File.Exists(sourceFullPath))
                        File.Move(storagePath, sourceFullPath);
                }
                catch
                {
                    // The original error is more useful to the operator; the
                    // item remains in quarantine if rollback itself fails.
                }
                return Failure($"No se pudo completar la cuarentena: {Clean(ex.Message, 300)}");
            }
        }

        public QuarantineResult RestoreFile(string quarantineId)
        {
            if (!IsSafeId(quarantineId))
                return Failure("El identificador de cuarentena no es válido.");

            string metadataPath = Path.Combine(_root, quarantineId + ".json");
            try
            {
                if (!File.Exists(metadataPath))
                    return Failure("No se encontró la evidencia de cuarentena.");
                QuarantineItem item = JsonSerializer.Deserialize<QuarantineItem>(File.ReadAllText(metadataPath));
                if (item == null || !string.Equals(item.quarantine_id, quarantineId, StringComparison.OrdinalIgnoreCase))
                    return Failure("La evidencia de cuarentena no es válida.");
                if (!File.Exists(item.stored_path) || !FixedEquals(ComputeSha256(item.stored_path), item.sha256))
                    return Failure("La evidencia almacenada no coincide con el hash original.");
                if (!IsAllowedRestorePath(item.original_path))
                    return Failure("La ruta original está protegida y requiere recuperación manual.");
                if (File.Exists(item.original_path))
                    return Failure("La ruta original ya contiene un archivo; no se sobrescribirá.");

                string parent = Path.GetDirectoryName(item.original_path);
                if (!string.IsNullOrEmpty(parent))
                    Directory.CreateDirectory(parent);
                File.Move(item.stored_path, item.original_path);
                if (!FixedEquals(ComputeSha256(item.original_path), item.sha256))
                {
                    File.Move(item.original_path, item.stored_path);
                    return Failure("La verificación posterior a la restauración falló.");
                }
                File.Delete(metadataPath);
                CdsLogger.Audit($"QUARANTINE_RESTORED id={quarantineId} sha256={item.sha256}", "Quarantine");
                return new QuarantineResult { Success = true, QuarantineId = quarantineId, Message = "Archivo restaurado y verificado.", Item = item };
            }
            catch (Exception ex)
            {
                return Failure($"No se pudo restaurar la cuarentena: {Clean(ex.Message, 300)}");
            }
        }

        public IReadOnlyList<QuarantineItem> List()
        {
            if (!Directory.Exists(_root))
                return Array.Empty<QuarantineItem>();
            var items = new List<QuarantineItem>();
            foreach (string metadataPath in Directory.EnumerateFiles(_root, "*.json", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    QuarantineItem item = JsonSerializer.Deserialize<QuarantineItem>(File.ReadAllText(metadataPath));
                    if (item != null && IsSafeId(item.quarantine_id))
                        items.Add(item);
                }
                catch
                {
                    // Ignore malformed evidence here; the integrity review will
                    // report it without preventing access to valid items.
                }
            }
            return items.OrderByDescending(x => x.quarantined_utc).ToArray();
        }

        private bool IsAllowedSource(string path)
        {
            string current = Path.GetFullPath(Environment.ProcessPath ?? string.Empty);
            string windows = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            string programFiles = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            return !IsWithin(path, _root) &&
                !IsWithin(path, ConfigurationPaths.RootDirectory) &&
                !string.Equals(path, current, StringComparison.OrdinalIgnoreCase) &&
                !IsWithin(path, windows) &&
                !IsWithin(path, programFiles);
        }

        private static bool IsAllowedRestorePath(string path) =>
            !string.IsNullOrWhiteSpace(path) &&
            !IsWithin(path, ConfigurationPaths.RootDirectory) &&
            !IsWithin(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows)) &&
            !IsWithin(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));

        private static bool IsWithin(string path, string root)
        {
            if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(root))
                return false;
            string normalizedPath = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string normalizedRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            return normalizedPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase);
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

        private static bool IsSafeId(string value) =>
            value?.Length == 32 && value.All(Uri.IsHexDigit);

        private static string Clean(string value, int maxLength)
        {
            string clean = new(value?.Where(c => !char.IsControl(c) || c is '\t').ToArray() ?? Array.Empty<char>());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }

        private static QuarantineResult Failure(string message) => new() { Success = false, Message = message };
    }
}
