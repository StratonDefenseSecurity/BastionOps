using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class SignedUpdateManagerTests
{
    [Fact]
    public void VerifyAcceptsValidRsaPssManifestAndPackageHash()
    {
        string root = Path.Combine(Path.GetTempPath(), "BastionOps-update-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string packagePath = Path.Combine(root, "update.zip");
        File.WriteAllText(packagePath, "signed-package-fixture");
        using RSA rsa = RSA.Create(2048);
        var manifest = new SignedUpdateManifest
        {
            version = "2.2.0",
            package_name = Path.GetFileName(packagePath),
            package_sha256 = ComputeSha256(packagePath),
            issued_utc = DateTime.UtcNow.AddMinutes(-1),
            expires_utc = DateTime.UtcNow.AddHours(1),
            signing_key_id = "test-key"
        };
        byte[] signature = rsa.SignData(Encoding.UTF8.GetBytes(manifest.CanonicalPayload()), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        manifest = new SignedUpdateManifest
        {
            version = manifest.version,
            package_name = manifest.package_name,
            package_sha256 = manifest.package_sha256,
            issued_utc = manifest.issued_utc,
            expires_utc = manifest.expires_utc,
            signing_key_id = manifest.signing_key_id,
            signature_base64 = Convert.ToBase64String(signature)
        };

        SignedUpdateVerification result = SignedUpdateManager.Verify(manifest, packagePath, rsa.ExportSubjectPublicKeyInfoPem());

        Assert.True(result.Valid);
        Assert.Equal(manifest.package_sha256, result.PackageSha256);
        try { Directory.Delete(root, true); } catch { }
    }

    [Fact]
    public void VerifyRejectsPackageTamperingAfterManifestSigning()
    {
        string root = Path.Combine(Path.GetTempPath(), "BastionOps-update-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string packagePath = Path.Combine(root, "update.zip");
        File.WriteAllText(packagePath, "original");
        using RSA rsa = RSA.Create(2048);
        var manifest = new SignedUpdateManifest
        {
            version = "2.2.0",
            package_name = Path.GetFileName(packagePath),
            package_sha256 = ComputeSha256(packagePath),
            issued_utc = DateTime.UtcNow.AddMinutes(-1),
            expires_utc = DateTime.UtcNow.AddHours(1),
            signing_key_id = "test-key"
        };
        manifest = WithSignature(manifest, rsa);
        File.WriteAllText(packagePath, "tampered");

        SignedUpdateVerification result = SignedUpdateManager.Verify(manifest, packagePath, rsa.ExportSubjectPublicKeyInfoPem());

        Assert.False(result.Valid);
        Assert.Contains("hash", result.Reason, StringComparison.OrdinalIgnoreCase);
        try { Directory.Delete(root, true); } catch { }
    }

    private static SignedUpdateManifest WithSignature(SignedUpdateManifest manifest, RSA rsa)
    {
        byte[] signature = rsa.SignData(Encoding.UTF8.GetBytes(manifest.CanonicalPayload()), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return new SignedUpdateManifest
        {
            version = manifest.version,
            package_name = manifest.package_name,
            package_sha256 = manifest.package_sha256,
            issued_utc = manifest.issued_utc,
            expires_utc = manifest.expires_utc,
            signing_key_id = manifest.signing_key_id,
            signature_base64 = Convert.ToBase64String(signature)
        };
    }

    private static string ComputeSha256(string path)
    {
        using SHA256 sha256 = SHA256.Create();
        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(sha256.ComputeHash(stream)).ToLowerInvariant();
    }
}
