using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ADGateKeeper.Shared.Security;

public static class CryptoHelpers
{
    private const int Pbkdf2Iterations = 120_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    public static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, HashBytes);
        return $"v1${Pbkdf2Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        var parts = storedHash.Split('$');
        if (parts.Length != 4 || parts[0] != "v1" || !int.TryParse(parts[1], out var iterations))
            return false;

        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    public static string GenerateApiKey()
    {
        var bytes = RandomNumberGenerator.GetBytes(24);
        return "adgk_" + Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static string HashApiKey(string rawKey)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawKey.Trim()));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static string GetKeyPrefix(string rawKey)
    {
        var trimmed = rawKey.Trim();
        return trimmed.Length <= 12 ? trimmed : trimmed[..12] + "...";
    }

    public static string GenerateSecret(int byteLength = 32)
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(byteLength));
    }

    public static string EncryptSecret(string masterSecret, string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext)) return string.Empty;
        var key = SHA256.HashData(Encoding.UTF8.GetBytes(masterSecret));
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var cipherBytes = new byte[plainBytes.Length];
        var tag = new byte[16];

        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plainBytes, cipherBytes, tag);
        return $"gcm1${Convert.ToBase64String(nonce)}${Convert.ToBase64String(tag)}${Convert.ToBase64String(cipherBytes)}";
    }

    public static string? DecryptSecret(string masterSecret, string? encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded)) return null;
        var parts = encoded.Split('$');
        if (parts.Length != 4 || parts[0] != "gcm1") return null;

        try
        {
            var key = SHA256.HashData(Encoding.UTF8.GetBytes(masterSecret));
            var nonce = Convert.FromBase64String(parts[1]);
            var tag = Convert.FromBase64String(parts[2]);
            var cipherBytes = Convert.FromBase64String(parts[3]);
            var plainBytes = new byte[cipherBytes.Length];

            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, cipherBytes, tag, plainBytes);
            return Encoding.UTF8.GetString(plainBytes);
        }
        catch
        {
            return null;
        }
    }

    public static string CreateJwt(string secret, string username, string role, string displayName, TimeSpan lifetime, out DateTime expiresAtUtc)
    {
        expiresAtUtc = DateTime.UtcNow.Add(lifetime);
        var header = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
        var payloadObj = new JwtPayloadModel
        {
            Sub = username,
            Role = role,
            Name = displayName,
            Iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            Exp = new DateTimeOffset(expiresAtUtc).ToUnixTimeSeconds()
        };
        var payloadJson = JsonSerializer.Serialize(payloadObj);
        var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = $"{header}.{payload}";
        var sig = ComputeHmacSha256(secret, signingInput);
        return $"{signingInput}.{Base64UrlEncode(sig)}";
    }

    public static JwtPayloadModel? ValidateJwt(string secret, string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var parts = token.Split('.');
        if (parts.Length != 3) return null;

        try
        {
            var headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
            using (var headerDoc = JsonDocument.Parse(headerJson))
            {
                if (!headerDoc.RootElement.TryGetProperty("alg", out var algProp) ||
                    !string.Equals(algProp.GetString(), "HS256", StringComparison.Ordinal))
                    return null;
            }

            var signingInput = $"{parts[0]}.{parts[1]}";
            var expectedSig = ComputeHmacSha256(secret, signingInput);
            var actualSig = Base64UrlDecode(parts[2]);
            if (!CryptographicOperations.FixedTimeEquals(expectedSig, actualSig))
                return null;

            var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
            var payload = JsonSerializer.Deserialize<JwtPayloadModel>(payloadJson);
            if (payload is null) return null;

            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (payload.Exp <= now) return null;
            return payload;
        }
        catch
        {
            return null;
        }
    }

    private static byte[] ComputeHmacSha256(string secret, string data)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
    }

    private static string Base64UrlEncode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}

public sealed class JwtPayloadModel
{
    public string Sub { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public long Iat { get; set; }
    public long Exp { get; set; }
}
