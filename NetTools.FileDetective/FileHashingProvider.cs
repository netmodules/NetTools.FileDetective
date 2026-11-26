using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace NetTools.FileDetective
{
    /// <summary>
    /// Generates and validates cryptographic hashes for files, streams, and byte arrays using constant-time comparison.
    /// Hash strings are returned as lowercase hexadecimal values.
    /// </summary>
    public static class FileHashingProvider
    {
        /// <summary>
        /// Supported cryptographic hash algorithms for file integrity checks.
        /// </summary>
        public enum FileHashAlgorithm
        {
            /// <summary>MD5 (128-bit). Suitable for legacy checksums, but not recommended for security-sensitive integrity verification.</summary>
            MD5,

            /// <summary>SHA-1 (160-bit). Not recommended for new security-sensitive applications.</summary>
            SHA1,

            /// <summary>SHA-256 (256-bit). Recommended for general-purpose file integrity verification.</summary>
            SHA256,

            /// <summary>SHA-384 (384-bit).</summary>
            SHA384,

            /// <summary>SHA-512 (512-bit).</summary>
            SHA512
        }

        private const int BufferSize = 81920;

        /// <summary>Generates a lowercase hexadecimal hash for a file on disk.</summary>
        /// <param name="filePath">The fully qualified or relative path of the file to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <returns>The lowercase hexadecimal representation of the file hash.</returns>
        /// <exception cref="ArgumentException">Thrown when <paramref name="filePath"/> is null, empty, or whitespace.</exception>
        /// <exception cref="FileNotFoundException">Thrown when the file does not exist.</exception>
        public static string GenerateHash(string filePath, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                throw new ArgumentException("A file path is required.", nameof(filePath));
            if (!File.Exists(filePath))
                throw new FileNotFoundException("The file to hash could not be found.", filePath);

            using (var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, FileOptions.SequentialScan))
                return GenerateHash(stream, algorithm);
        }

        /// <summary>Generates a lowercase hexadecimal hash from a readable stream without closing or disposing the stream.</summary>
        /// <param name="stream">The readable stream to hash starting from its current position.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <returns>The lowercase hexadecimal representation of the stream hash.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        public static string GenerateHash(Stream stream, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256)
        {
            if (stream == null)
                throw new ArgumentNullException(nameof(stream));
            if (!stream.CanRead)
                throw new ArgumentException("The stream must be readable.", nameof(stream));

            using (HashAlgorithm hasher = CreateHashAlgorithm(algorithm))
            {
                byte[] hash = hasher.ComputeHash(stream);
                return ToHex(hash);
            }
        }

        /// <summary>Generates a lowercase hexadecimal hash for a byte array.</summary>
        /// <param name="data">The bytes to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <returns>The lowercase hexadecimal representation of the hash.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="data"/> is <see langword="null"/>.</exception>
        public static string GenerateHash(byte[] data, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));

            using (HashAlgorithm hasher = CreateHashAlgorithm(algorithm))
                return ToHex(hasher.ComputeHash(data));
        }

        /// <summary>Asynchronously generates a lowercase hexadecimal hash for a file on disk.</summary>
        /// <param name="filePath">The fully qualified or relative path of the file to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
        /// <returns>A task representing the asynchronous operation, returning the lowercase hexadecimal hash.</returns>
        public static Task<string> GenerateHashAsync(string filePath, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                throw new ArgumentException("A file path is required.", nameof(filePath));
            if (!File.Exists(filePath))
                throw new FileNotFoundException("The file to hash could not be found.", filePath);

            return GenerateHashAsyncCore(filePath, algorithm, cancellationToken);
        }

        private static async Task<string> GenerateHashAsyncCore(string filePath, FileHashAlgorithm algorithm, CancellationToken cancellationToken)
        {
            using (var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, FileOptions.SequentialScan | FileOptions.Asynchronous))
                return await GenerateHashAsync(stream, algorithm, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Asynchronously generates a lowercase hexadecimal hash from a readable stream without closing or disposing the stream.</summary>
        /// <param name="stream">The readable stream to hash starting from its current position.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
        /// <returns>A task representing the asynchronous operation, returning the lowercase hexadecimal hash.</returns>
        public static async Task<string> GenerateHashAsync(Stream stream, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256, CancellationToken cancellationToken = default)
        {
            if (stream == null)
                throw new ArgumentNullException(nameof(stream));
            if (!stream.CanRead)
                throw new ArgumentException("The stream must be readable.", nameof(stream));

            using (HashAlgorithm hasher = CreateHashAlgorithm(algorithm))
            {
                byte[] buffer = new byte[BufferSize];
                int bytesRead;

                while ((bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) != 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    hasher.TransformBlock(buffer, 0, bytesRead, null, 0);
                }

                hasher.TransformFinalBlock(buffer, 0, 0);
                return ToHex(hasher.Hash);
            }
        }

        /// <summary>Asynchronously generates a lowercase hexadecimal hash for a byte array.</summary>
        /// <param name="data">The bytes to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
        /// <returns>A completed task containing the lowercase hexadecimal hash.</returns>
        public static Task<string> GenerateHashAsync(byte[] data, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256, CancellationToken cancellationToken = default)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));

            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(GenerateHash(data, algorithm));
        }

        /// <summary>
        /// Validates a file's cryptographic hash using constant-time byte comparison.
        /// Accepts uppercase or lowercase hexadecimal strings with optional prefixes (e.g., <c>sha256:</c>, <c>0x</c>), hyphens, or whitespace.
        /// </summary>
        /// <param name="filePath">The path to the file to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <returns><see langword="true"/> if the computed hash matches <paramref name="expectedHash"/>; otherwise, <see langword="false"/>.</returns>
        public static bool VerifyHash(string filePath, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256)
        {
            if (expectedHash == null)
                throw new ArgumentNullException(nameof(expectedHash));

            return VerifyHashBytes(GenerateHash(filePath, algorithm), expectedHash, algorithm);
        }

        /// <summary>Validates a stream's cryptographic hash without closing or disposing the stream.</summary>
        /// <param name="stream">The readable stream to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <returns><see langword="true"/> if the computed hash matches <paramref name="expectedHash"/>; otherwise, <see langword="false"/>.</returns>
        public static bool VerifyHash(Stream stream, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256)
        {
            if (expectedHash == null)
                throw new ArgumentNullException(nameof(expectedHash));

            return VerifyHashBytes(GenerateHash(stream, algorithm), expectedHash, algorithm);
        }

        /// <summary>Validates a byte array's cryptographic hash using constant-time comparison.</summary>
        /// <param name="data">The byte array to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <returns><see langword="true"/> if the computed hash matches <paramref name="expectedHash"/>; otherwise, <see langword="false"/>.</returns>
        public static bool VerifyHash(byte[] data, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256)
        {
            if (expectedHash == null)
                throw new ArgumentNullException(nameof(expectedHash));

            return VerifyHashBytes(GenerateHash(data, algorithm), expectedHash, algorithm);
        }

        /// <summary>Asynchronously validates a file's cryptographic hash.</summary>
        /// <param name="filePath">The path to the file to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
        /// <returns>A task returning <see langword="true"/> if the computed hash matches; otherwise, <see langword="false"/>.</returns>
        public static async Task<bool> VerifyHashAsync(string filePath, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256, CancellationToken cancellationToken = default)
        {
            if (expectedHash == null)
                throw new ArgumentNullException(nameof(expectedHash));

            string actualHash = await GenerateHashAsync(filePath, algorithm, cancellationToken).ConfigureAwait(false);
            return VerifyHashBytes(actualHash, expectedHash, algorithm);
        }

        /// <summary>Asynchronously validates a stream's cryptographic hash without closing or disposing the stream.</summary>
        /// <param name="stream">The readable stream to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
        /// <returns>A task returning <see langword="true"/> if the computed hash matches; otherwise, <see langword="false"/>.</returns>
        public static async Task<bool> VerifyHashAsync(Stream stream, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256, CancellationToken cancellationToken = default)
        {
            if (expectedHash == null)
                throw new ArgumentNullException(nameof(expectedHash));

            string actualHash = await GenerateHashAsync(stream, algorithm, cancellationToken).ConfigureAwait(false);
            return VerifyHashBytes(actualHash, expectedHash, algorithm);
        }

        /// <summary>Asynchronously validates a byte array's cryptographic hash.</summary>
        /// <param name="data">The byte array to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use (defaults to <see cref="FileHashAlgorithm.SHA256"/>).</param>
        /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
        /// <returns>A completed task returning <see langword="true"/> if the computed hash matches; otherwise, <see langword="false"/>.</returns>
        public static Task<bool> VerifyHashAsync(byte[] data, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256, CancellationToken cancellationToken = default)
        {
            if (expectedHash == null)
                throw new ArgumentNullException(nameof(expectedHash));

            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(VerifyHash(data, expectedHash, algorithm));
        }

        /// <summary>Alias for <see cref="GenerateHash(string, FileHashAlgorithm)"/>.</summary>
        /// <param name="filePath">The path to the file to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use.</param>
        /// <returns>The lowercase hexadecimal hash string.</returns>
        public static string ComputeHash(string filePath, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256) => GenerateHash(filePath, algorithm);

        /// <summary>Alias for <see cref="GenerateHash(Stream, FileHashAlgorithm)"/>.</summary>
        /// <param name="stream">The readable stream to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use.</param>
        /// <returns>The lowercase hexadecimal hash string.</returns>
        public static string ComputeHash(Stream stream, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256) => GenerateHash(stream, algorithm);

        /// <summary>Alias for <see cref="GenerateHash(byte[], FileHashAlgorithm)"/>.</summary>
        /// <param name="data">The byte array to hash.</param>
        /// <param name="algorithm">The hashing algorithm to use.</param>
        /// <returns>The lowercase hexadecimal hash string.</returns>
        public static string ComputeHash(byte[] data, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256) => GenerateHash(data, algorithm);

        /// <summary>Alias for <see cref="VerifyHash(string, string, FileHashAlgorithm)"/>.</summary>
        /// <param name="filePath">The path to the file to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use.</param>
        /// <returns><see langword="true"/> if the hash matches; otherwise, <see langword="false"/>.</returns>
        public static bool ValidateHash(string filePath, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256) => VerifyHash(filePath, expectedHash, algorithm);

        /// <summary>Alias for <see cref="VerifyHash(Stream, string, FileHashAlgorithm)"/>.</summary>
        /// <param name="stream">The readable stream to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use.</param>
        /// <returns><see langword="true"/> if the hash matches; otherwise, <see langword="false"/>.</returns>
        public static bool ValidateHash(Stream stream, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256) => VerifyHash(stream, expectedHash, algorithm);

        /// <summary>Alias for <see cref="VerifyHash(byte[], string, FileHashAlgorithm)"/>.</summary>
        /// <param name="data">The byte array to verify.</param>
        /// <param name="expectedHash">The expected hexadecimal hash string.</param>
        /// <param name="algorithm">The hashing algorithm to use.</param>
        /// <returns><see langword="true"/> if the hash matches; otherwise, <see langword="false"/>.</returns>
        public static bool ValidateHash(byte[] data, string expectedHash, FileHashAlgorithm algorithm = FileHashAlgorithm.SHA256) => VerifyHash(data, expectedHash, algorithm);

        private static bool VerifyHashBytes(string actualHash, string expectedHash, FileHashAlgorithm algorithm)
        {
            byte[] expected = ParseHex(expectedHash);
            if (expected == null || expected.Length != GetHashByteLength(algorithm))
                return false;

            byte[] actual = ParseHex(actualHash);
            if (actual == null || actual.Length != expected.Length)
                return false;

            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }

        private static int GetHashByteLength(FileHashAlgorithm algorithm)
        {
            switch (algorithm)
            {
                case FileHashAlgorithm.MD5:
                    return 16;
                case FileHashAlgorithm.SHA1:
                    return 20;
                case FileHashAlgorithm.SHA256:
                    return 32;
                case FileHashAlgorithm.SHA384:
                    return 48;
                case FileHashAlgorithm.SHA512:
                    return 64;
                default:
                    throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported file hashing algorithm.");
            }
        }

        private static HashAlgorithm CreateHashAlgorithm(FileHashAlgorithm algorithm)
        {
            switch (algorithm)
            {
                case FileHashAlgorithm.MD5:
                    return MD5.Create();
                case FileHashAlgorithm.SHA1:
                    return SHA1.Create();
                case FileHashAlgorithm.SHA256:
                    return SHA256.Create();
                case FileHashAlgorithm.SHA384:
                    return SHA384.Create();
                case FileHashAlgorithm.SHA512:
                    return SHA512.Create();
                default:
                    throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported file hashing algorithm.");
            }
        }

        private static byte[] ParseHex(string value)
        {
            if (value == null)
                return null;

            string normalized = value.Trim();

            int colon = normalized.IndexOf(':');
            if (colon >= 0)
                normalized = normalized.Substring(colon + 1);

            if (normalized.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                normalized = normalized.Substring(2);

            char[] compact = new char[normalized.Length];
            int length = 0;
            foreach (char character in normalized)
            {
                if (character == '-' || char.IsWhiteSpace(character))
                    continue;

                compact[length++] = character;
            }

            if (length == 0 || (length & 1) != 0)
                return null;

            byte[] bytes = new byte[length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                int high = GetHexValue(compact[i * 2]);
                int low = GetHexValue(compact[i * 2 + 1]);
                if (high < 0 || low < 0)
                    return null;

                bytes[i] = (byte)((high << 4) | low);
            }

            return bytes;
        }

        private static int GetHexValue(char character)
        {
            if (character >= '0' && character <= '9')
                return character - '0';
            if (character >= 'a' && character <= 'f')
                return character - 'a' + 10;
            if (character >= 'A' && character <= 'F')
                return character - 'A' + 10;
            return -1;
        }

        private static string ToHex(byte[] bytes)
        {
            char[] chars = new char[bytes.Length * 2];
            const string Hex = "0123456789abcdef";

            for (int i = 0; i < bytes.Length; i++)
            {
                int value = bytes[i];
                chars[i * 2] = Hex[value >> 4];
                chars[i * 2 + 1] = Hex[value & 0x0F];
            }

            return new string(chars);
        }
    }
}
