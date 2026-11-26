using NetTools.FileDetective.TextFileDetection.ByteOrderMark;
using System;
using System.IO;

namespace NetTools.FileDetective.FileFingerprinting.Helpers
{
    /// <summary>
    /// Utility class for detecting file header signatures (magic numbers) in byte arrays and streams.
    /// Supports flexible matching with wildcard bytes, offset positioning, byte order mark detection,
    /// whitespace handling, and case-insensitive ASCII character matching.
    /// </summary>
    public static class FileHeaderDetection
    {
        private const int StreamChunkSize = 256;

        /// <summary>
        /// Checks a file byte array for a header signature at the beginning (offset 0).
        /// </summary>
        /// <param name="bytes">The file bytes to check against the signature.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the header signature matches; otherwise, <see langword="false"/>.</returns>
        public static bool IsHeaderMatch(byte[] bytes, byte?[] signature)
        {
            return IsHeaderMatch(bytes, 0, signature);
        }

        /// <summary>
        /// Checks a file byte array for a header signature at a specified offset.
        /// </summary>
        /// <param name="bytes">The file bytes to check against the signature.</param>
        /// <param name="offset">The byte offset where the signature should be located.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the header signature matches at the specified offset; otherwise, <see langword="false"/>.</returns>
        public static bool IsHeaderMatch(byte[] bytes, ushort offset, byte?[] signature)
        {
            return IsHeaderMatch(bytes, false, offset, signature, ignoreWhiteSpace: false, caseInsensitive: false);
        }

        /// <summary>
        /// Checks a file byte array for a header signature with optional byte order mark handling.
        /// </summary>
        /// <param name="bytes">The file bytes to check against the signature.</param>
        /// <param name="hasByteOrderMark">If <see langword="true"/>, automatically adjusts the offset to account for any detected byte order mark.</param>
        /// <param name="offset">The byte offset where the signature should be located (applied after the BOM offset if applicable).</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <param name="ignoreWhiteSpace">If <see langword="true"/>, ASCII whitespace characters in the input are skipped when matching non-whitespace signature bytes.</param>
        /// <param name="caseInsensitive">If <see langword="true"/>, ASCII letter comparisons are case-insensitive.</param>
        /// <returns><see langword="true"/> if the header signature matches; otherwise, <see langword="false"/>.</returns>
        public static bool IsHeaderMatch(byte[] bytes, bool hasByteOrderMark, ushort offset, byte?[] signature, bool ignoreWhiteSpace = true, bool caseInsensitive = false)
        {
            int effectiveOffset = hasByteOrderMark ? ByteOrderMarkDetection.GetByteOrderMarkOffset(bytes) + offset : offset;
            return IsHeaderMatch(bytes, effectiveOffset, signature, ignoreWhiteSpace, caseInsensitive);
        }

        /// <summary>
        /// Core header matching logic that checks a file byte array for a header signature at a specified offset.
        /// Supports wildcard matching (<see langword="null"/> elements), whitespace skipping, and case-insensitive ASCII matching.
        /// </summary>
        /// <param name="bytes">The file bytes to check against the signature.</param>
        /// <param name="offset">The zero-based byte offset where the signature should start.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> values act as wildcards and match any byte.</param>
        /// <param name="ignoreWhitespace">If <see langword="true"/>, ASCII whitespace bytes (space, tab, LF, CR, VT, FF) are skipped without failing the match.</param>
        /// <param name="caseInsensitive">If <see langword="true"/>, allows matching of ASCII letters regardless of case (e.g., 'A' matches 'a').</param>
        /// <returns><see langword="true"/> if the signature matches the bytes at the specified offset; otherwise, <see langword="false"/>.</returns>
        public static bool IsHeaderMatch(byte[] bytes, int offset, byte?[] signature, bool ignoreWhitespace = false, bool caseInsensitive = false)
        {
            if (bytes == null || offset < 0)
            {
                return false;
            }

            // Null or empty signature is treated as a wildcard match.
            if (signature == null || signature.Length == 0)
            {
                return true;
            }

            if (bytes.Length - offset < signature.Length)
            {
                return false;
            }

            int byteIndex = offset;
            int signatureIndex = 0;

            while (signatureIndex < signature.Length)
            {
                if (byteIndex >= bytes.Length)
                {
                    return false;
                }

                byte? expected = signature[signatureIndex];
                byte actual = bytes[byteIndex];

                // Skip ASCII whitespace bytes unless the current signature slot is a wildcard or expects whitespace.
                if (ignoreWhitespace && expected.HasValue && !IsAsciiWhitespace(expected.Value) && IsAsciiWhitespace(actual))
                {
                    byteIndex++;
                    continue;
                }

                if (expected.HasValue && !IsByteMatch(expected.Value, actual, ignoreWhitespace, caseInsensitive))
                {
                    return false;
                }

                signatureIndex++;
                byteIndex++;
            }

            return true;
        }

        /// <summary>
        /// Checks a stream for a header signature at the beginning of the stream (offset 0).
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the header signature matches; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsHeaderMatch(Stream stream, byte?[] signature)
        {
            return IsHeaderMatch(stream, 0, signature);
        }

        /// <summary>
        /// Checks a stream for a header signature at a specified offset from the start of the stream.
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="offset">The byte offset from the start of the stream where the signature should be located.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the header signature matches at the specified offset; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsHeaderMatch(Stream stream, ushort offset, byte?[] signature)
        {
            return IsHeaderMatch(stream, false, offset, signature, ignoreWhiteSpace: false, caseInsensitive: false);
        }

        /// <summary>
        /// Checks a stream for a header signature with optional byte order mark handling.
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="hasByteOrderMark">If <see langword="true"/>, automatically adjusts the offset to account for any detected byte order mark.</param>
        /// <param name="offset">The byte offset where the signature should be located (applied after the BOM offset if applicable).</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <param name="ignoreWhiteSpace">If <see langword="true"/>, ASCII whitespace characters are skipped when matching non-whitespace signature bytes.</param>
        /// <param name="caseInsensitive">If <see langword="true"/>, ASCII letter comparisons are case-insensitive.</param>
        /// <returns><see langword="true"/> if the header signature matches; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsHeaderMatch(Stream stream, bool hasByteOrderMark, ushort offset, byte?[] signature, bool ignoreWhiteSpace = true, bool caseInsensitive = false)
        {
            if (stream == null)
            {
                throw new ArgumentNullException(nameof(stream));
            }

            if (!stream.CanSeek)
            {
                throw new NotSupportedException("The stream must be seekable to perform header detection.");
            }

            if (signature == null || signature.Length == 0)
            {
                return true;
            }

            long originalPosition = stream.Position;

            try
            {
                int bomOffset = 0;

                if (hasByteOrderMark)
                {
                    stream.Seek(0, SeekOrigin.Begin);
                    byte[] bomBuffer = new byte[4];
                    int bomRead = ReadExact(stream, bomBuffer, 0, bomBuffer.Length);

                    if (bomRead > 0)
                    {
                        if (bomRead < bomBuffer.Length)
                        {
                            Array.Resize(ref bomBuffer, bomRead);
                        }

                        bomOffset = ByteOrderMarkDetection.GetByteOrderMarkOffset(bomBuffer);
                    }
                }

                return IsHeaderMatch(stream, bomOffset + offset, signature, ignoreWhiteSpace, caseInsensitive);
            }
            finally
            {
                stream.Seek(originalPosition, SeekOrigin.Begin);
            }
        }

        /// <summary>
        /// Core stream header matching logic that checks a stream for a header signature at a specified offset.
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="offset">The zero-based byte offset where the signature should start.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> values act as wildcards.</param>
        /// <param name="ignoreWhitespace">If <see langword="true"/>, ASCII whitespace bytes are skipped without failing the match.</param>
        /// <param name="caseInsensitive">If <see langword="true"/>, ASCII letter matching is case-insensitive.</param>
        /// <returns><see langword="true"/> if the signature matches the stream bytes at the specified offset; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsHeaderMatch(Stream stream, int offset, byte?[] signature, bool ignoreWhitespace = false, bool caseInsensitive = false)
        {
            if (stream == null)
            {
                throw new ArgumentNullException(nameof(stream));
            }

            if (!stream.CanSeek)
            {
                throw new NotSupportedException("The stream must be seekable to perform header detection.");
            }

            if (offset < 0)
            {
                return false;
            }

            if (signature == null || signature.Length == 0)
            {
                return true;
            }

            long originalPosition = stream.Position;

            try
            {
                long streamLength = stream.Length;

                if (streamLength - offset < signature.Length)
                {
                    return false;
                }

                stream.Seek(offset, SeekOrigin.Begin);

                if (!ignoreWhitespace)
                {
                    byte[] buffer = new byte[signature.Length];
                    int bytesRead = ReadExact(stream, buffer, 0, buffer.Length);

                    if (bytesRead < signature.Length)
                    {
                        return false;
                    }

                    return IsHeaderMatch(buffer, 0, signature, ignoreWhitespace: false, caseInsensitive: caseInsensitive);
                }

                // When ignoring whitespace, stream chunks forward so arbitrary leading or embedded whitespace does not truncate the match.
                byte[] chunk = new byte[Math.Max(StreamChunkSize, signature.Length)];
                int signatureIndex = 0;

                while (signatureIndex < signature.Length)
                {
                    int bytesRead = stream.Read(chunk, 0, chunk.Length);

                    if (bytesRead == 0)
                    {
                        return false;
                    }

                    for (int i = 0; i < bytesRead && signatureIndex < signature.Length; i++)
                    {
                        byte? expected = signature[signatureIndex];
                        byte actual = chunk[i];

                        if (expected.HasValue && !IsAsciiWhitespace(expected.Value) && IsAsciiWhitespace(actual))
                        {
                            continue;
                        }

                        if (expected.HasValue && !IsByteMatch(expected.Value, actual, ignoreWhitespace: true, caseInsensitive: caseInsensitive))
                        {
                            return false;
                        }

                        signatureIndex++;
                    }
                }

                return true;
            }
            finally
            {
                stream.Seek(originalPosition, SeekOrigin.Begin);
            }
        }

        internal static bool IsAsciiWhitespace(byte value)
        {
            return value == 0x20  // Space (' ')
                || value == 0x09  // Horizontal tab ('\t')
                || value == 0x0A  // Line feed ('\n')
                || value == 0x0D  // Carriage return ('\r')
                || value == 0x0B  // Vertical tab ('\v')
                || value == 0x0C; // Form feed ('\f')
        }

        internal static bool IsByteMatch(byte expected, byte actual, bool ignoreWhitespace, bool caseInsensitive)
        {
            if (expected == actual)
            {
                return true;
            }

            if (ignoreWhitespace && IsAsciiWhitespace(expected) && IsAsciiWhitespace(actual))
            {
                return true;
            }

            if (caseInsensitive && IsAsciiCaseInsensitiveMatch(expected, actual))
            {
                return true;
            }

            return false;
        }

        internal static bool IsAsciiCaseInsensitiveMatch(byte expected, byte actual)
        {
            if ((expected >= (byte)'A' && expected <= (byte)'Z') || (expected >= (byte)'a' && expected <= (byte)'z'))
            {
                return (expected | 0x20) == (actual | 0x20);
            }

            return false;
        }

        internal static int ReadExact(Stream stream, byte[] buffer, int offset, int count)
        {
            int totalRead = 0;

            while (totalRead < count)
            {
                int read = stream.Read(buffer, offset + totalRead, count - totalRead);

                if (read == 0)
                {
                    break;
                }

                totalRead += read;
            }

            return totalRead;
        }
    }
}
