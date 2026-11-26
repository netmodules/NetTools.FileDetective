using System;
using System.IO;

namespace NetTools.FileDetective.FileFingerprinting.Helpers
{
    /// <summary>
    /// Utility class for detecting file trailer signatures (EOF markers) in byte arrays and streams.
    /// Supports flexible reverse matching with wildcard bytes, offset positioning from EOF,
    /// ASCII whitespace skipping (useful for text formats such as HTML, XML, and JSON),
    /// and case-insensitive ASCII character matching.
    /// </summary>
    public static class FileTrailerDetection
    {
        private const int StreamChunkSize = 256;

        /// <summary>
        /// Checks a file byte array for a trailer signature at the very end (offset 0).
        /// </summary>
        /// <param name="bytes">The file bytes to check against the signature.</param>
        /// <param name="signature">An array of bytes representing the signature to match at the end. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the trailer signature matches at the end of the file; otherwise, <see langword="false"/>.</returns>
        public static bool IsTrailerMatch(byte[] bytes, byte?[] signature)
        {
            return IsTrailerMatch(bytes, 0, signature);
        }

        /// <summary>
        /// Core trailer matching logic that checks a file byte array for a trailer signature at the end.
        /// Matches the signature bytes starting from the end of the file and working backwards.
        /// </summary>
        /// <param name="bytes">The file bytes to check against the signature.</param>
        /// <param name="offset">
        /// The byte offset from the end of the file where the signature should be located.
        /// For example, <c>0</c> matches at the very end and <c>1</c> skips the final byte.
        /// </param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> values act as wildcards and match any byte.</param>
        /// <param name="ignoreWhitespace">
        /// If <see langword="true"/>, ASCII whitespace bytes (spaces, tabs, newlines, carriage returns, vertical tabs, form feeds)
        /// are skipped in the reverse match loop when matching non-whitespace signature bytes (e.g., matching <c>&lt;/html&gt;</c>
        /// followed by trailing newlines or spaces).
        /// </param>
        /// <param name="caseInsensitive">If <see langword="true"/>, allows matching of ASCII letters regardless of case (e.g., <c>&lt;/HTML&gt;</c> matches <c>&lt;/html&gt;</c>).</param>
        /// <returns><see langword="true"/> if the signature matches the bytes at the end of the file; otherwise, <see langword="false"/>.</returns>
        public static bool IsTrailerMatch(byte[] bytes, int offset, byte?[] signature, bool ignoreWhitespace = false, bool caseInsensitive = false)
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

            // Walk backwards from the end of the byte array and the end of the signature.
            int byteIndex = bytes.Length - 1 - offset;
            int signatureIndex = signature.Length - 1;

            while (signatureIndex >= 0)
            {
                if (byteIndex < 0)
                {
                    return false;
                }

                byte? expected = signature[signatureIndex];
                byte actual = bytes[byteIndex];

                // Skip any trailing or interspersed ASCII whitespace bytes when enabled,
                // unless the current signature slot is a wildcard (null) or explicitly expects whitespace.
                if (ignoreWhitespace && expected.HasValue && !FileHeaderDetection.IsAsciiWhitespace(expected.Value) && FileHeaderDetection.IsAsciiWhitespace(actual))
                {
                    byteIndex--;
                    continue;
                }

                if (expected.HasValue && !FileHeaderDetection.IsByteMatch(expected.Value, actual, ignoreWhitespace, caseInsensitive))
                {
                    return false;
                }

                signatureIndex--;
                byteIndex--;
            }

            return true;
        }

        /// <summary>
        /// Checks a stream for a trailer signature at the end of the stream (offset 0).
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="signature">An array of bytes representing the signature to match at the end. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the trailer signature matches at the end of the stream; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsTrailerMatch(Stream stream, byte?[] signature)
        {
            return IsTrailerMatch(stream, 0, signature);
        }

        /// <summary>
        /// Checks a stream for a trailer signature at a specified offset from the end.
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="offset">The byte offset from the end of the stream where the signature should be located.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> elements act as wildcards.</param>
        /// <returns><see langword="true"/> if the trailer signature matches at the specified offset from the end; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsTrailerMatch(Stream stream, int offset, byte?[] signature)
        {
            return IsTrailerMatch(stream, offset, signature, ignoreWhitespace: false, caseInsensitive: false);
        }

        /// <summary>
        /// Core stream trailer matching logic that checks a stream for a trailer signature at the end.
        /// The stream position is reset to its original position after the check.
        /// </summary>
        /// <param name="stream">The stream to check. Must be seekable and readable.</param>
        /// <param name="offset">The byte offset from the end where the signature should be located.</param>
        /// <param name="signature">An array of bytes representing the signature to match. <see langword="null"/> values act as wildcards.</param>
        /// <param name="ignoreWhitespace">If <see langword="true"/>, ASCII whitespace bytes are skipped in the reverse match loop without failing the match.</param>
        /// <param name="caseInsensitive">If <see langword="true"/>, ASCII letter matching is case-insensitive.</param>
        /// <returns><see langword="true"/> if the signature matches the stream bytes at the end; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="NotSupportedException">Thrown if <paramref name="stream"/> is not seekable.</exception>
        public static bool IsTrailerMatch(Stream stream, int offset, byte?[] signature, bool ignoreWhitespace = false, bool caseInsensitive = false)
        {
            if (stream == null)
            {
                throw new ArgumentNullException(nameof(stream));
            }

            if (!stream.CanSeek)
            {
                throw new NotSupportedException("The stream must be seekable to perform trailer detection.");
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

                if (!ignoreWhitespace)
                {
                    long startPosition = streamLength - offset - signature.Length;
                    stream.Seek(startPosition, SeekOrigin.Begin);
                    byte[] buffer = new byte[signature.Length];
                    int bytesRead = FileHeaderDetection.ReadExact(stream, buffer, 0, buffer.Length);

                    if (bytesRead < signature.Length)
                    {
                        return false;
                    }

                    return IsTrailerMatch(buffer, 0, signature, ignoreWhitespace: false, caseInsensitive: caseInsensitive);
                }

                // Walk backwards through the stream in small chunks so arbitrary trailing or embedded whitespace
                // does not require reading the entire stream into memory or truncating the trailer signature.
                long remainingEnd = streamLength - offset;
                byte[] chunk = new byte[Math.Max(StreamChunkSize, signature.Length)];
                int signatureIndex = signature.Length - 1;

                while (signatureIndex >= 0 && remainingEnd > 0)
                {
                    int toRead = (int)Math.Min(chunk.Length, remainingEnd);
                    long chunkStart = remainingEnd - toRead;
                    stream.Seek(chunkStart, SeekOrigin.Begin);

                    int bytesRead = FileHeaderDetection.ReadExact(stream, chunk, 0, toRead);

                    if (bytesRead == 0)
                    {
                        return false;
                    }

                    for (int i = bytesRead - 1; i >= 0 && signatureIndex >= 0; i--)
                    {
                        byte? expected = signature[signatureIndex];
                        byte actual = chunk[i];

                        if (expected.HasValue && !FileHeaderDetection.IsAsciiWhitespace(expected.Value) && FileHeaderDetection.IsAsciiWhitespace(actual))
                        {
                            continue;
                        }

                        if (expected.HasValue && !FileHeaderDetection.IsByteMatch(expected.Value, actual, ignoreWhitespace: true, caseInsensitive: caseInsensitive))
                        {
                            return false;
                        }

                        signatureIndex--;
                    }

                    remainingEnd = chunkStart;
                }

                return signatureIndex < 0;
            }
            finally
            {
                stream.Seek(originalPosition, SeekOrigin.Begin);
            }
        }
    }
}
