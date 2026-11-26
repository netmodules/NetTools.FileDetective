using System;
using System.IO;
using System.Text;
using Microsoft.ProgramSynthesis.Detection.Encoding;

namespace NetTools.FileDetective.TextFileDetection
{
    /// <summary>
    /// Detects the character encoding (UTF-8, UTF-16, UTF-32, ASCII, etc.) of files, streams, and byte arrays
    /// using <c>Microsoft.ProgramSynthesis.Detection.Encoding</c>.
    /// </summary>
    public static class TextEncodingInvestigation
    {
        /// <summary>
        /// Identifies the character encoding of a file on disk.
        /// </summary>
        /// <param name="filename">The path to the file to inspect.</param>
        /// <param name="enableAsciiDetection">If <see langword="true"/>, pure 7-bit ASCII content is reported as <see cref="Encoding.ASCII"/> rather than UTF-8.</param>
        /// <param name="returnNullIfDefault">If <see langword="true"/>, returns <see langword="null"/> when the encoding cannot be confidently determined instead of falling back to <see cref="Encoding.Default"/>.</param>
        /// <returns>The detected <see cref="Encoding"/>, or <see langword="null"/> if unknown and <paramref name="returnNullIfDefault"/> is <see langword="true"/>.</returns>
        /// <exception cref="ArgumentException">Thrown when <paramref name="filename"/> is null, empty, or whitespace.</exception>
        /// <exception cref="FileNotFoundException">Thrown when the file does not exist.</exception>
        public static Encoding FindTextEncoding(string filename, bool enableAsciiDetection = true, bool returnNullIfDefault = false)
        {
            if (string.IsNullOrWhiteSpace(filename))
            {
                throw new ArgumentException("A file path is required.", nameof(filename));
            }

            if (!File.Exists(filename))
            {
                throw new FileNotFoundException("The file to inspect could not be found.", filename);
            }

            using (var file = new FileStream(filename, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                return FindTextEncoding(file, enableAsciiDetection, returnNullIfDefault);
            }
        }

        /// <summary>
        /// Identifies the character encoding of a readable stream.
        /// If the stream is seekable, its original position is restored after detection.
        /// </summary>
        /// <param name="stream">The readable stream to inspect.</param>
        /// <param name="enableAsciiDetection">If <see langword="true"/>, pure 7-bit ASCII content is reported as <see cref="Encoding.ASCII"/>.</param>
        /// <param name="returnNullIfDefault">If <see langword="true"/>, returns <see langword="null"/> when the encoding cannot be confidently determined.</param>
        /// <returns>The detected <see cref="Encoding"/>, or <see langword="null"/> if unknown and <paramref name="returnNullIfDefault"/> is <see langword="true"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        public static Encoding FindTextEncoding(Stream stream, bool enableAsciiDetection = true, bool returnNullIfDefault = false)
        {
            if (stream == null)
            {
                throw new ArgumentNullException(nameof(stream));
            }

            if (!stream.CanRead)
            {
                throw new ArgumentException("The stream must be readable.", nameof(stream));
            }

            long originalPosition = stream.CanSeek ? stream.Position : 0;

            try
            {
                if (stream.CanSeek)
                {
                    if (stream.Length == 0)
                    {
                        return returnNullIfDefault ? null : Encoding.Default;
                    }

                    stream.Seek(0, SeekOrigin.Begin);
                }

                var detectedEncoding = EncodingIdentifier.IdentifyEncoding(stream, enableAsciiDetection);
                return MapEncoding(detectedEncoding, returnNullIfDefault);
            }
            finally
            {
                if (stream.CanSeek)
                {
                    stream.Seek(originalPosition, SeekOrigin.Begin);
                }
            }
        }

        /// <summary>
        /// Identifies the character encoding of a raw byte array.
        /// </summary>
        /// <param name="bytes">The byte array to inspect.</param>
        /// <param name="enableAsciiDetection">If <see langword="true"/>, pure 7-bit ASCII content is reported as <see cref="Encoding.ASCII"/>.</param>
        /// <param name="returnNullIfDefault">If <see langword="true"/>, returns <see langword="null"/> when the encoding cannot be confidently determined.</param>
        /// <returns>The detected <see cref="Encoding"/>, or <see langword="null"/> if unknown and <paramref name="returnNullIfDefault"/> is <see langword="true"/>.</returns>
        public static Encoding FindTextEncoding(byte[] bytes, bool enableAsciiDetection = true, bool returnNullIfDefault = false)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return returnNullIfDefault ? null : Encoding.Default;
            }

            var detectedEncoding = EncodingIdentifier.IdentifyEncoding(bytes, enableAsciiDetection);
            return MapEncoding(detectedEncoding, returnNullIfDefault);
        }

        private static Encoding MapEncoding(EncodingType detectedEncoding, bool returnNullIfDefault)
        {
            switch (detectedEncoding)
            {
                case EncodingType.Utf8:
                    return Encoding.UTF8;
                case EncodingType.Utf16Be:
                    return Encoding.BigEndianUnicode;
                case EncodingType.Utf16Le:
                    return Encoding.Unicode;
                case EncodingType.Utf32Le:
                    return Encoding.UTF32;
                case EncodingType.Ascii:
                    return Encoding.ASCII;
                case EncodingType.Iso88591:
                case EncodingType.Unknown:
                case EncodingType.Windows1252:
                default:
                    return returnNullIfDefault ? null : Encoding.Default;
            }
        }
    }
}
