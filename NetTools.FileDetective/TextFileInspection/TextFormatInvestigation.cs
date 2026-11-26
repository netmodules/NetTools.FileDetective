using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using Microsoft.ProgramSynthesis.Detection.FileType;
using NetTools.FileDetective.TextFileDetection.ByteOrderMark;
using FT = Microsoft.ProgramSynthesis.Detection.FileType.FileType;

namespace NetTools.FileDetective.TextFileDetection
{
    /// <summary>
    /// Identifies the structural format of text content, byte arrays, and streams
    /// (such as JSON, JSON Lines, XML, CSV, fixed-width, Avro, Parquet, ORC, compressed archives, or plain text).
    /// </summary>
    /// <remarks>
    /// Delegates to <c>Microsoft.ProgramSynthesis.Detection.FileType.FileTypeIdentifier</c> and supplements it
    /// with a secure, XXE-safe XML validator because <c>Microsoft.ProgramSynthesis.Detection</c> v10.16.5
    /// defines <c>FileType.XML</c> without an underlying XML detector implementation.
    /// </remarks>
    public static class TextFormatInvestigation
    {
        private static readonly FT[] DefaultCandidateFormats =
        {
            (FT)TextFormat.Avro,
            (FT)TextFormat.BZip2,
            (FT)TextFormat.Csv,
            (FT)TextFormat.Excel,
            (FT)TextFormat.FixedWidth,
            (FT)TextFormat.GZip,
            (FT)TextFormat.Json,
            (FT)TextFormat.JsonLines,
            (FT)TextFormat.Orc,
            (FT)TextFormat.Parquet,
            (FT)TextFormat.XML,
            (FT)TextFormat.ZipDeflateCompression,
            (FT)TextFormat.ZipOtherCompression,
            (FT)TextFormat.ZLibDeflate,
            (FT)TextFormat.PlainText,
            (FT)TextFormat.Unknown,
        };

        private static readonly XmlReaderSettings SafeXmlSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
            IgnoreWhitespace = true,
            ConformanceLevel = ConformanceLevel.Document,
        };

        /// <summary>
        /// Analyzes text content and determines its most likely <see cref="TextFormat"/>.
        /// </summary>
        /// <param name="text">The text content to inspect.</param>
        /// <param name="typesToDetect">
        /// Optional subset of <see cref="TextFormat"/> values to consider. When omitted or empty,
        /// all supported formats are evaluated.
        /// </param>
        /// <returns>The detected <see cref="TextFormat"/>, or <see cref="TextFormat.Unknown"/> if <paramref name="text"/> is <see langword="null"/>, empty, or unrecognized.</returns>
        public static TextFormat FindTextFormat(string text, params TextFormat[] typesToDetect)
        {
            if (string.IsNullOrEmpty(text))
            {
                return TextFormat.Unknown;
            }

            var candidates = GetCandidates(typesToDetect);
            var detected = (TextFormat)FileTypeIdentifier.IdentifyFormatFromContents(text, null, candidates);

            if ((detected == TextFormat.PlainText || detected == TextFormat.Unknown)
                && ShouldDetectXml(typesToDetect)
                && IsWellFormedXml(text))
            {
                return TextFormat.XML;
            }

            return detected;
        }

        /// <summary>
        /// Analyzes raw bytes and determines their most likely <see cref="TextFormat"/>,
        /// automatically detecting text encoding when applicable.
        /// </summary>
        /// <param name="bytes">The byte array to inspect.</param>
        /// <param name="typesToDetect">
        /// Optional subset of <see cref="TextFormat"/> values to consider. When omitted or empty,
        /// all supported formats are evaluated.
        /// </param>
        /// <returns>The detected <see cref="TextFormat"/>, or <see cref="TextFormat.Unknown"/> if <paramref name="bytes"/> is <see langword="null"/>, empty, or unrecognized.</returns>
        public static TextFormat FindTextFormat(byte[] bytes, params TextFormat[] typesToDetect)
        {
            return FindTextFormat(bytes, encoding: null, typesToDetect);
        }

        /// <summary>
        /// Analyzes raw bytes using an optional <paramref name="encoding"/> and determines their most likely <see cref="TextFormat"/>.
        /// </summary>
        /// <param name="bytes">The byte array to inspect.</param>
        /// <param name="encoding">
        /// Optional character encoding. When <see langword="null"/>, both binary and textual detectors run and encoding is detected automatically.
        /// </param>
        /// <param name="typesToDetect">
        /// Optional subset of <see cref="TextFormat"/> values to consider. When omitted or empty,
        /// all supported formats are evaluated.
        /// </param>
        /// <returns>The detected <see cref="TextFormat"/>, or <see cref="TextFormat.Unknown"/> if <paramref name="bytes"/> is <see langword="null"/>, empty, or unrecognized.</returns>
        public static TextFormat FindTextFormat(byte[] bytes, Encoding encoding, params TextFormat[] typesToDetect)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return TextFormat.Unknown;
            }

            var candidates = GetCandidates(typesToDetect);
            var detected = (TextFormat)FileTypeIdentifier.IdentifyFormatFromContents(bytes, null, encoding, detectEncoding: encoding == null, candidates);

            if ((detected == TextFormat.PlainText || detected == TextFormat.Unknown)
                && ShouldDetectXml(typesToDetect))
            {
                string decoded = DecodeBytes(bytes, encoding);
                if (IsWellFormedXml(decoded))
                {
                    return TextFormat.XML;
                }
            }

            return detected;
        }

        /// <summary>
        /// Analyzes a readable stream and determines its most likely <see cref="TextFormat"/>,
        /// automatically detecting text encoding when applicable.
        /// If the stream is seekable, its original position is restored after inspection.
        /// </summary>
        /// <param name="stream">The readable stream to inspect.</param>
        /// <param name="typesToDetect">
        /// Optional subset of <see cref="TextFormat"/> values to consider. When omitted or empty,
        /// all supported formats are evaluated.
        /// </param>
        /// <returns>The detected <see cref="TextFormat"/>, or <see cref="TextFormat.Unknown"/> if the stream is empty or unrecognized.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        public static TextFormat FindTextFormat(Stream stream, params TextFormat[] typesToDetect)
        {
            return FindTextFormat(stream, encoding: null, typesToDetect);
        }

        /// <summary>
        /// Analyzes a readable stream using an optional <paramref name="encoding"/> and determines its most likely <see cref="TextFormat"/>.
        /// If the stream is seekable, its original position is restored after inspection.
        /// </summary>
        /// <param name="stream">The readable stream to inspect.</param>
        /// <param name="encoding">
        /// Optional character encoding. When <see langword="null"/>, both binary and textual detectors run and encoding is detected automatically.
        /// </param>
        /// <param name="typesToDetect">
        /// Optional subset of <see cref="TextFormat"/> values to consider. When omitted or empty,
        /// all supported formats are evaluated.
        /// </param>
        /// <returns>The detected <see cref="TextFormat"/>, or <see cref="TextFormat.Unknown"/> if the stream is empty or unrecognized.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        public static TextFormat FindTextFormat(Stream stream, Encoding encoding, params TextFormat[] typesToDetect)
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
                        return TextFormat.Unknown;
                    }

                    stream.Seek(0, SeekOrigin.Begin);
                }

                var candidates = GetCandidates(typesToDetect);
                var detected = (TextFormat)FileTypeIdentifier.IdentifyFormat(stream, null, encoding, detectEncoding: encoding == null, candidates);

                if ((detected == TextFormat.PlainText || detected == TextFormat.Unknown)
                    && ShouldDetectXml(typesToDetect)
                    && stream.CanSeek)
                {
                    stream.Seek(0, SeekOrigin.Begin);
                    Encoding resolvedEncoding = encoding ?? TextEncodingInvestigation.FindTextEncoding(stream, enableAsciiDetection: true) ?? Encoding.UTF8;
                    stream.Seek(0, SeekOrigin.Begin);

                    using (var reader = new StreamReader(stream, resolvedEncoding, detectEncodingFromByteOrderMarks: true, bufferSize: 4096, leaveOpen: true))
                    {
                        if (IsWellFormedXml(reader))
                        {
                            return TextFormat.XML;
                        }
                    }
                }

                return detected;
            }
            finally
            {
                if (stream.CanSeek)
                {
                    stream.Seek(originalPosition, SeekOrigin.Begin);
                }
            }
        }

        private static FT[] GetCandidates(TextFormat[] typesToDetect)
        {
            if (typesToDetect == null || typesToDetect.Length == 0)
            {
                return DefaultCandidateFormats;
            }

            return typesToDetect.Select(x => (FT)x).ToArray();
        }

        private static bool ShouldDetectXml(TextFormat[] typesToDetect)
        {
            if (typesToDetect == null || typesToDetect.Length == 0)
            {
                return true;
            }

            for (int i = 0; i < typesToDetect.Length; i++)
            {
                if (typesToDetect[i] == TextFormat.XML)
                {
                    return true;
                }
            }

            return false;
        }

        private static string DecodeBytes(byte[] bytes, Encoding encoding)
        {
            int bomOffset = ByteOrderMarkDetection.GetByteOrderMarkOffset(bytes);
            Encoding resolved = encoding ?? TextEncodingInvestigation.FindTextEncoding(bytes, enableAsciiDetection: true) ?? Encoding.UTF8;
            return resolved.GetString(bytes, bomOffset, bytes.Length - bomOffset);
        }

        private static bool IsWellFormedXml(string text)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return false;
            }

            string trimmed = text.TrimStart('\uFEFF').Trim();

            // Fast O(1) rejection for non-markup text (plain text, JSON, CSV, etc.).
            if (trimmed.Length < 3 || trimmed[0] != '<' || trimmed[trimmed.Length - 1] != '>')
            {
                return false;
            }

            using (var stringReader = new StringReader(trimmed))
            {
                return IsWellFormedXml(stringReader);
            }
        }

        private static bool IsWellFormedXml(TextReader textReader)
        {
            // Fast check: skip leading whitespace and BOM without throwing XmlException on plain-text/CSV/JSON streams.
            int nextChar;
            while ((nextChar = textReader.Peek()) != -1)
            {
                char c = (char)nextChar;
                if (c == '\uFEFF' || char.IsWhiteSpace(c))
                {
                    textReader.Read();
                    continue;
                }

                if (c != '<')
                {
                    return false;
                }

                break;
            }

            if (nextChar == -1)
            {
                return false;
            }

            try
            {
                bool hasXmlDeclaration = false;
                bool hasRootElement = false;
                string rootElementName = null;

                using (var xmlReader = XmlReader.Create(textReader, SafeXmlSettings))
                {
                    while (xmlReader.Read())
                    {
                        if (xmlReader.NodeType == XmlNodeType.XmlDeclaration)
                        {
                            hasXmlDeclaration = true;
                        }
                        else if (xmlReader.NodeType == XmlNodeType.Element && !hasRootElement)
                        {
                            hasRootElement = true;
                            rootElementName = xmlReader.LocalName;
                        }
                    }
                }

                if (!hasRootElement)
                {
                    return false;
                }

                // Avoid misclassifying plain HTML documents (<html>...</html> without an <?xml declaration) as XML.
                if (!hasXmlDeclaration && string.Equals(rootElementName, "html", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                return true;
            }
            catch (XmlException)
            {
                return false;
            }
        }
    }
}
