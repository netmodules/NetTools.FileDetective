using System;
using System.IO;
using NetTools.FileDetective.FileFingerprinting.Helpers;

namespace NetTools.FileDetective.TextFileDetection.ByteOrderMark
{
    /// <summary>
    /// A helper class for detecting commonly used Byte Order Marks (BOMs) at the start of text files, streams, and byte arrays.
    /// </summary>
    public static class ByteOrderMarkDetection
    {
        /// <summary>
        /// Represents a Unicode Byte Order Mark (BOM) found at the start of a text stream.
        /// The byte order mark is a particular usage of the special Unicode character <c>U+FEFF</c>
        /// whose appearance as a magic number at the start of a text stream signals encoding and endianness.
        /// See <see href="https://en.wikipedia.org/wiki/Byte_order_mark"/> for more information.
        /// </summary>
        public enum ByteOrderMark
        {
            /// <summary>
            /// No byte order mark was detected, or the byte order mark is not supported by NetTools.FileDetective.
            /// </summary>
            None, // 0 bytes

            /// <summary>
            /// UTF-8 (8-bit Unicode Transformation Format). BOM bytes: <c>EF BB BF</c> (3 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/UTF-8"/>.
            /// </summary>
            UTF8, // 3 bytes

            /// <summary>
            /// UTF-16 Big Endian (16-bit Unicode Transformation Format). BOM bytes: <c>FE FF</c> (2 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/UTF-16"/>.
            /// </summary>
            UTF16BE, // 2 bytes

            /// <summary>
            /// UTF-16 Little Endian (16-bit Unicode Transformation Format). BOM bytes: <c>FF FE</c> (2 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/UTF-16"/>.
            /// </summary>
            UTF16LE, // 2 bytes

            /// <summary>
            /// UTF-32 Big Endian (32-bit Unicode Transformation Format). BOM bytes: <c>00 00 FE FF</c> (4 bytes).
            /// Encodes all Unicode code points in 32 bits (4 bytes) per code point.
            /// See <see href="https://en.wikipedia.org/wiki/UTF-32"/>.
            /// </summary>
            UTF32BE, // 4 bytes

            /// <summary>
            /// UTF-32 Little Endian (32-bit Unicode Transformation Format). BOM bytes: <c>FF FE 00 00</c> (4 bytes).
            /// Encodes all Unicode code points in 32 bits (4 bytes) per code point.
            /// See <see href="https://en.wikipedia.org/wiki/UTF-32"/>.
            /// </summary>
            UTF32LE, // 4 bytes

            /// <summary>
            /// UTF-7 (7-bit Unicode Transformation Format). BOM bytes: <c>2B 2F 76</c> (3 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/UTF-7"/>.
            /// </summary>
            UTF7, // 3 bytes

            /// <summary>
            /// UTF-1 (ISO/IEC 10646/Unicode transformation format). BOM bytes: <c>F7 64 4C</c> (3 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/UTF-1"/>.
            /// </summary>
            UTF1, // 3 bytes

            /// <summary>
            /// UTF-EBCDIC (EBCDIC-friendly Unicode encoding). BOM bytes: <c>DD 73 66 73</c> (4 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/UTF-EBCDIC"/>.
            /// </summary>
            UTFEBCDIC, // 4 bytes

            /// <summary>
            /// Standard Compression Scheme for Unicode (SCSU). BOM bytes: <c>0E FE FF</c> (3 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/Standard_Compression_Scheme_for_Unicode"/>.
            /// </summary>
            SCSU, // 3 bytes

            /// <summary>
            /// Binary Ordered Compression for Unicode (BOCU-1). BOM bytes: <c>FB EE 28</c> (3 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/Binary_Ordered_Compression_for_Unicode"/>.
            /// </summary>
            BOCU1, // 3 bytes

            /// <summary>
            /// GB 18030 (Chinese government coded character set standard). BOM bytes: <c>84 31 95 33</c> (4 bytes).
            /// See <see href="https://en.wikipedia.org/wiki/GB_18030"/>.
            /// </summary>
            GB18030, // 4 bytes
        }

        /// <summary>
        /// Ordered array of BOM signatures. Longer prefixes (such as UTF-32-LE <c>FF FE 00 00</c>)
        /// must appear before shorter matching prefixes (such as UTF-16-LE <c>FF FE</c>).
        /// </summary>
        private static readonly (ByteOrderMark Bom, byte[] Signature)[] ByteOrderMarks =
        {
            (ByteOrderMark.UTF32BE, new byte[] { 0x00, 0x00, 0xFE, 0xFF }), // UTF-32-BE
            (ByteOrderMark.UTF32LE, new byte[] { 0xFF, 0xFE, 0x00, 0x00 }), // UTF-32-LE (must precede UTF-16-LE)
            (ByteOrderMark.UTFEBCDIC, new byte[] { 0xDD, 0x73, 0x66, 0x73 }), // UTF-EBCDIC
            (ByteOrderMark.GB18030, new byte[] { 0x84, 0x31, 0x95, 0x33 }), // GB18030
            (ByteOrderMark.UTF8, new byte[] { 0xEF, 0xBB, 0xBF }), // UTF-8
            (ByteOrderMark.UTF7, new byte[] { 0x2B, 0x2F, 0x76 }), // UTF-7
            (ByteOrderMark.UTF1, new byte[] { 0xF7, 0x64, 0x4C }), // UTF-1
            (ByteOrderMark.SCSU, new byte[] { 0x0E, 0xFE, 0xFF }), // SCSU
            (ByteOrderMark.BOCU1, new byte[] { 0xFB, 0xEE, 0x28 }), // BOCU-1
            (ByteOrderMark.UTF16BE, new byte[] { 0xFE, 0xFF }), // UTF-16-BE
            (ByteOrderMark.UTF16LE, new byte[] { 0xFF, 0xFE }), // UTF-16-LE
        };

        /// <summary>
        /// Inspects the leading bytes of a byte array for a recognized Byte Order Mark (BOM) signature.
        /// </summary>
        /// <param name="bytes">The file or text bytes to inspect.</param>
        /// <returns>The detected <see cref="ByteOrderMark"/> value, or <see cref="ByteOrderMark.None"/> if no BOM is present.</returns>
        public static ByteOrderMark GetByteOrderMark(byte[] bytes)
        {
            if (bytes == null || bytes.Length < 2)
            {
                return ByteOrderMark.None;
            }

            foreach (var entry in ByteOrderMarks)
            {
                byte[] signature = entry.Signature;

                if (bytes.Length < signature.Length)
                {
                    continue;
                }

                bool matched = true;

                for (int i = 0; i < signature.Length; i++)
                {
                    if (bytes[i] != signature[i])
                    {
                        matched = false;
                        break;
                    }
                }

                if (matched)
                {
                    return entry.Bom;
                }
            }

            return ByteOrderMark.None;
        }

        /// <summary>
        /// Inspects the leading bytes of a seekable stream for a recognized Byte Order Mark (BOM) signature.
        /// The stream position is restored to its original position after the check.
        /// </summary>
        /// <param name="stream">The readable, seekable stream to inspect.</param>
        /// <returns>The detected <see cref="ByteOrderMark"/> value, or <see cref="ByteOrderMark.None"/> if no BOM is present.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        /// <exception cref="NotSupportedException">Thrown when <paramref name="stream"/> is not seekable.</exception>
        public static ByteOrderMark GetByteOrderMark(Stream stream)
        {
            if (stream == null)
            {
                throw new ArgumentNullException(nameof(stream));
            }

            if (!stream.CanRead)
            {
                throw new ArgumentException("The stream must be readable.", nameof(stream));
            }

            if (!stream.CanSeek)
            {
                throw new NotSupportedException("The stream must be seekable to perform byte order mark detection.");
            }

            long originalPosition = stream.Position;

            try
            {
                stream.Seek(0, SeekOrigin.Begin);
                byte[] buffer = new byte[4];
                int bytesRead = FileHeaderDetection.ReadExact(stream, buffer, 0, buffer.Length);

                if (bytesRead < 2)
                {
                    return ByteOrderMark.None;
                }

                if (bytesRead < buffer.Length)
                {
                    Array.Resize(ref buffer, bytesRead);
                }

                return GetByteOrderMark(buffer);
            }
            finally
            {
                stream.Seek(originalPosition, SeekOrigin.Begin);
            }
        }

        /// <summary>
        /// Returns the byte length of the specified <see cref="ByteOrderMark"/>, which can be used as an offset
        /// when checking for a file signature immediately following the BOM.
        /// </summary>
        /// <param name="bom">The byte order mark value.</param>
        /// <returns>The length of the BOM in bytes, or <c>0</c> for <see cref="ByteOrderMark.None"/>.</returns>
        public static int GetByteOrderMarkOffset(this ByteOrderMark bom)
        {
            switch (bom)
            {
                case ByteOrderMark.UTF8:
                case ByteOrderMark.UTF7:
                case ByteOrderMark.UTF1:
                case ByteOrderMark.SCSU:
                case ByteOrderMark.BOCU1:
                    return 3;

                case ByteOrderMark.UTF16BE:
                case ByteOrderMark.UTF16LE:
                    return 2;

                case ByteOrderMark.UTF32BE:
                case ByteOrderMark.UTF32LE:
                case ByteOrderMark.UTFEBCDIC:
                case ByteOrderMark.GB18030:
                    return 4;

                default:
                    return 0;
            }
        }

        /// <summary>
        /// Detects any Byte Order Mark (BOM) at the start of <paramref name="bytes"/> using
        /// <see cref="GetByteOrderMark(byte[])"/> and returns its byte length using
        /// <see cref="GetByteOrderMarkOffset(ByteOrderMark)"/>.
        /// </summary>
        /// <param name="bytes">The file or text bytes to inspect.</param>
        /// <returns>The byte length of the detected BOM, or <c>0</c> if none is found.</returns>
        public static int GetByteOrderMarkOffset(byte[] bytes)
        {
            return GetByteOrderMark(bytes).GetByteOrderMarkOffset();
        }

        /// <summary>
        /// Detects any Byte Order Mark (BOM) at the start of a seekable <paramref name="stream"/> using
        /// <see cref="GetByteOrderMark(Stream)"/> and returns its byte length using
        /// <see cref="GetByteOrderMarkOffset(ByteOrderMark)"/>.
        /// The stream position is restored after the check.
        /// </summary>
        /// <param name="stream">The readable, seekable stream to inspect.</param>
        /// <returns>The byte length of the detected BOM, or <c>0</c> if none is found.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        /// <exception cref="NotSupportedException">Thrown when <paramref name="stream"/> is not seekable.</exception>
        public static int GetByteOrderMarkOffset(Stream stream)
        {
            return GetByteOrderMark(stream).GetByteOrderMarkOffset();
        }
    }
}
