using System;
using System.IO;
using NetTools.FileDetective.FileFingerprinting.Helpers;
using NetTools.FileDetective.TextFileDetection.ByteOrderMark;

namespace NetTools.FileDetective.FileFingerprinting
{
    /// <summary>
    /// Describes the byte-level fingerprint used to identify a file or MIME type.
    /// Supports header signatures, trailer (EOF) signatures, byte offsets, wildcards (<see langword="null"/> bytes),
    /// Byte Order Mark (BOM) awareness, ASCII whitespace skipping, case-insensitive matching,
    /// maximum byte constraints, nested format <see cref="Variants"/>, and custom <see cref="MustQualify"/> predicates.
    /// See <see href="https://en.wikipedia.org/wiki/List_of_file_signatures"/> for background on file magic numbers.
    /// </summary>
    public class FileFingerprint
    {
        /// <summary>
        /// Gets the file extension associated with this fingerprint (without a leading dot, e.g., <c>"pdf"</c>, <c>"png"</c>).
        /// May be empty for formats without a conventional file extension such as firmware or BIOS images.
        /// </summary>
        public string FileExtension { get; private set; }

        /// <summary>
        /// Gets a value indicating whether files matching this fingerprint may begin with a Unicode Byte Order Mark (BOM).
        /// Primarily used for plain-text and markup signatures.
        /// </summary>
        public bool HasByteOrderMark { get; private set; }

        /// <summary>
        /// Gets a value indicating whether ASCII letters are compared case-insensitively when matching signatures.
        /// </summary>
        public bool CaseInsensitive { get; private set; }

        /// <summary>
        /// Gets the maximum allowed byte value when matching files without a binary header or trailer signature.
        /// When set below <c>0xFF</c> (for example, <c>0x7F</c> for 7-bit ASCII), every byte in the input must be
        /// less than or equal to this value for the fingerprint to qualify (unless a BOM or <see cref="MustQualify"/> qualifies it first).
        /// </summary>
        public byte? MaxByte { get; private set; }

        /// <summary>
        /// Gets the zero-based byte offset where <see cref="HeaderSignature"/> starts within the file.
        /// For example, some legacy Microsoft Office and TAR signatures start at offsets <c>512</c> or <c>257</c>.
        /// </summary>
        public ushort HeaderOffset { get; private set; }

        /// <summary>
        /// Gets the header byte signature (magic number) expected near the start of the file.
        /// A <see langword="null"/> array matches any header (for trailer-only or content-qualified fingerprints).
        /// Individual <see langword="null"/> elements act as single-byte wildcards (<c>??</c>).
        /// </summary>
        public byte?[] HeaderSignature { get; private set; }

        /// <summary>
        /// Gets the byte offset from the end of the file where <see cref="TrailerSignature"/> ends.
        /// A value of <c>0</c> matches at the very end of the file.
        /// </summary>
        public ushort TrailerOffset { get; private set; }

        /// <summary>
        /// Gets the trailer (EOF) byte signature expected near the end of the file.
        /// A <see langword="null"/> array matches any trailer (for header-only fingerprints).
        /// Individual <see langword="null"/> elements act as single-byte wildcards (<c>??</c>).
        /// </summary>
        public byte?[] TrailerSignature { get; private set; }

        /// <summary>
        /// Gets optional child fingerprints that refine a broader container or text match
        /// (for example, HTML, XML, JSON, PHP, and SVG variants nested under plain text, or OOXML formats under ZIP).
        /// </summary>
        public FileFingerprint[] Variants { get; private set; }

        /// <summary>
        /// Gets a value indicating whether ASCII whitespace bytes are skipped when matching header and trailer signatures.
        /// Useful for text-based formats such as HTML, XML, SVG, PHP, and JSON where leading or trailing whitespace is common.
        /// </summary>
        public bool IgnoreWhitespace { get; private set; }

        /// <summary>
        /// Gets an optional validation predicate invoked after header and trailer checks pass.
        /// When specified, the predicate must return <see langword="true"/> for the file to qualify as a match.
        /// </summary>
        public Func<byte[], bool> MustQualify { get; private set; }

        /// <summary>
        /// Initializes a new instance of <see cref="FileFingerprint"/> with full configuration options.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="hasByteOrderMark"><see langword="true"/> if the format may begin with a Byte Order Mark (BOM).</param>
        /// <param name="caseInsensitive"><see langword="true"/> to perform case-insensitive ASCII letter matching.</param>
        /// <param name="headerSignature">Header byte sequence to match, with <see langword="null"/> elements acting as wildcards, or <see langword="null"/> to skip header checks.</param>
        /// <param name="headerOffset">Zero-based byte offset from the start of the file (after any BOM) where <paramref name="headerSignature"/> begins.</param>
        /// <param name="trailerSignature">Trailer byte sequence to match from EOF, with <see langword="null"/> elements acting as wildcards, or <see langword="null"/> to skip trailer checks.</param>
        /// <param name="trailerOffset">Zero-based byte offset from the end of the file where <paramref name="trailerSignature"/> ends.</param>
        /// <param name="variants">Optional child fingerprints checked when this fingerprint's header and trailer match.</param>
        /// <param name="maxByte">Optional upper bound on byte values when qualifying files without binary signatures (e.g., <c>0x7F</c> for ASCII).</param>
        /// <param name="ignoreWhitespace"><see langword="true"/> to skip ASCII whitespace bytes while matching header and trailer signatures.</param>
        /// <param name="mustQualify">Optional predicate to perform additional structural validation on the full byte array.</param>
        public FileFingerprint(string extension, bool hasByteOrderMark, bool caseInsensitive, byte?[] headerSignature = null, ushort headerOffset = 0, byte?[] trailerSignature = null, ushort trailerOffset = 0, FileFingerprint[] variants = null, byte? maxByte = null, bool ignoreWhitespace = false, Func<byte[], bool> mustQualify = null)
        {
            FileExtension = extension;
            HasByteOrderMark = hasByteOrderMark;
            CaseInsensitive = caseInsensitive;
            HeaderSignature = headerSignature;
            HeaderOffset = headerOffset;
            TrailerSignature = trailerSignature;
            TrailerOffset = trailerOffset;
            Variants = variants;
            MaxByte = maxByte;
            IgnoreWhitespace = ignoreWhitespace;
            MustQualify = mustQualify;
        }

        /// <summary>
        /// Initializes a new case-sensitive instance of <see cref="FileFingerprint"/>.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="hasByteOrderMark"><see langword="true"/> if the format may begin with a Byte Order Mark (BOM).</param>
        /// <param name="headerSignature">Header byte sequence to match, with <see langword="null"/> elements acting as wildcards, or <see langword="null"/> to skip header checks.</param>
        /// <param name="headerOffset">Zero-based byte offset from the start of the file (after any BOM) where <paramref name="headerSignature"/> begins.</param>
        /// <param name="trailerSignature">Trailer byte sequence to match from EOF, with <see langword="null"/> elements acting as wildcards, or <see langword="null"/> to skip trailer checks.</param>
        /// <param name="trailerOffset">Zero-based byte offset from the end of the file where <paramref name="trailerSignature"/> ends.</param>
        /// <param name="variants">Optional child fingerprints checked when this fingerprint's header and trailer match.</param>
        /// <param name="maxByte">Optional upper bound on byte values when qualifying files without binary signatures.</param>
        /// <param name="ignoreWhitespace"><see langword="true"/> to skip ASCII whitespace bytes while matching header and trailer signatures.</param>
        /// <param name="mustQualify">Optional predicate to perform additional structural validation on the full byte array.</param>
        public FileFingerprint(string extension, bool hasByteOrderMark, byte?[] headerSignature = null, ushort headerOffset = 0, byte?[] trailerSignature = null, ushort trailerOffset = 0, FileFingerprint[] variants = null, byte? maxByte = null, bool ignoreWhitespace = false, Func<byte[], bool> mustQualify = null)
            : this(extension, hasByteOrderMark, false, headerSignature, headerOffset, trailerSignature, trailerOffset, variants, maxByte, ignoreWhitespace, mustQualify)
        { }

        /// <summary>
        /// Initializes a new binary <see cref="FileFingerprint"/> with a header signature and optional variants.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="headerSignature">Header byte sequence to match, with <see langword="null"/> elements acting as wildcards.</param>
        /// <param name="headerOffset">Zero-based byte offset where <paramref name="headerSignature"/> begins.</param>
        /// <param name="variants">Optional child fingerprints checked when the header matches.</param>
        public FileFingerprint(string extension, byte?[] headerSignature = null, ushort headerOffset = 0, FileFingerprint[] variants = null)
            : this(extension, false, false, headerSignature, headerOffset, null, 0, variants)
        { }

        /// <summary>
        /// Initializes a new binary <see cref="FileFingerprint"/> with a header signature and a custom validation predicate.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="headerSignature">Header byte sequence to match, with <see langword="null"/> elements acting as wildcards.</param>
        /// <param name="headerOffset">Zero-based byte offset where <paramref name="headerSignature"/> begins.</param>
        /// <param name="mustQualify">Predicate invoked after the header matches to verify additional structural rules.</param>
        public FileFingerprint(string extension, byte?[] headerSignature = null, ushort headerOffset = 0, Func<byte[], bool> mustQualify = null)
            : this(extension, false, false, headerSignature, headerOffset, null, 0, null, null, false, mustQualify)
        { }

        /// <summary>
        /// Initializes a new binary <see cref="FileFingerprint"/> with header and trailer signatures and optional variants.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="headerSignature">Header byte sequence to match, with <see langword="null"/> elements acting as wildcards.</param>
        /// <param name="headerOffset">Zero-based byte offset where <paramref name="headerSignature"/> begins.</param>
        /// <param name="trailerSignature">Trailer byte sequence to match from EOF, with <see langword="null"/> elements acting as wildcards.</param>
        /// <param name="trailerOffset">Zero-based byte offset from EOF where <paramref name="trailerSignature"/> ends.</param>
        /// <param name="variants">Optional child fingerprints checked when both header and trailer match.</param>
        public FileFingerprint(string extension, byte?[] headerSignature = null, ushort headerOffset = 0, byte?[] trailerSignature = null, ushort trailerOffset = 0, FileFingerprint[] variants = null)
            : this(extension, false, false, headerSignature, headerOffset, trailerSignature, trailerOffset, variants)
        { }

        /// <summary>
        /// Initializes a new binary <see cref="FileFingerprint"/> with header and trailer signatures and a custom validation predicate.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="headerSignature">Header byte sequence to match, with <see langword="null"/> elements acting as wildcards.</param>
        /// <param name="headerOffset">Zero-based byte offset where <paramref name="headerSignature"/> begins.</param>
        /// <param name="trailerSignature">Trailer byte sequence to match from EOF, with <see langword="null"/> elements acting as wildcards.</param>
        /// <param name="trailerOffset">Zero-based byte offset from EOF where <paramref name="trailerSignature"/> ends.</param>
        /// <param name="mustQualify">Predicate invoked after header and trailer checks pass.</param>
        public FileFingerprint(string extension, byte?[] headerSignature = null, ushort headerOffset = 0, byte?[] trailerSignature = null, ushort trailerOffset = 0, Func<byte[], bool> mustQualify = null)
            : this(extension, false, false, headerSignature, headerOffset, trailerSignature, trailerOffset, null, null, false, mustQualify)
        { }

        /// <summary>
        /// Initializes a new <see cref="FileFingerprint"/> with BOM awareness, header and trailer signatures, trailer offset, and optional variants.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="hasByteOrderMark"><see langword="true"/> if the format may begin with a Byte Order Mark (BOM).</param>
        /// <param name="headerSignature">Header byte sequence to match at offset 0 (after any BOM).</param>
        /// <param name="trailerSignature">Trailer byte sequence to match from EOF.</param>
        /// <param name="trailerOffset">Zero-based byte offset from EOF where <paramref name="trailerSignature"/> ends.</param>
        /// <param name="variants">Optional child fingerprints checked when both header and trailer match.</param>
        public FileFingerprint(string extension, bool hasByteOrderMark, byte?[] headerSignature = null, byte?[] trailerSignature = null, ushort trailerOffset = 0, FileFingerprint[] variants = null)
            : this(extension, hasByteOrderMark, headerSignature, 0, trailerSignature, trailerOffset, variants)
        { }

        /// <summary>
        /// Initializes a new <see cref="FileFingerprint"/> with BOM awareness, header and trailer signatures, and optional variants.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="hasByteOrderMark"><see langword="true"/> if the format may begin with a Byte Order Mark (BOM).</param>
        /// <param name="headerSignature">Header byte sequence to match at offset 0 (after any BOM).</param>
        /// <param name="trailerSignature">Trailer byte sequence to match at EOF (offset 0).</param>
        /// <param name="variants">Optional child fingerprints checked when both header and trailer match.</param>
        public FileFingerprint(string extension, bool hasByteOrderMark, byte?[] headerSignature = null, byte?[] trailerSignature = null, FileFingerprint[] variants = null)
            : this(extension, hasByteOrderMark, headerSignature, 0, trailerSignature, 0, variants)
        { }

        /// <summary>
        /// Initializes a new <see cref="FileFingerprint"/> with BOM awareness, a header signature, and optional variants.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="hasByteOrderMark"><see langword="true"/> if the format may begin with a Byte Order Mark (BOM).</param>
        /// <param name="headerSignature">Header byte sequence to match at offset 0 (after any BOM).</param>
        /// <param name="variants">Optional child fingerprints checked when the header matches.</param>
        public FileFingerprint(string extension, bool hasByteOrderMark, byte?[] headerSignature = null, FileFingerprint[] variants = null)
            : this(extension, hasByteOrderMark, headerSignature, 0, null, 0, variants)
        { }

        /// <summary>
        /// Initializes a new content-based <see cref="FileFingerprint"/> without binary signatures, using optional variants and a maximum byte constraint.
        /// </summary>
        /// <param name="extension">The file extension identifying the format (without a leading dot).</param>
        /// <param name="hasByteOrderMark"><see langword="true"/> if the format may begin with a Byte Order Mark (BOM).</param>
        /// <param name="variants">Optional child fingerprints checked first.</param>
        /// <param name="maxByte">Optional upper bound on byte values (e.g., <c>0x7F</c> for ASCII text).</param>
        public FileFingerprint(string extension, bool hasByteOrderMark, FileFingerprint[] variants = null, byte? maxByte = null)
            : this(extension, hasByteOrderMark, null, 0, null, 0, variants, maxByte)
        { }

        /// <summary>
        /// Evaluates whether the supplied byte array matches this fingerprint (or one of its <see cref="Variants"/>).
        /// </summary>
        /// <param name="bytes">The file contents to inspect.</param>
        /// <param name="fingerprint">
        /// When this method returns <see langword="true"/>, contains the matched <see cref="FileFingerprint"/>
        /// (either this instance or a more specific variant); otherwise, <see langword="null"/>.
        /// </param>
        /// <param name="offset">The byte offset at which to match <see cref="HeaderSignature"/> (typically <see cref="HeaderOffset"/>).</param>
        /// <returns><see langword="true"/> if <paramref name="bytes"/> matches this fingerprint or a child variant; otherwise, <see langword="false"/>.</returns>
        public bool IsMatch(byte[] bytes, out FileFingerprint fingerprint, ushort offset = 0)
        {
            if (bytes != null && bytes.Length > 0
                && FileHeaderDetection.IsHeaderMatch(bytes, HasByteOrderMark, offset, HeaderSignature, IgnoreWhitespace, CaseInsensitive)
                && FileTrailerDetection.IsTrailerMatch(bytes, TrailerOffset, TrailerSignature, IgnoreWhitespace, CaseInsensitive))
            {
                if (Variants != null)
                {
                    foreach (var variant in Variants)
                    {
                        if (variant.IsMatch(bytes, out fingerprint, variant.HeaderOffset))
                        {
                            return true;
                        }
                    }
                }

                if (HasByteOrderMark && ByteOrderMarkDetection.GetByteOrderMark(bytes) != ByteOrderMarkDetection.ByteOrderMark.None)
                {
                    fingerprint = this;
                    return true;
                }

                if (MustQualify != null)
                {
                    if (MustQualify(bytes))
                    {
                        fingerprint = this;
                        return true;
                    }
                }
                else if (MaxByte.HasValue && MaxByte.Value < 0xFF)
                {
                    if (AreAllBytesWithinMax(bytes, MaxByte.Value))
                    {
                        fingerprint = this;
                        return true;
                    }
                }
                else
                {
                    fingerprint = this;
                    return true;
                }
            }

            fingerprint = null;
            return false;
        }

        /// <summary>
        /// Evaluates whether a readable, seekable stream matches this fingerprint (or one of its <see cref="Variants"/>).
        /// Header, trailer, BOM, and <see cref="MaxByte"/> checks operate directly on the stream without buffering the full file;
        /// the stream is only read into memory if a <see cref="MustQualify"/> predicate needs to run after header and trailer checks pass.
        /// The stream position is always restored to its original position.
        /// </summary>
        /// <param name="stream">The readable, seekable stream to inspect.</param>
        /// <param name="fingerprint">
        /// When this method returns <see langword="true"/>, contains the matched <see cref="FileFingerprint"/>
        /// (either this instance or a more specific variant); otherwise, <see langword="null"/>.
        /// </param>
        /// <param name="offset">The byte offset at which to match <see cref="HeaderSignature"/> (typically <see cref="HeaderOffset"/>).</param>
        /// <returns><see langword="true"/> if <paramref name="stream"/> matches this fingerprint or a child variant; otherwise, <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        /// <exception cref="NotSupportedException">Thrown when <paramref name="stream"/> is not seekable.</exception>
        public bool IsMatch(Stream stream, out FileFingerprint fingerprint, ushort offset = 0)
        {
            byte[] cachedBytes = null;
            return IsMatch(stream, out fingerprint, offset, ref cachedBytes);
        }

        internal bool IsMatch(Stream stream, out FileFingerprint fingerprint, ushort offset, ref byte[] cachedBytes)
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
                throw new NotSupportedException("The stream must be seekable to perform fingerprint matching.");
            }

            long originalPosition = stream.Position;

            try
            {
                if (stream.Length > 0
                    && FileHeaderDetection.IsHeaderMatch(stream, HasByteOrderMark, offset, HeaderSignature, IgnoreWhitespace, CaseInsensitive)
                    && FileTrailerDetection.IsTrailerMatch(stream, TrailerOffset, TrailerSignature, IgnoreWhitespace, CaseInsensitive))
                {
                    if (Variants != null)
                    {
                        foreach (var variant in Variants)
                        {
                            if (variant.IsMatch(stream, out fingerprint, variant.HeaderOffset, ref cachedBytes))
                            {
                                return true;
                            }
                        }
                    }

                    if (HasByteOrderMark && ByteOrderMarkDetection.GetByteOrderMark(stream) != ByteOrderMarkDetection.ByteOrderMark.None)
                    {
                        fingerprint = this;
                        return true;
                    }

                    if (MustQualify != null)
                    {
                        if (cachedBytes == null)
                        {
                            cachedBytes = ReadAllStreamBytes(stream);
                        }

                        if (MustQualify(cachedBytes))
                        {
                            fingerprint = this;
                            return true;
                        }
                    }
                    else if (MaxByte.HasValue && MaxByte.Value < 0xFF)
                    {
                        if (AreAllStreamBytesWithinMax(stream, MaxByte.Value))
                        {
                            fingerprint = this;
                            return true;
                        }
                    }
                    else
                    {
                        fingerprint = this;
                        return true;
                    }
                }

                fingerprint = null;
                return false;
            }
            finally
            {
                stream.Seek(originalPosition, SeekOrigin.Begin);
            }
        }

        private static bool AreAllBytesWithinMax(byte[] bytes, byte maxByte)
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                if (bytes[i] > maxByte)
                {
                    return false;
                }
            }

            return true;
        }

        private static bool AreAllStreamBytesWithinMax(Stream stream, byte maxByte)
        {
            stream.Seek(0, SeekOrigin.Begin);
            byte[] buffer = new byte[4096];
            int bytesRead;

            while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                for (int i = 0; i < bytesRead; i++)
                {
                    if (buffer[i] > maxByte)
                    {
                        return false;
                    }
                }
            }

            return true;
        }

        private static byte[] ReadAllStreamBytes(Stream stream)
        {
            stream.Seek(0, SeekOrigin.Begin);

            using (var ms = new MemoryStream(stream.Length > 0 && stream.Length <= int.MaxValue ? (int)stream.Length : 0))
            {
                stream.CopyTo(ms);
                return ms.ToArray();
            }
        }

        /// <summary>
        /// Returns the <see cref="FileExtension"/> associated with this fingerprint.
        /// </summary>
        /// <returns>The <see cref="FileExtension"/> string.</returns>
        public override string ToString()
        {
            return FileExtension;
        }
    }
}
