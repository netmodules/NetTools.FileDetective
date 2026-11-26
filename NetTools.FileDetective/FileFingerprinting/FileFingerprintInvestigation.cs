using System;
using System.Collections.Generic;
using System.IO;
using NetTools.FileDetective.FileFingerprinting.Helpers;

namespace NetTools.FileDetective.FileFingerprinting
{
    /// <summary>
    /// Investigates raw file bytes, seekable streams, or files on disk to identify their true format
    /// by matching against built-in or custom <see cref="FileFingerprint"/> definitions.
    /// </summary>
    /// <remarks>
    /// See <see href="https://en.wikipedia.org/wiki/List_of_file_signatures"/> for background on file magic numbers.
    /// </remarks>
    public static class FileFingerprintInvestigation
    {
        /// <summary>
        /// Finds the first <see cref="FileFingerprint"/> that matches the supplied file bytes.
        /// </summary>
        /// <param name="bytes">The raw file bytes to inspect.</param>
        /// <param name="fingerprints">
        /// The sequence of fingerprints to test in order. When <see langword="null"/>,
        /// <see cref="FileFingerprints.AllSignatures"/> is searched.
        /// </param>
        /// <returns>The matched <see cref="FileFingerprint"/> (or matched child variant), or <see langword="null"/> if no signature matched.</returns>
        public static FileFingerprint FindFileFingerprint(byte[] bytes, IEnumerable<FileFingerprint> fingerprints)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return null;
            }

            var candidates = fingerprints ?? FileFingerprints.AllSignatures;

            foreach (var fingerprint in candidates)
            {
                if (fingerprint != null && fingerprint.IsMatch(bytes, out var matched, fingerprint.HeaderOffset))
                {
                    return matched;
                }
            }

            return null;
        }

        /// <summary>
        /// Finds the first <see cref="FileFingerprint"/> that matches the supplied file bytes.
        /// </summary>
        /// <param name="bytes">The raw file bytes to inspect.</param>
        /// <param name="fingerprints">
        /// Optional fingerprints to test in order. When omitted or empty,
        /// <see cref="FileFingerprints.AllSignatures"/> is searched.
        /// </param>
        /// <returns>The matched <see cref="FileFingerprint"/> (or matched child variant), or <see langword="null"/> if no signature matched.</returns>
        public static FileFingerprint FindFileFingerprint(byte[] bytes, params FileFingerprint[] fingerprints)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return null;
            }

            IEnumerable<FileFingerprint> candidates = (fingerprints == null || fingerprints.Length == 0)
                ? FileFingerprints.AllSignatures
                : fingerprints;

            return FindFileFingerprint(bytes, candidates);
        }

        /// <summary>
        /// Finds the first <see cref="FileFingerprint"/> that matches the supplied seekable stream
        /// without reading the entire stream unless a matching candidate requires a <see cref="FileFingerprint.MustQualify"/> check.
        /// The stream position is restored to its original position after the investigation.
        /// </summary>
        /// <param name="stream">The readable, seekable stream to inspect.</param>
        /// <param name="fingerprints">
        /// The sequence of fingerprints to test in order. When <see langword="null"/>,
        /// <see cref="FileFingerprints.AllSignatures"/> is searched.
        /// </param>
        /// <returns>The matched <see cref="FileFingerprint"/> (or matched child variant), or <see langword="null"/> if no signature matched.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        /// <exception cref="NotSupportedException">Thrown when <paramref name="stream"/> is not seekable.</exception>
        public static FileFingerprint FindFileFingerprint(Stream stream, IEnumerable<FileFingerprint> fingerprints)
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
                throw new NotSupportedException("The stream must be seekable to perform fingerprint investigation.");
            }

            if (stream.Length == 0)
            {
                return null;
            }

            long originalPosition = stream.Position;
            byte[] cachedBytes = null;
            var candidates = fingerprints ?? FileFingerprints.AllSignatures;

            try
            {
                foreach (var fingerprint in candidates)
                {
                    if (fingerprint != null && fingerprint.IsMatch(stream, out var matched, fingerprint.HeaderOffset, ref cachedBytes))
                    {
                        return matched;
                    }
                }

                return null;
            }
            finally
            {
                stream.Seek(originalPosition, SeekOrigin.Begin);
            }
        }

        /// <summary>
        /// Finds the first <see cref="FileFingerprint"/> that matches the supplied seekable stream.
        /// The stream position is restored to its original position after the investigation.
        /// </summary>
        /// <param name="stream">The readable, seekable stream to inspect.</param>
        /// <param name="fingerprints">
        /// Optional fingerprints to test in order. When omitted or empty,
        /// <see cref="FileFingerprints.AllSignatures"/> is searched.
        /// </param>
        /// <returns>The matched <see cref="FileFingerprint"/> (or matched child variant), or <see langword="null"/> if no signature matched.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="stream"/> is not readable.</exception>
        /// <exception cref="NotSupportedException">Thrown when <paramref name="stream"/> is not seekable.</exception>
        public static FileFingerprint FindFileFingerprint(Stream stream, params FileFingerprint[] fingerprints)
        {
            IEnumerable<FileFingerprint> candidates = (fingerprints == null || fingerprints.Length == 0)
                ? FileFingerprints.AllSignatures
                : fingerprints;

            return FindFileFingerprint(stream, candidates);
        }

        /// <summary>
        /// Inspects a file on disk using a seekable <see cref="FileStream"/> and returns the first matching <see cref="FileFingerprint"/>.
        /// </summary>
        /// <param name="filePath">The path to the file to inspect.</param>
        /// <param name="fingerprints">
        /// The sequence of fingerprints to test in order. When <see langword="null"/>,
        /// <see cref="FileFingerprints.AllSignatures"/> is searched.
        /// </param>
        /// <returns>The matched <see cref="FileFingerprint"/> (or matched child variant), or <see langword="null"/> if no signature matched.</returns>
        /// <exception cref="ArgumentException">Thrown when <paramref name="filePath"/> is null, empty, or whitespace.</exception>
        /// <exception cref="FileNotFoundException">Thrown when the file does not exist.</exception>
        public static FileFingerprint FindFileFingerprint(string filePath, IEnumerable<FileFingerprint> fingerprints)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                throw new ArgumentException("A file path is required.", nameof(filePath));
            }

            if (!File.Exists(filePath))
            {
                throw new FileNotFoundException("The file to inspect could not be found.", filePath);
            }

            using (var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                return FindFileFingerprint(stream, fingerprints);
            }
        }

        /// <summary>
        /// Inspects a file on disk using a seekable <see cref="FileStream"/> and returns the first matching <see cref="FileFingerprint"/>.
        /// </summary>
        /// <param name="filePath">The path to the file to inspect.</param>
        /// <param name="fingerprints">
        /// Optional fingerprints to test in order. When omitted or empty,
        /// <see cref="FileFingerprints.AllSignatures"/> is searched.
        /// </param>
        /// <returns>The matched <see cref="FileFingerprint"/> (or matched child variant), or <see langword="null"/> if no signature matched.</returns>
        /// <exception cref="ArgumentException">Thrown when <paramref name="filePath"/> is null, empty, or whitespace.</exception>
        /// <exception cref="FileNotFoundException">Thrown when the file does not exist.</exception>
        public static FileFingerprint FindFileFingerprint(string filePath, params FileFingerprint[] fingerprints)
        {
            IEnumerable<FileFingerprint> candidates = (fingerprints == null || fingerprints.Length == 0)
                ? FileFingerprints.AllSignatures
                : fingerprints;

            return FindFileFingerprint(filePath, candidates);
        }
    }
}
