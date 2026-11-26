using NetTools.FileDetective.TextFileDetection;
using System;
using System.Collections.Generic;

namespace NetTools.FileDetective.FileFingerprinting.Helpers
{
    /// <summary>
    /// Provides a curated catalog of pre-configured binary and text <see cref="FileFingerprint"/> definitions
    /// as well as grouped signature collections (such as <see cref="ImageFormats"/>, <see cref="DocumentFormats"/>,
    /// <see cref="ArchiveFormats"/>, <see cref="AudioMusicFormats"/>, <see cref="VideoFormats"/>, and <see cref="AllSignatures"/>).
    /// </summary>
    /// <remarks>
    /// References:
    /// <list type="bullet">
    /// <item><see href="https://en.wikipedia.org/wiki/List_of_file_signatures">Wikipedia: List of file signatures</see></item>
    /// <item><see href="https://en.wikipedia.org/wiki/Byte_order_mark">Wikipedia: Byte order mark</see></item>
    /// </list>
    /// </remarks>
    public static class FileFingerprints
    {
        // Note: null entries in byte?[] represent wildcard bytes (variable metadata such as sizes or version bytes).
        // Quick helper to generate hex literals for ASCII text signatures:
        // string.Join(", ", "</html>".Select(x => "0x" + Convert.ToByte(x).ToString("X2")))

        #region Documents

        /// <summary>
        /// File fingerprints matching the Deskmate Document file format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> DocDocumentDeskmate = new[]
        {
            new FileFingerprint("doc", false, new byte?[] { 0x0D, 0x44, 0x4F, 0x43 }, 0), // Deskmate Document file
        };

        /// <summary>
        /// File fingerprints matching the Adobe Portable Document Format (PDF).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> PdfDocument = new[]
        {
            new FileFingerprint("pdf", false, new byte?[] { 0x25, 0x50, 0x44, 0x46 }, 0), // %PDF
        };

        /// <summary>
        /// File fingerprints matching the Microsoft Word 97-2003 Document format (DOC/DOT),
        /// including both the Word-specific sub-header at offset 512 and the generic OLE2 compound document header.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> DocDocumentMicrosoftWord = new[]
        {
            new FileFingerprint("doc", false, new byte?[] { 0xEC, 0xA5, 0xC1, 0x00 }, 512), // Microsoft Word 97-2003 Document
            new FileFingerprint("doc", false, new byte?[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0), // OLE2 Compound Document Binary File
        };

        /// <summary>
        /// File fingerprints matching the Microsoft Excel 97-2003 Spreadsheet format (XLS/XLT).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> XlsSpreadsheetMicrosoftExcel = new[]
        {
            new FileFingerprint("xls", false, new byte?[] { 0x09, 0x08, 0x10, 0x00, 0x00, 0x06, 0x05, 0x00 }, 512), // Microsoft Excel 97-2003 Spreadsheet
        };

        /// <summary>
        /// File fingerprints matching the Microsoft PowerPoint 97-2003 Presentation format (PPT/PPS).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> PptPresentationMicrosoftPowerPoint = new[]
        {
            new FileFingerprint("ppt", false, new byte?[] { 0xFD, 0xFF, 0xFF, 0xFF, null, 0x00, 0x00, 0x00 }, 512), // Microsoft PowerPoint 97-2003 Presentation
        };

        /// <summary>
        /// File fingerprints matching the Rich Text Format (RTF) document format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> RtfRichTextDocument = new[]
        {
            new FileFingerprint("rtf", false, new byte?[] { 0x7B, 0x5C, 0x72, 0x74, 0x66, 0x31 }, 0), // {\rtf1
        };

        #endregion Documents

        #region Images

        /// <summary>
        /// File fingerprints matching the JPEG/JPG image format (header <c>FF D8 FF</c> and EOF marker <c>FF D9</c>).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> JpgImageJpeg = new[]
        {
            new FileFingerprint("jpg", false, new byte?[] { 0xFF, 0xD8, 0xFF }, 0, new byte?[] { 0xFF, 0xD9 }), // JPEG Image
        };

        /// <summary>
        /// File fingerprints matching the Portable Network Graphics (PNG) lossless image format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> PngImagePortableNetworkGraphics = new[]
        {
            new FileFingerprint("png", false, new byte?[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, 0), // PNG
        };

        /// <summary>
        /// File fingerprints matching the Graphics Interchange Format (GIF87a and GIF89a).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> GifImageGraphicsInterchange = new[]
        {
            new FileFingerprint("gif", false, new byte?[] { 0x47, 0x49, 0x46, 0x38, null, 0x61 }, 0), // GIF87a / GIF89a
        };

        /// <summary>
        /// File fingerprints matching the Bitmap (BMP) image format, validated against the 14-byte BITMAPFILEHEADER structure.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> BmpImageBitmap = new[]
        {
            new FileFingerprint("bmp", false, new byte?[] { 0x42, 0x4D }, 0, null, 0, null, null, false, IsValidBitmap),
        };

        /// <summary>
        /// File fingerprints matching the Tagged Image File Format (TIFF), supporting both little-endian (<c>II*</c>) and big-endian (<c>MM*</c>) byte orders.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> TiffImage = new[]
        {
            new FileFingerprint("tiff", false, new byte?[] { 0x49, 0x49, 0x2A, 0x00 }, 0), // TIFF (Little Endian)
            new FileFingerprint("tiff", false, new byte?[] { 0x4D, 0x4D, 0x00, 0x2A }, 0), // TIFF (Big Endian)
        };

        /// <summary>
        /// File fingerprints matching the Adobe Photoshop Document (PSD) format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> PsdImageAdobePhotoshop = new[]
        {
            new FileFingerprint("psd", false, new byte?[] { 0x38, 0x42, 0x50, 0x53 }, 0), // 8BPS
        };

        /// <summary>
        /// File fingerprints matching the Encapsulated PostScript (EPS) vector document format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> EpsEncapsulatedPostScript = new[]
        {
            new FileFingerprint("eps", false, new byte?[] { 0x25, 0x21, 0x50, 0x53, 0x2D, 0x41, 0x64, 0x6F, 0x62, 0x65, 0x2D, 0x33, 0x2E, null, 0x20, 0x45, 0x50, 0x53, 0x46, 0x2D, 0x33, 0x2E, 0x30 }, 0),
        };

        /// <summary>
        /// File fingerprints matching the WebP image format (RIFF container).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> WebpImageWebP = new[]
        {
            new FileFingerprint("webp", false, new byte?[] { 0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x57, 0x45, 0x42, 0x50 }, 0), // RIFF....WEBP
        };

        /// <summary>
        /// File fingerprints matching the AV1 Image File Format (AVIF).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> AvifImage = new[]
        {
            new FileFingerprint("avif", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x66 }, 4), // ftypavif
            new FileFingerprint("avif", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x73 }, 4), // ftypavis
        };

        /// <summary>
        /// File fingerprints matching the High Efficiency Image Container (HEIC/HEIF) format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> HeicImage = new[]
        {
            new FileFingerprint("heic", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63 }, 4), // ftypheic
            new FileFingerprint("heic", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x78 }, 4), // ftypheix
            new FileFingerprint("heic", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x6D, 0x69, 0x66, 0x31 }, 4), // ftypmif1
        };

        /// <summary>
        /// File fingerprints matching the Windows ICO icon format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> IcoImageIcon = new[]
        {
            new FileFingerprint("ico", false, new byte?[] { 0x00, 0x00, 0x01, 0x00, null, null }, 0, null, 0, null, null, false, IsValidIconOrCursor),
        };

        /// <summary>
        /// File fingerprints matching the Windows CUR cursor format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> CurImageCursor = new[]
        {
            new FileFingerprint("cur", false, new byte?[] { 0x00, 0x00, 0x02, 0x00, null, null }, 0, null, 0, null, null, false, IsValidIconOrCursor),
        };

        #endregion Images

        #region Video

        /// <summary>
        /// File fingerprints matching the MPEG-1 and MPEG-2 video format (MPG/MPEG).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> MpgVideoMpeg = new[]
        {
            new FileFingerprint("mpg", false, new byte?[] { 0x00, 0x00, 0x01, 0xBA }, 0), // MPEG Pack Start Code
            new FileFingerprint("mpg", false, new byte?[] { 0x00, 0x00, 0x01, 0xB3 }, 0), // MPEG Sequence Header Start Code
        };

        /// <summary>
        /// File fingerprints matching the MPEG-4 Part 14 (MP4) video and audio container format across common ISO BMFF brands.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> Mp4VideoMpeg4 = new[]
        {
            new FileFingerprint("mp4", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6F, 0x6D }, 4), // ftypisom
            new FileFingerprint("mp4", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x6D, 0x70, 0x34, 0x32 }, 4), // ftypmp42
            new FileFingerprint("mp4", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x6D, 0x70, 0x34, 0x31 }, 4), // ftypmp41
            new FileFingerprint("mp4", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6F, 0x32 }, 4), // ftypiso2
            new FileFingerprint("mp4", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x4D, 0x53, 0x4E, 0x56 }, 4), // ftypMSNV
            new FileFingerprint("mp4", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x4D, 0x34, 0x56, 0x20 }, 4), // ftypM4V 
        };

        /// <summary>
        /// File fingerprints matching the Apple QuickTime Movie (MOV) container format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> MovVideo = new[]
        {
            new FileFingerprint("mov", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x71, 0x74, 0x20, 0x20 }, 4), // ftypqt  
        };

        /// <summary>
        /// File fingerprints matching the Audio Video Interleave (AVI) container format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> AviVideoAudioVideoInterleave = new[]
        {
            new FileFingerprint("avi", false, new byte?[] { 0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x41, 0x56, 0x49, 0x20 }, 0), // RIFF....AVI 
        };

        /// <summary>
        /// File fingerprints matching the Adobe Flash Video (FLV) container format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> FlvVideoFlashVideo = new[]
        {
            new FileFingerprint("flv", false, new byte?[] { 0x46, 0x4C, 0x56, 0x01 }, 0), // FLV\x01
        };

        /// <summary>
        /// File fingerprints matching the WebM video/audio container format (EBML header with <c>webm</c> DocType).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> WebmVideo = new[]
        {
            new FileFingerprint("webm", new byte?[] { 0x1A, 0x45, 0xDF, 0xA3 }, 0, bytes => ContainsAsciiSequence(bytes, 64, WebmDocType)),
        };

        /// <summary>
        /// File fingerprints matching the Matroska (MKV) multimedia container format (EBML header).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> MkvVideo = new[]
        {
            new FileFingerprint("mkv", new byte?[] { 0x1A, 0x45, 0xDF, 0xA3 }, 0, bytes => ContainsAsciiSequence(bytes, 64, MatroskaDocType)),
        };

        #endregion Video

        #region Audio

        /// <summary>
        /// File fingerprints matching the Waveform Audio File Format (WAV).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> WavAudioWaveformAudioFile = new[]
        {
            new FileFingerprint("wav", false, new byte?[] { 0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x57, 0x41, 0x56, 0x45, 0x66, 0x6D, 0x74, 0x20 }, 0), // RIFF....WAVEfmt 
        };

        /// <summary>
        /// File fingerprints matching the MPEG-1/2/2.5 Audio Layer III (MP3) format, including ID3v2 tags.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> Mp3AudioMpegLayer3 = new[]
        {
            new FileFingerprint("mp3", false, new byte?[] { 0xFF, 0xFB }, 0), // MPEG-1 Layer III
            new FileFingerprint("mp3", false, new byte?[] { 0xFF, 0xF3 }, 0), // MPEG-2 Layer III
            new FileFingerprint("mp3", false, new byte?[] { 0xFF, 0xF2 }, 0), // MPEG-2.5 Layer III
            new FileFingerprint("mp3", false, new byte?[] { 0x49, 0x44, 0x33 }, 0), // ID3 Tag
        };

        /// <summary>
        /// File fingerprints matching the Free Lossless Audio Codec (FLAC) format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> FlacAudio = new[]
        {
            new FileFingerprint("flac", false, new byte?[] { 0x66, 0x4C, 0x61, 0x43 }, 0), // fLaC
        };

        /// <summary>
        /// File fingerprints matching the MPEG-4 Audio (M4A) container format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> M4aAudio = new[]
        {
            new FileFingerprint("m4a", false, new byte?[] { 0x66, 0x74, 0x79, 0x70, 0x4D, 0x34, 0x41, 0x20 }, 4), // ftypM4A 
        };

        /// <summary>
        /// File fingerprints matching the Sun Microsystems AU/SND audio format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> SndAudioSunMicrosystems = new[]
        {
            new FileFingerprint("snd", false, new byte?[] { 0x2E, 0x73, 0x6E, 0x64 }, 0), // .snd
        };

        /// <summary>
        /// File fingerprints matching the Musical Instrument Digital Interface (MIDI) format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> MidiAudioMusicalInstrumentDigitalInterface = new[]
        {
            new FileFingerprint("midi", false, new byte?[] { 0x4D, 0x54, 0x68, 0x64 }, 0), // MThd
        };

        /// <summary>
        /// File fingerprints matching the Ogg container format (Ogg Vorbis, Opus, Theora).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> OggAudioOggVorbis = new[]
        {
            new FileFingerprint("ogg", false, new byte?[] { 0x4F, 0x67, 0x67, 0x53 }, 0), // OggS
        };

        /// <summary>
        /// File fingerprints matching the Extended M3U audio playlist format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> M3uAudioPlaylistM3U = new[]
        {
            new FileFingerprint("m3u", false, new byte?[] { 0x23, 0x45, 0x58, 0x54, 0x4D, 0x33, 0x55 }, 0), // #EXTM3U
        };

        #endregion Audio

        #region Archives & Compression

        /// <summary>
        /// File fingerprints matching the ZIP archive format (standard, empty, and spanned archives).
        /// Note that OOXML (DOCX, XLSX, PPTX), JAR, APK, and EPUB files also share the ZIP container header.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ZipArchive = new[]
        {
            new FileFingerprint("zip", false, new byte?[] { 0x50, 0x4B, 0x03, 0x04 }, 0), // Standard ZIP
            new FileFingerprint("zip", false, new byte?[] { 0x50, 0x4B, 0x05, 0x06 }, 0), // Empty ZIP
            new FileFingerprint("zip", false, new byte?[] { 0x50, 0x4B, 0x07, 0x08 }, 0), // Spanned ZIP
        };

        /// <summary>
        /// File fingerprints matching the GZIP compressed file format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> GzipArchive = new[]
        {
            new FileFingerprint("gz", false, new byte?[] { 0x1F, 0x8B }, 0), // GZIP
        };

        /// <summary>
        /// File fingerprints matching the 7-Zip (7z) archive format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> SevenZipArchive = new[]
        {
            new FileFingerprint("7z", false, new byte?[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, 0), // 7z
        };

        /// <summary>
        /// File fingerprints matching the RAR archive format (RAR4 and RAR5).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> RarArchive = new[]
        {
            new FileFingerprint("rar", false, new byte?[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00 }, 0), // RAR 5.0+
            new FileFingerprint("rar", false, new byte?[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00 }, 0), // RAR 1.5-4.x
        };

        /// <summary>
        /// File fingerprints matching the BZip2 compressed file format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> Bzip2Archive = new[]
        {
            new FileFingerprint("bz2", false, new byte?[] { 0x42, 0x5A, 0x68 }, 0), // BZh
        };

        /// <summary>
        /// File fingerprints matching the XZ compressed file format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> XzArchive = new[]
        {
            new FileFingerprint("xz", false, new byte?[] { 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00 }, 0), // \xFD7zXZ\0
        };

        /// <summary>
        /// File fingerprints matching the POSIX USTAR TAR archive format (<c>ustar</c> at offset 257).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> TarArchive = new[]
        {
            new FileFingerprint("tar", false, new byte?[] { 0x75, 0x73, 0x74, 0x61, 0x72 }, 257), // ustar
        };

        #endregion Archives & Compression

        #region Executables, Binaries & Databases

        /// <summary>
        /// File fingerprints matching the Microsoft Windows Installer (MSI) OLE2 package format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> MsiInstallerPackageMicrosoftWindowsInstaller = new[]
        {
            new FileFingerprint("msi", false, new byte?[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0), // OLE2 Compound Document
        };

        /// <summary>
        /// File fingerprints matching Windows Dynamic Link Libraries (DLL), verified via the PE header <c>IMAGE_FILE_DLL</c> flag.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> DllExecutableDynamicLinkLibrary = new[]
        {
            new FileFingerprint("dll", new byte?[] { 0x4D, 0x5A }, 0, bytes => IsPortableExecutable(bytes, expectDll: true)), // MZ
            new FileFingerprint("dll", new byte?[] { 0x5A, 0x4D }, 0, bytes => IsPortableExecutable(bytes, expectDll: true)), // ZM (legacy)
        };

        /// <summary>
        /// File fingerprints matching Windows Portable Executables (EXE), verified via the PE header executable flag (excluding DLLs).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ExeExecutableWindowsExecutable = new[]
        {
            new FileFingerprint("exe", new byte?[] { 0x4D, 0x5A }, 0, bytes => IsPortableExecutable(bytes, expectDll: false)), // MZ
            new FileFingerprint("exe", new byte?[] { 0x5A, 0x4D }, 0, bytes => IsPortableExecutable(bytes, expectDll: false)), // ZM (legacy)
        };

        /// <summary>
        /// File fingerprints matching the Executable and Linkable Format (ELF) used on Linux and Unix systems.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ElfExecutable = new[]
        {
            new FileFingerprint("elf", false, new byte?[] { 0x7F, 0x45, 0x4C, 0x46 }, 0), // \x7FELF
        };

        /// <summary>
        /// File fingerprints matching compiled WebAssembly (WASM) binary modules.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> WasmBinary = new[]
        {
            new FileFingerprint("wasm", false, new byte?[] { 0x00, 0x61, 0x73, 0x6D }, 0), // \0asm
        };

        /// <summary>
        /// File fingerprints matching compiled Java bytecode (<c>.class</c>) files.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> JavaClassFile = new[]
        {
            new FileFingerprint("class", false, new byte?[] { 0xCA, 0xFE, 0xBA, 0xBE }, 0), // CAFEBABE
        };

        /// <summary>
        /// File fingerprints matching SQLite 3 database files.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> SqliteDatabase = new[]
        {
            new FileFingerprint("sqlite", false, new byte?[] { 0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00 }, 0), // SQLite format 3\0
        };

        /// <summary>
        /// File fingerprints matching the Blender 3D project file format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> BlendFileBlender3D = new[]
        {
            new FileFingerprint("blend", false, new byte?[] { 0x42, 0x4C, 0x45, 0x4E, 0x44, 0x45, 0x52 }, 0), // BLENDER
        };

        /// <summary>
        /// File fingerprints matching Microsoft SZDD compressed executable files (<c>.ex_</c>).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ExCompressedExecutable = new[]
        {
            new FileFingerprint("ex_", false, new byte?[] { 0x53, 0x5A, 0x44, 0x44, 0x88, 0xF0, 0x27, 0x33 }, 0), // SZDD
        };

        /// <summary>
        /// File fingerprints matching VBScript Encoded (<c>.vbe</c>) files.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> VbeScriptVBScriptEncoded = new[]
        {
            new FileFingerprint("vbe", false, new byte?[] { 0x23, 0x40, 0x7E, 0x5E }, 0), // #@~^
        };

        #endregion Executables, Binaries & Databases

        #region Fonts

        /// <summary>
        /// File fingerprints matching the TrueType Font (TTF) format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> TtfFontTrueType = new[]
        {
            new FileFingerprint("ttf", false, new byte?[] { 0x00, 0x01, 0x00, 0x00, 0x00 }, 0),
        };

        /// <summary>
        /// File fingerprints matching the OpenType Font (OTF) format.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> OtfFontOpenType = new[]
        {
            new FileFingerprint("otf", false, new byte?[] { 0x4F, 0x54, 0x54, 0x4F }, 0), // OTTO
        };

        /// <summary>
        /// File fingerprints matching the Web Open Font Format 1.0 (WOFF).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> WoffFont = new[]
        {
            new FileFingerprint("woff", false, new byte?[] { 0x77, 0x4F, 0x46, 0x46 }, 0), // wOFF
        };

        /// <summary>
        /// File fingerprints matching the Web Open Font Format 2.0 (WOFF2).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> Woff2Font = new[]
        {
            new FileFingerprint("woff2", false, new byte?[] { 0x77, 0x4F, 0x46, 0x32 }, 0), // wOF2
        };

        #endregion Fonts

        #region Plain Text & Markup

        /// <summary>
        /// File fingerprints matching plain-text files (ASCII, UTF-8, UTF-16, UTF-32) with nested variants
        /// for HTML, SVG, PHP, XML, and JSON documents.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> TxtPlainText = new[]
        {
            new FileFingerprint(
                extension: "txt",
                hasByteOrderMark: true,
                headerSignature: null,
                headerOffset: 0,
                trailerSignature: null,
                trailerOffset: 0,
                variants: new[]
                {
                    // <!doctype ... </html>
                    new FileFingerprint("html", true, true,
                        new byte?[] { 0x3C, 0x21, 0x64, 0x6F, 0x63, 0x74, 0x79, 0x70, 0x65, 0x20 }, 0,
                        new byte?[] { 0x3C, 0x2F, 0x68, 0x74, 0x6D, 0x6C, 0x3E }, 0,
                        null, 0xFF, true),
                    // <html... </html>
                    new FileFingerprint("html", true, true,
                        new byte?[] { 0x3C, 0x68, 0x74, 0x6D, 0x6C, null }, 0,
                        new byte?[] { 0x3C, 0x2F, 0x68, 0x74, 0x6D, 0x6C, 0x3E }, 0,
                        null, 0xFF, true),
                    // <svg... </svg>
                    new FileFingerprint("svg", true, true,
                        new byte?[] { 0x3C, 0x73, 0x76, 0x67, null }, 0,
                        new byte?[] { 0x3C, 0x2F, 0x73, 0x76, 0x67, 0x3E }, 0,
                        null, 0xFF, true),
                    // <?php ... ?>
                    new FileFingerprint("php", true, true,
                        new byte?[] { 0x3C, 0x3F, 0x70, 0x68, 0x70 }, 0,
                        new byte?[] { 0x3F, 0x3E }, 0,
                        null, 0xFF, true),
                    // {" ... }
                    new FileFingerprint("json", true,
                        new byte?[] { 0x7B, 0x22 }, 0,
                        new byte?[] { 0x7D }, 0,
                        null, 0xFF, true),
                    // [{ ... }]
                    new FileFingerprint("json", true,
                        new byte?[] { 0x5B, 0x7B }, 0,
                        new byte?[] { 0x7D, 0x5D }, 0,
                        null, 0xFF, true),
                    // <?xml ... >
                    new FileFingerprint("xml", true, true,
                        new byte?[] { 0x3C, 0x3F, 0x78, 0x6D, 0x6C, null }, 0,
                        new byte?[] { null, 0x3E }, 0,
                        null, 0xFF, true),
                },
                maxByte: 0x7F,
                ignoreWhitespace: false,
                mustQualify: bytes => TextEncodingInvestigation.FindTextEncoding(bytes, true, true) != null
            )
        };

        #endregion Plain Text & Markup

        #region Grouped Collections

        /// <summary>
        /// Grouped file fingerprints for document formats (PDF, RTF, DOC, XLS, PPT).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> DocumentFormats = Combine(
            PdfDocument,
            RtfRichTextDocument,
            XlsSpreadsheetMicrosoftExcel,
            PptPresentationMicrosoftPowerPoint,
            DocDocumentDeskmate,
            DocDocumentMicrosoftWord
        );

        /// <summary>
        /// Grouped file fingerprints for image formats (PNG, JPEG, GIF, BMP, TIFF, WebP, AVIF, HEIC, PSD, EPS, ICO, CUR).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ImageFormats = Combine(
            PngImagePortableNetworkGraphics,
            JpgImageJpeg,
            GifImageGraphicsInterchange,
            BmpImageBitmap,
            TiffImage,
            WebpImageWebP,
            AvifImage,
            HeicImage,
            PsdImageAdobePhotoshop,
            EpsEncapsulatedPostScript,
            IcoImageIcon,
            CurImageCursor
        );

        /// <summary>
        /// Grouped file fingerprints for all audio and music formats (MP3, WAV, FLAC, M4A, MIDI, SND, OGG, M3U).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> AudioMusicFormats = Combine(
            Mp3AudioMpegLayer3,
            WavAudioWaveformAudioFile,
            FlacAudio,
            M4aAudio,
            MidiAudioMusicalInstrumentDigitalInterface,
            SndAudioSunMicrosystems,
            OggAudioOggVorbis,
            M3uAudioPlaylistM3U
        );

        /// <summary>
        /// Grouped file fingerprints for video container formats (MP4, MOV, WebM, MKV, AVI, FLV, MPEG).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> VideoFormats = Combine(
            Mp4VideoMpeg4,
            MovVideo,
            WebmVideo,
            MkvVideo,
            AviVideoAudioVideoInterleave,
            FlvVideoFlashVideo,
            MpgVideoMpeg
        );

        /// <summary>
        /// Grouped file fingerprints for archive and compression formats (ZIP, GZIP, 7z, RAR, BZip2, XZ, TAR).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ArchiveFormats = Combine(
            ZipArchive,
            GzipArchive,
            SevenZipArchive,
            RarArchive,
            Bzip2Archive,
            XzArchive,
            TarArchive
        );

        /// <summary>
        /// Grouped file fingerprints for executable, binary, and script formats (DLL, EXE, ELF, WASM, Java Class, MSI, EX_, VBE).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> ExecutableFormats = Combine(
            DllExecutableDynamicLinkLibrary,
            ExeExecutableWindowsExecutable,
            ElfExecutable,
            WasmBinary,
            JavaClassFile,
            ExCompressedExecutable,
            VbeScriptVBScriptEncoded,
            MsiInstallerPackageMicrosoftWindowsInstaller
        );

        /// <summary>
        /// Grouped file fingerprints for font formats (TTF, OTF, WOFF, WOFF2).
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> FontFormats = Combine(
            TtfFontTrueType,
            OtfFontOpenType,
            WoffFont,
            Woff2Font
        );

        /// <summary>
        /// Cached collection of all built-in binary file signatures ordered from most specific to most general.
        /// Plain-text detection (<see cref="TxtPlainText"/>) is kept separate so callers can check binary
        /// signatures first and fall back to text inspection when needed.
        /// </summary>
        public static readonly IReadOnlyList<FileFingerprint> AllSignatures = Combine(
            // Specific document formats (offset-512 Office signatures before generic OLE2 fallback)
            PdfDocument,
            RtfRichTextDocument,
            XlsSpreadsheetMicrosoftExcel,
            PptPresentationMicrosoftPowerPoint,
            DocDocumentDeskmate,
            DocDocumentMicrosoftWord,
            // Images
            JpgImageJpeg,
            PngImagePortableNetworkGraphics,
            GifImageGraphicsInterchange,
            BmpImageBitmap,
            TiffImage,
            PsdImageAdobePhotoshop,
            EpsEncapsulatedPostScript,
            WebpImageWebP,
            AvifImage,
            HeicImage,
            IcoImageIcon,
            CurImageCursor,
            // Audio
            M3uAudioPlaylistM3U,
            WavAudioWaveformAudioFile,
            Mp3AudioMpegLayer3,
            FlacAudio,
            M4aAudio,
            SndAudioSunMicrosystems,
            MidiAudioMusicalInstrumentDigitalInterface,
            OggAudioOggVorbis,
            // Video
            MpgVideoMpeg,
            Mp4VideoMpeg4,
            MovVideo,
            WebmVideo,
            MkvVideo,
            AviVideoAudioVideoInterleave,
            FlvVideoFlashVideo,
            // Archives & Compression
            ZipArchive,
            GzipArchive,
            SevenZipArchive,
            RarArchive,
            Bzip2Archive,
            XzArchive,
            TarArchive,
            // Executables, Databases & Binaries
            DllExecutableDynamicLinkLibrary,
            ExeExecutableWindowsExecutable,
            ElfExecutable,
            WasmBinary,
            JavaClassFile,
            SqliteDatabase,
            ExCompressedExecutable,
            VbeScriptVBScriptEncoded,
            BlendFileBlender3D,
            MsiInstallerPackageMicrosoftWindowsInstaller,
            // Fonts
            TtfFontTrueType,
            OtfFontOpenType,
            WoffFont,
            Woff2Font
        );

        #endregion Grouped Collections

        #region Validation Helpers

        private static readonly byte[] WebmDocType = { 0x77, 0x65, 0x62, 0x6D }; // "webm"
        private static readonly byte[] MatroskaDocType = { 0x6D, 0x61, 0x74, 0x72, 0x6F, 0x73, 0x6B, 0x61 }; // "matroska"

        private static bool IsValidBitmap(byte[] bytes)
        {
            if (bytes.Length <= 14)
            {
                return false;
            }

            uint fileSize = BitConverter.ToUInt32(bytes, 2);
            ushort reserved1 = BitConverter.ToUInt16(bytes, 6);
            ushort reserved2 = BitConverter.ToUInt16(bytes, 8);
            uint pixelDataOffset = BitConverter.ToUInt32(bytes, 10);

            return fileSize > 0
                && fileSize == bytes.Length
                && reserved1 == 0
                && reserved2 == 0
                && pixelDataOffset >= 14
                && pixelDataOffset < bytes.Length;
        }

        private static bool IsValidIconOrCursor(byte[] bytes)
        {
            if (bytes.Length <= 10 || bytes[9] != 0x00)
            {
                return false;
            }

            ushort imageCount = BitConverter.ToUInt16(bytes, 4);
            return imageCount > 0 && imageCount < 256;
        }

        private static bool IsPortableExecutable(byte[] bytes, bool expectDll)
        {
            if (bytes.Length <= 64)
            {
                return false;
            }

            const ushort ImageFileExecutableImage = 0x0002;
            const ushort ImageFileDll = 0x2000;

            int peOffset = BitConverter.ToInt32(bytes, 60);

            if (peOffset < 0 || peOffset > bytes.Length - 24)
            {
                return false;
            }

            if (bytes[peOffset] != (byte)'P' || bytes[peOffset + 1] != (byte)'E'
                || bytes[peOffset + 2] != 0x00 || bytes[peOffset + 3] != 0x00)
            {
                return false;
            }

            ushort characteristics = BitConverter.ToUInt16(bytes, peOffset + 22);
            bool hasDllFlag = (characteristics & ImageFileDll) == ImageFileDll;
            bool hasExecutableFlag = (characteristics & ImageFileExecutableImage) == ImageFileExecutableImage;

            return expectDll
                ? (hasDllFlag || !hasExecutableFlag)
                : (hasExecutableFlag && !hasDllFlag);
        }

        private static bool ContainsAsciiSequence(byte[] bytes, int maxSearchLength, byte[] pattern)
        {
            int limit = Math.Min(bytes.Length, maxSearchLength) - pattern.Length;

            for (int i = 0; i <= limit; i++)
            {
                bool matched = true;

                for (int j = 0; j < pattern.Length; j++)
                {
                    if (bytes[i + j] != pattern[j])
                    {
                        matched = false;
                        break;
                    }
                }

                if (matched)
                {
                    return true;
                }
            }

            return false;
        }

        private static IReadOnlyList<FileFingerprint> Combine(params IReadOnlyList<FileFingerprint>[] groups)
        {
            int total = 0;
            foreach (var group in groups)
            {
                total += group.Count;
            }

            var combined = new List<FileFingerprint>(total);
            foreach (var group in groups)
            {
                combined.AddRange(group);
            }

            return combined.AsReadOnly();
        }

        #endregion Validation Helpers
    }
}
