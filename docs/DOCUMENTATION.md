# NetTools.FileDetective - Full Documentation

Complete developer guide and API reference for **NetTools.FileDetective** (`.NET Standard 2.1`).

---

## Table of Contents

1. [Architecture & Namespaces](#1-architecture--namespaces)
2. [File Fingerprinting](#2-file-fingerprinting)
   - [Running an Investigation](#running-an-investigation)
   - [Built-In Signature Groups](#built-in-signature-groups)
   - [Authoring Custom Fingerprints](#authoring-custom-fingerprints)
   - [How Matching Works Under the Hood](#how-matching-works-under-the-hood)
3. [Low-Level Header & Trailer Detection](#3-low-level-header--trailer-detection)
   - [Whitespace Skipping in Reverse Trailer Matching](#whitespace-skipping-in-reverse-trailer-matching)
   - [Working with Seekable Streams](#working-with-seekable-streams)
4. [MIME Type Provider](#4-mime-type-provider)
5. [Cryptographic File Hashing](#5-cryptographic-file-hashing)
6. [Byte Order Mark (BOM) Detection](#6-byte-order-mark-bom-detection)
7. [Text Encoding & Structured Format Inspection](#7-text-encoding--structured-format-inspection)
8. [End-to-End Recipe: Secure File Upload Pipeline](#8-end-to-end-recipe-secure-file-upload-pipeline)
9. [Important Caveats & Best Practices](#9-important-caveats--best-practices)

---

## 1. Architecture & Namespaces

| Namespace | Types | Purpose |
|---|---|---|
| `NetTools.FileDetective` | `FileMimeTypeProvider`, `FileHashingProvider` | IANA MIME type lookups and cryptographic hash generation/verification. |
| `NetTools.FileDetective.FileFingerprinting` | `FileFingerprint`, `FileFingerprintInvestigation` | Core signature model and high-level file fingerprinting engine. |
| `NetTools.FileDetective.FileFingerprinting.Helpers` | `FileFingerprints`, `FileHeaderDetection`, `FileTrailerDetection` | Built-in signature catalog and header/trailer byte & stream matchers. |
| `NetTools.FileDetective.TextFileDetection` | `TextEncodingInvestigation`, `TextFormatInvestigation`, `TextFormat` | Character encoding and structured text format identification. |
| `NetTools.FileDetective.TextFileDetection.ByteOrderMark` | `ByteOrderMarkDetection` | Unicode BOM detection and byte-length offset helpers. |

---

## 2. File Fingerprinting

### Running an Investigation

`FileFingerprintInvestigation` supports `byte[]`, seekable `Stream`, and file paths on disk:

```csharp
using System.IO;
using NetTools.FileDetective.FileFingerprinting;
using NetTools.FileDetective.FileFingerprinting.Helpers;

// 1. Inspect bytes against all built-in binary signatures
FileFingerprint binaryMatch = FileFingerprintInvestigation.FindFileFingerprint(fileBytes);

// 2. Inspect a seekable Stream without buffering large files into memory (restores Stream.Position)
using var fs = File.OpenRead(@"C:\uploads\video.mp4");
FileFingerprint streamMatch = FileFingerprintInvestigation.FindFileFingerprint(fs);

// 3. Inspect against a curated group (faster and stricter for allow-listing)
FileFingerprint imageMatch = FileFingerprintInvestigation.FindFileFingerprint(
    fileBytes,
    FileFingerprints.ImageFormats
);

// 4. Inspect a file directly from disk (uses a seekable FileStream internally)
FileFingerprint diskMatch = FileFingerprintInvestigation.FindFileFingerprint(
    @"C:\uploads\sample.pdf",
    FileFingerprints.DocumentFormats
);

// 5. Inspect plain text & markup formats (HTML, XML, SVG, PHP, JSON, TXT)
FileFingerprint textMatch = FileFingerprintInvestigation.FindFileFingerprint(
    fileBytes,
    FileFingerprints.TxtPlainText
);
```

> **Why is `TxtPlainText` separate from `AllSignatures`?**
> Plain-text detection inspects encoding heuristics and byte ranges, which is more expensive than checking magic bytes and intentionally acts as a fallback after binary formats (such as RTF, PDF, or compressed files) have been ruled out.

---

### Built-In Signature Groups

All grouped collections on `FileFingerprints` are pre-allocated `static readonly IReadOnlyList<FileFingerprint>` instances (zero per-call allocation):

| Property | Included Formats |
|---|---|
| `FileFingerprints.DocumentFormats` | PDF, RTF, XLS, PPT, DOC (Deskmate & Word 97–2003) |
| `FileFingerprints.ImageFormats` | PNG, JPG/JPEG, GIF, BMP, TIFF, WebP, AVIF, HEIC, PSD, EPS, ICO, CUR |
| `FileFingerprints.AudioMusicFormats` | MP3, WAV, FLAC, M4A, MIDI, SND, OGG, M3U |
| `FileFingerprints.VideoFormats` | MP4, MOV, WebM, MKV, AVI, FLV, MPG |
| `FileFingerprints.ArchiveFormats` | ZIP, GZ, 7Z, RAR, BZ2, XZ, TAR |
| `FileFingerprints.ExecutableFormats` | DLL, EXE, ELF, WASM, Java `.class`, EX_, VBE, MSI |
| `FileFingerprints.FontFormats` | TTF, OTF, WOFF, WOFF2 |
| `FileFingerprints.TxtPlainText` | TXT with nested variants for HTML, SVG, PHP, JSON, and XML |
| `FileFingerprints.AllSignatures` | All built-in binary signatures ordered from most specific to most general |

---

### Authoring Custom Fingerprints

`FileFingerprint` supports arbitrary proprietary, firmware, archive, or markup formats through nine composable features:

| Property | Type | Description |
|---|---|---|
| `FileExtension` | `string` | Extension without leading dot (e.g., `"png"`, `"bio"`). May be `""` for extensionless files. |
| `HeaderSignature` | `byte?[]` | Expected bytes at `HeaderOffset`. `null` elements match any single byte (`??`). A `null` array skips header checks. |
| `HeaderOffset` | `ushort` | Zero-based byte offset from the beginning of the file (applied after any BOM if `HasByteOrderMark` is `true`). |
| `TrailerSignature` | `byte?[]` | Expected EOF bytes ending at `TrailerOffset` from the end of the file. `null` elements match any byte. |
| `TrailerOffset` | `ushort` | Byte offset backwards from the end of the file (`0` = very last byte). |
| `HasByteOrderMark` | `bool` | Automatically skips any detected Unicode BOM before applying `HeaderOffset`. |
| `IgnoreWhitespace` | `bool` | Skips ASCII whitespace (`' '`, `\t`, `\n`, `\r`, `\v`, `\f`) during both header and trailer matching. |
| `CaseInsensitive` | `bool` | Performs ASCII case-insensitive letter comparison (e.g., `<!DOCTYPE` matches `<!doctype`). |
| `Variants` | `FileFingerprint[]` | Child fingerprints tested when the parent matches, returning the most specific match. |
| `MaxByte` | `byte?` | Optional upper byte bound (e.g., `0x7F` for 7-bit ASCII) used when no binary header/trailer exists. |
| `MustQualify` | `Func<byte[], bool>` | Custom structural validation predicate invoked after header and trailer checks pass. |

#### Example: Custom Container with Variants & Structural Validation

```csharp
using System;
using NetTools.FileDetective.FileFingerprinting;

var customPackage = new FileFingerprint(
    extension: "pkg",
    hasByteOrderMark: false,
    caseInsensitive: false,
    headerSignature: new byte?[] { 0x4E, 0x4D, 0x50, 0x4B, null, null }, // "NMPK" + 2-byte version
    headerOffset: 0,
    trailerSignature: new byte?[] { 0x45, 0x4E, 0x44, 0x21 },            // "END!"
    trailerOffset: 0,
    variants: null,
    maxByte: null,
    ignoreWhitespace: false,
    mustQualify: bytes => bytes.Length >= 32 && BitConverter.ToUInt16(bytes, 4) >= 1
);

var result = FileFingerprintInvestigation.FindFileFingerprint(packageBytes, customPackage);
```

---

### How Matching Works Under the Hood

When `FileFingerprint.IsMatch(bytes, out matched, offset)` runs:

1. Rejects `null` or empty byte arrays immediately.
2. Evaluates `FileHeaderDetection.IsHeaderMatch(...)` (accounting for BOM offset if `HasByteOrderMark` is `true`).
3. Evaluates `FileTrailerDetection.IsTrailerMatch(...)` from the end of the array backwards.
4. If `Variants` are present, tests each variant in order and returns the first matching child variant.
5. If no variant matched:
   - Qualifies immediately if `HasByteOrderMark` is `true` and a BOM is present.
   - Otherwise, if `MustQualify` is set, invokes `MustQualify(bytes)`.
   - Otherwise, if `MaxByte < 0xFF`, verifies every byte is `<= MaxByte`.
   - Otherwise, qualifies as a match.

---

## 3. Low-Level Header & Trailer Detection

Both `FileHeaderDetection` and `FileTrailerDetection` are public static helpers that operate on either `byte[]` or seekable `Stream` instances (automatically restoring `stream.Position` in a `finally` block).

```csharp
using System.IO;
using System.Text;
using NetTools.FileDetective.FileFingerprinting.Helpers;

// Check for a PNG header in a stream without reading the whole file into memory
byte?[] pngHeader = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
using var fs = File.OpenRead("photo.png");
bool isPng = FileHeaderDetection.IsHeaderMatch(fs, pngHeader);

// Check for a JPEG EOF marker (FF D9) at the end of a stream
byte?[] jpegTrailer = { 0xFF, 0xD9 };
bool hasJpegEnd = FileTrailerDetection.IsTrailerMatch(fs, jpegTrailer);
```

### Whitespace Skipping in Reverse Trailer Matching

Text documents such as HTML, XML, SVG, PHP, and JSON frequently end with trailing newlines (`\r\n`, `\n`), spaces, or tabs after their closing tag or brace (for example, `</html>\r\n   `).

When `ignoreWhitespace: true` is passed to `FileTrailerDetection.IsTrailerMatch`:

- The reverse match loop walks backwards from `bytes.Length - 1 - offset`.
- Any ASCII whitespace byte (`0x20`, `0x09`, `0x0A`, `0x0D`, `0x0B`, `0x0C`) is skipped whenever the current signature byte is not a wildcard (`null`) and not itself whitespace.
- If a signature slot explicitly expects whitespace, any ASCII whitespace byte satisfies it.
- Non-ASCII UTF-8 bytes (such as `0x85` or `0xA0`) are **not** mistakenly treated as ASCII whitespace.

```csharp
using System.Text;
using NetTools.FileDetective.FileFingerprinting.Helpers;

byte[] htmlBytes = Encoding.UTF8.GetBytes("<html><body>Hello</body></HTML>  \r\n\t ");
byte?[] htmlTrailer = { 0x3C, 0x2F, 0x68, 0x74, 0x6D, 0x6C, 0x3E }; // "</html>"

bool endsWithHtml = FileTrailerDetection.IsTrailerMatch(
    htmlBytes,
    offset: 0,
    signature: htmlTrailer,
    ignoreWhitespace: true,
    caseInsensitive: true
); // true
```

### Working with Seekable Streams

When `ignoreWhitespace` is `true` on a `Stream`:

- `FileHeaderDetection` reads forward in small 256-byte chunks so arbitrarily long leading whitespace never truncates the signature.
- `FileTrailerDetection` steps backwards from EOF in 256-byte chunks so arbitrarily long trailing whitespace never truncates the trailer and never loads the entire file into memory.
- Both methods require `stream.CanSeek == true` and always restore `stream.Position` before returning.

---

## 4. MIME Type Provider

`FileMimeTypeProvider` offers case-insensitive bidirectional lookups and compile-time constants for the most common web MIME types.

```csharp
using NetTools.FileDetective;

// Constants
string json = FileMimeTypeProvider.ApplicationJson; // "application/json"
string pdf  = FileMimeTypeProvider.ApplicationPdf;  // "application/pdf"

// Extension or filename -> MIME type (fallback: "application/octet-stream")
string m1 = FileMimeTypeProvider.FromFileExtension("mp4");            // "video/mp4"
string m2 = FileMimeTypeProvider.FromFileExtension(".woff2");         // "font/woff2"
string m3 = FileMimeTypeProvider.FromFileExtension("archive.tar.gz"); // "application/gzip"

// Strict lookup without fallback
bool known = FileMimeTypeProvider.TryFromFileExtension("csv", out string csvMime); // true, "text/csv"

// MIME type -> canonical dotted extension (strips parameters like charset)
string ext = FileMimeTypeProvider.ToFileExtension("application/json; charset=utf-8"); // ".json"
bool found = FileMimeTypeProvider.TryToFileExtension("image/webp", out string webpExt); // true, ".webp"

// Direct read-only dictionary access
int totalMappings = FileMimeTypeProvider.ExtMap.Count;
```

---

## 5. Cryptographic File Hashing

`FileHashingProvider` computes lowercase hexadecimal hashes and verifies them using `CryptographicOperations.FixedTimeEquals` to prevent timing side-channels.

### Supported Algorithms

- `FileHashAlgorithm.MD5` (128-bit - legacy checksums only)
- `FileHashAlgorithm.SHA1` (160-bit - legacy compatibility only)
- `FileHashAlgorithm.SHA256` (256-bit - **default & recommended**)
- `FileHashAlgorithm.SHA384` (384-bit)
- `FileHashAlgorithm.SHA512` (512-bit)

### Usage Examples

```csharp
using System.IO;
using System.Threading;
using NetTools.FileDetective;

// Synchronous
string hash = FileHashingProvider.GenerateHash("release.zip");
bool valid  = FileHashingProvider.VerifyHash("release.zip", hash);

// Asynchronous with cancellation
using var cts = new CancellationTokenSource();
string asyncHash = await FileHashingProvider.GenerateHashAsync(
    "release.zip",
    FileHashingProvider.FileHashAlgorithm.SHA512,
    cts.Token
);

// Stream hashing (leaves the stream open!)
using var stream = File.OpenRead("release.zip");
string streamHash = await FileHashingProvider.GenerateHashAsync(stream);

// Verification accepts flexible formatting: uppercase, hyphens, spaces, 0x or algorithm: prefixes
bool matchesFormatted = FileHashingProvider.VerifyHash(
    "release.zip",
    $"sha256:{hash.ToUpperInvariant()}"
);
```

Alias methods `ComputeHash(...)` and `ValidateHash(...)` are also provided for convenience.

---

## 6. Byte Order Mark (BOM) Detection

`ByteOrderMarkDetection` inspects leading bytes of a `byte[]` or seekable `Stream` (restoring `Stream.Position`) for 11 Unicode BOM signatures, checking 4-byte prefixes (`UTF-32 LE/BE`, `UTF-EBCDIC`, `GB18030`) before shorter prefixes (`UTF-16 LE/BE`) to guarantee accurate detection.

```csharp
using System.IO;
using NetTools.FileDetective.TextFileDetection.ByteOrderMark;

var bom = ByteOrderMarkDetection.GetByteOrderMark(bytes);
int offset = bom.GetByteOrderMarkOffset();

// Or directly on a seekable Stream (reads at most 4 bytes and restores Position):
using var stream = File.OpenRead("document.txt");
var streamBom = ByteOrderMarkDetection.GetByteOrderMark(stream);
int streamOffset = ByteOrderMarkDetection.GetByteOrderMarkOffset(stream);
```

| `ByteOrderMark` Enum | Leading Bytes | Byte Offset |
|---|---|---|
| `None` | - | `0` |
| `UTF8` | `EF BB BF` | `3` |
| `UTF16BE` | `FE FF` | `2` |
| `UTF16LE` | `FF FE` | `2` |
| `UTF32BE` | `00 00 FE FF` | `4` |
| `UTF32LE` | `FF FE 00 00` | `4` |
| `UTF7` | `2B 2F 76` | `3` |
| `UTF1` | `F7 64 4C` | `3` |
| `UTFEBCDIC` | `DD 73 66 73` | `4` |
| `SCSU` | `0E FE FF` | `3` |
| `BOCU1` | `FB EE 28` | `3` |
| `GB18030` | `84 31 95 33` | `4` |

---

## 7. Text Encoding & Structured Format Inspection

### Character Encoding Detection

```csharp
using System.IO;
using System.Text;
using NetTools.FileDetective.TextFileDetection;

// From file path
Encoding fromFile = TextEncodingInvestigation.FindTextEncoding("notes.txt");

// From stream
using var fs = File.OpenRead("notes.txt");
Encoding fromStream = TextEncodingInvestigation.FindTextEncoding(fs, enableAsciiDetection: true);

// From byte[] returning null instead of Encoding.Default when uncertain
Encoding strict = TextEncodingInvestigation.FindTextEncoding(bytes, enableAsciiDetection: true, returnNullIfDefault: true);
```

### Structured Text Format Detection

`TextFormatInvestigation` supports `string`, `byte[]`, and `Stream` inputs (restoring `Stream.Position` on seekable streams) and supplements `Microsoft.ProgramSynthesis.Detection.FileType` with a built-in XXE-safe `XmlReader` check so well-formed XML documents are reliably classified as `TextFormat.XML`:

```csharp
using System.IO;
using NetTools.FileDetective.TextFileDetection;

// From string
TextFormat fromString = TextFormatInvestigation.FindTextFormat(textContent);

// From byte[] (auto-detects encoding or accepts an explicit Encoding)
TextFormat fromBytes = TextFormatInvestigation.FindTextFormat(
    fileBytes,
    TextFormat.Json,
    TextFormat.JsonLines,
    TextFormat.XML,
    TextFormat.Csv,
    TextFormat.PlainText
);

// From Stream (restores Position when seekable)
using var fs = File.OpenRead("config.xml");
TextFormat fromStream = TextFormatInvestigation.FindTextFormat(fs, TextFormat.XML, TextFormat.Json, TextFormat.PlainText);
```

---

## 8. End-to-End Recipe: Secure File Upload Pipeline

```csharp
using System;
using System.IO;
using NetTools.FileDetective;
using NetTools.FileDetective.FileFingerprinting;
using NetTools.FileDetective.FileFingerprinting.Helpers;

public sealed class UploadInspectionResult
{
    public bool IsAllowed { get; set; }
    public string DetectedExtension { get; set; }
    public string MimeType { get; set; }
    public string Sha256 { get; set; }
    public string Reason { get; set; }
}

public static UploadInspectionResult InspectImageUpload(byte[] uploadedBytes, string claimedFileName)
{
    if (uploadedBytes == null || uploadedBytes.Length == 0)
    {
        return new UploadInspectionResult { IsAllowed = false, Reason = "Empty upload." };
    }

    // 1. Explicitly reject Windows/Linux executables disguised as images
    if (FileFingerprintInvestigation.FindFileFingerprint(uploadedBytes, FileFingerprints.ExecutableFormats) != null)
    {
        return new UploadInspectionResult { IsAllowed = false, Reason = "Executable content detected." };
    }

    // 2. Require a verified image fingerprint
    FileFingerprint match = FileFingerprintInvestigation.FindFileFingerprint(uploadedBytes, FileFingerprints.ImageFormats);
    if (match == null)
    {
        return new UploadInspectionResult { IsAllowed = false, Reason = "File bytes do not match any allowed image format." };
    }

    // 3. Resolve canonical MIME type and compute integrity hash
    return new UploadInspectionResult
    {
        IsAllowed = true,
        DetectedExtension = match.FileExtension,
        MimeType = FileMimeTypeProvider.FromFileExtension(match.FileExtension),
        Sha256 = FileHashingProvider.GenerateHash(uploadedBytes),
        Reason = $"Verified .{match.FileExtension} (claimed: {Path.GetFileName(claimedFileName)})"
    };
}
```

---

## 9. Important Caveats & Best Practices

1. **Container Formats (ZIP & OLE2):**
   - Modern Microsoft Office documents (`.docx`, `.xlsx`, `.pptx`), `.jar`, `.apk`, and `.epub` files are ZIP archives starting with `50 4B 03 04`. `FileFingerprints.AllSignatures` identifies their container as `zip`. If you need to distinguish OOXML document types, inspect the internal ZIP entry names (e.g., `word/document.xml`) inside a custom `MustQualify` predicate or `ZipArchive`.
   - Legacy Microsoft Office 97–2003 formats (`.doc`, `.xls`, `.ppt`) and `.msi` installers share the OLE2 compound header (`D0 CF 11 E0 A1 B1 1A E1`). `AllSignatures` checks offset-512 sub-headers for `.xls` and `.ppt` before falling back to the generic OLE2 signature.
2. **Allow-List Rather Than Deny-List:**
   - For upload validation, prefer passing a specific group such as `FileFingerprints.ImageFormats` or `FileFingerprints.PdfDocument` rather than checking `AllSignatures`.
3. **Prefer Stream Overloads for Large Files:**
   - When you only need to verify a known magic header or trailer on multi-gigabyte media files, call `FileHeaderDetection.IsHeaderMatch(stream, ...)` or `FileTrailerDetection.IsTrailerMatch(stream, ...)` rather than `File.ReadAllBytes(...)`.
4. **Always Verify Both Content and Integrity:**
   - Combine `FileFingerprintInvestigation` with `FileHashingProvider.GenerateHash` / `VerifyHash` when storing or distributing sensitive binaries or firmware packages.
