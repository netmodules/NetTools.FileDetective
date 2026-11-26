<p align="center">
  <img src="assets/banner.png" alt="NetTools.FileDetective - Forensic File Inspector for .NET" width="100%" />
</p>

<p align="center">
  <a href="https://www.nuget.org/packages/NetTools.FileDetective">
    <img src="https://img.shields.io/nuget/v/NetTools.FileDetective.svg?style=flat-square&logo=nuget&color=004880" alt="NuGet Version" />
  </a>
  <a href="https://www.nuget.org/packages/NetTools.FileDetective">
    <img src="https://img.shields.io/nuget/dt/NetTools.FileDetective.svg?style=flat-square&logo=nuget&color=0078D7" alt="NuGet Downloads" />
  </a>
  <img src="https://img.shields.io/badge/.NET%20Standard-2.1-512BD4?style=flat-square&logo=dotnet" alt=".NET Standard 2.1" />
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License" />
  </a>
  <a href="https://github.com/netmodules/NetTools.FileDetective">
    <img src="https://img.shields.io/github/stars/netmodules/NetTools.FileDetective?style=flat-square&logo=github" alt="GitHub Stars" />
  </a>
</p>

<p align="center">
  <strong>Forensic file inspection for .NET Standard 2.1</strong> - <em>Never trust a file extension. Examine the bytes.</em>
</p>

---

## Overview

**NetTools.FileDetective** is a lightweight, extensible .NET Standard 2.1 library by [NetModules](https://github.com/netmodules) for inspecting, classifying, and verifying files by their actual contents rather than trusting easily spoofed file extensions.

Whether you are validating user uploads, scanning for disguised executables, identifying firmware images, resolving HTTP `Content-Type` headers, or checking file integrity with SHA-256, **NetTools.FileDetective** puts the essential forensic tools in one clean, zero-ceremony package.

### Key Capabilities

| Capability | Primary API | What It Does |
|---|---|---|
| **File Fingerprinting** | `FileFingerprintInvestigation`, `FileFingerprints` | Identifies 50+ binary and text formats from `byte[]`, seekable `Stream`, or file paths via magic numbers, header/trailer signatures, byte offsets, wildcards, and structural validators (e.g., PE EXE/DLL, BMP, ICO/CUR, WebM/MKV). |
| **Header & Trailer Matching** | `FileHeaderDetection`, `FileTrailerDetection` | Low-level byte-array and seekable `Stream` matchers supporting wildcards (`null`), BOM offsets, ASCII whitespace skipping (for HTML/XML/JSON endings), and case-insensitive matching. |
| **Bidirectional MIME Types** | `FileMimeTypeProvider` | Fast, IANA-compliant extension ↔ MIME type lookups with 200+ mappings, common constants, `Content-Type` parameter stripping, and `Try*` helpers. |
| **Cryptographic File Hashing** | `FileHashingProvider` | Sync & async hash generation and constant-time (`FixedTimeEquals`) verification for MD5, SHA-1, SHA-256, SHA-384, and SHA-512 over files, streams, and byte arrays. |
| **Byte Order Marks (BOM)** | `ByteOrderMarkDetection` | Detects 11 Unicode BOMs (UTF-8, UTF-16 LE/BE, UTF-32 LE/BE, UTF-7, UTF-1, UTF-EBCDIC, SCSU, BOCU-1, GB18030) on `byte[]` or `Stream` and computes exact byte offsets. |
| **Text Encoding Analysis** | `TextEncodingInvestigation` | Identifies UTF-8, UTF-16, UTF-32, and ASCII encodings on files, streams, and byte arrays (powered by `Microsoft.ProgramSynthesis.Detection`). |
| **Structured Text Formats** | `TextFormatInvestigation` | Distinguishes JSON, JSON Lines, XML (with built-in XXE-safe validation), CSV, fixed-width, Avro, Parquet, ORC, and compressed streams from `string`, `byte[]`, or `Stream`. |

> For deep-dive API reference, custom signature recipes, and security pipeline patterns, read the **[Full Documentation](docs/DOCUMENTATION.md)**.

---

## Installation

### .NET CLI

```bash
dotnet add package NetTools.FileDetective
```

### Package Manager Console

```powershell
Install-Package NetTools.FileDetective
```

> Compatible with **.NET Core 3.0+**, **.NET 5 / 6 / 7 / 8 / 9 / 10**, **Xamarin**, **MAUI**, and any runtime supporting **.NET Standard 2.1**.

---

## Quick Start

### 1. Identify a File by Its Byte Fingerprint

```csharp
using System;
using System.IO;
using NetTools.FileDetective;
using NetTools.FileDetective.FileFingerprinting;
using NetTools.FileDetective.FileFingerprinting.Helpers;

byte[] bytes = File.ReadAllBytes("upload.bin");

// 1) Check built-in binary signatures (PDF, PNG, JPEG, ZIP, MP4, PE EXE/DLL, etc.)
FileFingerprint match = FileFingerprintInvestigation.FindFileFingerprint(bytes);

// 2) Optionally fall back to plain-text & markup detection (HTML, XML, JSON, SVG, PHP, TXT)
match ??= FileFingerprintInvestigation.FindFileFingerprint(bytes, FileFingerprints.TxtPlainText);

if (match != null)
{
    string mimeType = FileMimeTypeProvider.FromFileExtension(match.FileExtension);
    Console.WriteLine($"Detected extension : .{match.FileExtension}");
    Console.WriteLine($"MIME type          : {mimeType}");
}
else
{
    Console.WriteLine("File format could not be identified.");
}
```

### 2. Restrict Detection to a Format Category

```csharp
using NetTools.FileDetective.FileFingerprinting;
using NetTools.FileDetective.FileFingerprinting.Helpers;

// Only allow verified image formats during an avatar upload
FileFingerprint image = FileFingerprintInvestigation.FindFileFingerprint(
    uploadedBytes,
    FileFingerprints.ImageFormats
);

if (image == null)
{
    throw new InvalidOperationException("Uploaded file is not a valid supported image.");
}
```

Available grouped collections: `DocumentFormats`, `ImageFormats`, `AudioMusicFormats`, `VideoFormats`, `ArchiveFormats`, `ExecutableFormats`, `FontFormats`, `TxtPlainText`, and `AllSignatures`.

### 3. Bidirectional MIME Type Lookup

```csharp
using NetTools.FileDetective;

// Accepts bare extensions, dotted extensions, or full filenames
string pdfMime  = FileMimeTypeProvider.FromFileExtension("report.pdf"); // "application/pdf"
string webpMime = FileMimeTypeProvider.FromFileExtension(".webp");      // "image/webp"
string unknown  = FileMimeTypeProvider.FromFileExtension("foo");        // "application/octet-stream"

// Reverse lookup automatically strips Content-Type parameters such as charset
string ext = FileMimeTypeProvider.ToFileExtension("text/html; charset=utf-8"); // ".html"

// Non-fallback Try* pattern
if (FileMimeTypeProvider.TryFromFileExtension("avif", out string avifMime))
{
    Console.WriteLine(avifMime); // "image/avif"
}
```

### 4. Generate & Verify Cryptographic File Hashes

```csharp
using NetTools.FileDetective;

// Compute SHA-256 (default) for a file, stream, or byte[]
string sha256 = FileHashingProvider.GenerateHash("firmware.bin");
string sha512 = await FileHashingProvider.GenerateHashAsync("firmware.bin", FileHashingProvider.FileHashAlgorithm.SHA512);

// Constant-time verification (accepts uppercase/lowercase, hyphens, spaces, "0x" or "sha256:" prefixes)
bool isValid = FileHashingProvider.VerifyHash(
    "firmware.bin",
    "sha256:" + sha256,
    FileHashingProvider.FileHashAlgorithm.SHA256
);
```

### 5. Detect Byte Order Marks, Text Encoding & Structured Formats

```csharp
using System.IO;
using System.Text;
using NetTools.FileDetective.TextFileDetection;
using NetTools.FileDetective.TextFileDetection.ByteOrderMark;

byte[] bytes = File.ReadAllBytes("data.json");

// Byte Order Mark
var bom = ByteOrderMarkDetection.GetByteOrderMark(bytes);
int bomLength = bom.GetByteOrderMarkOffset();

// Character encoding
Encoding encoding = TextEncodingInvestigation.FindTextEncoding(bytes, enableAsciiDetection: true);

// Structured text format (JSON, JSON Lines, XML, CSV, PlainText, etc.)
string content = encoding.GetString(bytes, bomLength, bytes.Length - bomLength);
TextFormat format = TextFormatInvestigation.FindTextFormat(
    content,
    TextFormat.Json,
    TextFormat.JsonLines,
    TextFormat.XML,
    TextFormat.Csv,
    TextFormat.PlainText
);
```

### 6. Define a Custom File Signature (e.g., Firmware / Proprietary Formats)

```csharp
using NetTools.FileDetective.FileFingerprinting;

// Custom signature: starts with "BIOS" (0x42 0x49 0x4F 0x53), wildcard version byte, minimum 256 bytes
var biosFingerprint = new FileFingerprint(
    extension: "bio",
    headerSignature: new byte?[] { 0x42, 0x49, 0x4F, 0x53, null },
    headerOffset: 0,
    mustQualify: data => data.Length >= 256
);

FileFingerprint detected = FileFingerprintInvestigation.FindFileFingerprint(firmwareBytes, biosFingerprint);
bool isValidBios = detected?.FileExtension == "bio";
```

---

## Built-In Signature Coverage

| Category | Supported Formats |
|---|---|
| **Documents** | PDF, RTF, DOC (Word 97–2003 & Deskmate), XLS, PPT |
| **Images** | PNG, JPEG/JPG (header + EOF), GIF (87a/89a), BMP (header-validated), TIFF (LE/BE), WebP, AVIF, HEIC/HEIF, PSD, EPS, ICO, CUR |
| **Audio** | MP3 (MPEG-1/2/2.5 & ID3), WAV, FLAC, M4A, OGG, MIDI, AU/SND, M3U |
| **Video** | MP4 (multi-brand), MOV, WebM, MKV, AVI, FLV, MPEG |
| **Archives** | ZIP, GZIP, 7-Zip, RAR (4 & 5), BZip2, XZ, TAR (USTAR) |
| **Executables & Binaries** | Windows EXE & DLL (PE Characteristics verified), Linux ELF, WebAssembly (WASM), Java `.class`, SQLite 3, MSI, Blender `.blend`, SZDD `.ex_`, VBE |
| **Fonts** | TTF, OTF, WOFF, WOFF2 |
| **Plain Text & Markup** | UTF/ASCII TXT, HTML (`<!doctype>` / `<html>` ... `</html>`), XML, SVG, PHP, JSON (object & array) |

---

## Documentation & Resources

- **[Full Documentation & API Guide](docs/DOCUMENTATION.md)** - Detailed walkthrough of every class, method, stream helper, custom signature authoring, and upload-security recipes.
- **[Wikipedia: List of File Signatures](https://en.wikipedia.org/wiki/List_of_file_signatures)**
- **[Wikipedia: Byte Order Mark](https://en.wikipedia.org/wiki/Byte_order_mark)**
- **[IANA Media Types Registry](https://www.iana.org/assignments/media-types/media-types.xhtml)**

---

## Contributing

Contributions, bug reports, and new file signatures are welcome!

1. Fork the repository at [github.com/netmodules/NetTools.FileDetective](https://github.com/netmodules/NetTools.FileDetective).
2. Create a feature branch (`git checkout -b feature/add-signature`).
3. Ensure the solution builds cleanly with zero XML documentation warnings and passes test fixtures.
4. Open a Pull Request describing your changes.

---

## License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.

Created by **John Earnshaw** under **[NetModules](https://github.com/netmodules)**.
