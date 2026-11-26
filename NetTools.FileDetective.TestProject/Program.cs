using System.Text;
using NetTools.FileDetective;
using NetTools.FileDetective.FileFingerprinting;
using NetTools.FileDetective.FileFingerprinting.Helpers;
using NetTools.FileDetective.TextFileDetection;
using NetTools.FileDetective.TextFileDetection.ByteOrderMark;

int passed = 0;
int failed = 0;

void Assert(bool condition, string name)
{
    if (condition)
    {
        passed++;
        Console.WriteLine($"  [PASS] {name}");
    }
    else
    {
        failed++;
        Console.WriteLine($"  [FAIL] {name}");
    }
}

Console.WriteLine("=== Fixture File Inspection ===");

var files = new[]
{
    "TestFile", "TestFileBmp", "TestFileIco", "TestFileJpg", "TestFileJson",
    "TestFileJsonBroken", "TestFileNoBOM", "TestFileNoBOMChinese",
    "TestFileNotABitmap", "TestPhp1", "TestPhp2"
};
var exts = new[] { ".dll", ".dll2", ".exe", ".html", ".html2", ".mp4", ".rtf", ".txt", ".unknown", ".xml", ".json", "" };

foreach (var file in files)
{
    foreach (var ext in exts)
    {
        var f = Path.Combine("TestFiles", $"{file}{ext}");
        if (!File.Exists(f)) continue;

        Console.WriteLine($"File: {f}");
        Console.WriteLine($"  MIME (from ext): {FileMimeTypeProvider.FromFileExtension(ext)}");

        var b = File.ReadAllBytes(f);
        var bom = ByteOrderMarkDetection.GetByteOrderMark(b);
        var fpBinary = FileFingerprintInvestigation.FindFileFingerprint(b);
        var fpText = fpBinary == null ? FileFingerprintInvestigation.FindFileFingerprint(b, FileFingerprints.TxtPlainText) : null;

        Console.WriteLine($"  BOM            : {bom}");
        Console.WriteLine($"  Binary Match   : {fpBinary?.FileExtension ?? "(none)"}");
        if (fpBinary == null)
        {
            Console.WriteLine($"  Text Match     : {fpText?.FileExtension ?? "(none)"}");
            var enc = TextEncodingInvestigation.FindTextEncoding(b);
            var tf = TextFormatInvestigation.FindTextFormat(
                File.ReadAllText(f),
                TextFormat.Json, TextFormat.PlainText, TextFormat.JsonLines, TextFormat.XML);
            Console.WriteLine($"  Text Format    : {tf}");
            Console.WriteLine($"  Encoding       : {enc?.EncodingName ?? "(none)"}");
        }
        Console.WriteLine();
    }
}

Console.WriteLine("=== Automated Verification Suite ===");

// 1. Fixture expectations
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.dll"))?.FileExtension == "exe", "TestFile.dll (disguised PE executable) -> exe");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.dll2"))?.FileExtension == "dll", "TestFile.dll2 -> dll");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.exe"))?.FileExtension == "exe", "TestFile.exe -> exe");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.dll2"), FileFingerprints.ExeExecutableWindowsExecutable) == null, "DLL does not match EXE fingerprint standalone");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.rtf"))?.FileExtension == "rtf", "TestFile.rtf -> rtf");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.mp4"))?.FileExtension == "mp4", "TestFile.mp4 -> mp4");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFileBmp"))?.FileExtension == "bmp", "TestFileBmp -> bmp");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFileNotABitmap")) == null, "TestFileNotABitmap rejected as BMP");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFileIco"))?.FileExtension == "ico", "TestFileIco -> ico");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFileJpg"))?.FileExtension == "jpg", "TestFileJpg -> jpg");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.html"), FileFingerprints.TxtPlainText)?.FileExtension == "html", "TestFile.html (trailing CRLF) -> html");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.html2"), FileFingerprints.TxtPlainText)?.FileExtension == "html", "TestFile.html2 (<!doctype html> + trailing CRLF) -> html");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFile.xml"), FileFingerprints.TxtPlainText)?.FileExtension == "xml", "TestFile.xml -> xml");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFileJson"), FileFingerprints.TxtPlainText)?.FileExtension == "json", "TestFileJson -> json");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestFileJsonBroken"), FileFingerprints.TxtPlainText)?.FileExtension == "txt", "TestFileJsonBroken -> txt fallback");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestPhp1.php"), FileFingerprints.TxtPlainText)?.FileExtension == "php", "TestPhp1.php -> php");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Path.Combine("TestFiles", "TestPhp2.php"), FileFingerprints.TxtPlainText)?.FileExtension == "html", "TestPhp2.php (<!DOCTYPE html> ... </html>) -> html");

// 2. FileTrailerDetection whitespace skipping & reverse matching
byte?[] htmlClose = { 0x3C, 0x2F, 0x68, 0x74, 0x6D, 0x6C, 0x3E }; // "</html>"
Assert(FileTrailerDetection.IsTrailerMatch(Encoding.UTF8.GetBytes("<html><body>Hi</body></html>   \r\n\t\r\n"), 0, htmlClose, ignoreWhitespace: true, caseInsensitive: true), "Trailer skips trailing spaces/tabs/CRLF");
Assert(FileTrailerDetection.IsTrailerMatch(Encoding.UTF8.GetBytes("<html><body>Hi</body></HTML >\n  "), 0, htmlClose, ignoreWhitespace: true, caseInsensitive: true), "Trailer skips embedded whitespace and matches case-insensitively");
Assert(!FileTrailerDetection.IsTrailerMatch(Encoding.UTF8.GetBytes("<html><body>Hi</body></html>\r\n"), 0, htmlClose, ignoreWhitespace: false, caseInsensitive: true), "Trailer fails on trailing CRLF when ignoreWhitespace=false");
Assert(!FileTrailerDetection.IsTrailerMatch(Encoding.UTF8.GetBytes("     \r\n\t  "), 0, htmlClose, ignoreWhitespace: true, caseInsensitive: true), "Trailer returns false on all-whitespace without throwing");
Assert(FileTrailerDetection.IsTrailerMatch(new byte[] { 1, 2, 3 }, 5, null), "Trailer null signature with non-zero offset returns true safely");

// Stream trailer with >400 bytes of trailing whitespace (exceeds 256-byte chunk size)
byte[] paddedHtml = Encoding.UTF8.GetBytes("<!DOCTYPE html><html><body>ok</body></HTML>" + new string(' ', 400) + "\r\n\t");
using (var ms = new MemoryStream(paddedHtml))
{
    ms.Position = 7;
    Assert(FileTrailerDetection.IsTrailerMatch(ms, 0, htmlClose, ignoreWhitespace: true, caseInsensitive: true), "Stream trailer matches past 400+ bytes of trailing whitespace");
    Assert(ms.Position == 7, "Stream trailer restores original stream position");
}

// 3. FileHeaderDetection whitespace skipping & case-insensitivity
byte?[] doctypeSig = { 0x3C, 0x21, 0x64, 0x6F, 0x63, 0x74, 0x79, 0x70, 0x65, 0x20 }; // "<!doctype "
Assert(FileHeaderDetection.IsHeaderMatch(Encoding.UTF8.GetBytes("  \r\n\t <!DOCTYPE html>"), 0, doctypeSig, ignoreWhitespace: true, caseInsensitive: true), "Header skips leading whitespace, matches case-insensitively, and honors whitespace byte in signature");
Assert(!FileHeaderDetection.IsHeaderMatch(Encoding.UTF8.GetBytes("     \r\n\t  "), 0, doctypeSig, ignoreWhitespace: true, caseInsensitive: true), "Header returns false on all-whitespace without throwing");

byte[] leadingPaddedHtml = Encoding.UTF8.GetBytes(new string(' ', 400) + "\r\n<!DOCTYPE html></html>");
using (var ms = new MemoryStream(leadingPaddedHtml))
{
    ms.Position = 5;
    Assert(FileHeaderDetection.IsHeaderMatch(ms, 0, doctypeSig, ignoreWhitespace: true, caseInsensitive: true), "Stream header matches past 400+ bytes of leading whitespace");
    Assert(ms.Position == 5, "Stream header restores original stream position");
}

// 4. BOM detection (especially UTF-32-LE vs UTF-16-LE)
Assert(ByteOrderMarkDetection.GetByteOrderMark(new byte[] { 0xFF, 0xFE, 0x00, 0x00, 0x41 }) == ByteOrderMarkDetection.ByteOrderMark.UTF32LE, "UTF-32-LE BOM not misdetected as UTF-16-LE");
Assert(ByteOrderMarkDetection.GetByteOrderMark(new byte[] { 0xFF, 0xFE, 0x41, 0x00 }) == ByteOrderMarkDetection.ByteOrderMark.UTF16LE, "UTF-16-LE BOM detected");
Assert(ByteOrderMarkDetection.GetByteOrderMark(new byte[] { 0x00, 0x00, 0xFE, 0xFF, 0x00 }) == ByteOrderMarkDetection.ByteOrderMark.UTF32BE, "UTF-32-BE BOM detected");
Assert(ByteOrderMarkDetection.GetByteOrderMark(new byte[] { 0xEF, 0xBB, 0xBF, 0x41 }) == ByteOrderMarkDetection.ByteOrderMark.UTF8, "UTF-8 BOM detected");

// 5. Additional binary & text signatures
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00 })?.FileExtension == "zip", "ZIP detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x1F, 0x8B, 0x08, 0x00 })?.FileExtension == "gz", "GZIP detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00 })?.FileExtension == "7z", "7-Zip detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00 })?.FileExtension == "rar", "RAR5 detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x42, 0x5A, 0x68, 0x39 })?.FileExtension == "bz2", "BZip2 detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00 })?.FileExtension == "xz", "XZ detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x49, 0x49, 0x2A, 0x00, 0x08 })?.FileExtension == "tiff", "TIFF LE detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x00, 0x00, 0x00, 0x1C, 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x66 })?.FileExtension == "avif", "AVIF detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63 })?.FileExtension == "heic", "HEIC detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x66, 0x4C, 0x61, 0x43, 0x00 })?.FileExtension == "flac", "FLAC detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x77, 0x4F, 0x46, 0x32, 0x00 })?.FileExtension == "woff2", "WOFF2 detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00 })?.FileExtension == "wasm", "WASM detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x7F, 0x45, 0x4C, 0x46, 0x02 })?.FileExtension == "elf", "ELF detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Encoding.ASCII.GetBytes("SQLite format 3\0extra"))?.FileExtension == "sqlite", "SQLite 3 detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6D })?.FileExtension == "webm", "WebM detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(new byte[] { 0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x88, 0x6D, 0x61, 0x74, 0x72, 0x6F, 0x73, 0x6B, 0x61 })?.FileExtension == "mkv", "MKV detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Encoding.UTF8.GetBytes("  <svg viewBox=\"0 0 10 10\"></svg>\r\n"), FileFingerprints.TxtPlainText)?.FileExtension == "svg", "SVG text variant detected");
Assert(FileFingerprintInvestigation.FindFileFingerprint(Encoding.UTF8.GetBytes(" [ { \"id\": 1 } ] \n"), FileFingerprints.TxtPlainText)?.FileExtension == "json", "JSON array text variant detected");

// 6. MIME type provider
Assert(FileMimeTypeProvider.FromFileExtension("report.pdf") == "application/pdf", "MIME from full filename");
Assert(FileMimeTypeProvider.FromFileExtension(".csv") == "text/csv", "MIME csv -> text/csv");
Assert(FileMimeTypeProvider.FromFileExtension("mp4") == "video/mp4", "MIME mp4 -> video/mp4");
Assert(FileMimeTypeProvider.ToFileExtension("text/html; charset=utf-8") == ".html", "Reverse MIME strips charset parameter");
Assert(FileMimeTypeProvider.TryFromFileExtension("woff2", out var woff2Mime) && woff2Mime == "font/woff2", "TryFromFileExtension works");
Assert(!FileMimeTypeProvider.TryFromFileExtension("not-a-real-ext", out _), "TryFromFileExtension returns false for unknown");

// 7. Cryptographic hashing
byte[] sampleData = Encoding.UTF8.GetBytes("NetTools.FileDetective");
string sha256 = FileHashingProvider.GenerateHash(sampleData);
Assert(sha256.Length == 64, "SHA-256 produces 64 hex chars");
Assert(FileHashingProvider.VerifyHash(sampleData, "sha256:" + sha256.ToUpperInvariant()), "VerifyHash accepts prefix and uppercase");
Assert(!FileHashingProvider.VerifyHash(sampleData, new string('0', 64)), "VerifyHash rejects wrong digest");
string asyncSha512 = await FileHashingProvider.GenerateHashAsync(new MemoryStream(sampleData), FileHashingProvider.FileHashAlgorithm.SHA512);
Assert(asyncSha512.Length == 128 && FileHashingProvider.VerifyHash(sampleData, asyncSha512, FileHashingProvider.FileHashAlgorithm.SHA512), "Async SHA-512 stream hash verifies");

// 8. Stream support across all classes
using (var mp4Stream = File.OpenRead(Path.Combine("TestFiles", "TestFile.mp4")))
{
    mp4Stream.Position = 12;
    Assert(FileFingerprintInvestigation.FindFileFingerprint(mp4Stream)?.FileExtension == "mp4", "Stream fingerprint: TestFile.mp4 -> mp4");
    Assert(mp4Stream.Position == 12, "Stream fingerprint restores stream position");
}

using (var bmpStream = File.OpenRead(Path.Combine("TestFiles", "TestFileBmp")))
{
    Assert(FileFingerprintInvestigation.FindFileFingerprint(bmpStream, FileFingerprints.ImageFormats)?.FileExtension == "bmp", "Stream fingerprint with MustQualify: TestFileBmp -> bmp");
}

using (var htmlStream = File.OpenRead(Path.Combine("TestFiles", "TestFile.html2")))
{
    Assert(FileFingerprintInvestigation.FindFileFingerprint(htmlStream, FileFingerprints.TxtPlainText)?.FileExtension == "html", "Stream text fingerprint: TestFile.html2 -> html");
}

using (var bomStream = new MemoryStream(new byte[] { 0xFF, 0xFE, 0x00, 0x00, 0x41 }))
{
    bomStream.Position = 3;
    Assert(ByteOrderMarkDetection.GetByteOrderMark(bomStream) == ByteOrderMarkDetection.ByteOrderMark.UTF32LE, "Stream BOM: UTF-32-LE detected");
    Assert(ByteOrderMarkDetection.GetByteOrderMarkOffset(bomStream) == 4, "Stream BOM offset: 4");
    Assert(bomStream.Position == 3, "Stream BOM restores stream position");
}

using (var encStream = File.OpenRead(Path.Combine("TestFiles", "TestFile.xml")))
{
    encStream.Position = 5;
    Assert(TextEncodingInvestigation.FindTextEncoding(encStream) == Encoding.UTF8, "Stream encoding: TestFile.xml -> UTF-8");
    Assert(encStream.Position == 5, "Stream encoding restores stream position");
}

// 9. TextFormatInvestigation XML detection & Stream/byte[] overloads
string xmlPath = Path.Combine("TestFiles", "TestFile.xml");
Assert(TextFormatInvestigation.FindTextFormat(File.ReadAllText(xmlPath), TextFormat.Json, TextFormat.XML, TextFormat.PlainText) == TextFormat.XML, "TextFormat(string): TestFile.xml -> XML");
Assert(TextFormatInvestigation.FindTextFormat(File.ReadAllBytes(xmlPath), TextFormat.Json, TextFormat.XML, TextFormat.PlainText) == TextFormat.XML, "TextFormat(byte[]): TestFile.xml -> XML");
using (var xmlStream = File.OpenRead(xmlPath))
{
    xmlStream.Position = 4;
    Assert(TextFormatInvestigation.FindTextFormat(xmlStream, TextFormat.Json, TextFormat.XML, TextFormat.PlainText) == TextFormat.XML, "TextFormat(Stream): TestFile.xml -> XML");
    Assert(xmlStream.Position == 4, "TextFormat(Stream) restores stream position");
}
Assert(TextFormatInvestigation.FindTextFormat("<root><item>1</item></root>", TextFormat.XML, TextFormat.PlainText) == TextFormat.XML, "TextFormat(string): XML without declaration -> XML");
Assert(TextFormatInvestigation.FindTextFormat(File.ReadAllText(Path.Combine("TestFiles", "TestFile.html")), TextFormat.XML, TextFormat.PlainText) == TextFormat.PlainText, "TextFormat(string): plain HTML not misclassified as XML");
Assert(TextFormatInvestigation.FindTextFormat(File.ReadAllText(Path.Combine("TestFiles", "TestFile.html2")), TextFormat.XML, TextFormat.PlainText) == TextFormat.PlainText, "TextFormat(string): HTML5 doctype not misclassified as XML");
Assert(TextFormatInvestigation.FindTextFormat("<root><unclosed>", TextFormat.XML, TextFormat.PlainText) == TextFormat.PlainText, "TextFormat(string): malformed XML -> PlainText");
using (var jsonStream = File.OpenRead(Path.Combine("TestFiles", "TestFileJson")))
{
    Assert(TextFormatInvestigation.FindTextFormat(jsonStream, TextFormat.Json, TextFormat.XML, TextFormat.PlainText) == TextFormat.Json, "TextFormat(Stream): TestFileJson -> Json");
}

Console.WriteLine();
Console.WriteLine($"Summary: {passed} passed, {failed} failed.");

if (failed > 0)
{
    Environment.ExitCode = 1;
}

if (!Console.IsInputRedirected)
{
    Console.WriteLine("Test has finished. Press any key to exit...");
    Console.ReadKey();
}
