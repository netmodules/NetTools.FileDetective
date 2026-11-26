using System;
using System.Collections.Generic;

namespace NetTools.FileDetective
{
    /// <summary>
    /// Provides IANA-compliant MIME type constants and bidirectional lookups between file extensions and MIME types.
    /// See <see href="https://www.iana.org/assignments/media-types/media-types.xhtml">IANA Media Types</see> for more information.
    /// </summary>
    public static class FileMimeTypeProvider
    {
        #region Common MIME Type Constants

        /// <summary>Fallback binary stream MIME type (<c>application/octet-stream</c>).</summary>
        public const string ApplicationOctetStream = "application/octet-stream";

        /// <summary>Plain text MIME type (<c>text/plain</c>).</summary>
        public const string TextPlain = "text/plain";

        /// <summary>HTML document MIME type (<c>text/html</c>).</summary>
        public const string TextHtml = "text/html";

        /// <summary>Cascading Style Sheets MIME type (<c>text/css</c>).</summary>
        public const string TextCss = "text/css";

        /// <summary>Comma-Separated Values MIME type (<c>text/csv</c>).</summary>
        public const string TextCsv = "text/csv";

        /// <summary>Markdown document MIME type (<c>text/markdown</c>).</summary>
        public const string TextMarkdown = "text/markdown";

        /// <summary>JavaScript MIME type (<c>text/javascript</c>).</summary>
        public const string TextJavascript = "text/javascript";

        /// <summary>TypeScript MIME type (<c>text/typescript</c>).</summary>
        public const string TextTypeScript = "text/typescript";

        /// <summary>JSON MIME type (<c>application/json</c>).</summary>
        public const string ApplicationJson = "application/json";

        /// <summary>XML MIME type (<c>application/xml</c>).</summary>
        public const string ApplicationXml = "application/xml";

        /// <summary>YAML MIME type (<c>application/yaml</c>).</summary>
        public const string ApplicationYaml = "application/yaml";

        /// <summary>Adobe PDF MIME type (<c>application/pdf</c>).</summary>
        public const string ApplicationPdf = "application/pdf";

        /// <summary>ZIP archive MIME type (<c>application/zip</c>).</summary>
        public const string ApplicationZip = "application/zip";

        /// <summary>WebAssembly binary MIME type (<c>application/wasm</c>).</summary>
        public const string ApplicationWasm = "application/wasm";

        /// <summary>PNG image MIME type (<c>image/png</c>).</summary>
        public const string ImagePng = "image/png";

        /// <summary>JPEG image MIME type (<c>image/jpeg</c>).</summary>
        public const string ImageJpeg = "image/jpeg";

        /// <summary>GIF image MIME type (<c>image/gif</c>).</summary>
        public const string ImageGif = "image/gif";

        /// <summary>WebP image MIME type (<c>image/webp</c>).</summary>
        public const string ImageWebp = "image/webp";

        /// <summary>SVG vector image MIME type (<c>image/svg+xml</c>).</summary>
        public const string ImageSvgXml = "image/svg+xml";

        /// <summary>MP3 audio MIME type (<c>audio/mpeg</c>).</summary>
        public const string AudioMpeg = "audio/mpeg";

        /// <summary>MP4 video MIME type (<c>video/mp4</c>).</summary>
        public const string VideoMp4 = "video/mp4";

        #endregion Common MIME Type Constants

        #region Mappings

        /// <summary>
        /// Case-insensitive lookup dictionary mapping file extensions (without leading dots) to their MIME types.
        /// Canonical extensions appear first so reverse lookups via <see cref="MimeTypeToExtension"/> resolve to the primary extension.
        /// </summary>
        public static readonly IReadOnlyDictionary<string, string> ExtMap =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                // Canonical extensions first
                ["txt"] = TextPlain,
                ["html"] = TextHtml,
                ["css"] = TextCss,
                ["csv"] = TextCsv,
                ["md"] = TextMarkdown,
                ["js"] = TextJavascript,
                ["json"] = ApplicationJson,
                ["xml"] = ApplicationXml,
                ["yaml"] = ApplicationYaml,

                // JavaScript / TextTypeScript Ecosystem
                ["mjs"] = TextJavascript,
                ["cjs"] = TextJavascript,
                ["jsx"] = TextJavascript,

                ["ts"] = TextTypeScript,
                ["tsx"] = TextTypeScript,
                ["mts"] = TextTypeScript,
                ["cts"] = TextTypeScript,

                // Text & Structured Data
                ["asc"] = TextPlain,
                ["log"] = TextPlain,
                ["ini"] = TextPlain,
                ["htm"] = TextHtml,
                ["markdown"] = TextMarkdown,
                ["yml"] = ApplicationYaml,
                ["toml"] = "application/toml",
                ["jsonl"] = "application/x-ndjson",
                ["ndjson"] = "application/x-ndjson",
                ["xhtml"] = "application/xhtml+xml",
                ["rtx"] = "text/richtext",
                ["rtf"] = "text/rtf",
                ["sgml"] = "text/sgml",
                ["sgm"] = "text/sgml",
                ["tsv"] = "text/tab-separated-values",
                ["ics"] = "text/calendar",
                ["vcf"] = "text/vcard",
                ["vtt"] = "text/vtt",
                ["wml"] = "text/vnd.wap.wml",
                ["wmls"] = "text/vnd.wap.wmlscript",
                ["etx"] = "text/x-setext",

                // Developer / Source Code
                ["php"] = "application/x-httpd-php",
                ["sql"] = "application/sql",
                ["graphql"] = "application/graphql",
                ["gql"] = "application/graphql",
                ["cs"] = "text/x-csharp",
                ["py"] = "text/x-python",
                ["java"] = "text/x-java-source",
                ["go"] = "text/x-go",
                ["rs"] = "text/x-rust",

                // Application & Documents
                ["ez"] = "application/andrew-inset",
                ["hqx"] = "application/mac-binhex40",
                ["cpt"] = "application/mac-compactpro",

                ["doc"] = "application/msword",
                ["docx"] = "application/vnd.openxmlformats-officedocument.wordprocessingml.document",

                ["exe"] = ApplicationOctetStream,
                ["dll"] = ApplicationOctetStream,
                ["elf"] = ApplicationOctetStream,
                ["bin"] = ApplicationOctetStream,
                ["dms"] = ApplicationOctetStream,
                ["lha"] = ApplicationOctetStream,
                ["lzh"] = ApplicationOctetStream,
                ["class"] = "application/java-vm",
                ["msi"] = "application/x-msdownload",
                ["dmg"] = "application/x-apple-diskimage",
                ["deb"] = "application/vnd.debian.binary-package",
                ["apk"] = "application/vnd.android.package-archive",
                ["iso"] = "application/x-iso9660-image",

                ["oda"] = "application/oda",
                ["pdf"] = ApplicationPdf,
                ["epub"] = "application/epub+zip",
                ["jar"] = "application/java-archive",
                ["webmanifest"] = "application/manifest+json",
                ["rss"] = "application/rss+xml",
                ["atom"] = "application/atom+xml",

                ["eps"] = "application/postscript",
                ["ai"] = "application/postscript",
                ["ps"] = "application/postscript",

                ["smil"] = "application/smil",
                ["smi"] = "application/smil",
                ["mif"] = "application/vnd.mif",

                ["xls"] = "application/vnd.ms-excel",
                ["xlsx"] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",

                ["ppt"] = "application/vnd.ms-powerpoint",
                ["pptx"] = "application/vnd.openxmlformats-officedocument.presentationml.presentation",

                ["wbxml"] = "application/vnd.wap.wbxml",
                ["wmlc"] = "application/vnd.wap.wmlc",
                ["wmlsc"] = "application/vnd.wap.wmlscriptc",

                ["bcpio"] = "application/x-bcpio",
                ["vcd"] = "application/x-cdlink",
                ["pgn"] = "application/x-chess-pgn",
                ["cpio"] = "application/x-cpio",
                ["csh"] = "application/x-csh",

                ["dcr"] = "application/x-director",
                ["dir"] = "application/x-director",
                ["dxr"] = "application/x-director",

                ["dvi"] = "application/x-dvi",
                ["spl"] = "application/x-futuresplash",
                ["gtar"] = "application/x-gtar",
                ["hdf"] = "application/x-hdf",

                ["skp"] = "application/x-koan",
                ["skd"] = "application/x-koan",
                ["skt"] = "application/x-koan",
                ["skm"] = "application/x-koan",

                ["latex"] = "application/x-latex",
                ["cdf"] = "application/x-netcdf",
                ["nc"] = "application/x-netcdf",

                ["sh"] = "application/x-sh",
                ["shar"] = "application/x-shar",
                ["swf"] = "application/x-shockwave-flash",
                ["sit"] = "application/x-stuffit",
                ["sv4cpio"] = "application/x-sv4cpio",
                ["sv4crc"] = "application/x-sv4crc",
                ["tcl"] = "application/x-tcl",

                ["tex"] = "application/x-tex",
                ["texinfo"] = "application/x-texinfo",
                ["texi"] = "application/x-texinfo",

                ["t"] = "application/x-troff",
                ["tr"] = "application/x-troff",
                ["roff"] = "application/x-troff",
                ["man"] = "application/x-troff-man",
                ["me"] = "application/x-troff-me",
                ["ms"] = "application/x-troff-ms",
                ["ustar"] = "application/x-ustar",
                ["src"] = "application/x-wais-source",

                // Archives & Compression
                ["zip"] = ApplicationZip,
                ["gz"] = "application/gzip",
                ["gzip"] = "application/gzip",
                ["7z"] = "application/x-7z-compressed",
                ["rar"] = "application/vnd.rar",
                ["bz2"] = "application/x-bzip2",
                ["xz"] = "application/x-xz",
                ["zst"] = "application/zstd",
                ["tar"] = "application/x-tar",

                // Databases, Analytics & Security
                ["sqlite"] = "application/vnd.sqlite3",
                ["db"] = "application/vnd.sqlite3",
                ["parquet"] = "application/vnd.apache.parquet",
                ["avro"] = "application/avro",
                ["wasm"] = ApplicationWasm,
                ["pem"] = "application/x-pem-file",
                ["crt"] = "application/x-x509-ca-cert",
                ["cer"] = "application/x-x509-ca-cert",
                ["p12"] = "application/x-pkcs12",
                ["pfx"] = "application/x-pkcs12",
                ["blend"] = "application/x-blender",

                // Audio
                ["mp3"] = AudioMpeg,
                ["mpga"] = AudioMpeg,
                ["mp2"] = AudioMpeg,
                ["wav"] = "audio/wav",
                ["flac"] = "audio/flac",
                ["ogg"] = "audio/ogg",
                ["oga"] = "audio/ogg",
                ["opus"] = "audio/opus",
                ["aac"] = "audio/aac",
                ["m4a"] = "audio/mp4",
                ["weba"] = "audio/webm",
                ["m3u"] = "audio/x-mpegurl",
                ["m3u8"] = "application/vnd.apple.mpegurl",

                ["snd"] = "audio/basic",
                ["au"] = "audio/basic",

                ["mid"] = "audio/midi",
                ["midi"] = "audio/midi",
                ["kar"] = "audio/midi",

                ["aif"] = "audio/x-aiff",
                ["aiff"] = "audio/x-aiff",
                ["aifc"] = "audio/x-aiff",

                ["ram"] = "audio/x-pn-realaudio",
                ["rm"] = "audio/x-pn-realaudio",
                ["rpm"] = "audio/x-pn-realaudio-plugin",
                ["ra"] = "audio/x-realaudio",

                // Chemical
                ["pdb"] = "chemical/x-pdb",
                ["xyz"] = "chemical/x-pdb",

                // Images
                ["png"] = ImagePng,
                ["jpg"] = ImageJpeg,
                ["jpeg"] = ImageJpeg,
                ["jpe"] = ImageJpeg,
                ["gif"] = ImageGif,
                ["webp"] = ImageWebp,
                ["svg"] = ImageSvgXml,
                ["bmp"] = "image/bmp",
                ["avif"] = "image/avif",
                ["heic"] = "image/heic",
                ["heif"] = "image/heif",
                ["apng"] = "image/apng",
                ["jxl"] = "image/jxl",
                ["psd"] = "image/vnd.adobe.photoshop",
                ["ief"] = "image/ief",

                ["tiff"] = "image/tiff",
                ["tif"] = "image/tiff",

                ["wbmp"] = "image/vnd.wap.wbmp",

                ["ras"] = "image/x-cmu-raster",
                ["pnm"] = "image/x-portable-anymap",
                ["pbm"] = "image/x-portable-bitmap",
                ["pgm"] = "image/x-portable-graymap",
                ["ppm"] = "image/x-portable-pixmap",

                ["rgb"] = "image/x-rgb",
                ["xbm"] = "image/x-xbitmap",
                ["xpm"] = "image/x-xpixmap",
                ["xwd"] = "image/x-xwindowdump",

                ["ico"] = "image/x-icon",
                ["cur"] = "image/x-icon",

                // Fonts
                ["woff"] = "font/woff",
                ["woff2"] = "font/woff2",
                ["ttf"] = "font/ttf",
                ["otf"] = "font/otf",
                ["eot"] = "application/vnd.ms-fontobject",

                // 3D Models
                ["gltf"] = "model/gltf+json",
                ["glb"] = "model/gltf-binary",
                ["stl"] = "model/stl",
                ["obj"] = "model/obj",

                ["igs"] = "model/iges",
                ["iges"] = "model/iges",

                ["mesh"] = "model/mesh",
                ["msh"] = "model/mesh",
                ["silo"] = "model/mesh",

                ["wrl"] = "model/vrml",
                ["vrml"] = "model/vrml",

                // Video
                ["mp4"] = VideoMp4,
                ["m4v"] = "video/x-m4v",
                ["webm"] = "video/webm",
                ["mkv"] = "video/x-matroska",
                ["mov"] = "video/quicktime",
                ["qt"] = "video/quicktime",
                ["avi"] = "video/x-msvideo",
                ["flv"] = "video/x-flv",
                ["ogv"] = "video/ogg",
                ["3gp"] = "video/3gpp",

                ["mpeg"] = "video/mpeg",
                ["mpg"] = "video/mpeg",
                ["mpe"] = "video/mpeg",
                ["movie"] = "video/x-sgi-movie",

                // Misc
                ["ice"] = "x-conference/x-cooltalk",

                // OpenDocument
                ["odt"] = "application/vnd.oasis.opendocument.text",
                ["ods"] = "application/vnd.oasis.opendocument.spreadsheet",
                ["odp"] = "application/vnd.oasis.opendocument.presentation",
                ["odg"] = "application/vnd.oasis.opendocument.graphics",
                ["odc"] = "application/vnd.oasis.opendocument.chart",
                ["odf"] = "application/vnd.oasis.opendocument.formula",
                ["odi"] = "application/vnd.oasis.opendocument.image",
                ["odm"] = "application/vnd.oasis.opendocument.text-master",
                ["odb"] = "application/vnd.oasis.opendocument.database"
            };

        /// <summary>
        /// Case-insensitive reverse lookup dictionary mapping MIME types back to their canonical file extension (without a leading dot).
        /// </summary>
        public static readonly IReadOnlyDictionary<string, string> MimeTypeToExtension =
            BuildReverseMapping();

        #endregion Mappings

        private static Dictionary<string, string> BuildReverseMapping()
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (var kv in ExtMap)
            {
                if (!result.ContainsKey(kv.Value))
                {
                    result.Add(kv.Value, kv.Key);
                }
            }

            return result;
        }

        private static string NormalizeExtension(string extensionOrFileName)
        {
            if (string.IsNullOrWhiteSpace(extensionOrFileName))
            {
                return string.Empty;
            }

            string trimmed = extensionOrFileName.Trim();
            int lastDot = trimmed.LastIndexOf('.');

            if (lastDot >= 0)
            {
                trimmed = trimmed.Substring(lastDot + 1);
            }

            return trimmed;
        }

        private static string NormalizeMimeType(string mimeType)
        {
            if (string.IsNullOrWhiteSpace(mimeType))
            {
                return string.Empty;
            }

            int semicolon = mimeType.IndexOf(';');
            string core = semicolon >= 0 ? mimeType.Substring(0, semicolon) : mimeType;
            return core.Trim();
        }

        #region Public Methods

        /// <summary>
        /// Returns the IANA MIME type for a file extension or filename, or <see cref="ApplicationOctetStream"/> if the extension is unknown.
        /// Accepts bare extensions (<c>"pdf"</c>), dotted extensions (<c>".pdf"</c>), or filenames/paths (<c>"report.pdf"</c>).
        /// </summary>
        /// <param name="extension">The file extension or filename to look up.</param>
        /// <returns>The matching MIME type string, or <c>"application/octet-stream"</c> if unrecognized.</returns>
        public static string FromFileExtension(string extension)
        {
            return TryFromFileExtension(extension, out var mimeType)
                ? mimeType
                : ApplicationOctetStream;
        }

        /// <summary>
        /// Attempts to resolve the MIME type for a file extension or filename without falling back to <see cref="ApplicationOctetStream"/>.
        /// </summary>
        /// <param name="extension">The file extension or filename to look up.</param>
        /// <param name="mimeType">When this method returns <see langword="true"/>, contains the matching MIME type; otherwise, <see langword="null"/>.</param>
        /// <returns><see langword="true"/> if a mapping was found; otherwise, <see langword="false"/>.</returns>
        public static bool TryFromFileExtension(string extension, out string mimeType)
        {
            string normalized = NormalizeExtension(extension);

            if (normalized.Length > 0 && ExtMap.TryGetValue(normalized, out mimeType))
            {
                return true;
            }

            mimeType = null;
            return false;
        }

        /// <summary>
        /// Returns the canonical file extension (including a leading dot, e.g., <c>".html"</c>) for a MIME type,
        /// or <see cref="string.Empty"/> if the MIME type is unknown. Parameters such as <c>; charset=utf-8</c> are ignored.
        /// </summary>
        /// <param name="mimeType">The MIME type or HTTP <c>Content-Type</c> header value.</param>
        /// <returns>The canonical dotted file extension (e.g., <c>".pdf"</c>), or <see cref="string.Empty"/> if unrecognized.</returns>
        public static string ToFileExtension(string mimeType)
        {
            return TryToFileExtension(mimeType, out var extension)
                ? extension
                : string.Empty;
        }

        /// <summary>
        /// Attempts to resolve the canonical dotted file extension for a MIME type.
        /// </summary>
        /// <param name="mimeType">The MIME type or HTTP <c>Content-Type</c> header value.</param>
        /// <param name="extension">When this method returns <see langword="true"/>, contains the dotted extension (e.g., <c>".pdf"</c>); otherwise, <see langword="null"/>.</param>
        /// <returns><see langword="true"/> if a mapping was found; otherwise, <see langword="false"/>.</returns>
        public static bool TryToFileExtension(string mimeType, out string extension)
        {
            string normalized = NormalizeMimeType(mimeType);

            if (normalized.Length > 0 && MimeTypeToExtension.TryGetValue(normalized, out var bareExtension))
            {
                extension = $".{bareExtension}";
                return true;
            }

            extension = null;
            return false;
        }

        #endregion Public Methods
    }
}
