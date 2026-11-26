using System;
using System.Collections.Generic;
using System.Text;

namespace NetTools.FileDetective.TextFileDetection
{
    /// <summary>
    /// An enumeration for file type identification.
    /// </summary>
    public enum TextFormat
    {
        /// <summary>
        /// Plain text file.
        /// </summary>
        PlainText = 0,
        /// <summary>
        /// Avro file.
        /// </summary>
        Avro = 1,
        /// <summary>
        /// JSON file.
        /// </summary>
        Json = 2,
        /// <summary>
        /// ORC file.
        /// </summary>
        Orc = 3,
        /// <summary>
        /// Newline separated JSON file. See http://jsonlines.org/ for details.
        /// </summary>
        JsonLines = 4,
        /// <summary>
        /// Parquet file.
        /// </summary>
        Parquet = 5,
        /// <summary>
        /// XML file.
        /// </summary>
        XML = 6,
        /// <summary>
        /// Excel (xls, xlsx) file.
        /// </summary>
        Excel = 7,
        /// <summary>
        /// Delimiter Separated Values file.
        /// </summary>
        Csv = 8,
        /// <summary>
        /// Fixed-width file.
        /// </summary>
        FixedWidth = 9,
        /// <summary>
        /// BZip2 compressed file.
        /// </summary>
        BZip2 = 10,
        /// <summary>
        /// GZip compressed file.
        /// </summary>
        GZip = 11,
        /// <summary>
        /// Zip file with DEFLATE compression
        /// </summary>
        ZipDeflateCompression = 12,
        /// <summary>
        /// Zip file with compression method other than DEFLATE, placeholder for when more
        /// compression methods are required/supported.
        /// </summary>
        ZipOtherCompression = 13,
        /// <summary>
        /// A deflate stream, wrapped in a ZLib container.
        /// </summary>
        ZLibDeflate = 14,
        /// <summary>
        /// Unknown file type.
        /// </summary>
        Unknown = int.MaxValue
    }
}
