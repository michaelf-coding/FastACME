using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using System.Collections.Generic;
using System.Linq;

namespace PKISharp.WACS.Extensions
{
    public static class TargetExtensions
    {
        /// <summary>
        /// Parse unique identifiers that the certificate should be created for
        /// </summary>
        /// <returns></returns>
        public static List<Identifier> GetIdentifiers(this Target target) =>
            [.. target.Parts.SelectMany(GetIdentifiers).Distinct()];

        /// <summary>
        /// Unique identifiers in the order of the certificate request. Some
        /// authorities use the first name as the subject of the certificate,
        /// so the common name comes first and the others keep their order.
        /// </summary>
        public static List<Identifier> GetRequestIdentifiers(this Target target) =>
            [.. target.GetIdentifiers().OrderByDescending(x => x == target.CommonName)];

        /// <summary>
        /// Parse unique identifiers that the certificate should be created for
        /// </summary>
        public static List<Identifier> GetIdentifiers(this TargetPart part) => 
            [.. part.Identifiers.Distinct()];

    }
}