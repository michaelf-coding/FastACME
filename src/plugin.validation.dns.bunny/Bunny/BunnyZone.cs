// Modified by the FastACME project from simple-acme.
using System.Collections.Generic;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{

    class BunnyZoneList
    {
        public required List<BunnyZone> Items { get; set; }
        public required int CurrentPage { get; set; }
        public required int TotalItems { get; set; }
        public required bool HasMoreItems { get; set; }
    }

    class BunnyZone
    {
        public long Id { get; set; }

        public string Domain { get; set; } = string.Empty;

        public List<BunnyRecords> Records { get; set; } = new();
    }

    class BunnyRecords
    {
        public long Id { get; set; }
        public long Type { get; set; }
        public string Name { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
    }
}
