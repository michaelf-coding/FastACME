using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Extensions;
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace PKISharp.WACS.Collector;

internal sealed record SnapshotRules(SnapshotRule[]? Options);

internal sealed record SnapshotRule(int? Priority, string? Pattern, string? Regex, SnapshotValidation? ValidationPluginOptions)
{
    private readonly Regex? _matcher = (Pattern?.PatternToRegex() ?? Regex) is string pattern
        ? new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1)) : null;

    internal bool Matches(string website)
    {
        var host = HostName.Parse(website);
        return _matcher != null && (_matcher.IsMatch(host.Unicode) || _matcher.IsMatch(host.Punycode));
    }

    internal static SnapshotRule[] Load(DirectoryInfo root)
    {
        var file = new FileInfo(Path.Combine(root.FullName, "validation.json"));
        try { CertificateSnapshot.RequireRegularPath(file); }
        catch (FileNotFoundException) { return []; }
        using var stream = CertificateSnapshot.OpenSnapshot(file);
        using var doc = JsonDocument.Parse(stream);
        var data = doc.RootElement;
        var rules = data.ValueKind == JsonValueKind.Array
            ? data.Deserialize(SnapshotJson.Default.SnapshotRuleArray)
            : data.Deserialize(SnapshotJson.Default.SnapshotRules)?.Options;
        return [.. (rules ?? throw new InvalidDataException("Invalid validation rules.")).OrderBy(r => r.Priority)];
    }
}

internal sealed record SnapshotValidation(string? Plugin, string? ChallengeType)
{
    // The history does not store challenge results. Only report known configured
    // methods. Never load external plugins or forward free-form plugin data.
    internal string Challenge()
    {
        var challenge = ChallengeType?.ToLowerInvariant();
        if (challenge is Constants.Dns01ChallengeType or Constants.DnsPersist01ChallengeType or Constants.Http01ChallengeType or Constants.TlsAlpn01ChallengeType)
        {
            return challenge;
        }
        return Plugin?.ToLowerInvariant() switch
        {
            "8f1da72e-f727-49f0-8546-ef69e5ecec32" when ChallengeType == null => Constants.Dns01ChallengeType, // Script
            "a1565064-b208-4467-8ca1-1bd3c08aa500" => Constants.TlsAlpn01ChallengeType,
            "1c77b3a4-5310-4c46-92c6-00d866e84d6b" => Constants.Http01ChallengeType, // FileSystem
            "c7d5e050-9363-4ba1-b3a8-931b31c618b7" => Constants.Http01ChallengeType, // SelfHosting
            "bc27d719-dcf2-41ff-bf08-54db7ea49c48" => Constants.Http01ChallengeType, // ftp
            "11ba2994-ea59-4f2f-b9eb-0eaa2fa3cbfa" => Constants.Http01ChallengeType, // rest
            "048aa2e7-2bce-4d3e-b731-6e0ed8b8170d" => Constants.Http01ChallengeType, // sftp
            "7e191d0e-30d1-47b3-ae2e-442499d33e16" => Constants.Http01ChallengeType, // webdav
            "c13acc1b-7571-432b-9652-7a68a5f506c5" => Constants.Dns01ChallengeType, // acme
            "1d4db2ea-ce7c-46ce-b86f-40b356fcf999" => Constants.Dns01ChallengeType, // aliyun
            "2472d0c3-d3de-4bbc-806d-f36786ae94ed" => Constants.Dns01ChallengeType, // arsys
            "aa57b028-45fb-4aca-9cac-a63d94c76b4a" => Constants.Dns01ChallengeType, // azure
            "86feb060-ac79-49d0-85c3-ef55687c2660" => Constants.Dns01ChallengeType, // bunny
            "73af2c2e-4cf1-4198-a4c8-1129003cfb75" => Constants.Dns01ChallengeType, // cloudflare
            "837692a9-25bc-4adc-908e-dc3316f11e32" => Constants.Dns01ChallengeType, // czechia
            "1a87d670-3fa3-4a2a-bb10-491d48feb5db" => Constants.Dns01ChallengeType, // digitalocean
            "c9017182-1000-4257-a8da-0553cd1490ec" => Constants.Dns01ChallengeType, // dnsexit
            "13993334-2d74-4ff6-801b-833b99bf231d" => Constants.Dns01ChallengeType, // dnsmadeeasy
            "87b5008b-62f2-4dd6-9fd7-30b46e4ddfd5" => Constants.Dns01ChallengeType, // dnsmint
            "0bd9b320-08e0-4bfe-a535-b979886187e4" => Constants.Dns01ChallengeType, // domeneshop
            "2bfb3ef8-64b8-47f1-8185-ea427b793c1a" => Constants.Dns01ChallengeType, // dreamhost
            "966c4c3d-1572-44c7-9134-5e2bc8fa021d" => Constants.Dns01ChallengeType, // godaddy
            "b61505e9-1709-43fd-996f-c74c3686286c" => Constants.Dns01ChallengeType, // googledns
            "7176cc8f-ba08-4b07-aa39-2f5d012c1d5a" => Constants.Dns01ChallengeType, // hetzner
            "ec5a5198-7224-447e-aac5-99c2ccda78a1" => Constants.Dns01ChallengeType, // huaweicloud, removed after 2.9.1
            "d1401d1e-b925-407d-a38b-924d67b2d1b5" => Constants.Dns01ChallengeType, // infomaniak
            "6370923c-7840-4e8c-b003-a3b514312e5a" => Constants.Dns01ChallengeType, // ipprojects
            "55891a42-ca55-4085-b107-b6a0c4f6f30b" => Constants.Dns01ChallengeType, // level27
            "12fdc54c-be30-4458-8066-2c1c565fe2d9" => Constants.Dns01ChallengeType, // linode
            "3b0c3cca-db98-40b7-b678-b34791070d42" => Constants.Dns01ChallengeType, // luadns
            "c66cc8be-3046-46c2-a0ba-ec4ec3e7fe96" => Constants.Dns01ChallengeType, // ns1
            "554b02ba-9e8e-4fcc-9132-d03c5778e227" => Constants.Dns01ChallengeType, // reference
            "ed5dc9d1-739c-4f6a-854f-238bf65b63ee" => Constants.Dns01ChallengeType, // rfc2136
            "4e5dc595-45c7-4461-929a-8f96a0c96b3d" => Constants.Dns01ChallengeType, // route53
            "3693c40c-7c2f-4b70-aead-27869d8cbdf3" => Constants.Dns01ChallengeType, // simply
            "6ea628c3-0f74-68bb-cf17-4fdd3d53f3af" => Constants.Dns01ChallengeType, // tencent
            "c49a7a9a-f8c9-494a-a6a4-c6b9daae7d9d" => Constants.Dns01ChallengeType, // transip
            "86c8d86b-2069-4048-9bf1-fadb07e84d61" => Constants.Dns01ChallengeType, // webnames
            "43b1c0c7-5b3c-4a2f-9a5e-0d6f4d1b7e92" => Constants.DnsPersist01ChallengeType, // dns-persist
            _ => "unknown"
        };
    }
}
