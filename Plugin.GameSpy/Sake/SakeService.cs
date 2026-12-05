using Plugin.GameSpy.Http;
using Plugin.GameSpy.Games;
using System.Globalization;
using System.Xml.Linq;

namespace Plugin.GameSpy.Sake;

/// <summary>
/// http(s)://&lt;gamename&gt;.sake.gamespy.com/SakeStorageServer/StorageServer.asmx:
/// per-game record tables (stats, user content, rankings), partitioned by
/// the request's gameid. Operation and element names follow the GameSpy
/// SDK, as OpenSpy's StorageService implements them; see docs/PROTOCOL.md
/// for where this deliberately differs.
/// </summary>
internal static class SakeService
{
    private static readonly XNamespace Ns = "http://gamespy.net/sake";

    private sealed class SakeError(string result) : Exception(result)
    {
        public string Result { get; } = result;
    }

    public static bool Call(HttpExchange s)
    {
        var call = HttpCall.From(s, "sake");
        call.Capture();

        var op = Soap.Operation(call.Body);
        if (op is null)
        {
            call.Respond(400, Soap.ContentType, [], "not a SOAP envelope");
            return true;
        }
        string method = op.Name.LocalName;
        var response = new XElement(Ns + $"{method}Response");
        var result = new XElement(Ns + $"{method}Result", "Success");
        response.Add(result);
        try
        {
            Func<XElement, XElement, GameSpyGame?, bool>? handler = method switch
            {
                "CreateRecord" => CreateRecord,
                "UpdateRecord" => UpdateRecord,
                "DeleteRecord" => DeleteRecord,
                "GetMyRecords" => GetMyRecords,
                "GetSpecificRecords" => GetSpecificRecords,
                "SearchForRecords" => SearchForRecords,
                "GetRandomRecords" => GetRandomRecords,
                "GetRecordCount" => GetRecordCount,
                "GetRecordLimit" => GetRecordLimit,
                "RateRecord" => RateRecord,
                _ => null,
            };
            if (handler is null)
            {
                Log.Warning("[sake] {Method} is not implemented; answering 400", method);
                call.Respond(400, Soap.ContentType, [], "not implemented");
                return true;
            }
            handler(op, response, call.Game);
        }
        catch (SakeError e)
        {
            result.Value = e.Result;
            Log.Information("[sake] {Method} table={Table} -> {Result}", method, op.Text("tableid"), e.Result);
        }
        call.Respond(200, Soap.ContentType, Soap.Envelope(response), method);
        return true;
    }

    // ---- request context

    private readonly record struct Context(int GameId, string TableId, int ProfileId);

    private static Context Auth(XElement req, GameSpyGame? game)
    {
        string table = req.Text("tableid") ?? "";
        int profileId = req.Child("certificate") is not null ? CertificateAuth(req, game) : TicketAuth(req, game);
        if (table.Length == 0)
            throw new SakeError("TableNotFound");
        return new Context(req.Int("gameid") ?? 0, table, profileId);
    }

    /// <summary>
    /// The /Public path of later SDKs: the client's login certificate plus a proof that it holds the
    /// peer key issued with it, instead of a login ticket and secret key.
    /// </summary>
    private static int CertificateAuth(XElement req, GameSpyGame? game)
    {
        if (Plugin.GameSpy.Auth.LoginCertificate.Authenticate(req, game, out string problem, out bool expired) is { } profile)
            return profile;
        Log.Warning("[sake] {Problem}", problem);
        throw new SakeError(expired ? "LoginTicketExpired" : "LoginTicketInvalid");
    }

    private static int TicketAuth(XElement req, GameSpyGame? game)
    {
        var settings = GameSpyPlugin.Settings.Sake;
        string ticket = req.Text("loginTicket") ?? "";
        int? profile = GameSpyPlugin.Profiles.Redeem(ticket);
        if (profile is null)
        {
            if (!(game?.AcceptUnknownLoginTickets ?? settings.AcceptUnknownLoginTickets) || ticket.Length == 0)
                throw new SakeError("LoginTicketInvalid");
            profile = GameSpyPlugin.Profiles.AdoptTicket(ticket,
                TimeSpan.FromHours(GameSpyPlugin.Settings.Auth.CertificateLifetimeHours));
        }
        return profile.Value;
    }

    // ---- writes

    private static bool CreateRecord(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        var values = ReadValues(req);
        int id = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: true, t =>
        {
            int limit = GameSpyPlugin.Settings.Sake.RecordLimitPerOwner;
            if (limit > 0 && t.Records.Count(r => r.OwnerId == ctx.ProfileId) >= limit)
                throw new SakeError("RecordLimitReached");
            var record = new SakeRecord { RecordId = t.NextRecordId++, OwnerId = ctx.ProfileId };
            foreach (var (name, value) in values)
                record.Fields[name] = value;
            t.Records.Add(record);
            return record.RecordId;
        });
        Log.Information("[sake] CreateRecord {Game}/{Table} owner {Owner} -> record {Id} ({Count} fields)",
            ctx.GameId, ctx.TableId, ctx.ProfileId, id, values.Count);
        resp.Add(new XElement(Ns + "recordid", id));
        return true;
    }

    private static bool UpdateRecord(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        int id = req.Int("recordid") ?? throw new SakeError("RecordNotFound");
        var values = ReadValues(req);
        GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: true, t =>
        {
            var record = Owned(t, id, ctx.ProfileId);
            foreach (var (name, value) in values)
                record.Fields[name] = value;
            return 0;
        });
        Log.Information("[sake] UpdateRecord {Game}/{Table} record {Id}: {Count} fields", ctx.GameId, ctx.TableId, id, values.Count);
        return true;
    }

    private static bool DeleteRecord(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        int id = req.Int("recordid") ?? throw new SakeError("RecordNotFound");
        GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: true, t => t.Records.Remove(Owned(t, id, ctx.ProfileId)));
        return true;
    }

    private static bool RateRecord(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        int id = req.Int("recordid") ?? throw new SakeError("RecordNotFound");
        int rating = req.Int("rating") ?? 0;
        var (count, average) = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: true, t =>
        {
            var record = t.Records.FirstOrDefault(r => r.RecordId == id) ?? throw new SakeError("RecordNotFound");
            if (record.Ratings.ContainsKey(ctx.ProfileId))
                throw new SakeError("AlreadyRated");
            record.Ratings[ctx.ProfileId] = rating;
            return (record.NumRatings, record.AverageRating);
        });
        resp.Add(new XElement(Ns + "numRatings", count));
        resp.Add(new XElement(Ns + "averageRating", average.ToString(CultureInfo.InvariantCulture)));
        return true;
    }

    private static SakeRecord Owned(SakeTable t, int id, int profileId)
    {
        var record = t.Records.FirstOrDefault(r => r.RecordId == id) ?? throw new SakeError("RecordNotFound");
        if (record.OwnerId != profileId)
            throw new SakeError("NotOwned");
        return record;
    }

    /// <summary>values/RecordField: name plus value/&lt;typeValue&gt;/value.</summary>
    private static List<(string Name, SakeValue Value)> ReadValues(XElement req)
    {
        var list = new List<(string, SakeValue)>();
        foreach (var field in req.Child("values")?.Elements() ?? [])
        {
            string? name = field.Text("name");
            var typed = field.Child("value")?.Elements().FirstOrDefault();
            if (string.IsNullOrEmpty(name) || typed is null)
                throw new SakeError("FieldTypeInvalid");
            list.Add((name, new SakeValue { Type = typed.Name.LocalName, Value = typed.Text("value") ?? "" }));
        }
        return list;
    }

    // ---- reads

    private static bool GetMyRecords(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        var fields = req.Strings("fields");
        var rows = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: false,
            t => t.Records.Where(r => r.OwnerId == ctx.ProfileId).ToList());
        resp.Add(Values(rows, fields, 0));
        return true;
    }

    private static bool GetSpecificRecords(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        var fields = req.Strings("fields");
        var ids = req.Ints("recordids");
        var rows = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: false,
            t => ids.Select(id => t.Records.FirstOrDefault(r => r.RecordId == id)).OfType<SakeRecord>().ToList());
        resp.Add(Values(rows, fields, 0));
        return true;
    }

    private static bool GetRandomRecords(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        var fields = req.Strings("fields");
        int max = Math.Clamp(req.Int("max") ?? 1, 0, GameSpyPlugin.Settings.Sake.MaxRowsPerSearch);
        var filter = ParseFilter(req.Text("filter"), "FilterInvalid");
        var rows = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: false,
            t => t.Records.Where(r => filter?.Matches(r.Lookup) ?? true).OrderBy(_ => Random.Shared.Next()).Take(max).ToList());
        resp.Add(Values(rows, fields, 0));
        return true;
    }

    private static bool GetRecordCount(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        var filter = ParseFilter(req.Text("filter"), "FilterInvalid");
        int count = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: false,
            t => t.Records.Count(r => filter?.Matches(r.Lookup) ?? true));
        resp.Add(new XElement(Ns + "count", count));
        return true;
    }

    private static bool GetRecordLimit(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        int owned = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: false,
            t => t.Records.Count(r => r.OwnerId == ctx.ProfileId));
        resp.Add(new XElement(Ns + "limitPerOwner", GameSpyPlugin.Settings.Sake.RecordLimitPerOwner));
        resp.Add(new XElement(Ns + "numOwned", owned));
        return true;
    }

    /// <summary>
    /// filter, sort, offset and max page through a table; ownerids restricts
    /// it to those owners; targetfilter plus surrounding instead returns the
    /// first record matching targetfilter with that many neighbours on each
    /// side in sort order (a leaderboard "around me" view).
    /// </summary>
    private static bool SearchForRecords(XElement req, XElement resp, GameSpyGame? game)
    {
        var ctx = Auth(req, game);
        var fields = req.Strings("fields");
        var filter = ParseFilter(req.Text("filter"), "FilterInvalid");
        var target = ParseFilter(req.Text("targetfilter"), "TargetFilterInvalid");
        SakeSort? sort;
        try { sort = SakeSort.Parse(req.Text("sort")); }
        catch (FormatException) { throw new SakeError("SortInvalid"); }
        var owners = req.Ints("ownerids");
        int offset = Math.Max(0, req.Int("offset") ?? 0);
        int max = Math.Clamp(req.Int("max") ?? GameSpyPlugin.Settings.Sake.MaxRowsPerSearch, 0, GameSpyPlugin.Settings.Sake.MaxRowsPerSearch);
        int surrounding = Math.Max(0, req.Int("surrounding") ?? 0);

        var (rows, firstRank) = GameSpyPlugin.Sake.With(ctx.GameId, ctx.TableId, write: false, t =>
        {
            var matching = t.Records
                .Where(r => owners.Count == 0 || owners.Contains(r.OwnerId))
                .Where(r => filter?.Matches(r.Lookup) ?? true)
                .ToList();
            if (sort is not null)
                matching.Sort((a, b) => CompareBy(sort, a, b));
            if (target is not null)
            {
                int at = matching.FindIndex(r => target.Matches(r.Lookup));
                if (at < 0)
                    return (new List<SakeRecord>(), 0);
                int from = Math.Max(0, at - surrounding);
                return (matching.Skip(from).Take(at - from + surrounding + 1).ToList(), from);
            }
            return (matching.Skip(offset).Take(max).ToList(), offset);
        });
        Log.Information("[sake] SearchForRecords {Game}/{Table} filter='{Filter}' sort='{Sort}' -> {Count} row(s)",
            ctx.GameId, ctx.TableId, req.Text("filter") ?? "", req.Text("sort") ?? "", rows.Count);
        resp.Add(Values(rows, fields, firstRank));
        return true;
    }

    private static SakeFilter? ParseFilter(string? text, string error)
    {
        try
        {
            return SakeFilter.Parse(text);
        }
        catch (FormatException e)
        {
            Log.Warning("[sake] filter '{Filter}' rejected: {Why}", text, e.Message);
            throw new SakeError(error);
        }
    }

    private static int CompareBy(SakeSort sort, SakeRecord a, SakeRecord b)
    {
        foreach (var (field, descending) in sort.Keys)
        {
            object? x = a.Lookup(field), y = b.Lookup(field);
            int c = (x, y) switch
            {
                (null, null) => 0,
                (null, _) => 1, // missing values last either way
                (_, null) => -1,
                _ => descending ? SakeFilter.CompareValues(y, x) : SakeFilter.CompareValues(x, y),
            };
            if (c != 0)
                return c;
        }
        return a.RecordId.CompareTo(b.RecordId);
    }

    /// <summary>
    /// values/ArrayOfRecordValue/RecordValue, one RecordValue per requested
    /// field in request order: the SDK matches them to field names by
    /// position, so a missing field still gets a (zero) value. "row" is the
    /// 1-based position in the whole sorted result.
    /// </summary>
    private static XElement Values(List<SakeRecord> rows, List<string> fields, int firstRank)
    {
        var values = new XElement(Ns + "values");
        for (int i = 0; i < rows.Count; i++)
        {
            var record = rows[i];
            var array = new XElement(Ns + "ArrayOfRecordValue");
            foreach (var field in fields)
            {
                var (type, text) = field.ToLowerInvariant() switch
                {
                    "recordid" => ("intValue", record.RecordId.ToString(CultureInfo.InvariantCulture)),
                    "ownerid" => ("intValue", record.OwnerId.ToString(CultureInfo.InvariantCulture)),
                    "row" => ("intValue", (firstRank + i + 1).ToString(CultureInfo.InvariantCulture)),
                    "num_ratings" => ("intValue", record.NumRatings.ToString(CultureInfo.InvariantCulture)),
                    "average_rating" => ("floatValue", record.AverageRating.ToString(CultureInfo.InvariantCulture)),
                    _ => record.Fields.TryGetValue(field, out var v) ? (v.Type, v.Value) : ("intValue", "0"),
                };
                array.Add(new XElement(Ns + "RecordValue", new XElement(Ns + type, new XElement(Ns + "value", text))));
            }
            values.Add(array);
        }
        return values;
    }
}
