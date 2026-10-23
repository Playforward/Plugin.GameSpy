using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Plugin.GameSpy.Sake;

/// <summary>
/// One field value as the client sent it: Type is the element name
/// ("intValue", "asciiStringValue", "binaryDataValue", ...) so it goes back
/// out unchanged; Value is its text.
/// </summary>
public sealed class SakeValue
{
    public string Type { get; set; } = "";
    public string Value { get; set; } = "";

    /// <summary>The value as filters and sorts see it: a number for numeric types, else text.</summary>
    [JsonIgnore]
    public object Comparable => Type switch
    {
        "byteValue" or "shortValue" or "intValue" or "floatValue"
            when double.TryParse(Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double d) => d,
        "booleanValue" => Value is "1" || Value.Equals("true", StringComparison.OrdinalIgnoreCase) ? 1.0 : 0.0,
        _ => Value,
    };
}

public sealed class SakeRecord
{
    public int RecordId { get; set; }
    public int OwnerId { get; set; }
    [JsonObjectCreationHandling(JsonObjectCreationHandling.Populate)]
    public Dictionary<string, SakeValue> Fields { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<int, int> Ratings { get; set; } = [];

    [JsonIgnore]
    public int NumRatings => Ratings.Count;
    [JsonIgnore]
    public double AverageRating => Ratings.Count == 0 ? 0 : Ratings.Values.Average();

    /// <summary>
    /// A field by name, reserved columns included, for filters and sorts.
    /// "row" is the result position and is filled in by the search.
    /// </summary>
    public object? Lookup(string name) => name.ToLowerInvariant() switch
    {
        "recordid" => RecordId,
        "ownerid" => OwnerId,
        "num_ratings" => NumRatings,
        "average_rating" => AverageRating,
        _ => Fields.TryGetValue(name, out var v) ? v.Comparable : null,
    } switch
    {
        int i => (double)i,
        var other => other,
    };
}

public sealed class SakeTable
{
    public int NextRecordId { get; set; } = 1;
    public List<SakeRecord> Records { get; set; } = [];
}

/// <summary>
/// Sake tables per game id, each kept in memory and written to
/// &lt;dir&gt;/&lt;gameid&gt;/&lt;tableid&gt;.json after every change. Tables
/// come into being on first write; GameSpy defined them ahead of time in its
/// admin site, which has no counterpart here.
/// </summary>
internal sealed class SakeStore(string dir)
{
    private readonly Dictionary<(int, string), SakeTable> _tables = [];
    private readonly object _lock = new();

    /// <summary>Runs <paramref name="action"/> with the table locked; saves after if <paramref name="write"/>.</summary>
    public T With<T>(int gameId, string tableId, bool write, Func<SakeTable, T> action)
    {
        lock (_lock)
        {
            var table = Get(gameId, tableId);
            var result = action(table);
            if (write)
                Save(gameId, tableId, table);
            return result;
        }
    }

    public void SaveAll()
    {
        lock (_lock)
            foreach (var ((gameId, tableId), table) in _tables)
                Save(gameId, tableId, table);
    }

    private SakeTable Get(int gameId, string tableId)
    {
        if (_tables.TryGetValue((gameId, tableId), out var table))
            return table;
        string path = PathFor(gameId, tableId);
        table = File.Exists(path)
            ? JsonSerializer.Deserialize<SakeTable>(File.ReadAllText(path)) ?? new()
            : new();
        _tables[(gameId, tableId)] = table;
        return table;
    }

    private void Save(int gameId, string tableId, SakeTable table)
    {
        string path = PathFor(gameId, tableId);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(table, JsonOptions));
        File.Move(tmp, path, overwrite: true);
    }

    private string PathFor(int gameId, string tableId) =>
        Path.Combine(dir, gameId.ToString(CultureInfo.InvariantCulture),
            string.Concat(tableId.Select(c => char.IsLetterOrDigit(c) || c is '_' or '-' ? c : '_')) + ".json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
}
