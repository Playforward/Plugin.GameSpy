using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Plugin.GameSpy.Sake;

/// <summary>
/// Sake's filter strings are SQL WHERE clauses (GameSpy ran Sake on SQL
/// Server). This covers the SQL that GameSpy SDK clients build
/// ("x IN (1,2)", "x != 0", "name = 'abc'") plus the usual comparisons:
/// AND/OR/NOT (also &amp;&amp;/||), = == != &lt;&gt; &lt; &lt;= &gt; &gt;=, [NOT] IN (...), LIKE,
/// parentheses, numbers, 'quoted strings' with '' as an escaped quote, and
/// field names. Comparisons are numeric when both sides are numbers and
/// case-insensitive text otherwise; a missing field compares false, as NULL does.
/// </summary>
internal sealed class SakeFilter
{
    private readonly Node _root;

    private SakeFilter(Node root) => _root = root;

    /// <summary>Null for an empty filter (everything matches).</summary>
    public static SakeFilter? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;
        var p = new Parser(Tokenize(text));
        var node = p.Or();
        if (!p.AtEnd)
            throw new FormatException($"unexpected '{p.Peek}' in filter");
        return new SakeFilter(node);
    }

    public bool Matches(Func<string, object?> field) => Truthy(_root.Eval(field));

    private static bool Truthy(object? v) => v switch
    {
        bool b => b,
        double d => d != 0,
        string s => s.Length > 0,
        _ => false,
    };

    // ---- tokens

    private enum Kind { Number, String, Ident, Op, LParen, RParen, Comma }

    private readonly record struct Token(Kind Kind, string Text);

    private static List<Token> Tokenize(string s)
    {
        var tokens = new List<Token>();
        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c == '(') { tokens.Add(new(Kind.LParen, "(")); i++; continue; }
            if (c == ')') { tokens.Add(new(Kind.RParen, ")")); i++; continue; }
            if (c == ',') { tokens.Add(new(Kind.Comma, ",")); i++; continue; }
            if (c == '\'')
            {
                var sb = new StringBuilder();
                i++;
                while (true)
                {
                    if (i >= s.Length) throw new FormatException("unterminated string in filter");
                    if (s[i] == '\'')
                    {
                        if (i + 1 < s.Length && s[i + 1] == '\'') { sb.Append('\''); i += 2; continue; }
                        i++;
                        break;
                    }
                    sb.Append(s[i++]);
                }
                tokens.Add(new(Kind.String, sb.ToString()));
                continue;
            }
            if (char.IsDigit(c) || (c is '-' or '.' && i + 1 < s.Length && char.IsDigit(s[i + 1])
                                    && (tokens.Count == 0 || tokens[^1].Kind is Kind.Op or Kind.LParen or Kind.Comma)))
            {
                int start = i++;
                while (i < s.Length && (char.IsDigit(s[i]) || s[i] is '.' or 'e' or 'E')) i++;
                tokens.Add(new(Kind.Number, s[start..i]));
                continue;
            }
            if (char.IsLetter(c) || c is '_' or '[')
            {
                int start = i++;
                while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] is '_' or ']')) i++;
                string word = s[start..i].Trim('[', ']');
                string upper = word.ToUpperInvariant();
                tokens.Add(upper is "AND" or "OR" or "NOT" or "IN" or "LIKE" ? new(Kind.Op, upper) : new(Kind.Ident, word));
                continue;
            }
            string two = i + 1 < s.Length ? s.Substring(i, 2) : "";
            if (two is "==" or "!=" or "<>" or "<=" or ">=" or "&&" or "||")
            {
                tokens.Add(new(Kind.Op, two switch { "&&" => "AND", "||" => "OR", "==" => "=", "<>" => "!=", _ => two }));
                i += 2;
                continue;
            }
            if (c is '=' or '<' or '>') { tokens.Add(new(Kind.Op, c.ToString())); i++; continue; }
            throw new FormatException($"unexpected character '{c}' in filter");
        }
        return tokens;
    }

    // ---- syntax tree

    private abstract class Node
    {
        public abstract object? Eval(Func<string, object?> field);
    }

    private sealed class Literal(object value) : Node
    {
        public override object? Eval(Func<string, object?> field) => value;
    }

    private sealed class Field(string name) : Node
    {
        public override object? Eval(Func<string, object?> field) => field(name);
    }

    private sealed class Not(Node inner) : Node
    {
        public override object? Eval(Func<string, object?> field) => !Truthy(inner.Eval(field));
    }

    private sealed class Logic(string op, Node left, Node right) : Node
    {
        public override object? Eval(Func<string, object?> field) => op == "AND"
            ? Truthy(left.Eval(field)) && Truthy(right.Eval(field))
            : Truthy(left.Eval(field)) || Truthy(right.Eval(field));
    }

    private sealed class Compare(string op, Node left, Node right) : Node
    {
        public override object? Eval(Func<string, object?> field)
        {
            object? a = left.Eval(field), b = right.Eval(field);
            if (a is null || b is null)
                return false;
            if (op == "LIKE")
                return Like(Text(a), Text(b));
            int c = CompareValues(a, b);
            return op switch
            {
                "=" => c == 0,
                "!=" => c != 0,
                "<" => c < 0,
                "<=" => c <= 0,
                ">" => c > 0,
                ">=" => c >= 0,
                _ => false,
            };
        }
    }

    private sealed class In(Node value, List<Node> set, bool negate) : Node
    {
        public override object? Eval(Func<string, object?> field)
        {
            object? v = value.Eval(field);
            if (v is null)
                return false;
            bool found = set.Any(n => n.Eval(field) is { } item && CompareValues(v, item) == 0);
            return found != negate;
        }
    }

    internal static int CompareValues(object a, object b)
    {
        if (AsNumber(a) is double x && AsNumber(b) is double y)
            return x.CompareTo(y);
        return string.Compare(Text(a), Text(b), StringComparison.OrdinalIgnoreCase);
    }

    private static double? AsNumber(object v) => v switch
    {
        double d => d,
        bool b => b ? 1 : 0,
        string s when double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out double d) => d,
        _ => null,
    };

    private static string Text(object v) => v switch
    {
        double d => d.ToString(CultureInfo.InvariantCulture),
        bool b => b ? "1" : "0",
        _ => v.ToString() ?? "",
    };

    private static bool Like(string value, string pattern)
    {
        string regex = "^" + Regex.Escape(pattern).Replace("%", ".*").Replace("_", ".") + "$";
        return Regex.IsMatch(value, regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    // ---- recursive descent: or > and > not > comparison > primary

    private sealed class Parser(List<Token> tokens)
    {
        private int _pos;

        public bool AtEnd => _pos >= tokens.Count;
        public string Peek => AtEnd ? "end" : tokens[_pos].Text;

        private bool Accept(Kind kind, string? text = null)
        {
            if (AtEnd || tokens[_pos].Kind != kind || (text is not null && tokens[_pos].Text != text))
                return false;
            _pos++;
            return true;
        }

        private void Expect(Kind kind, string what)
        {
            if (!Accept(kind))
                throw new FormatException($"expected {what} in filter, found '{Peek}'");
        }

        public Node Or()
        {
            var left = And();
            while (Accept(Kind.Op, "OR"))
                left = new Logic("OR", left, And());
            return left;
        }

        private Node And()
        {
            var left = Unary();
            while (Accept(Kind.Op, "AND"))
                left = new Logic("AND", left, Unary());
            return left;
        }

        private Node Unary() => Accept(Kind.Op, "NOT") ? new Not(Unary()) : Comparison();

        private Node Comparison()
        {
            var left = Primary();
            if (AtEnd || tokens[_pos].Kind != Kind.Op)
                return left;
            string op = tokens[_pos].Text;
            if (op is "AND" or "OR")
                return left;
            _pos++;
            bool negate = false;
            if (op == "NOT")
            {
                if (!Accept(Kind.Op, "IN"))
                    throw new FormatException("expected IN after NOT in filter");
                negate = true;
                op = "IN";
            }
            if (op == "IN")
            {
                Expect(Kind.LParen, "'('");
                var set = new List<Node>();
                if (!Accept(Kind.RParen))
                {
                    do set.Add(Primary()); while (Accept(Kind.Comma));
                    Expect(Kind.RParen, "')'");
                }
                return new In(left, set, negate);
            }
            return new Compare(op, left, Primary());
        }

        private Node Primary()
        {
            if (AtEnd)
                throw new FormatException("filter ends early");
            var t = tokens[_pos++];
            switch (t.Kind)
            {
                case Kind.Number:
                    return new Literal(double.Parse(t.Text, NumberStyles.Float, CultureInfo.InvariantCulture));
                case Kind.String:
                    return new Literal(t.Text);
                case Kind.Ident:
                    return new Field(t.Text);
                case Kind.LParen:
                    var inner = Or();
                    Expect(Kind.RParen, "')'");
                    return inner;
                default:
                    throw new FormatException($"unexpected '{t.Text}' in filter");
            }
        }
    }
}

/// <summary>A Sake sort string: "field [asc|desc], field2 [asc|desc]".</summary>
internal sealed class SakeSort
{
    public IReadOnlyList<(string Field, bool Descending)> Keys { get; }

    private SakeSort(List<(string, bool)> keys) => Keys = keys;

    public static SakeSort? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;
        var keys = new List<(string, bool)>();
        foreach (var part in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var words = part.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (words.Length is 0 or > 2)
                throw new FormatException($"bad sort key '{part}'");
            bool desc = words.Length == 2 && words[1].Equals("desc", StringComparison.OrdinalIgnoreCase);
            if (words.Length == 2 && !desc && !words[1].Equals("asc", StringComparison.OrdinalIgnoreCase))
                throw new FormatException($"bad sort direction '{words[1]}'");
            keys.Add((words[0].Trim('[', ']'), desc));
        }
        return new SakeSort(keys);
    }
}
