using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Plugin.GameSpy;

/// <summary>
/// The SOAP 1.1 envelopes the GameSpy SDK sends and expects. Requests are
/// read by local name only: the SDK writes the service namespace with a
/// "ns1" prefix, and OpenSpy notes PS3 clients sending "s1" instead.
/// </summary>
internal static class Soap
{
    public static readonly XNamespace Env = "http://schemas.xmlsoap.org/soap/envelope/";
    public const string ContentType = "text/xml; charset=utf-8";

    /// <summary>The first element inside soap:Body, or null when the body is not a SOAP envelope.</summary>
    public static XElement? Operation(byte[] body)
    {
        try
        {
            var doc = XDocument.Parse(Encoding.UTF8.GetString(body));
            return doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "Body")?.Elements().FirstOrDefault();
        }
        catch (XmlException)
        {
            return null;
        }
    }

    public static XElement? Child(this XElement e, string localName) =>
        e.Elements().FirstOrDefault(c => c.Name.LocalName == localName);

    public static string? Text(this XElement e, string localName) => e.Child(localName)?.Value;

    public static int? Int(this XElement e, string localName) =>
        int.TryParse(e.Text(localName), out int v) ? v : null;

    /// <summary>The string items of an ArrayOfString child such as &lt;fields&gt;.</summary>
    public static List<string> Strings(this XElement e, string localName) =>
        e.Child(localName)?.Elements().Select(s => s.Value).ToList() ?? [];

    /// <summary>The int items of an ArrayOfInt child such as &lt;recordids&gt;.</summary>
    public static List<int> Ints(this XElement e, string localName) =>
        e.Child(localName)?.Elements().Select(s => int.TryParse(s.Value, out int v) ? v : (int?)null)
            .Where(v => v.HasValue).Select(v => v!.Value).ToList() ?? [];

    /// <summary>Wraps <paramref name="response"/> in an envelope, declaring its namespace as ns1.</summary>
    public static byte[] Envelope(XElement response)
    {
        var envelope = new XElement(Env + "Envelope",
            new XAttribute(XNamespace.Xmlns + "SOAP-ENV", Env.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "ns1", response.Name.NamespaceName),
            new XElement(Env + "Body", response));
        var settings = new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = false };
        using var ms = new MemoryStream();
        using (var w = XmlWriter.Create(ms, settings))
            new XDocument(new XDeclaration("1.0", "utf-8", null), envelope).Save(w);
        return ms.ToArray();
    }
}
