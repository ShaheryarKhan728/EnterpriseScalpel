using System.Text;

namespace Scalpel.Enterprise
{
    /// <summary>Helpers for combining and normalising ASP.NET Core route templates.</summary>
    public static class RouteTemplate
    {
        /// <summary>Joins route parts with single slashes. A part starting with "/" or "~/" resets the route (absolute).</summary>
        public static string Combine(params string?[] parts)
        {
            var result = "";
            foreach (var raw in parts)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                var part = raw.Trim();
                if (part.StartsWith("~/"))
                {
                    result = part.Substring(1);
                    continue;
                }
                result = result.Length == 0 ? part : result.TrimEnd('/') + "/" + part.TrimStart('/');
            }
            return Clean(result);
        }

        /// <summary>Leading slash, no duplicate or trailing slashes, query string removed.</summary>
        public static string Clean(string route)
        {
            var r = (route ?? "").Trim().Replace('\\', '/');
            var query = r.IndexOf('?');
            // '?' inside a parameter ({id?}) marks an optional parameter, not a query string
            if (query >= 0 && !IsInsideBraces(r, query)) r = r.Substring(0, query);
            while (r.Contains("//")) r = r.Replace("//", "/");
            if (!r.StartsWith("/")) r = "/" + r;
            if (r.Length > 1) r = r.TrimEnd('/');
            return r;
        }

        /// <summary>
        /// Lower-cases literal segments and replaces parameters with "{}" (catch-all "{**}"), so
        /// "/Api/Orders/{id:int}" and "/api/orders/{orderId}" normalise to the same "/api/orders/{}".
        /// </summary>
        public static string Normalize(string route)
        {
            var cleaned = Clean(route);
            var sb = new StringBuilder();
            var i = 0;
            while (i < cleaned.Length)
            {
                var c = cleaned[i];
                if (c == '{')
                {
                    var end = FindClosingBrace(cleaned, i);
                    var inner = cleaned.Substring(i + 1, end - i - 1);
                    sb.Append(inner.StartsWith("*") ? "{**}" : "{}");
                    i = end + 1;
                }
                else
                {
                    sb.Append(char.ToLowerInvariant(c));
                    i++;
                }
            }
            return sb.ToString();
        }

        private static int FindClosingBrace(string s, int open)
        {
            var depth = 0;
            for (var i = open; i < s.Length; i++)
            {
                if (s[i] == '{') depth++;
                else if (s[i] == '}' && --depth == 0) return i;
            }
            return s.Length - 1;
        }

        private static bool IsInsideBraces(string s, int index)
        {
            var depth = 0;
            for (var i = 0; i < index; i++)
            {
                if (s[i] == '{') depth++;
                else if (s[i] == '}') depth--;
            }
            return depth > 0;
        }
    }
}
