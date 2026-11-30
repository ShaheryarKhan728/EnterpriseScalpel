namespace Scalpel.Enterprise
{
    /// <summary>
    /// Answers "I'm changing these files/methods, which requirements should I retest?" from a
    /// completed analysis: every requirement whose commits touched the file (or method) is listed.
    /// </summary>
    public static class ImpactService
    {
        public const int MaxTargets = 20;
        public const int MaxTargetLength = 300;

        public static string? ValidateTargets(List<string>? targets)
        {
            var cleaned = targets?.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()).ToList() ?? new List<string>();
            if (cleaned.Count == 0)
                return "Enter at least one file or method you are changing.";
            if (cleaned.Count > MaxTargets)
                return $"At most {MaxTargets} files or methods can be checked at once.";
            if (cleaned.Any(t => t.Length > MaxTargetLength || t.Any(char.IsControl)))
                return "A file or method name is too long or contains invalid characters.";
            return null;
        }

        public static ImpactResponse FindImpact(
            AnalysisResult analysis,
            IEnumerable<string> targets,
            IReadOnlyDictionary<string, PMTicket>? tickets = null)
        {
            var targetResults = new List<ImpactTargetResult>();
            var unmatched = new List<string>();
            var allRequirements = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var rawTarget in targets.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()).Distinct())
            {
                var matches = new List<ImpactMatch>();
                var separator = rawTarget.IndexOf("::", StringComparison.Ordinal);

                if (separator >= 0)
                {
                    var filePart = NormalizePath(rawTarget.Substring(0, separator));
                    var methodPart = rawTarget.Substring(separator + 2).Trim();
                    foreach (var method in (analysis.MethodToRequirements ?? new Dictionary<string, MethodInfo>()).Values)
                    {
                        if (method.Requirements == null || method.Requirements.Count == 0) continue;
                        if (!string.Equals(method.MethodName, methodPart, StringComparison.OrdinalIgnoreCase)) continue;
                        if (filePart.Length > 0 && !PathMatches(method.FilePath, filePart)) continue;
                        matches.Add(new ImpactMatch(method.FilePath, method.MethodName, Sorted(method.Requirements)));
                    }
                }
                else
                {
                    var filePart = NormalizePath(rawTarget);
                    foreach (var (file, reqs) in analysis.FileToRequirements ?? new Dictionary<string, HashSet<string>>())
                    {
                        if (reqs.Count > 0 && PathMatches(file, filePart))
                        {
                            matches.Add(new ImpactMatch(file, null, Sorted(reqs)));
                        }
                    }
                }

                if (matches.Count == 0)
                {
                    unmatched.Add(rawTarget);
                    continue;
                }

                foreach (var match in matches)
                {
                    allRequirements.UnionWith(match.Requirements);
                }
                targetResults.Add(new ImpactTargetResult(rawTarget, matches.OrderBy(m => m.File, StringComparer.OrdinalIgnoreCase).ToList()));
            }

            var requirements = allRequirements
                .Select(id => new ImpactRequirement(id, tickets != null && tickets.TryGetValue(id, out var t) ? t.Url : null))
                .ToList();

            return new ImpactResponse(requirements, targetResults, unmatched);
        }

        /// <summary>
        /// Endpoints declared in the changed files or methods, with every call (from the API map) that
        /// reaches them. File targets match endpoints declared in that file; method targets
        /// ("File.cs::Get" or "::Get") match the endpoint whose handler is that method.
        /// </summary>
        public static IReadOnlyList<ImpactConsumer> FindConsumers(ApiMapResult apiMap, IEnumerable<string> targets)
        {
            var graph = apiMap.Graph;
            if (graph == null) return Array.Empty<ImpactConsumer>();

            var labels = graph.Nodes.ToDictionary(n => n.Id, n => n.Label, StringComparer.OrdinalIgnoreCase);
            string Label(string id) => labels.TryGetValue(id, out var l) ? l : id;
            var consumers = new List<ImpactConsumer>();

            foreach (var rawTarget in targets.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()).Distinct())
            {
                var separator = rawTarget.IndexOf("::", StringComparison.Ordinal);
                var filePart = NormalizePath(separator >= 0 ? rawTarget.Substring(0, separator) : rawTarget);
                var methodPart = separator >= 0 ? rawTarget.Substring(separator + 2).Trim() : null;

                foreach (var service in apiMap.Services)
                {
                    foreach (var endpoint in service.Endpoints)
                    {
                        // Targets may be repository-relative or prefixed with the repository name (as in reports)
                        var fileMatches = filePart.Length == 0 && methodPart != null ||
                                          PathMatches(endpoint.File, filePart) || PathMatches($"{service.Service}/{endpoint.File}", filePart);
                        if (!fileMatches) continue;
                        if (methodPart != null && !HandlerIs(endpoint.Handler, methodPart)) continue;

                        var callers = graph.Dependencies
                            .Where(d => d.Endpoint == endpoint && !d.From.Equals(d.To, StringComparison.OrdinalIgnoreCase))
                            .Select(d => new ImpactCaller(Label(d.From), d.Call.Caller, d.Call.File, d.Call.Line, d.Confidence))
                            .Distinct()
                            .ToList();
                        var node = graph.Dependencies.FirstOrDefault(d => d.Endpoint == endpoint)?.To
                                   ?? (endpoint.Project != null && graph.Nodes.Any(n => n.Id == $"{service.Service}/{endpoint.Project}")
                                       ? $"{service.Service}/{endpoint.Project}"
                                       : service.Service);

                        consumers.Add(new ImpactConsumer(rawTarget, $"{endpoint.HttpMethod} {endpoint.Route}", Label(node),
                            endpoint.Handler, endpoint.File, endpoint.Line, callers));
                    }
                }
            }

            return consumers
                .OrderByDescending(c => c.Callers.Count)
                .ThenBy(c => c.Endpoint, StringComparer.Ordinal)
                .ToList();
        }

        /// <summary>"OrdersController.Get" or "Handlers.Get" has method "Get".</summary>
        private static bool HandlerIs(string handler, string method) =>
            handler.Equals(method, StringComparison.OrdinalIgnoreCase) ||
            handler.EndsWith("." + method, StringComparison.OrdinalIgnoreCase);

        private static IReadOnlyList<string> Sorted(IEnumerable<string> reqs) =>
            reqs.OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToList();

        private static string NormalizePath(string path) =>
            path.Trim().Replace('\\', '/').TrimStart('.', '/').TrimEnd('/');

        /// <summary>
        /// Matches a full path, or a trailing part of it on a folder boundary:
        /// "PaymentService.cs" and "Services/PaymentService.cs" both match "repo/src/Services/PaymentService.cs".
        /// </summary>
        private static bool PathMatches(string candidate, string query)
        {
            if (query.Length == 0) return false;
            var normalized = candidate.Replace('\\', '/');
            return normalized.Equals(query, StringComparison.OrdinalIgnoreCase)
                   || normalized.EndsWith("/" + query, StringComparison.OrdinalIgnoreCase);
        }
    }
}
