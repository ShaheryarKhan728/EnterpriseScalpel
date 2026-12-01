namespace TraceMatrix
{
    /// <summary>
    /// Phase 3 of the API dependency map: connects each outgoing call (phase 2) to the endpoint it
    /// reaches (phase 1), and builds the service dependency graph.
    ///
    /// Matching is on the request path first: literal segments must be equal, a route parameter
    /// matches any segment, optional parameters may be missing and a catch-all takes the rest. The
    /// HTTP method must agree unless either side is ANY. The base address only confirms or
    /// disambiguates: when its host names the service whose route matched, the match is "exact";
    /// otherwise it is "probable". Calls that cannot be connected are listed with the reason.
    /// </summary>
    public static class DependencyMatcher
    {
        private const int MaxSuffixPrefix = 2;

        private static readonly HashSet<string> GenericHostLabels = new(StringComparer.OrdinalIgnoreCase)
        {
            "api", "www", "internal", "local", "localhost", "svc", "cluster", "default", "com", "net", "org", "io",
            "dev", "app", "cloud", "co", "ai", "azurewebsites", "azure", "amazonaws", "herokuapp"
        };

        private static readonly HashSet<string> PublicTlds = new(StringComparer.OrdinalIgnoreCase)
        {
            "com", "net", "org", "io", "dev", "app", "co", "cloud", "ai", "biz", "info", "me", "us", "eu", "uk", "de", "pk", "in"
        };

        private sealed record Segment(string Value, bool IsParameter, bool IsOptional, bool IsCatchAll);

        private sealed record NodedEndpoint(string Node, ApiEndpoint Endpoint, Segment[] Segments);

        private sealed record Candidate(NodedEndpoint Target, int Score, bool Suffix);

        public static ApiDependencyGraph Build(IReadOnlyList<ServiceApiMap> services)
        {
            // Repositories whose endpoints and calls span several .NET projects get one node per project.
            var multiProject = services.ToDictionary(
                s => s.Service,
                s => s.Endpoints.Select(e => e.Project).Concat(s.Calls.Select(c => c.Project)).Where(p => p != null).Distinct().Count() > 1,
                StringComparer.OrdinalIgnoreCase);

            string NodeOf(string service, string? project) =>
                multiProject.TryGetValue(service, out var multi) && multi && project != null ? $"{service}/{project}" : service;

            var endpoints = services
                .SelectMany(s => s.Endpoints.Select(e => new NodedEndpoint(NodeOf(s.Service, e.Project), e, ParseRoute(e.Route))))
                .ToList();

            // Nodes and the names a base-address host can use for them
            var nodes = new Dictionary<string, (string service, string? project, int endpoints, int calls)>(StringComparer.OrdinalIgnoreCase);
            foreach (var s in services)
            {
                foreach (var e in s.Endpoints) Count(NodeOf(s.Service, e.Project), s.Service, multiProject[s.Service] ? e.Project : null, endpoint: true);
                foreach (var c in s.Calls) Count(NodeOf(s.Service, c.Project), s.Service, multiProject[s.Service] ? c.Project : null, endpoint: false);
            }

            void Count(string id, string service, string? project, bool endpoint)
            {
                nodes.TryGetValue(id, out var n);
                nodes[id] = (service, project, n.endpoints + (endpoint ? 1 : 0), n.calls + (endpoint ? 0 : 1));
            }

            // Names a host can use for a node: the service (repository) name and, for a node that stands for a
            // whole repository, the names of the .NET projects inside it (a repo "EnterpriseScalpel" holding
            // "TraceMatrix.csproj" is reachable as host "tracematrix").
            var projectsOfService = services.ToDictionary(
                s => s.Service,
                s => s.Endpoints.Select(e => e.Project).Concat(s.Calls.Select(c => c.Project)).Where(p => p != null).Select(p => p!).Distinct().ToList(),
                StringComparer.OrdinalIgnoreCase);
            var hostKeys = nodes.Keys.ToDictionary(
                id => id,
                id =>
                {
                    var (service, project, _, _) = nodes[id];
                    var names = new List<string> { service };
                    if (project != null) names.Add(project);
                    else if (projectsOfService.TryGetValue(service, out var projects)) names.AddRange(projects);
                    return names.SelectMany(NameKeys).ToHashSet();
                },
                StringComparer.OrdinalIgnoreCase);

            var dependencies = new List<ApiDependency>();
            var unmatched = new List<UnmatchedCall>();

            foreach (var service in services)
            {
                foreach (var call in service.Calls)
                {
                    var from = NodeOf(service.Service, call.Project);

                    if (call.NormalizedPath == null)
                    {
                        unmatched.Add(new UnmatchedCall(from, UnmatchedReason.Unresolved, call.Note ?? "The URL is only known at runtime.", call));
                        continue;
                    }

                    var callSegments = call.NormalizedPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
                    var hostNode = NodeForHost(call.TargetHost, hostKeys);
                    var full = endpoints
                        .Where(e => MethodsMatch(call.HttpMethod, e.Endpoint.HttpMethod))
                        .Select(e => (e, score: MatchScore(callSegments, e.Segments)))
                        .Where(x => x.score >= 0)
                        .Select(x => new Candidate(x.e, x.score * 10 + (call.HttpMethod == x.e.Endpoint.HttpMethod ? 1 : 0), Suffix: false))
                        .ToList();

                    // 1. The host names a service and the route matches there: exact
                    if (hostNode != null)
                    {
                        var inHost = Best(full.Where(c => c.Target.Node.Equals(hostNode, StringComparison.OrdinalIgnoreCase)));
                        if (inHost.Count > 0)
                        {
                            dependencies.Add(new ApiDependency(from, inHost[0].Target.Node, MatchConfidence.Exact,
                                $"The base address host \"{call.TargetHost}\" is {nodes[hostNode].project ?? nodes[hostNode].service}, and the route matches there.",
                                call, inHost[0].Target.Endpoint));
                            continue;
                        }
                    }
                    else if (IsExternalHost(call.TargetHost))
                    {
                        unmatched.Add(new UnmatchedCall(from, UnmatchedReason.External,
                            $"\"{call.TargetHost}\" is not one of the analysed services (an external API?).", call));
                        continue;
                    }

                    // 2. Path only (the host is unknown, not recognised, or has no matching route).
                    //    A path with no fixed part ("/" or "/{uri}/{id}") would match almost anything: don't guess.
                    if (!callSegments.Any(s => s != "{}" && s != "{**}"))
                    {
                        unmatched.Add(new UnmatchedCall(from, UnmatchedReason.NoEndpoint,
                            $"The path {call.Path} has no fixed part to match on, and the target service is not known.", call));
                        continue;
                    }

                    var best = Best(full);
                    var suffix = false;
                    if (best.Count == 0 && hostNode == null && callSegments.Any(s => s != "{}" && s != "{**}"))
                    {
                        // The base address may add a prefix: "/catalog-items" on ".../api/" reaches "/api/catalog-items"
                        best = Best(endpoints
                            .Where(e => MethodsMatch(call.HttpMethod, e.Endpoint.HttpMethod))
                            .Select(e => (e, score: SuffixScore(callSegments, e.Segments)))
                            .Where(x => x.score >= 0)
                            .Select(x => new Candidate(x.e, x.score * 10 + (call.HttpMethod == x.e.Endpoint.HttpMethod ? 1 : 0), Suffix: true)));
                        suffix = best.Count > 0;
                    }

                    if (best.Count == 0)
                    {
                        var why = hostNode != null
                            ? $"The base address points to {nodes[hostNode].project ?? nodes[hostNode].service}, but no analysed endpoint matches {call.HttpMethod} {call.Path}."
                            : $"No analysed service exposes {call.HttpMethod} {call.Path}.";
                        unmatched.Add(new UnmatchedCall(from, UnmatchedReason.NoEndpoint, why, call));
                        continue;
                    }

                    // Several services expose the same route: one probable edge to each
                    var targets = best.GroupBy(c => c.Target.Node, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
                    foreach (var target in targets)
                    {
                        var reason = targets.Count > 1
                            ? $"Matched on the path, but {targets.Count} services expose this route."
                            : suffix
                                ? "Matched the end of the route; the base address probably adds the beginning (e.g. /api)."
                                : hostNode != null
                                    ? $"The base address points to {nodes[hostNode].project ?? nodes[hostNode].service}, which has no matching route; matched on the path instead."
                                    : call.TargetHost != null
                                        ? $"Matched on the path; the host \"{call.TargetHost}\" is not recognised as one of the services."
                                        : "Matched on the path; the call's target service is not known.";
                        dependencies.Add(new ApiDependency(from, target.Target.Node, MatchConfidence.Probable, reason, call, target.Target.Endpoint));
                    }
                }
            }

            var edges = dependencies
                .Where(d => !d.From.Equals(d.To, StringComparison.OrdinalIgnoreCase))
                .GroupBy(d => (d.From, d.To))
                .Select(g => new ApiGraphEdge(
                    g.Key.From,
                    g.Key.To,
                    g.Count(),
                    g.Count(d => d.Confidence == MatchConfidence.Exact),
                    g.Count(d => d.Confidence == MatchConfidence.Probable),
                    g.Select(d => $"{d.Endpoint.HttpMethod} {d.Endpoint.Route}").Distinct().OrderBy(r => r, StringComparer.Ordinal).ToList()))
                .OrderBy(e => e.From, StringComparer.OrdinalIgnoreCase)
                .ThenBy(e => e.To, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var graphNodes = nodes
                .Select(n => new ApiGraphNode(n.Key, n.Value.service, n.Value.project,
                    n.Value.project != null ? $"{n.Value.project} ({n.Value.service})" : n.Value.service,
                    n.Value.endpoints, n.Value.calls))
                .OrderBy(n => n.Id, StringComparer.OrdinalIgnoreCase)
                .ToList();

            return new ApiDependencyGraph(graphNodes, edges, dependencies, unmatched)
            {
                TwoWay = FindTwoWay(edges),
                Cycles = FindCycles(edges),
                Coupling = graphNodes
                    .Select(n => new ApiCoupling(n.Id,
                        edges.Where(e => e.To.Equals(n.Id, StringComparison.OrdinalIgnoreCase)).Select(e => e.From).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                        edges.Where(e => e.From.Equals(n.Id, StringComparison.OrdinalIgnoreCase)).Select(e => e.To).Distinct(StringComparer.OrdinalIgnoreCase).Count()))
                    .Where(c => c.CalledBy + c.Calls > 0)
                    .OrderByDescending(c => c.CalledBy + c.Calls)
                    .ThenByDescending(c => c.CalledBy)
                    .ThenBy(c => c.Node, StringComparer.OrdinalIgnoreCase)
                    .ToList()
            };
        }

        // ------------------------------------------------------------------ tangling

        private const int MaxCycleLength = 8;
        private const int MaxCycles = 50;

        private static IReadOnlyList<ApiTwoWayDependency> FindTwoWay(IReadOnlyList<ApiGraphEdge> edges)
        {
            var links = edges.Select(e => (e.From, e.To)).ToHashSet();
            return edges
                .Where(e => string.Compare(e.From, e.To, StringComparison.OrdinalIgnoreCase) < 0 && links.Contains((e.To, e.From)))
                .Select(e => new ApiTwoWayDependency(e.From, e.To))
                .ToList();
        }

        /// <summary>
        /// Elementary cycles of length 3..8 (two-node cycles are reported as two-way dependencies). Each cycle
        /// is found once, from its smallest node, and the search stops after 50 cycles.
        /// </summary>
        private static IReadOnlyList<IReadOnlyList<string>> FindCycles(IReadOnlyList<ApiGraphEdge> edges)
        {
            var next = edges.GroupBy(e => e.From, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Select(e => e.To).OrderBy(t => t, StringComparer.OrdinalIgnoreCase).ToList(), StringComparer.OrdinalIgnoreCase);
            var nodes = edges.SelectMany(e => new[] { e.From, e.To }).Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
            var cycles = new List<IReadOnlyList<string>>();

            foreach (var start in nodes)
            {
                var path = new List<string> { start };
                var onPath = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { start };

                void Walk(string node)
                {
                    if (cycles.Count >= MaxCycles || !next.TryGetValue(node, out var targets)) return;
                    foreach (var target in targets)
                    {
                        if (target.Equals(start, StringComparison.OrdinalIgnoreCase))
                        {
                            if (path.Count >= 3) cycles.Add(path.ToList());
                            continue;
                        }
                        // Only visit nodes "after" the start, so each cycle is found once (from its smallest node)
                        if (onPath.Contains(target) || path.Count >= MaxCycleLength ||
                            string.Compare(target, start, StringComparison.OrdinalIgnoreCase) < 0) continue;
                        path.Add(target);
                        onPath.Add(target);
                        Walk(target);
                        path.RemoveAt(path.Count - 1);
                        onPath.Remove(target);
                    }
                }

                Walk(start);
                if (cycles.Count >= MaxCycles) break;
            }
            return cycles;
        }

        // ------------------------------------------------------------------ path matching

        private static Segment[] ParseRoute(string route) =>
            RouteTemplate.Clean(route).Split('/', StringSplitOptions.RemoveEmptyEntries)
                .Select(s =>
                {
                    if (!s.StartsWith("{", StringComparison.Ordinal)) return new Segment(s.ToLowerInvariant(), false, false, false);
                    var inner = s.Trim('{', '}');
                    return new Segment("{}", true, inner.EndsWith("?") || inner.Contains('='), inner.StartsWith("*"));
                })
                .ToArray();

        /// <summary>Number of literal segments matched, or -1 when the call path does not match the route.</summary>
        private static int MatchScore(IReadOnlyList<string> call, IReadOnlyList<Segment> route)
        {
            var literals = 0;
            var j = 0;
            for (var i = 0; i < route.Count; i++)
            {
                var segment = route[i];
                if (segment.IsCatchAll) return literals;
                if (j >= call.Count)
                {
                    // Only optional parameters may be left over
                    return route.Skip(i).All(s => s.IsOptional) ? literals : -1;
                }
                if (segment.IsParameter)
                {
                    j++;
                    continue;
                }
                if (!call[j].Equals(segment.Value, StringComparison.Ordinal)) return -1;
                literals++;
                j++;
            }
            return j == call.Count ? literals : -1;
        }

        /// <summary>Like <see cref="MatchScore"/>, but the route may start with up to two extra literal segments.</summary>
        private static int SuffixScore(IReadOnlyList<string> call, Segment[] route)
        {
            for (var skip = 1; skip <= MaxSuffixPrefix && skip < route.Length; skip++)
            {
                if (route.Take(skip).Any(s => s.IsParameter)) return -1;
                var score = MatchScore(call, route.Skip(skip).ToArray());
                if (score > 0) return score;
            }
            return -1;
        }

        private static List<Candidate> Best(IEnumerable<Candidate> candidates)
        {
            var list = candidates.ToList();
            if (list.Count == 0) return list;
            var top = list.Max(c => c.Score);
            return list.Where(c => c.Score == top).ToList();
        }

        private static bool MethodsMatch(string call, string endpoint) =>
            call == "ANY" || endpoint == "ANY" || string.Equals(call, endpoint, StringComparison.OrdinalIgnoreCase);

        // ------------------------------------------------------------------ hosts

        /// <summary>"Catalog.API" -> {"catalogapi", "catalog"}; "orders-service" -> {"ordersservice", "orders"}.</summary>
        internal static IEnumerable<string> NameKeys(string name)
        {
            var key = new string(name.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
            if (key.Length == 0) yield break;
            yield return key;
            foreach (var suffix in new[] { "api", "service", "svc", "server" })
            {
                if (key.Length > suffix.Length + 1 && key.EndsWith(suffix, StringComparison.Ordinal))
                {
                    yield return key.Substring(0, key.Length - suffix.Length);
                }
            }
        }

        /// <summary>The node a base-address host refers to: "catalog-api" -> Catalog.API, "orders.internal" -> orders.</summary>
        private static string? NodeForHost(string? host, Dictionary<string, HashSet<string>> hostKeys)
        {
            if (string.IsNullOrWhiteSpace(host) || IsLocalHost(host)) return null;

            var candidates = new List<string> { host };
            candidates.AddRange(host.Split('.').Where(l => !GenericHostLabels.Contains(l)));

            string? best = null;
            var bestLength = 0;
            foreach (var candidate in candidates)
            {
                foreach (var key in NameKeys(candidate))
                {
                    foreach (var (node, keys) in hostKeys)
                    {
                        if (keys.Contains(key) && key.Length > bestLength)
                        {
                            best = node;
                            bestLength = key.Length;
                        }
                    }
                }
            }
            return best;
        }

        private static bool IsLocalHost(string host) =>
            host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("host.docker.internal", StringComparison.OrdinalIgnoreCase) ||
            System.Net.IPAddress.TryParse(host, out _);

        /// <summary>A public internet host (api.stripe.com), as opposed to an internal service name.</summary>
        private static bool IsExternalHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host) || IsLocalHost(host)) return false;
            var labels = host.Split('.');
            if (labels.Length < 2) return false;
            var tld = labels[^1];
            if (host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".svc", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".cluster.local", StringComparison.OrdinalIgnoreCase))
                return false;
            return PublicTlds.Contains(tld);
        }
    }
}
