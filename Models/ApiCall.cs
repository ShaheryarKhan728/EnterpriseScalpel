namespace TraceMatrix
{
    /// <summary>
    /// An outgoing HTTP call a service makes (consumer side of the API dependency map).
    /// </summary>
    /// <param name="Service">Repository / service that makes the call.</param>
    /// <param name="HttpMethod">GET, POST, ... or ANY when the method could not be determined.</param>
    /// <param name="Path">Request path template, e.g. "/api/orders/{id}" (query string removed). Null when unresolved.</param>
    /// <param name="NormalizedPath">Lower-case path with parameters replaced by "{}", for matching endpoints. Null when unresolved.</param>
    /// <param name="BaseAddress">Base address of the client, e.g. "https://orders.internal" or "https+http://catalog-api". Null when unknown.</param>
    /// <param name="TargetHost">Host part of the base address ("catalog-api"), used to identify the target service. Null when unknown.</param>
    /// <param name="BaseAddressSource">Where the base address came from (registration, config key, literal), or why it is unknown.</param>
    /// <param name="Kind">"httpclient" or "refit".</param>
    /// <param name="Client">Typed client class, named client ("'orders'"), Refit interface, or "HttpClient".</param>
    /// <param name="Caller">Class.Method that makes the call.</param>
    /// <param name="File">Repository-relative source file.</param>
    /// <param name="Line">1-based line of the call.</param>
    /// <param name="Resolution">"resolved" (path and target known), "partial" (path known, target unknown) or "unresolved".</param>
    /// <param name="Note">Explanation when not fully resolved.</param>
    public sealed record ApiCall(
        string Service,
        string HttpMethod,
        string? Path,
        string? NormalizedPath,
        string? BaseAddress,
        string? TargetHost,
        string BaseAddressSource,
        string Kind,
        string Client,
        string Caller,
        string File,
        int Line,
        string Resolution,
        string? Note)
    {
        /// <summary>The .NET project (folder with a .csproj) the call is made from, when known.</summary>
        public string? Project { get; init; }
    }

    public static class CallResolution
    {
        public const string Resolved = "resolved";
        public const string Partial = "partial";
        public const string Unresolved = "unresolved";
    }

    /// <summary>Endpoints a service exposes and the HTTP calls it makes.</summary>
    public sealed record ServiceApiMap(string Service, IReadOnlyList<ApiEndpoint> Endpoints, IReadOnlyList<ApiCall> Calls);

    /// <summary>API map for several services. Warnings are endpoints whose route could not be resolved.</summary>
    public sealed record ApiMapResult(IReadOnlyList<ServiceApiMap> Services, IReadOnlyList<RouteWarning> Warnings)
    {
        /// <summary>Calls matched to the endpoints they reach (phase 3).</summary>
        public ApiDependencyGraph? Graph { get; init; }
    }

    public static class MatchConfidence
    {
        /// <summary>The call's base address names the service, and the route matches there.</summary>
        public const string Exact = "exact";
        /// <summary>The route matches, but the target service is inferred from the path alone.</summary>
        public const string Probable = "probable";
    }

    public static class UnmatchedReason
    {
        public const string Unresolved = "unresolved";
        public const string NoEndpoint = "no-endpoint";
        public const string External = "external";
    }

    /// <summary>
    /// A node in the dependency graph: a service (repository), or one project of a repository that
    /// contains several projects with endpoints or calls (e.g. "eShop/Catalog.API").
    /// </summary>
    public sealed record ApiGraphNode(string Id, string Service, string? Project, string Label, int Endpoints, int Calls);

    /// <summary>One outgoing call matched to the endpoint it reaches.</summary>
    public sealed record ApiDependency(
        string From,
        string To,
        string Confidence,
        string Reason,
        ApiCall Call,
        ApiEndpoint Endpoint);

    /// <summary>A call that could not be connected to an analysed endpoint, and why.</summary>
    public sealed record UnmatchedCall(string From, string Category, string Reason, ApiCall Call);

    /// <summary>Calls from one node to another, aggregated.</summary>
    public sealed record ApiGraphEdge(string From, string To, int Calls, int Exact, int Probable, IReadOnlyList<string> Routes);

    public sealed record ApiDependencyGraph(
        IReadOnlyList<ApiGraphNode> Nodes,
        IReadOnlyList<ApiGraphEdge> Edges,
        IReadOnlyList<ApiDependency> Dependencies,
        IReadOnlyList<UnmatchedCall> Unmatched)
    {
        /// <summary>Pairs of nodes that call each other (A -> B and B -> A).</summary>
        public IReadOnlyList<ApiTwoWayDependency> TwoWay { get; init; } = Array.Empty<ApiTwoWayDependency>();

        /// <summary>Dependency cycles of three or more nodes, each listed once, starting at its alphabetically first node.</summary>
        public IReadOnlyList<IReadOnlyList<string>> Cycles { get; init; } = Array.Empty<IReadOnlyList<string>>();

        /// <summary>How tangled each node is: how many other nodes call it and how many it calls.</summary>
        public IReadOnlyList<ApiCoupling> Coupling { get; init; } = Array.Empty<ApiCoupling>();
    }

    public sealed record ApiTwoWayDependency(string A, string B);

    /// <summary>CalledBy: distinct nodes that call this one (risk of changing it). Calls: distinct nodes it calls (fragility).</summary>
    public sealed record ApiCoupling(string Node, int CalledBy, int Calls);
}
