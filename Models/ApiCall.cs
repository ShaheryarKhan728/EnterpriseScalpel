namespace Scalpel.Enterprise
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
        string? Note);

    public static class CallResolution
    {
        public const string Resolved = "resolved";
        public const string Partial = "partial";
        public const string Unresolved = "unresolved";
    }

    /// <summary>Endpoints a service exposes and the HTTP calls it makes.</summary>
    public sealed record ServiceApiMap(string Service, IReadOnlyList<ApiEndpoint> Endpoints, IReadOnlyList<ApiCall> Calls);

    /// <summary>API map for several services. Warnings are endpoints whose route could not be resolved.</summary>
    public sealed record ApiMapResult(IReadOnlyList<ServiceApiMap> Services, IReadOnlyList<RouteWarning> Warnings);
}
