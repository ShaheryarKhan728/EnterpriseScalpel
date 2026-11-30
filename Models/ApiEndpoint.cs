namespace Scalpel.Enterprise
{
    /// <summary>An HTTP endpoint a service exposes (provider side of the API dependency map).</summary>
    /// <param name="Service">Repository / service name.</param>
    /// <param name="HttpMethod">GET, POST, ... or ANY when the endpoint accepts every verb.</param>
    /// <param name="Route">Route template as declared, combined with prefixes, e.g. "/api/orders/{id:int}".</param>
    /// <param name="NormalizedRoute">Lower-case route with parameters replaced by "{}" (catch-all "{**}"), used for matching calls.</param>
    /// <param name="Kind">"controller", "minimal" or "conventional".</param>
    /// <param name="Handler">Controller.Action, a method name, or "lambda".</param>
    /// <param name="File">Repository-relative source file.</param>
    /// <param name="Line">1-based line of the action or Map* call.</param>
    public sealed record ApiEndpoint(
        string Service,
        string HttpMethod,
        string Route,
        string NormalizedRoute,
        string Kind,
        string Handler,
        string File,
        int Line)
    {
        /// <summary>The .NET project (folder with a .csproj) the endpoint is declared in, when known.</summary>
        public string? Project { get; init; }
    }

    /// <summary>Something that looks like an endpoint but whose route could not be determined statically.</summary>
    public sealed record RouteWarning(string Service, string File, int Line, string Message);

    public sealed record ServiceEndpoints(string Service, IReadOnlyList<ApiEndpoint> Endpoints);

    public sealed record RouteMapResult(IReadOnlyList<ServiceEndpoints> Services, IReadOnlyList<RouteWarning> Warnings);
}
