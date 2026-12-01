using TraceMatrix;
using Xunit;

namespace TraceMatrix.Tests;

public class DependencyMatcherTests
{
    private static ApiEndpoint Ep(string service, string method, string route, string? project = null, string handler = "H.Action") =>
        new(service, method, route, RouteTemplate.Normalize(route), "controller", handler, "Api.cs", 1) { Project = project };

    private static ApiCall Call(string service, string method, string? path, string? host = null, string? project = null, string caller = "Client.Call") =>
        new(service, method, path, path == null ? null : RouteTemplate.Normalize(path),
            host == null ? null : "https://" + host, host, host == null ? "unknown" : "literal", "httpclient", "Client", caller, "Client.cs", 1,
            path == null ? CallResolution.Unresolved : host == null ? CallResolution.Partial : CallResolution.Resolved,
            path == null ? "URL comes from url." : null) { Project = project };

    private static ServiceApiMap Svc(string name, IEnumerable<ApiEndpoint>? endpoints = null, IEnumerable<ApiCall>? calls = null) =>
        new(name, (endpoints ?? Array.Empty<ApiEndpoint>()).ToList(), (calls ?? Array.Empty<ApiCall>()).ToList());

    private static ApiDependency Single(ApiDependencyGraph g) => Assert.Single(g.Dependencies);

    // ------------------------------------------------------------------ exact / probable

    [Fact]
    public void Host_naming_the_service_with_a_matching_route_is_exact()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders/{id:int}") }),
            Svc("web", calls: new[] { Call("web", "GET", "/api/orders/{id}", host: "orders.internal") }),
        });

        var d = Single(g);
        Assert.Equal(("web", "orders", MatchConfidence.Exact), (d.From, d.To, d.Confidence));
        Assert.Contains("orders.internal", d.Reason);
        var edge = Assert.Single(g.Edges);
        Assert.Equal((1, 1, 0), (edge.Calls, edge.Exact, edge.Probable));
        Assert.Equal(new[] { "GET /api/orders/{id:int}" }, edge.Routes);
    }

    [Fact]
    public void Unknown_target_is_matched_on_the_path_as_probable()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "POST", "/api/orders") }),
            Svc("web", calls: new[] { Call("web", "POST", "/api/orders") }),
        });

        var d = Single(g);
        Assert.Equal(("orders", MatchConfidence.Probable), (d.To, d.Confidence));
        Assert.Contains("not known", d.Reason);
    }

    [Fact]
    public void Host_that_matches_no_service_still_connects_on_the_path()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders") }),
            Svc("web", calls: new[] { Call("web", "GET", "/api/orders", host: "10.0.0.5") }),
        });

        Assert.Equal(MatchConfidence.Probable, Single(g).Confidence);
    }

    [Fact]
    public void Host_pointing_to_a_service_without_the_route_falls_back_to_the_path_or_reports_it()
    {
        var withFallback = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders") }),
            Svc("billing", new[] { Ep("billing", "GET", "/api/invoices") }),
            Svc("web", calls: new[] { Call("web", "GET", "/api/invoices", host: "orders.internal") }),
        });
        var d = Single(withFallback);
        Assert.Equal(("billing", MatchConfidence.Probable), (d.To, d.Confidence));
        Assert.Contains("no matching route", d.Reason);

        var none = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders") }),
            Svc("web", calls: new[] { Call("web", "GET", "/api/refunds", host: "orders.internal") }),
        });
        var u = Assert.Single(none.Unmatched);
        Assert.Equal(UnmatchedReason.NoEndpoint, u.Category);
        Assert.Contains("points to orders", u.Reason);
    }

    // ------------------------------------------------------------------ path rules

    [Fact]
    public void Most_specific_route_wins()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "POST", "/api/orders/{id}", handler: "Generic"), Ep("orders", "POST", "/api/orders/draft", handler: "Draft") }),
            Svc("web", calls: new[] { Call("web", "POST", "/api/orders/draft") }),
        });

        Assert.Equal("Draft", Single(g).Endpoint.Handler);
    }

    [Fact]
    public void Method_must_match_unless_either_side_is_ANY()
    {
        var mismatch = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders/{id}") }),
            Svc("web", calls: new[] { Call("web", "DELETE", "/api/orders/{id}") }),
        });
        Assert.Empty(mismatch.Dependencies);
        Assert.Equal(UnmatchedReason.NoEndpoint, Assert.Single(mismatch.Unmatched).Category);

        var anyEndpoint = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "ANY", "/api/orders/ping") }),
            Svc("web", calls: new[] { Call("web", "PUT", "/api/orders/ping"), Call("web", "ANY", "/api/orders/ping") }),
        });
        Assert.Equal(2, anyEndpoint.Dependencies.Count);
    }

    [Fact]
    public void Literal_call_segments_match_parameters_but_parameters_do_not_match_literals()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders/{id}/lines"), Ep("orders", "GET", "/api/orders/summary") }),
            Svc("web", calls: new[] { Call("web", "GET", "/api/orders/42/lines"), Call("web", "GET", "/api/orders/{x}") }),
        });

        Assert.Equal("/api/orders/{id}/lines", Single(g).Endpoint.Route);
        Assert.Equal(UnmatchedReason.NoEndpoint, Assert.Single(g.Unmatched).Category);
    }

    [Fact]
    public void Optional_parameters_may_be_missing_and_catch_all_takes_the_rest()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("identity", new[] { Ep("identity", "GET", "/Account/Login/{id?}"), Ep("identity", "GET", "/files/{**path}") }),
            Svc("web", calls: new[] { Call("web", "GET", "/account/login"), Call("web", "GET", "/files/2024/report.pdf") }),
        });

        Assert.Equal(2, g.Dependencies.Count);
        Assert.Empty(g.Unmatched);
    }

    [Fact]
    public void Suffix_match_when_the_base_address_adds_a_prefix()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("publicapi", new[] { Ep("publicapi", "GET", "/api/catalog-items") }),
            Svc("web", calls: new[] { Call("web", "GET", "/catalog-items") }),
        });

        var d = Single(g);
        Assert.Equal(MatchConfidence.Probable, d.Confidence);
        Assert.Contains("end of the route", d.Reason);
    }

    [Fact]
    public void Same_route_in_several_services_gives_a_probable_edge_to_each()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/health") }),
            Svc("billing", new[] { Ep("billing", "GET", "/health") }),
            Svc("web", calls: new[] { Call("web", "GET", "/health") }),
        });

        Assert.Equal(new[] { "billing", "orders" }, g.Dependencies.Select(d => d.To).OrderBy(t => t));
        Assert.All(g.Dependencies, d => Assert.Contains("2 services", d.Reason));
    }

    [Fact]
    public void Paths_without_a_fixed_part_are_not_matched_on_the_path_alone()
    {
        // eShopOnWeb's health check calls its own home page "/": it must not link to another repo's "/"
        var g = DependencyMatcher.Build(new[]
        {
            Svc("other", new[] { Ep("other", "GET", "/"), Ep("other", "DELETE", "/{area}/{id}") }),
            Svc("web", calls: new[] { Call("web", "GET", "/"), Call("web", "DELETE", "/{uri}/{id}") }),
        });

        Assert.Empty(g.Dependencies);
        Assert.All(g.Unmatched, u => Assert.Contains("no fixed part", u.Reason));

        // ...but a host that names the service still confirms it
        var exact = DependencyMatcher.Build(new[]
        {
            Svc("other", new[] { Ep("other", "GET", "/") }),
            Svc("web", calls: new[] { Call("web", "GET", "/", host: "other.internal") }),
        });
        Assert.Equal(MatchConfidence.Exact, Single(exact).Confidence);
    }

    // ------------------------------------------------------------------ unmatched

    [Fact]
    public void External_hosts_and_unresolved_calls_are_listed_as_unmatched()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("payments", new[] { Ep("payments", "POST", "/v1/charges") }),
            Svc("web", calls: new[]
            {
                Call("web", "POST", "/v1/charges", host: "api.stripe.com"),
                Call("web", "GET", null),
            }),
        });

        Assert.Empty(g.Dependencies);
        Assert.Equal(new[] { UnmatchedReason.External, UnmatchedReason.Unresolved }, g.Unmatched.Select(u => u.Category).OrderBy(c => c));
        Assert.Contains("api.stripe.com", g.Unmatched.Single(u => u.Category == UnmatchedReason.External).Reason);
    }

    // ------------------------------------------------------------------ graph

    [Fact]
    public void Repository_with_several_projects_gets_one_node_per_project()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("eShop",
                new[] { Ep("eShop", "GET", "/api/catalog/items", project: "Catalog.API"), Ep("eShop", "GET", "/api/orders", project: "Ordering.API") },
                new[] { Call("eShop", "GET", "/api/catalog/items", host: "catalog-api", project: "WebApp") }),
        });

        Assert.Equal(new[] { "eShop/Catalog.API", "eShop/Ordering.API", "eShop/WebApp" }, g.Nodes.Select(n => n.Id));
        Assert.Equal("Catalog.API (eShop)", g.Nodes.First().Label);
        var d = Single(g);
        Assert.Equal(("eShop/WebApp", "eShop/Catalog.API", MatchConfidence.Exact), (d.From, d.To, d.Confidence));
        Assert.Equal(("eShop/WebApp", "eShop/Catalog.API"), (Assert.Single(g.Edges).From, g.Edges[0].To));
    }

    [Fact]
    public void Host_can_name_the_project_inside_a_repository_with_a_different_name()
    {
        // Repository folder "EnterpriseScalpel" holds TraceMatrix.csproj; callers use host "tracematrix"
        var g = DependencyMatcher.Build(new[]
        {
            Svc("EnterpriseScalpel", new[] { Ep("EnterpriseScalpel", "GET", "/api/health", project: "TraceMatrix") }),
            Svc("release-dashboard", calls: new[] { Call("release-dashboard", "GET", "/api/health", host: "tracematrix", project: "ReleaseDashboard") }),
        });

        var d = Single(g);
        Assert.Equal(("EnterpriseScalpel", MatchConfidence.Exact), (d.To, d.Confidence));
    }

    [Fact]
    public void Calls_to_the_same_node_are_dependencies_but_not_graph_edges()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("web", new[] { Ep("web", "GET", "/api/ping") }, new[] { Call("web", "GET", "/api/ping") }),
        });

        Assert.Single(g.Dependencies);
        Assert.Empty(g.Edges);
    }

    [Fact]
    public void Edges_aggregate_calls_between_two_services()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders/{id}"), Ep("orders", "POST", "/api/orders") }),
            Svc("web", calls: new[]
            {
                Call("web", "GET", "/api/orders/{id}", host: "orders"),
                Call("web", "POST", "/api/orders", host: "orders"),
                Call("web", "POST", "/api/orders"),
            }),
        });

        var edge = Assert.Single(g.Edges);
        Assert.Equal((3, 2, 1), (edge.Calls, edge.Exact, edge.Probable));
        Assert.Equal(new[] { "GET /api/orders/{id}", "POST /api/orders" }, edge.Routes);
        Assert.Equal(0, g.Nodes.Single(n => n.Id == "web").Endpoints);
        Assert.Equal(3, g.Nodes.Single(n => n.Id == "web").Calls);
        Assert.Equal(2, g.Nodes.Single(n => n.Id == "orders").Endpoints);
    }

    [Fact]
    public void Two_way_dependencies_cycles_and_coupling_are_reported()
    {
        // dashboard <-> approvals (two-way), dashboard -> approvals -> notifications -> dashboard (cycle), dashboard -> tracematrix
        var g = DependencyMatcher.Build(new[]
        {
            Svc("dashboard", new[] { Ep("dashboard", "GET", "/api/releases/{id}") },
                new[] { Call("dashboard", "POST", "/api/approvals/{id}/request", host: "approvals"), Call("dashboard", "GET", "/api/health", host: "tracematrix") }),
            Svc("approvals", new[] { Ep("approvals", "POST", "/api/approvals/{id}/request") },
                new[] { Call("approvals", "GET", "/api/releases/{id}", host: "dashboard"), Call("approvals", "POST", "/api/notifications", host: "notifications") }),
            Svc("notifications", new[] { Ep("notifications", "POST", "/api/notifications") },
                new[] { Call("notifications", "GET", "/api/releases/{id}", host: "dashboard") }),
            Svc("tracematrix", new[] { Ep("tracematrix", "GET", "/api/health") }),
        });

        Assert.Equal(new ApiTwoWayDependency("approvals", "dashboard"), Assert.Single(g.TwoWay));
        Assert.Equal(new[] { "approvals", "notifications", "dashboard" }, Assert.Single(g.Cycles));

        var dashboard = g.Coupling.Single(c => c.Node == "dashboard");
        Assert.Equal((2, 2), (dashboard.CalledBy, dashboard.Calls));
        Assert.Equal("dashboard", g.Coupling[0].Node); // most coupled first
        Assert.Equal((1, 0), (g.Coupling.Single(c => c.Node == "tracematrix").CalledBy, g.Coupling.Single(c => c.Node == "tracematrix").Calls));
    }

    [Fact]
    public void Graph_without_loops_has_no_two_way_or_cycles()
    {
        var g = DependencyMatcher.Build(new[]
        {
            Svc("orders", new[] { Ep("orders", "GET", "/api/orders") }),
            Svc("web", calls: new[] { Call("web", "GET", "/api/orders", host: "orders") }),
        });

        Assert.Empty(g.TwoWay);
        Assert.Empty(g.Cycles);
    }

    [Theory]
    [InlineData("Catalog.API", "catalogapi,catalog")]
    [InlineData("orders-service", "ordersservice,orders")]
    [InlineData("eShopOnWeb", "eshoponweb")]
    [InlineData("api", "api")]
    public void Name_keys_strip_common_suffixes(string name, string expected) =>
        Assert.Equal(expected.Split(','), DependencyMatcher.NameKeys(name));
}
