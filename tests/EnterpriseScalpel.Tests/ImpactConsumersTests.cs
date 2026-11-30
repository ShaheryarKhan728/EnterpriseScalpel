using Scalpel.Enterprise;
using Xunit;

namespace EnterpriseScalpel.Tests;

public class ImpactConsumersTests
{
    private static ApiEndpoint Ep(string method, string route, string handler, string file, int line) =>
        new("orders", method, route, RouteTemplate.Normalize(route), "controller", handler, file, line);

    private static ApiCall Call(string service, string method, string path, string caller, string file, int line, string? host = null) =>
        new(service, method, path, RouteTemplate.Normalize(path), host == null ? null : "https://" + host, host, "literal",
            "httpclient", "Client", caller, file, line, host == null ? CallResolution.Partial : CallResolution.Resolved, null);

    private static ApiMapResult Map()
    {
        var services = new List<ServiceApiMap>
        {
            new("orders", new List<ApiEndpoint>
            {
                Ep("GET", "/api/orders/{id}", "OrdersController.Get", "Controllers/OrdersController.cs", 12),
                Ep("POST", "/api/orders", "OrdersController.Create", "Controllers/OrdersController.cs", 20),
                Ep("GET", "/api/reports", "ReportsController.List", "Controllers/ReportsController.cs", 8),
            }, new List<ApiCall>()),
            new("web", new List<ApiEndpoint>(), new List<ApiCall>
            {
                Call("web", "GET", "/api/orders/{id}", "OrdersClient.Get", "Clients/OrdersClient.cs", 5, host: "orders.internal"),
                Call("web", "POST", "/api/orders", "OrdersClient.Create", "Clients/OrdersClient.cs", 9),
            }),
            new("billing", new List<ApiEndpoint>(), new List<ApiCall>
            {
                Call("billing", "GET", "/api/orders/{orderId}", "InvoiceService.Load", "Services/InvoiceService.cs", 30, host: "orders"),
            }),
        };
        return new ApiMapResult(services, new List<RouteWarning>()) { Graph = DependencyMatcher.Build(services) };
    }

    [Fact]
    public void Changing_a_controller_file_lists_every_caller_of_its_endpoints()
    {
        var consumers = ImpactService.FindConsumers(Map(), new[] { "OrdersController.cs" });

        Assert.Equal(new[] { "GET /api/orders/{id}", "POST /api/orders" }, consumers.Select(c => c.Endpoint));
        var get = consumers[0];
        Assert.Equal(new[] { "billing", "web" }, get.Callers.Select(c => c.From).OrderBy(f => f));
        Assert.All(get.Callers, c => Assert.Equal(MatchConfidence.Exact, c.Confidence));
        Assert.Contains(get.Callers, c => c.Caller == "InvoiceService.Load" && c.File == "Services/InvoiceService.cs" && c.Line == 30);
        Assert.Equal(MatchConfidence.Probable, Assert.Single(consumers[1].Callers).Confidence);
    }

    [Fact]
    public void Method_targets_select_the_endpoint_of_that_action()
    {
        var consumers = ImpactService.FindConsumers(Map(), new[] { "Controllers/OrdersController.cs::Create", "::List" });

        Assert.Equal(new[] { "POST /api/orders", "GET /api/reports" }, consumers.Select(c => c.Endpoint));
        Assert.Empty(consumers.Single(c => c.Endpoint == "GET /api/reports").Callers);
    }

    [Fact]
    public void Repository_prefixed_paths_from_reports_also_match()
    {
        var consumers = ImpactService.FindConsumers(Map(), new[] { "orders/Controllers/OrdersController.cs::Get" });

        var c = Assert.Single(consumers);
        Assert.Equal("orders", c.Node);
        Assert.Equal(2, c.Callers.Count);
    }

    [Fact]
    public void Files_without_endpoints_have_no_consumers()
    {
        Assert.Empty(ImpactService.FindConsumers(Map(), new[] { "OrdersService.cs" }));
    }
}
