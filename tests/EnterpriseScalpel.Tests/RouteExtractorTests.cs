using Scalpel.Enterprise;
using Xunit;

namespace EnterpriseScalpel.Tests;

public class RouteExtractorTests
{
    private static List<ApiEndpoint> Endpoints(params (string file, string code)[] files) =>
        RouteExtractor.Extract("orders", files).endpoints;

    private static List<RouteWarning> Warnings(params (string file, string code)[] files) =>
        RouteExtractor.Extract("orders", files).warnings;

    private static List<string> Routes(List<ApiEndpoint> endpoints) =>
        endpoints.Select(e => $"{e.HttpMethod} {e.Route}").OrderBy(s => s, StringComparer.Ordinal).ToList();

    // ------------------------------------------------------------------ controllers

    [Fact]
    public void Controller_route_and_verb_templates_are_combined_with_tokens_replaced()
    {
        var code = """
            [ApiController]
            [Route("api/[controller]")]
            public class OrdersController : ControllerBase
            {
                [HttpGet] public IActionResult List() => Ok();
                [HttpGet("{id:int}")] public IActionResult Get(int id) => Ok();
                [HttpPost] public IActionResult Create() => Ok();
                [HttpDelete("{id}")] public IActionResult Delete(int id) => Ok();
            }
            """;

        Assert.Equal(new[]
        {
            "DELETE /api/Orders/{id}",
            "GET /api/Orders",
            "GET /api/Orders/{id:int}",
            "POST /api/Orders",
        }, Routes(Endpoints(("Controllers/OrdersController.cs", code))));
    }

    [Fact]
    public void Handler_file_line_and_kind_are_recorded()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                [HttpGet("{id}")]
                public IActionResult Get(int id) => Ok();
            }
            """;

        var e = Assert.Single(Endpoints(("src/Controllers/OrdersController.cs", code)));
        Assert.Equal("orders", e.Service);
        Assert.Equal("controller", e.Kind);
        Assert.Equal("OrdersController.Get", e.Handler);
        Assert.Equal("src/Controllers/OrdersController.cs", e.File);
        Assert.Equal(5, e.Line);
        Assert.Equal("/api/orders/{}", e.NormalizedRoute);
    }

    [Fact]
    public void Action_token_uses_ActionName_and_strips_Async_suffix()
    {
        var code = """
            [Route("api/[controller]/[action]")]
            public class ReportsController : ControllerBase
            {
                [HttpGet] public Task<IActionResult> SummaryAsync() => null!;
                [HttpGet, ActionName("csv-export")] public IActionResult Export() => Ok();
            }
            """;

        // Ordinal order: uppercase "S" sorts before lowercase "c"
        Assert.Equal(new[] { "GET /api/Reports/Summary", "GET /api/Reports/csv-export" },
            Routes(Endpoints(("ReportsController.cs", code))));
    }

    [Fact]
    public void Absolute_action_route_ignores_controller_prefix()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                [HttpGet("/health/orders")] public IActionResult Health() => Ok();
                [HttpGet("~/legacy/orders")] public IActionResult Legacy() => Ok();
            }
            """;

        Assert.Equal(new[] { "GET /health/orders", "GET /legacy/orders" }, Routes(Endpoints(("c.cs", code))));
    }

    [Fact]
    public void Route_attribute_on_action_combines_with_verb_attributes_without_template()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                [HttpGet, HttpHead, Route("{id}/status")] public IActionResult Status(int id) => Ok();
                [Route("ping")] public IActionResult Ping() => Ok();
                [AcceptVerbs("PUT", "PATCH", Route = "{id}")] public IActionResult Update(int id) => Ok();
            }
            """;

        Assert.Equal(new[]
        {
            "ANY /api/orders/ping",
            "GET /api/orders/{id}/status",
            "HEAD /api/orders/{id}/status",
            "PATCH /api/orders/{id}",
            "PUT /api/orders/{id}",
        }, Routes(Endpoints(("c.cs", code))));
    }

    [Fact]
    public void Action_without_route_attributes_answers_on_controller_route_for_any_verb()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                public IActionResult Index() => Ok();
            }
            """;

        Assert.Equal(new[] { "ANY /api/orders" }, Routes(Endpoints(("c.cs", code))));
    }

    [Fact]
    public void NonAction_private_static_and_NonController_members_are_ignored()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                [HttpGet] public IActionResult List() => Ok();
                [NonAction] public void Helper() { }
                private void Hidden() { }
                public static void Util() { }
            }

            [NonController, Route("api/internal")]
            public class InternalController : ControllerBase
            {
                [HttpGet] public IActionResult Get() => Ok();
            }

            public class OrderDto { public void NotAnAction() { } }
            """;

        Assert.Equal(new[] { "GET /api/orders" }, Routes(Endpoints(("c.cs", code))));
    }

    [Fact]
    public void Routes_and_actions_are_inherited_from_base_controllers_in_the_repository()
    {
        var baseCode = """
            [ApiController]
            [Route("api/v1/[controller]")]
            public abstract class ApiControllerBase : ControllerBase
            {
                [HttpGet("ping")] public IActionResult Ping() => Ok();
            }
            """;
        var derived = """
            public class CustomersController : ApiControllerBase
            {
                [HttpGet("{id}")] public IActionResult Get(int id) => Ok();
            }
            """;

        Assert.Equal(new[] { "GET /api/v1/Customers/ping", "GET /api/v1/Customers/{id}" },
            Routes(Endpoints(("Base.cs", baseCode), ("CustomersController.cs", derived))));
    }

    [Fact]
    public void Area_token_and_api_version_template_are_kept()
    {
        var code = """
            [Area("admin")]
            [Route("[area]/api/v{version:apiVersion}/[controller]")]
            public class UsersController : ControllerBase
            {
                [HttpGet] public IActionResult List() => Ok();
            }
            """;

        var e = Assert.Single(Endpoints(("c.cs", code)));
        Assert.Equal("/admin/api/v{version:apiVersion}/Users", e.Route);
        Assert.Equal("/admin/api/v{}/users", e.NormalizedRoute);
    }

    [Fact]
    public void Constants_concatenation_interpolation_and_nameof_are_resolved()
    {
        var routes = """
            public static class ApiRoutes
            {
                public const string Base = "api";
                public const string Orders = Base + "/orders";
                public static readonly string Invoices = $"{Base}/invoices";
            }
            """;
        var controller = """
            [Route(ApiRoutes.Orders)]
            public class OrdersController : ControllerBase
            {
                [HttpGet(nameof(Latest))] public IActionResult Latest() => Ok();
            }

            [Route(ApiRoutes.Invoices)]
            public class InvoicesController : ControllerBase
            {
                [HttpGet] public IActionResult List() => Ok();
            }
            """;

        Assert.Equal(new[] { "GET /api/invoices", "GET /api/orders/Latest" },
            Routes(Endpoints(("ApiRoutes.cs", routes), ("Controllers.cs", controller))));
    }

    [Fact]
    public void Unresolvable_route_template_is_reported_as_a_warning()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                [HttpGet(Config.LoadRoute())] public IActionResult Get() => Ok();
            }
            """;

        var (endpoints, warnings) = RouteExtractor.Extract("orders", new[] { ("c.cs", code) });
        Assert.Empty(endpoints);
        var w = Assert.Single(warnings);
        Assert.Equal("c.cs", w.File);
        Assert.Equal(4, w.Line);
        Assert.Contains("could not be resolved", w.Message);
    }

    [Fact]
    public void Unresolvable_action_route_does_not_fall_back_to_the_controller_route()
    {
        var code = """
            [Route("api/orders")]
            public class OrdersController : ControllerBase
            {
                [HttpGet, Route(Settings.Path)] public IActionResult A() => Ok();
                [AcceptVerbs("GET", Route = Settings.Other)] public IActionResult B() => Ok();
                [HttpGet("{id}"), HttpGet(Settings.Third)] public IActionResult C(int id) => Ok();
            }
            """;

        var (endpoints, warnings) = RouteExtractor.Extract("orders", new[] { ("c.cs", code) });
        // Only the resolvable template of C is mapped; A and B are reported, not guessed.
        Assert.Equal(new[] { "GET /api/orders/{id}" }, Routes(endpoints));
        Assert.Equal(3, warnings.Count);
    }

    [Fact]
    public void Conventional_routes_map_controllers_without_route_attributes()
    {
        var program = """
            var app = builder.Build();
            app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");
            """;
        var controller = """
            public class ProductsController : Controller
            {
                public IActionResult Details(int id) => View();
                [HttpPost] public IActionResult Save() => View();
            }
            """;

        var endpoints = Endpoints(("Program.cs", program), ("ProductsController.cs", controller));
        Assert.Equal(new[] { "ANY /Products/Details/{id?}", "POST /Products/Save/{id?}" }, Routes(endpoints));
        Assert.All(endpoints, e => Assert.Equal("conventional", e.Kind));
    }

    [Fact]
    public void Controllers_without_routes_and_without_conventional_routing_produce_a_warning()
    {
        var controller = """
            public class ProductsController : Controller
            {
                public IActionResult Details(int id) => View();
            }
            """;

        var (endpoints, warnings) = RouteExtractor.Extract("orders", new[] { ("ProductsController.cs", controller) });
        Assert.Empty(endpoints);
        Assert.Contains(warnings, w => w.Message.Contains("no conventional route"));
    }

    // ------------------------------------------------------------------ minimal APIs

    [Fact]
    public void Minimal_api_verbs_are_extracted()
    {
        var code = """
            var app = builder.Build();
            app.MapGet("/orders/{id:int}", (int id) => Results.Ok());
            app.MapPost("/orders", CreateOrder);
            app.MapPut("orders/{id}", (int id) => Results.Ok());
            app.MapDelete("/orders/{id}", Handlers.Delete);
            app.MapPatch("/orders/{id}", (int id) => Results.Ok());
            app.MapMethods("/orders/{id}/sync", new[] { "PUT", "post" }, () => Results.Ok());
            app.Map("/orders/any", () => "any");
            app.MapHealthChecks("/health");
            """;

        var endpoints = Endpoints(("Program.cs", code));
        Assert.Equal(new[]
        {
            "ANY /orders/any",
            "DELETE /orders/{id}",
            "GET /health",
            "GET /orders/{id:int}",
            "PATCH /orders/{id}",
            "POST /orders",
            "POST /orders/{id}/sync",
            "PUT /orders/{id}",
            "PUT /orders/{id}/sync",
        }, Routes(endpoints));

        Assert.Equal("lambda", endpoints.First(e => e.Route == "/orders/{id:int}").Handler);
        Assert.Equal("CreateOrder", endpoints.First(e => e.HttpMethod == "POST" && e.Route == "/orders").Handler);
        Assert.All(endpoints, e => Assert.Equal("minimal", e.Kind));
    }

    [Fact]
    public void MapGroup_prefixes_apply_through_variables_nesting_and_fluent_calls()
    {
        var code = """
            var app = builder.Build();
            var api = app.MapGroup("/api").RequireAuthorization();
            var orders = api.MapGroup("orders").WithTags("Orders");
            orders.MapGet("/", () => Results.Ok());
            orders.MapGet("/{id}", (int id) => Results.Ok());
            app.MapGroup("/admin").MapPost("/reindex", () => Results.Ok());
            """;

        Assert.Equal(new[] { "GET /api/orders", "GET /api/orders/{id}", "POST /admin/reindex" },
            Routes(Endpoints(("Program.cs", code))));
    }

    [Fact]
    public void Endpoints_defined_in_extension_methods_get_the_callers_group_prefix()
    {
        var program = """
            var app = builder.Build();
            app.MapGroup("/api/invoices").MapInvoiceEndpoints();
            app.MapHealthEndpoints();
            """;
        var endpoints = """
            public static class InvoiceEndpoints
            {
                public static RouteGroupBuilder MapInvoiceEndpoints(this RouteGroupBuilder group)
                {
                    group.MapGet("/{id}", (int id) => Results.Ok());
                    group.MapPost("/", () => Results.Ok());
                    return group;
                }

                public static void MapHealthEndpoints(this IEndpointRouteBuilder app)
                {
                    app.MapGet("/ping", () => "pong");
                }
            }
            """;

        Assert.Equal(new[] { "GET /api/invoices/{id}", "GET /ping", "POST /api/invoices" },
            Routes(Endpoints(("Program.cs", program), ("Endpoints/InvoiceEndpoints.cs", endpoints))));
    }

    [Fact]
    public void AutoMapper_style_Map_calls_are_not_endpoints()
    {
        var code = """
            public class OrderService
            {
                public OrderDto Get(Order order) => _mapper.Map<OrderDto>(order);
                public OrderDto Get2(Order order) => _mapper.Map(order, new OrderDto());
                public void Cfg() => cfg.Map(x => x.Id, y => y.Id);
            }
            """;

        Assert.Empty(Endpoints(("OrderService.cs", code)));
    }

    [Fact]
    public void Unresolvable_minimal_api_pattern_is_reported_as_a_warning()
    {
        var code = """
            var app = builder.Build();
            app.MapGet(config["OrdersRoute"], () => Results.Ok());
            """;

        var (endpoints, warnings) = RouteExtractor.Extract("orders", new[] { ("Program.cs", code) });
        Assert.Empty(endpoints);
        var w = Assert.Single(warnings);
        Assert.Equal(2, w.Line);
        Assert.Contains("config[\"OrdersRoute\"]", w.Message);
    }

    // ------------------------------------------------------------------ helpers

    [Theory]
    [InlineData("api/orders/", "/api/orders")]
    [InlineData("//api//orders", "/api/orders")]
    [InlineData("/api/orders?x=1", "/api/orders")]
    [InlineData("/api/orders/{id?}", "/api/orders/{id?}")]
    [InlineData("", "/")]
    public void Clean_normalises_slashes_and_query(string input, string expected) =>
        Assert.Equal(expected, RouteTemplate.Clean(input));

    [Theory]
    [InlineData("/Api/Orders/{id:int}", "/api/orders/{}")]
    [InlineData("/api/orders/{orderId}", "/api/orders/{}")]
    [InlineData("/files/{**path}", "/files/{**}")]
    [InlineData("/files/{*path}", "/files/{**}")]
    [InlineData("/r/{id:regex(^\\d{{3}}$)}", "/r/{}")]
    public void Normalize_lowercases_literals_and_replaces_parameters(string input, string expected) =>
        Assert.Equal(expected, RouteTemplate.Normalize(input));

    [Fact]
    public void Combine_handles_absolute_parts_and_empty_parts()
    {
        Assert.Equal("/api/orders/{id}", RouteTemplate.Combine("api", null, "orders", "{id}"));
        Assert.Equal("/health", RouteTemplate.Combine("api/orders", "~/health"));
    }

    [Theory]
    [InlineData("tests/Orders.Tests/Startup.cs", true)]
    [InlineData("src/Orders.IntegrationTests/Program.cs", true)]
    [InlineData("test/Program.cs", true)]
    [InlineData("src/Orders.Api/Program.cs", false)]
    [InlineData("src/Contest/Program.cs", false)]
    public void Test_projects_are_detected(string path, bool expected) =>
        Assert.Equal(expected, RouteExtractor.IsTestPath(path));
}
