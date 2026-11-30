using Scalpel.Enterprise;
using Xunit;

namespace EnterpriseScalpel.Tests;

public class HttpCallExtractorTests
{
    private static List<ApiCall> Calls(string[] code, params (string file, string json)[] config) =>
        HttpCallExtractor.Extract("web", code.Select((c, i) => ($"File{i}.cs", c)), config);

    private static List<ApiCall> Calls(params string[] code) => Calls(code, Array.Empty<(string, string)>());

    private static string Summary(ApiCall c) => $"{c.HttpMethod} {c.BaseAddress?.TrimEnd('/')}{c.Path} [{c.Resolution}]";

    // ------------------------------------------------------------------ typed clients

    [Fact]
    public void Typed_client_call_uses_the_registered_base_address()
    {
        var program = """
            builder.Services.AddHttpClient<OrdersClient>(c => c.BaseAddress = new Uri("https://orders.internal"));
            """;
        var client = """
            public class OrdersClient
            {
                private readonly HttpClient _http;
                public OrdersClient(HttpClient http) { _http = http; }

                public Task<Order?> GetOrder(int id) =>
                    _http.GetFromJsonAsync<Order>($"api/orders/{id}");
            }
            """;

        var call = Assert.Single(Calls(program, client));
        Assert.Equal("GET", call.HttpMethod);
        Assert.Equal("/api/orders/{id}", call.Path);
        Assert.Equal("/api/orders/{}", call.NormalizedPath);
        Assert.Equal("https://orders.internal", call.BaseAddress);
        Assert.Equal("orders.internal", call.TargetHost);
        Assert.Equal("OrdersClient", call.Client);
        Assert.Equal("OrdersClient.GetOrder", call.Caller);
        Assert.Equal("File1.cs", call.File);
        Assert.Equal(7, call.Line);
        Assert.Equal(CallResolution.Resolved, call.Resolution);
        Assert.Contains("AddHttpClient<OrdersClient>", call.BaseAddressSource);
    }

    [Fact]
    public void Interface_registration_and_appsettings_base_address_are_resolved()
    {
        var program = """
            services.AddHttpClient<IBillingClient, BillingClient>()
                .ConfigureHttpClient(c => c.BaseAddress = new Uri(builder.Configuration["Services:Billing"]!));
            """;
        var client = """
            public class BillingClient(HttpClient http) : IBillingClient
            {
                public Task<HttpResponseMessage> Pay(int id) => http.PostAsJsonAsync($"/api/invoices/{id}/pay", new { });
            }
            """;
        var settings = """{ "Services": { "Billing": "https://billing.internal" } }""";

        var call = Assert.Single(Calls(new[] { program, client }, ("appsettings.json", settings)));
        Assert.Equal("POST https://billing.internal/api/invoices/{id}/pay [resolved]", Summary(call));
        Assert.Contains("config \"Services:Billing\"", call.BaseAddressSource);
    }

    [Fact]
    public void Aspire_service_discovery_names_become_the_target_host()
    {
        var program = """
            builder.Services.AddHttpClient<CatalogService>(o => o.BaseAddress = new("https+http://catalog-api"));
            """;
        var client = """
            public class CatalogService(HttpClient httpClient)
            {
                private readonly string remoteServiceBaseUrl = "api/catalog/";

                public Task<CatalogResult?> GetItems(int pageIndex, int pageSize)
                {
                    var uri = $"{remoteServiceBaseUrl}items?pageIndex={pageIndex}&pageSize={pageSize}";
                    return httpClient.GetFromJsonAsync<CatalogResult>(uri);
                }
            }
            """;

        var call = Assert.Single(Calls(program, client));
        Assert.Equal("GET https+http://catalog-api/api/catalog/items [resolved]", Summary(call));
        Assert.Equal("catalog-api", call.TargetHost);
    }

    [Fact]
    public void Unregistered_typed_client_is_partial_with_a_reason()
    {
        var client = """
            public class StockClient
            {
                private readonly HttpClient _client;
                public StockClient(HttpClient client) => _client = client;
                public Task<HttpResponseMessage> Reserve() => _client.PutAsync("api/stock/reserve", null);
            }
            """;

        var call = Assert.Single(Calls(client));
        Assert.Equal("PUT /api/stock/reserve [partial]", Summary(call));
        Assert.Contains("not registered with AddHttpClient<StockClient>", call.BaseAddressSource);
        Assert.NotNull(call.Note);
    }

    // ------------------------------------------------------------------ named and inline clients

    [Fact]
    public void Named_clients_from_CreateClient_inline_and_through_a_variable()
    {
        var program = """
            services.AddHttpClient("shipping", c => c.BaseAddress = new Uri("https://shipping.internal/"));
            """;
        var service = """
            public class ShippingService(IHttpClientFactory factory)
            {
                public Task Quote() => factory.CreateClient("shipping").GetAsync("api/quotes");

                public async Task Ship(int id)
                {
                    var x = factory.CreateClient("shipping");
                    await x.DeleteAsync($"api/shipments/{id}");
                }
            }
            """;

        var calls = Calls(program, service).Select(Summary).OrderBy(s => s, StringComparer.Ordinal).ToList();
        Assert.Equal(new[]
        {
            "DELETE https://shipping.internal/api/shipments/{id} [resolved]",
            "GET https://shipping.internal/api/quotes [resolved]",
        }, calls);
        Assert.All(Calls(program, service), c => Assert.Equal("'shipping'", c.Client));
    }

    [Fact]
    public void New_HttpClient_with_BaseAddress_path_combines_with_relative_url()
    {
        var code = """
            public class Legacy
            {
                public Task Run()
                {
                    var client = new HttpClient { BaseAddress = new Uri("https://legacy.internal/api/v2/") };
                    return client.GetStringAsync("customers/42");
                }
            }
            """;

        var call = Assert.Single(Calls(code));
        Assert.Equal("/api/v2/customers/42", call.Path);
        Assert.Equal("https://legacy.internal/api/v2/", call.BaseAddress);
    }

    [Fact]
    public void Absolute_url_in_the_call_sets_the_target()
    {
        var code = """
            public class Payments(HttpClient http)
            {
                public Task Charge() => http.PostAsync("https://api.payments.example.com/v1/charges?test=1", null);
            }
            """;

        var call = Assert.Single(Calls(code));
        Assert.Equal("POST https://api.payments.example.com/v1/charges [resolved]", Summary(call));
        Assert.Equal("api.payments.example.com", call.TargetHost);
        Assert.Equal("absolute URL in the call", call.BaseAddressSource);
    }

    [Fact]
    public void Leading_base_url_variable_is_traced_to_configuration()
    {
        var code = """
            public class InvoicesProxy
            {
                private readonly HttpClient _http;
                private readonly string _baseUrl;

                public InvoicesProxy(HttpClient http, IConfiguration configuration)
                {
                    _http = http;
                    _baseUrl = configuration.GetSection("Downstream")["Invoices"];
                }

                public Task Get(int id) => _http.GetAsync($"{_baseUrl}/api/invoices/{id}");
            }
            """;
        var settings = """{ "Downstream": { "Invoices": "http://invoices:8080" } }""";

        var call = Assert.Single(Calls(new[] { code }, ("src/Api/appsettings.json", settings)));
        Assert.Equal("GET http://invoices:8080/api/invoices/{id} [resolved]", Summary(call));
        Assert.Equal("invoices", call.TargetHost);
    }

    [Fact]
    public void Config_key_missing_from_appsettings_is_reported()
    {
        var code = """
            services.AddHttpClient<AuditClient>(c => c.BaseAddress = new Uri(config["Services:Audit"]));
            public class AuditClient(HttpClient http)
            {
                public Task Log() => http.PostAsync("api/audit", null);
            }
            """;

        var call = Assert.Single(Calls(code));
        Assert.Equal(CallResolution.Partial, call.Resolution);
        Assert.Contains("config \"Services:Audit\" is not set", call.BaseAddressSource);
    }

    // ------------------------------------------------------------------ SendAsync

    [Fact]
    public void SendAsync_takes_method_and_url_from_the_request_message()
    {
        var code = """
            public class Sync(HttpClient http)
            {
                public Task A() => http.SendAsync(new HttpRequestMessage(HttpMethod.Post, "api/sync/start"));

                public Task B(int id)
                {
                    var request = new HttpRequestMessage { RequestUri = new Uri($"api/sync/{id}", UriKind.Relative) };
                    request.Method = HttpMethod.Patch;
                    return http.SendAsync(request);
                }
            }
            """;

        var calls = Calls(code).Select(c => $"{c.HttpMethod} {c.Path}").OrderBy(s => s).ToList();
        Assert.Equal(new[] { "PATCH /api/sync/{id}", "POST /api/sync/start" }, calls);
    }

    // ------------------------------------------------------------------ URL building

    [Fact]
    public void Constants_string_Format_and_query_strings_are_handled()
    {
        var code = """
            public static class Routes { public const string Orders = "api/orders"; }

            public class Reports(HttpClient http)
            {
                public Task A(int id) => http.GetAsync(Routes.Orders + "/" + id + "/lines?expand=true");
                public Task B(int id, int line) => http.GetAsync(string.Format("api/orders/{0}/lines/{1}", id, line));
            }
            """;

        var paths = Calls(code).Select(c => c.Path).OrderBy(s => s).ToList();
        Assert.Equal(new[] { "/api/orders/{id}/lines", "/api/orders/{id}/lines/{line}" }, paths);
    }

    [Fact]
    public void Url_from_a_method_parameter_is_unresolved_but_listed()
    {
        var code = """
            public class Gateway(HttpClient http)
            {
                public Task Forward(string url) => http.GetAsync(url);
            }
            """;

        var call = Assert.Single(Calls(code));
        Assert.Equal(CallResolution.Unresolved, call.Resolution);
        Assert.Null(call.Path);
        Assert.Equal("Gateway.Forward", call.Caller);
        Assert.Contains("url", call.Note);
    }

    [Fact]
    public void Options_pattern_base_address_is_unknown_but_path_is_kept()
    {
        var code = """
            services.AddHttpClient<CrmClient>((sp, c) => c.BaseAddress = new Uri(_options.Value.CrmUrl));
            public class CrmClient(HttpClient http)
            {
                public Task Find(int id) => http.GetAsync($"customers/{id}");
            }
            """;

        var call = Assert.Single(Calls(code));
        Assert.Equal("/customers/{id}", call.Path);
        Assert.Equal(CallResolution.Partial, call.Resolution);
        Assert.Contains("_options.Value.CrmUrl", call.BaseAddressSource);
    }

    // ------------------------------------------------------------------ real-world patterns (eShop, eShopOnWeb)

    [Fact]
    public void Same_client_name_registered_in_two_projects_uses_the_closest_registration()
    {
        // Web app and mobile app both register a CatalogService. The mobile class uses the registration in
        // its own project; the shared component class uses the registration that imports its namespace.
        var files = new (string, string)[]
        {
            ("src/HybridApp/MauiProgram.cs", """
                using eShop.HybridApp.Services;
                namespace eShop.HybridApp;
                public static class MauiProgram
                {
                    internal static string MobileBffHost = DeviceInfo.Platform == DevicePlatform.Android ? "http://10.0.2.2:11632/" : "http://localhost:11632/";
                    public static void Build() => builder.Services.AddHttpClient<CatalogService>(o => o.BaseAddress = new(MobileBffHost));
                }
                """),
            ("src/HybridApp/Services/CatalogService.cs", """
                namespace eShop.HybridApp.Services;
                public class CatalogService(HttpClient httpClient)
                {
                    public Task Get() => httpClient.GetAsync("api/catalog/items?api-version=2.0");
                }
                """),
            ("src/WebApp/Extensions/Extensions.cs", """
                using eShop.WebAppComponents.Services;
                builder.Services.AddHttpClient<CatalogService>(o => o.BaseAddress = new("https+http://catalog-api"));
                """),
            ("src/WebAppComponents/Services/CatalogService.cs", """
                namespace eShop.WebAppComponents.Services;
                public class CatalogService(HttpClient httpClient)
                {
                    public Task Get() => httpClient.GetAsync("api/catalog/items");
                }
                """),
        };

        var calls = HttpCallExtractor.Extract("eshop", files);
        var mobile = Assert.Single(calls, c => c.File.StartsWith("src/HybridApp/"));
        var web = Assert.Single(calls, c => c.File.StartsWith("src/WebAppComponents/"));

        Assert.Equal("http://10.0.2.2:11632/", mobile.BaseAddress);
        Assert.Contains("depends on a condition", mobile.BaseAddressSource);
        Assert.Equal("https+http://catalog-api", web.BaseAddress);
        Assert.Equal("catalog-api", web.TargetHost);
    }

    [Fact]
    public void Url_built_by_a_helper_method_is_followed_with_the_callers_arguments()
    {
        var code = """
            public class CatalogService(HttpClient httpClient)
            {
                private readonly string remoteServiceBaseUrl = "api/catalog/";

                public Task<CatalogResult?> GetCatalogItems(int pageIndex, int pageSize, int[]? brands)
                {
                    var uri = GetAllCatalogItemsUri(remoteServiceBaseUrl, pageIndex, pageSize, brands);
                    return httpClient.GetFromJsonAsync<CatalogResult>($"{uri}&api-version=2.0");
                }

                private static string GetAllCatalogItemsUri(string baseUri, int pageIndex, int pageSize, int[]? brands)
                {
                    string filterQs = string.Empty;
                    if (brands is { Length: > 0 }) filterQs += string.Join("&", brands.Select(b => $"brand={b}")) + "&";
                    return $"{baseUri}items?{filterQs}pageIndex={pageIndex}&pageSize={pageSize}";
                }

                public Task GetBrand(int id) => httpClient.GetAsync(Urls.Brand(id));
            }

            public static class Urls
            {
                public static string Brand(int brandId) => $"api/catalog/brands/{brandId}";
            }
            """;

        var paths = Calls(code).Select(c => c.Path).OrderBy(p => p, StringComparer.Ordinal).ToList();
        Assert.Equal(new[] { "/api/catalog/brands/{id}", "/api/catalog/items" }, paths);
    }

    [Fact]
    public void String_cleanup_calls_do_not_hide_the_url()
    {
        var code = """
            public class CatalogService(HttpClient httpClient)
            {
                private readonly string remoteServiceBaseUrl = "api/catalog/";
                public Task Facets(string filterQs)
                {
                    var uri = $"{remoteServiceBaseUrl}items/facets?{filterQs}".TrimEnd('&', '?');
                    return httpClient.GetAsync(uri.ToLowerInvariant());
                }
            }
            """;

        Assert.Equal("/api/catalog/items/facets", Assert.Single(Calls(code)).Path);
    }

    [Fact]
    public void Wrapper_whose_path_is_a_parameter_is_unresolved_not_partial()
    {
        var code = """
            public class HttpService
            {
                private readonly HttpClient _httpClient;
                private readonly string _apiUrl;

                public HttpService(HttpClient httpClient, BaseUrlConfiguration baseUrlConfiguration)
                {
                    _httpClient = httpClient;
                    _apiUrl = baseUrlConfiguration.ApiBase;
                }

                public Task<HttpResponseMessage> HttpGet(string uri) => _httpClient.GetAsync($"{_apiUrl}{uri}");
                public Task<HttpResponseMessage> HttpDelete(string uri, int id) => _httpClient.DeleteAsync($"{_apiUrl}{uri}/{id}");
            }
            """;

        var calls = Calls(code);
        var get = Assert.Single(calls, c => c.HttpMethod == "GET");
        Assert.Equal(CallResolution.Unresolved, get.Resolution);
        Assert.Contains("wrapper", get.Note);

        // uri/{id}: the first segment is still unknown, so only the shape is known
        var delete = Assert.Single(calls, c => c.HttpMethod == "DELETE");
        Assert.Equal("/{uri}/{id}", delete.Path);
    }

    [Fact]
    public void Scheme_and_host_built_at_runtime_give_an_unknown_target()
    {
        var code = """
            public class HomePageHealthCheck(IHttpContextAccessor accessor, HttpClient client)
            {
                public Task Check()
                {
                    var request = accessor.HttpContext!.Request;
                    var myUrl = request.Scheme + "://" + request.Host.ToString();
                    return client.GetAsync(myUrl);
                }

                public Task Status(string host) => client.GetAsync($"https://{host}/status");
            }
            """;

        var calls = Calls(code).OrderBy(c => c.Path, StringComparer.Ordinal).ToList();
        Assert.Equal(new[] { "/", "/status" }, calls.Select(c => c.Path));
        Assert.All(calls, c => Assert.Null(c.BaseAddress));
        Assert.All(calls, c => Assert.Contains("built at runtime", c.BaseAddressSource));
    }

    // ------------------------------------------------------------------ not HTTP calls

    [Fact]
    public void Repository_cache_and_other_GetAsync_style_methods_are_ignored()
    {
        var code = """
            public class OrderService
            {
                private readonly IOrderRepository _repository;
                private readonly IDistributedCache _cache;

                public async Task Run(int id)
                {
                    await _repository.GetAsync(id);
                    await _repository.DeleteAsync(id);
                    await _cache.GetStringAsync("orders:" + id);
                    await _mediator.SendAsync(new GetOrder(id));
                }
            }
            """;

        Assert.Empty(Calls(code));
    }

    // ------------------------------------------------------------------ Refit

    [Fact]
    public void Refit_interfaces_are_calls_with_the_registered_base_address()
    {
        var api = """
            public interface IInventoryApi
            {
                [Get("/items/{id}")] Task<Item> GetItem(int id);
                [Post("/items")] Task Create([Body] Item item);
                [Delete("/items/{id}")] Task Remove(int id);
                Task NotAnEndpoint();
            }
            """;
        var program = """
            services.AddRefitClient<IInventoryApi>()
                .ConfigureHttpClient(c => c.BaseAddress = new Uri("https://inventory.internal/api"));
            """;

        var calls = Calls(api, program);
        // Refit appends the template to the base address path: base "/api" + "/items/{id}"
        Assert.Equal(new[] { "DELETE /api/items/{id}", "GET /api/items/{id}", "POST /api/items" },
            calls.Select(c => $"{c.HttpMethod} {c.Path}").OrderBy(s => s, StringComparer.Ordinal));
        Assert.All(calls, c => Assert.Equal("https://inventory.internal/api", c.BaseAddress));
        Assert.All(calls, c => Assert.Equal(CallResolution.Resolved, c.Resolution));
        Assert.All(calls, c => Assert.Equal("refit", c.Kind));
        Assert.Contains(calls, c => c.Path == "/api/items/{id}" && c.Caller == "IInventoryApi.GetItem");
    }

    [Fact]
    public void Refit_RestService_For_and_unregistered_interfaces()
    {
        var code = """
            public interface IWeatherApi { [Get("/forecast")] Task<Forecast> Get(); }
            public interface IOrphanApi { [Get("/orphan")] Task Get(); }
            public class Startup { public void Configure() { var api = RestService.For<IWeatherApi>("https://weather.example.com"); } }
            """;

        var calls = Calls(code);
        var weather = Assert.Single(calls, c => c.Client == "IWeatherApi");
        Assert.Equal("GET https://weather.example.com/forecast [resolved]", Summary(weather));
        var orphan = Assert.Single(calls, c => c.Client == "IOrphanApi");
        Assert.Equal(CallResolution.Partial, orphan.Resolution);
    }
}
