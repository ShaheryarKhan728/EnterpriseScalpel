# Trace Matrix

**Trace requirements through your codebase and actually understand what changed.**

Trace Matrix is a CLI + web tool I built to solve a very real problem:
Figuring out what a requirement actually touched across a large codebase — especially when changes are spread across multiple commits, files, and branches.
Instead of guessing, this tool goes through your git history, picks out requirement IDs from commits, and maps them to the exact files and methods that were affected.

## Why this exists

In complex systems (especially where requirements like REQ-1234 are tied to commits), it's hard to answer questions like:

- What exactly did this requirement change?
- Which files are now risky because multiple requirements touched them?
- If I modify this file, what might I break?

I ran into this problem while working on enterprise systems. So I built something to make this visible.

## What it does
- Tracks requirements across commits using patterns like REQ-1234
- Maps them to files and actual methods that changed
- Works across branches and multiple repositories
- Filters out merge commits (to avoid duplicate/noisy data)
- Highlights:
  - high-risk files (touched by multiple requirements)
  - frequently changing areas (hotspots)
- Generates reports in HTML, JSON, CSV, or Markdown (multi-repository HTML reports are grouped into one collapsible section per repository, riskiest first)
- Can also run as a small web service with REST APIs

## Integration with Project Management Tools

You can link requirement IDs in your reports to your project management platform, so they’re not just static references.

While generating reports, you can configure your platform (e.g., ClickUp, Jira, or Azure DevOps). Once set up, every requirement ID (like REQ-1234) becomes clickable in the report.

Instead of manually searching for a task, you can just click and jump straight to it.

# This is especially useful when:

- reviewing impact during QA or release cycles
- discussing changes with stakeholders
- quickly validating what a requirement was supposed to do

It keeps the analysis connected to the actual source of truth, your task tracking system, instead of treating them as separate worlds.
  
## Requirements

- .NET 8+
- Git installed and available in PATH
- Access to the repositories you want to analyze

## Installation

### Clone the Repository
```bash
git clone https://github.com/ShaheryarKhan728/EnterpriseScalpel.git
cd EnterpriseScalpel
```

### Build the Project
```bash
dotnet build
```

### Run Tests
```bash
dotnet test TraceMatrix.sln
```
The tests live in `tests/TraceMatrix.Tests` (xUnit) and also run on every push and pull request (`.github/workflows/tests.yml`).

## 💻 Usage

### Command Line Interface

### Commands

#### 1. Analyze Requirements
Analyze one or more requirements across repositories:

```bash
# Analyze current repository
dotnet run analyze

# Analyze specific requirement in current repo
dotnet run analyze REQ-1234

# Analyze multiple repositories
dotnet run analyze --repos /path/to/repo1,/path/to/repo2

# Analyze requirement across multiple repos
dotnet run analyze --repos /path/to/repo1,/path/to/repo2 REQ-1234

# Analyze remote repositories
dotnet run analyze --repos https://github.com/org/repo.git REQ-1234
```

#### 2. File Impact Analysis
Analyze the impact of changes to a specific file:

```bash
dotnet run impact Services/PaymentService.cs
```

#### 3. Generate Reports
Generate analysis reports in different formats:

```bash
dotnet run report html
dotnet run report json
dotnet run report csv
dotnet run report markdown
```

#### 4. Find Code Hotspots
Identify high-risk areas with frequent changes and high complexity:

```bash
dotnet run hotspots
```

#### 5. List Each Service's API Endpoints
The first step of the API dependency map: the HTTP endpoints each repository (service) exposes, read from the C# source without building it.

```bash
dotnet run routes --repos https://github.com/org/orders-service,https://github.com/org/billing-service
```

Prints each service's endpoints (method, route, handler, file and line) and writes `scalpel-reports/api-endpoints.json`. Remote repositories are cloned shallowly (latest commit only).

The same view is available in the web UI in the **API map** section (Endpoints tab): one collapsible section per service, a filter, a list of routes that could not be resolved, and a JSON download.

#### 6. List the HTTP Calls Each Service Makes
The second step of the API dependency map: the outgoing HTTP calls each service makes, with their target.

```bash
dotnet run calls --repos https://github.com/org/web-app,https://github.com/org/orders-service
```

Writes `scalpel-reports/api-calls.json` (endpoints and calls for every service). In the web UI this is the **Outgoing calls** tab of the API map.

What is recognised:
- **HttpClient:** `GetAsync`/`PostAsync`/`PutAsync`/`PatchAsync`/`DeleteAsync`, the JSON helpers (`GetFromJsonAsync`, `PostAsJsonAsync`, …), `GetStringAsync`/`GetStreamAsync`/`GetByteArrayAsync`, and `SendAsync` with an `HttpRequestMessage`.
- **Where the client points:** typed clients (`AddHttpClient<OrdersClient>(c => c.BaseAddress = ...)`), named clients (`CreateClient("orders")`), `new HttpClient { BaseAddress = ... }`, absolute URLs, and .NET Aspire service names (`https+http://catalog-api`). Base addresses read from configuration (`config["Services:Orders"]`, `GetSection(...)`, `GetValue(...)`) are looked up in the repository's `appsettings*.json`. When the same client is registered in several projects, the registration in the caller's project (or the one that imports its namespace) is used.
- **Refit:** interfaces with `[Get]`, `[Post]`, … registered with `AddRefitClient<T>()` or `RestService.For<T>(...)`.
- **URLs** built from literals, constants, interpolation, `+`, `string.Format`, `new Uri(...)` and small helper methods in the same repository. Query strings are removed.

Each call is labelled:
- **resolved:** the path and the target service are both known;
- **partial** ("Target unknown"): the path is known but not which service it goes to;
- **unresolved:** the URL is only known at runtime, for example a wrapper whose path is a parameter, or a URL stored in a database. These calls are still listed with file and line.

Not covered yet: gRPC, message queues, and URLs that come from a database or other runtime data.

#### 7. Show Which Service Depends on Which
The third step of the API dependency map: each outgoing call is connected to the endpoint it reaches.

```bash
dotnet run dependencies --repos https://github.com/org/web-app,https://github.com/org/orders-service,https://github.com/org/billing-service
```

Prints each link (caller → service called, with the routes) and the calls that could not be connected, and writes `scalpel-reports/api-dependencies.json`. In the web UI this is the **Dependencies** tab of the API map, with two views:
- **Map** (default): a network map. Each circle is a service (bigger = called by more services, colour = repository) and lines join services that call each other: red with arrows at both ends for **two-way dependencies**, orange for links that are part of a **cycle**, dashed when matched on the path only. Hover or focus a service to spotlight its links, click it to pin the highlight and filter the tables, drag circles, zoom, pan and open it full screen. A **Tangling** panel lists the two-way dependencies, the cycles and the most coupled services (how many services call each one, and how many it calls).
- **Layered**: callers on the left, the services they call on the right.

Below the diagram: a table per link with each call's match and reason, and the calls that could not be connected. The CLI prints the same tangling summary.

The **Endpoint usage** tab shows the same links from the endpoint's side: which services call each endpoint.
- **Diagram**: calling services on the left, endpoints grouped by the service that owns them on the right, a line from each caller to every endpoint it calls and a `×N` count of callers per endpoint. Hover or focus an endpoint to see who calls it, or a service to see what it calls; click to pin and filter the list.
- **List**: one section per service, each endpoint with a chip per calling service (number of calls, exact or probable) and the call sites, most-called endpoints first. Endpoints that no analysed service calls are hidden unless you tick the box, which helps spot unused endpoints. Type a service name in the filter to see every endpoint it uses.

How calls are matched:
- **On the path first.** Literal segments must be equal, a route parameter matches any value, optional parameters may be missing and a catch-all takes the rest. The HTTP method must agree unless either side is `ANY`. When several routes match, the most specific one wins.
- **Exact:** the call's base address host names the service whose route matched (for example `catalog-api` ↔ `Catalog.API`, `orders.internal` ↔ `orders`).
- **Probable:** the route matches but the host does not confirm the service, for example when the base address is unknown. A path that matches the end of a route (`/catalog-items` ↔ `/api/catalog-items`) is also probable, because the base address may add the beginning.
- **Not connected**, with the reason: the URL is only known at runtime, no analysed service exposes the route, the path has no fixed part to match on (such as `/`), or the host is an external API (for example `api.stripe.com`).

A repository that contains several .NET projects with endpoints or calls (a monorepo) gets one node per project, for example `Catalog.API (eShop)`, so calls between its projects show as links. A host can also name the .NET project inside a repository whose folder has another name (host `tracematrix` reaches a repository containing `TraceMatrix.csproj`).

Add every service that calls or is called: a call can only be connected to an endpoint of a repository you include.

What is recognised:
- **Controllers:** `[Route]`, `[HttpGet]`/`[HttpPost]`/…, `[AcceptVerbs]`, the `[controller]`, `[action]` and `[area]` tokens, `[ActionName]`, `[NonAction]`, absolute (`/` or `~/`) action routes, and routes and actions inherited from base controllers.
- **Conventional routing:** `MapControllerRoute` and `MapDefaultControllerRoute` for controllers without route attributes.
- **Minimal APIs:** `MapGet`/`MapPost`/`MapPut`/`MapDelete`/`MapPatch`, `MapMethods`, `Map`, `MapHealthChecks`, and `MapGroup` prefixes through variables, fluent calls (`.WithTags()`, `.RequireAuthorization()`, …) and extension methods called with a group.
- **Route strings** can be literals, constants (`ApiRoutes.Orders`), concatenations, interpolations of constants or `nameof()`.

What is not covered: gRPC, Razor Pages and SignalR hubs, and routes whose text comes from configuration, a database or other runtime values. Those are listed as **warnings** with file and line instead of being guessed. Files in test projects (`*.Tests`, `tests/`, …) and anything not tracked by git are skipped.

### Repository URL Formats

Trace Matrix supports various repository URL formats with automatic branch detection:

#### GitHub Formats
```bash
# GitHub tree URL (branch will be extracted)
https://github.com/org/repo/tree/develop

# GitHub with hash notation
https://github.com/org/repo.git#main

# Standard Git URL (uses default branch)
https://github.com/org/repo.git
```

#### GitLab Formats
```bash
# GitLab tree URL (branch will be extracted)
https://gitlab.com/group/project/-/tree/develop

# GitLab with query parameters
https://gitlab.com/group/project/-/tree/staging?ref_type=heads

# GitLab with hash notation
https://gitlab.com/group/project.git#develop
```

#### Git SSH Format
```bash
# SSH URL with branch
git@github.com:org/repo.git#develop

# Standard SSH URL (uses default branch)
git@github.com:org/repo.git
```

## Web Interface

Trace Matrix includes a web-based interface for analysis via REST API.

### Start Web Server
```bash
dotnet run serve
```

The server will start on `http://localhost:5001`

### REST API Endpoints

#### Generate Report
```
POST /api/generate-report
Content-Type: application/json

Request Body:
{
  "repositories": ["https://github.com/org/repo.git"],
  "requirementIds": ["REQ-1234"],
  "requirementPattern": "[A-Z]+-\\d+",
  "format": "html"  // or "json", "csv"
}

Response: Generated report in requested format
```

#### What will my change affect?
Lists every requirement whose commits touched the files or methods you are about to change, i.e. what to retest.
```
POST /api/impact
Content-Type: application/json

{
  "repositories": ["https://github.com/org/repo.git"],
  "targets": ["PaymentService.cs", "Services/OrderService.cs::Refund", "::Checkout"],
  "requirementPattern": "(?i)REQ-\\d+",   // optional
  "pmPlatform": "clickup"                 // optional: adds task links
}

Response:
{
  "requirements": [{ "id": "REQ-12", "url": "https://..." }],
  "targets": [{ "target": "PaymentService.cs",
                "matches": [{ "file": "repo/src/PaymentService.cs", "method": null, "requirements": ["REQ-12"] }] }],
  "unmatched": []
}
```
A target can be a file name, a path ending (matched on folder boundaries), `File.cs::Method`, or `::Method` for that method in any file (method matching is C# only). Up to 20 targets per request.

When the changed code contains HTTP endpoints, the response also has `consumers`: each endpoint (method and route, handler, file and line) with the places in the other repositories of the request that call it (`from`, `caller`, `file`, `line`, `confidence`). Include the repositories of the calling services to see them.

#### API map: endpoints and outgoing calls
```
POST /api/api-map
Content-Type: application/json

{ "repositories": ["https://github.com/org/web-app", "https://github.com/org/orders-service"] }
```
Returns, for each service, both its `endpoints` (as in `/api/routes`) and its `calls`: `httpMethod`, `path`, `normalizedPath`, `baseAddress`, `targetHost`, `baseAddressSource`, `kind` (httpclient or refit), `client`, `caller`, `file`, `line`, `resolution` (resolved, partial or unresolved) and `note`. Each repository is cloned once.

The response also has a `graph`: `nodes` (services, or projects of a monorepo), `edges` (caller → callee with call, exact and probable counts and the routes), `dependencies` (each matched call with `confidence` exact or probable and a `reason`) and `unmatched` (calls not connected, with `category` unresolved, no-endpoint or external and a `reason`), `twoWay` (pairs that call each other), `cycles` (loops of three or more nodes) and `coupling` (per node: `calledBy` and `calls`).

#### Service endpoints (API dependency map, phase 1)
```
POST /api/routes
Content-Type: application/json

{ "repositories": ["https://github.com/org/orders-service", "https://github.com/org/billing-service"] }

Response:
{
  "services": [
    { "service": "orders-service",
      "endpoints": [{ "service": "orders-service", "httpMethod": "GET", "route": "/api/orders/{id:int}",
                      "normalizedRoute": "/api/orders/{}", "kind": "controller",
                      "handler": "OrdersController.Get", "file": "src/Controllers/OrdersController.cs", "line": 24 }] }
  ],
  "warnings": [{ "service": "billing-service", "file": "Program.cs", "line": 40,
                 "message": "Route pattern of MapGet could not be resolved: config[\"Route\"]" }]
}
```
`httpMethod` is `ANY` when the endpoint accepts every verb. `normalizedRoute` is lower-case with parameters replaced by `{}` (catch-all `{**}`); later phases use it to match calls between services.

Requirement IDs may contain letters, digits, `.`, `_` and `-` (for example `REQ-1234` or `PSW-1234`).
Set `requirementPattern` (or `RequirementPattern` in `scalpel.config.json`) to match your IDs, e.g. `(?i)\bPSW-\d+\b`.

### Security and server settings

The API runs git on the server, so it is locked down by default:

- The server listens on `127.0.0.1` only. Set `SCALPEL_HOST=0.0.0.0` to accept remote connections (the Docker image does this). The API has no authentication, so only expose it on a trusted network.
- Requests must use `Content-Type: application/json` and come from the same origin, which blocks cross-site requests from other web pages.
- Only `https://` repository URLs are accepted by the API. Analysing local server paths needs `SCALPEL_ALLOW_LOCAL_REPOS=true`.
- Cloned repositories are deleted after each request.

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `5001` (`5000` in Docker) | HTTP port |
| `SCALPEL_HOST` | `127.0.0.1` | Bind address |
| `SCALPEL_ALLOW_LOCAL_REPOS` | `false` | Allow local paths in API requests |
| `SCALPEL_CLONE_TIMEOUT_SECONDS` | `300` | Maximum time for one `git clone` |
| `SCALPEL_MAX_CONCURRENT_REPORTS` | `2` | Concurrent reports before the API returns 429 |

## How It Works

1. Scan git commits for requirement IDs
2. Ignore merge commits (they create noise)
3. Track which files changed per requirement
4. Parse C# files using Roslyn to find methods
5. Match actual changed lines to method ranges
6. Build a mapping:
   - requirement → file → method
7. Calculate risk based on overlap and change frequency

## A few important notes
- Merge commits are ignored on purpose
→ they often duplicate requirement IDs and distort results
- If you're analyzing a remote repo, always specify the branch
→ otherwise git defaults might give misleading results
- Method-level tracking is based on actual line changes
→ not just file-level guesses

## Project Structure

```
TraceMatrix/
├── Services/
│   ├── TraceMatrixApp.cs             # CLI commands, web API and analysis engine
│   ├── ReportService.cs              # HTML/CSV report generation
│   ├── ImpactService.cs              # "What will my change affect?"
│   ├── SourceIndex.cs                # Parsed C# source, constants and appsettings of a repository
│   ├── RouteExtractor.cs             # API map: endpoints each service exposes
│   ├── HttpCallExtractor.cs          # API map: HTTP calls each service makes
│   ├── DependencyMatcher.cs          # API map: calls matched to endpoints, dependency graph
│   ├── RouteTemplate.cs              # Route combining and normalising
│   ├── GitRunner.cs                  # Safe git process execution
│   ├── InputValidator.cs             # Validation of URLs, branches, requirement IDs, patterns
│   ├── WebRequestGuard.cs            # Same-origin and content-type checks for the API
│   └── PMIntegration.*.cs            # Jira, ClickUp and Azure DevOps clients
├── Models/                           # Analysis, API map and request/response models
├── Logging/                          # Logging interface and console logger
├── wwwroot/                          # Web UI (index.html, app.js)
├── tests/TraceMatrix.Tests/          # xUnit tests
├── scalpel.config.json               # Configuration file
├── Program.cs                        # Entry point
└── TraceMatrix.csproj                # Project file
```
## Contributing

If you find something missing or want to improve it:

1. Fork the repo
2. Create a branch
3. Open a PR

**Author**
Shaheryar Khan
https://www.linkedin.com/in/shaheryarkhan28/
Emailshaheryar@gmail.com
