using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace TraceMatrix
{
    /// <summary>
    /// Enterprise-grade requirement traceability and impact analysis tool
    /// </summary>
    public class TraceMatrixApp
    {
        private readonly Configuration _config;
        private readonly ILogger _logger;
        private readonly ReportService _reportService;

        /// <summary>
        /// Everything an analysis needs, passed explicitly so concurrent analyses never share
        /// process-wide state (current directory, configured pattern).
        /// </summary>
        private sealed record RepoContext(string Path, Regex Pattern);

        private RepoContext CurrentDirectoryContext() => new(Directory.GetCurrentDirectory(), CreateConfiguredPattern());

        /// <summary>Compiles the configured RequirementPattern (with a match timeout) or fails with a clear message.</summary>
        private Regex CreateConfiguredPattern()
        {
            if (InputValidator.TryCreatePattern(_config.RequirementPattern, out var regex, out var error))
                return regex!;
            throw new InvalidOperationException($"RequirementPattern in scalpel.config.json is invalid. {error}");
        }

        public TraceMatrixApp(Configuration config, ILogger logger)
        {
            _config = config;
            _logger = logger;
            _reportService = new ReportService();
        }

        public void ExecuteCommand(string[] args)
        {
            var command = args[0].ToLower();
            switch (command)
            {
                case "analyze":
                    var repositories = new List<string>();
                    string requirementId = null;
                    bool usePM = false;

                    for (int i = 1; i < args.Length; i++)
                    {
                        if (args[i] == "--repos" && i + 1 < args.Length)
                        {
                            repositories.AddRange(args[i + 1].Split(',').Select(r => r.Trim()));
                            i++;
                        }
                        else if (args[i] == "--pm")
                        {
                            usePM = true;
                        }
                        else if (!args[i].StartsWith("--"))
                        {
                            requirementId = args[i];
                        }
                    }
                    _logger.Info($"Use PM integration: {usePM}");

                    if (usePM)
                    {
                        AnalyzeWithRepositoriesAndPM(repositories, requirementId);
                    }
                    else
                    {
                        AnalyzeWithRepositories(repositories, requirementId);
                    }
                    break;
                case "impact":
                    if (args.Length < 2)
                    {
                        _logger.Error("Usage: scalpel impact <filepath>");
                        return;
                    }
                    AnalyzeFileImpact(args[1]);
                    break;
                case "report":
                    var format = args.Length > 1 ? args[1] : "html";
                    GenerateReport(format);
                    break;
                case "hotspots":
                    FindHotspots();
                    break;
                case "routes":
                    var routeRepos = new List<string>();
                    for (int i = 1; i < args.Length; i++)
                    {
                        if (args[i] == "--repos" && i + 1 < args.Length)
                        {
                            routeRepos.AddRange(args[i + 1].Split(',').Select(r => r.Trim()).Where(r => r.Length > 0));
                            i++;
                        }
                    }
                    if (routeRepos.Count == 0) routeRepos.Add(Directory.GetCurrentDirectory());
                    PrintAndExportRoutes(MapRepositoryRoutes(routeRepos, fromApi: false));
                    break;
                case "calls":
                    var callRepos = new List<string>();
                    for (int i = 1; i < args.Length; i++)
                    {
                        if (args[i] == "--repos" && i + 1 < args.Length)
                        {
                            callRepos.AddRange(args[i + 1].Split(',').Select(r => r.Trim()).Where(r => r.Length > 0));
                            i++;
                        }
                    }
                    if (callRepos.Count == 0) callRepos.Add(Directory.GetCurrentDirectory());
                    PrintAndExportCalls(MapRepositoryApis(callRepos, fromApi: false));
                    break;
                case "dependencies":
                    var depRepos = new List<string>();
                    for (int i = 1; i < args.Length; i++)
                    {
                        if (args[i] == "--repos" && i + 1 < args.Length)
                        {
                            depRepos.AddRange(args[i + 1].Split(',').Select(r => r.Trim()).Where(r => r.Length > 0));
                            i++;
                        }
                    }
                    if (depRepos.Count == 0) depRepos.Add(Directory.GetCurrentDirectory());
                    PrintAndExportDependencies(MapRepositoryApis(depRepos, fromApi: false));
                    break;
                default:
                    ShowHelp();
                    break;
            }
        }

        private void AnalyzeWithRepositories(List<string> repositories, string? requirementId)
        {
            _logger.Info($"Analyzing {(repositories.Count > 0 ? repositories.Count + " repositories" : "current repository")}...");

            if (repositories.Count == 0)
            {
                repositories.Add(Directory.GetCurrentDirectory());
            }

            var allAnalysisResults = AnalyzeRepositoryList(repositories, requirementId, CreateConfiguredPattern(), fromApi: false);

            if (allAnalysisResults.Count > 0)
            {
                var mergedAnalysis = MergeAnalysisResults(allAnalysisResults);
                DisplayAnalysis(mergedAnalysis);
                ExportResults(mergedAnalysis);
            }
            else
            {
                _logger.Warning("No analysis results to display");
            }
        }

        /// <summary>
        /// Analyzes each repository, cloning remote URLs into a temp directory that is always deleted afterwards.
        /// API callers (<paramref name="fromApi"/>) may only use https:// URLs unless SCALPEL_ALLOW_LOCAL_REPOS=true.
        /// </summary>
        private List<AnalysisResult> AnalyzeRepositoryList(IEnumerable<string> repositories, string? requirementId, Regex pattern, bool fromApi)
        {
            var results = new List<AnalysisResult>();

            foreach (var repo in repositories)
            {
                string? tempDir = null;
                try
                {
                    _logger.Info($"Processing repository: {RedactRepository(repo)}");
                    string workDir;
                    string display;

                    var sampleDir = IsSampleRepository(repo) ? EnsureSampleClone() : null;
                    if (sampleDir != null)
                    {
                        // Persistent clone: never deleted, refreshed periodically. Results are cached per
                        // (current refs, pattern, requirement), so new commits invalidate them automatically.
                        var cacheKey = $"{SampleRefsFingerprint(sampleDir)}|{pattern}|{requirementId}";
                        if (!_sampleAnalysisCache.TryGetValue(cacheKey, out var cached))
                        {
                            var sampleCtx = new RepoContext(sampleDir, pattern);
                            cached = string.IsNullOrEmpty(requirementId)
                                ? PerformCompleteAnalysis(sampleCtx)
                                : AnalyzeRequirementInRepository(sampleCtx, requirementId);
                            if (cached != null)
                            {
                                cached.RepositoryPath = RedactRepository(_config.SampleRepository!);
                                if (_sampleAnalysisCache.Count >= 50) _sampleAnalysisCache.Clear();
                                _sampleAnalysisCache[cacheKey] = cached;
                            }
                        }
                        else
                        {
                            _logger.Info("Using cached analysis for the sample repository");
                        }

                        if (cached != null) results.Add(cached);
                        continue;
                    }
                    var opened = OpenRepository(repo, fromApi);
                    if (opened == null) continue;
                    tempDir = opened.TempDir;
                    workDir = opened.WorkDir;
                    display = opened.Display;

                    var ctx = new RepoContext(workDir, pattern);
                    var analysis = string.IsNullOrEmpty(requirementId)
                        ? PerformCompleteAnalysis(ctx)
                        : AnalyzeRequirementInRepository(ctx, requirementId);

                    if (analysis != null)
                    {
                        // Never expose server-side temp paths; report the repository the user asked for.
                        analysis.RepositoryPath = display;
                        results.Add(analysis);
                    }
                }
                finally
                {
                    if (tempDir != null)
                    {
                        DeleteDirectoryQuietly(tempDir);
                    }
                }
            }

            return results;
        }

        private void PrintAndExportDependencies(ApiMapResult result)
        {
            var graph = result.Graph!;
            var labels = graph.Nodes.ToDictionary(n => n.Id, n => n.Label, StringComparer.OrdinalIgnoreCase);
            string Label(string id) => labels.TryGetValue(id, out var l) ? l : id;

            Console.WriteLine($"\n🕸️  Dependency graph: {graph.Nodes.Count} node(s), {graph.Edges.Count} dependency link(s)");
            foreach (var edge in graph.Edges)
            {
                Console.WriteLine($"\n   {Label(edge.From)}  ->  {Label(edge.To)}   ({edge.Calls} call(s): {edge.Exact} exact, {edge.Probable} probable)");
                foreach (var route in edge.Routes) Console.WriteLine($"      {route}");
            }

            if (graph.TwoWay.Count > 0 || graph.Cycles.Count > 0)
            {
                Console.WriteLine("\n🔁 Tangling:");
                foreach (var pair in graph.TwoWay) Console.WriteLine($"   two-way: {Label(pair.A)}  <->  {Label(pair.B)}");
                foreach (var cycle in graph.Cycles) Console.WriteLine($"   cycle:   {string.Join("  ->  ", cycle.Select(Label))}  ->  {Label(cycle[0])}");
            }

            if (graph.Coupling.Count > 0)
            {
                Console.WriteLine("\n📌 Most coupled (called by / calls):");
                foreach (var c in graph.Coupling.Take(10)) Console.WriteLine($"   {Label(c.Node),-40} {c.CalledBy,3} / {c.Calls,-3}");
            }

            if (graph.Unmatched.Count > 0)
            {
                Console.WriteLine($"\n⚠️  {graph.Unmatched.Count} call(s) not connected to an analysed endpoint:");
                foreach (var group in graph.Unmatched.GroupBy(u => u.Category).OrderBy(g => g.Key, StringComparer.Ordinal))
                {
                    Console.WriteLine($"   {group.Key}: {group.Count()}");
                    foreach (var u in group.Take(10))
                    {
                        Console.WriteLine($"      {Label(u.From)}  {u.Call.HttpMethod} {u.Call.Path ?? "(URL unresolved)"}  ({u.Call.File}:{u.Call.Line})  {u.Reason}");
                    }
                    if (group.Count() > 10) Console.WriteLine($"      ... and {group.Count() - 10} more (see the JSON file)");
                }
            }

            var outputDir = Path.GetFullPath(_config.OutputDirectory);
            Directory.CreateDirectory(outputDir);
            var path = Path.Combine(outputDir, "api-dependencies.json");
            File.WriteAllText(path, JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true }));
            _logger.Success($"Dependency map exported to: {path}");
        }

        private void PrintAndExportCalls(ApiMapResult result)
        {
            foreach (var service in result.Services)
            {
                Console.WriteLine($"\n📡 {service.Service}: {service.Calls.Count} outgoing call(s)");
                foreach (var c in service.Calls)
                {
                    var target = c.BaseAddress ?? "(target unknown)";
                    var callPath = c.Path ?? "(URL unresolved)";
                    Console.WriteLine($"   {c.HttpMethod,-7} {callPath,-40} -> {target,-32} {c.Resolution,-10} {c.Caller}  ({c.File}:{c.Line})");
                    if (c.Note != null) Console.WriteLine($"           {c.Note}");
                }
            }

            var outputDir = Path.GetFullPath(_config.OutputDirectory);
            Directory.CreateDirectory(outputDir);
            var path = Path.Combine(outputDir, "api-calls.json");
            File.WriteAllText(path, JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true }));
            _logger.Success($"Endpoints and calls exported to: {path}");
        }

        private void PrintAndExportRoutes(RouteMapResult result)
        {
            foreach (var service in result.Services)
            {
                Console.WriteLine($"\n🌐 {service.Service}: {service.Endpoints.Count} endpoint(s)");
                foreach (var e in service.Endpoints)
                {
                    Console.WriteLine($"   {e.HttpMethod,-7} {e.Route,-45} {e.Handler}  ({e.File}:{e.Line})");
                }
            }

            if (result.Warnings.Count > 0)
            {
                Console.WriteLine($"\n⚠️  {result.Warnings.Count} route(s) could not be resolved:");
                foreach (var w in result.Warnings)
                {
                    Console.WriteLine($"   {w.Service}: {w.File}:{w.Line}  {w.Message}");
                }
            }

            var outputDir = Path.GetFullPath(_config.OutputDirectory);
            Directory.CreateDirectory(outputDir);
            var path = Path.Combine(outputDir, "api-endpoints.json");
            File.WriteAllText(path, JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true }));
            _logger.Success($"Endpoints exported to: {path}");
        }

        /// <summary>A repository ready to read: its working directory, a display name, and a temp clone to delete (if any).</summary>
        private sealed record OpenedRepository(string WorkDir, string Display, string? TempDir);

        /// <summary>
        /// Clones a remote URL into a temp directory, or uses a local path (CLI, or API with
        /// SCALPEL_ALLOW_LOCAL_REPOS=true). Returns null when the repository is rejected or unavailable.
        /// The caller must delete <see cref="OpenedRepository.TempDir"/> when done.
        /// </summary>
        private OpenedRepository? OpenRepository(string repo, bool fromApi, bool shallow = false)
        {
            if (IsRepositoryUrl(repo))
            {
                var (repoUrl, branchName) = ParseRepositoryUrl(repo);
                var tempDir = CloneRepository(repoUrl, branchName, allowSsh: !fromApi, shallow: shallow);
                if (string.IsNullOrEmpty(tempDir))
                {
                    _logger.Warning($"Failed to clone repository: {RedactRepository(repo)}");
                    return null;
                }
                return new OpenedRepository(tempDir, RedactRepository(repoUrl), tempDir);
            }

            if ((!fromApi || AllowLocalRepositories) && Directory.Exists(repo))
            {
                var path = Path.GetFullPath(repo);
                return new OpenedRepository(path, path, null);
            }

            _logger.Warning(fromApi && !AllowLocalRepositories
                ? $"Rejected repository '{repo}': only https:// repository URLs are accepted."
                : $"Repository not found: {repo}");
            return null;
        }

        /// <summary>
        /// Phase 1 of the API dependency map: the HTTP endpoints each repository (service) exposes.
        /// Service names are the repository names, de-duplicated (orders, orders-2) like merged reports.
        /// </summary>
        public RouteMapResult MapRepositoryRoutes(IEnumerable<string> repositories, bool fromApi)
        {
            var map = MapRepositoryApis(repositories, fromApi);
            return new RouteMapResult(map.Services.Select(s => new ServiceEndpoints(s.Service, s.Endpoints)).ToList(), map.Warnings);
        }

        /// <summary>
        /// API dependency map, phases 1 and 2: for each repository (service), the HTTP endpoints it
        /// exposes and the HTTP calls it makes. Each repository is read once (shallow clone for URLs).
        /// </summary>
        public ApiMapResult MapRepositoryApis(IEnumerable<string> repositories, bool fromApi)
        {
            var services = new List<ServiceApiMap>();
            var warnings = new List<RouteWarning>();
            var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var repo in repositories)
            {
                string? tempDir = null;
                try
                {
                    _logger.Info($"Mapping APIs: {RedactRepository(repo)}");
                    string workDir;
                    string display;

                    var sampleDir = IsSampleRepository(repo) ? EnsureSampleClone() : null;
                    if (sampleDir != null)
                    {
                        workDir = sampleDir;
                        display = RedactRepository(_config.SampleRepository!);
                    }
                    else
                    {
                        var opened = OpenRepository(repo, fromApi, shallow: true);
                        if (opened == null) continue;
                        tempDir = opened.TempDir;
                        workDir = opened.WorkDir;
                        display = opened.Display;
                    }

                    var baseName = RepositoryShortName(display);
                    var name = baseName;
                    for (var n = 2; !usedNames.Add(name); n++) name = $"{baseName}-{n}";

                    var index = SourceIndex.FromRepository(workDir);
                    var (rawEndpoints, routeWarnings) = RouteExtractor.Extract(name, index);
                    // Tag each endpoint and call with its .NET project, so a monorepo's projects become separate graph nodes
                    var endpoints = rawEndpoints.Select(e => e with { Project = index.ProjectOf(e.File) }).ToList();
                    var calls = HttpCallExtractor.Extract(name, index).Select(c => c with { Project = index.ProjectOf(c.File) }).ToList();

                    services.Add(new ServiceApiMap(
                        name,
                        endpoints.OrderBy(e => e.Route, StringComparer.OrdinalIgnoreCase).ThenBy(e => e.HttpMethod, StringComparer.Ordinal).ToList(),
                        calls.OrderBy(c => c.Resolution == CallResolution.Resolved ? 0 : c.Resolution == CallResolution.Partial ? 1 : 2)
                             .ThenBy(c => c.Path ?? "", StringComparer.OrdinalIgnoreCase)
                             .ThenBy(c => c.HttpMethod, StringComparer.Ordinal)
                             .ToList()));
                    warnings.AddRange(routeWarnings);
                    _logger.Info($"[API MAP] {name}: {endpoints.Count} endpoint(s), {calls.Count} outgoing call(s), {routeWarnings.Count} warning(s)");
                }
                finally
                {
                    if (tempDir != null) DeleteDirectoryQuietly(tempDir);
                }
            }

            // Phase 3: connect calls to the endpoints they reach
            var graph = DependencyMatcher.Build(services);
            _logger.Info($"[API MAP] dependency graph: {graph.Nodes.Count} node(s), {graph.Edges.Count} edge(s), " +
                         $"{graph.Dependencies.Count} matched call(s), {graph.Unmatched.Count} unmatched");
            return new ApiMapResult(services, warnings) { Graph = graph };
        }

        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, AnalysisResult> _sampleAnalysisCache = new();

        /// <summary>Hash of every ref in the sample clone; changes whenever a fetch brings new commits.</summary>
        private static string SampleRefsFingerprint(string repoPath)
        {
            var refs = GitRunner.Run(new[] { "show-ref" }, repoPath, TimeSpan.FromSeconds(30)).Output;
            var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(refs));
            return Convert.ToHexString(hash);
        }

        private readonly object _sampleLock = new();
        private DateTime _sampleLastRefreshUtc = DateTime.MinValue;

        private static string NormalizeRepositoryUrl(string url)
        {
            var normalized = RedactRepository(url.Trim()).TrimEnd('/');
            return normalized.EndsWith(".git", StringComparison.OrdinalIgnoreCase)
                ? normalized.Substring(0, normalized.Length - 4)
                : normalized;
        }

        /// <summary>True when the input is exactly the configured sample repository (default branch).</summary>
        private bool IsSampleRepository(string repo) =>
            !string.IsNullOrWhiteSpace(_config.SampleRepository)
            && string.Equals(NormalizeRepositoryUrl(repo), NormalizeRepositoryUrl(_config.SampleRepository), StringComparison.OrdinalIgnoreCase);

        private string SampleClonePath =>
            Path.Combine(Path.GetFullPath(_config.SampleCacheDirectory), RepositoryShortName(_config.SampleRepository));

        /// <summary>
        /// Returns the path of the persistent sample clone, cloning it on first use and fetching new
        /// commits at most every SampleRefreshMinutes. Returns null if it can't be prepared, in which
        /// case callers fall back to a normal temporary clone.
        /// </summary>
        private string? EnsureSampleClone()
        {
            var url = _config.SampleRepository;
            if (string.IsNullOrWhiteSpace(url) || !InputValidator.IsValidCloneUrl(url, allowSsh: false))
                return null;

            var path = SampleClonePath;
            lock (_sampleLock)
            {
                try
                {
                    if (Directory.Exists(Path.Combine(path, ".git")))
                    {
                        if (DateTime.UtcNow - _sampleLastRefreshUtc >= TimeSpan.FromMinutes(Math.Max(1, _config.SampleRefreshMinutes)))
                        {
                            // fetch only updates refs atomically, so concurrent readers are unaffected.
                            var fetch = GitRunner.Run(new[] { "fetch", "--prune", "--quiet", "origin" }, path, CloneTimeout);
                            if (fetch.ExitCode == 0)
                            {
                                // Fetch updates history only. Route mapping reads the checked-out files, so move
                                // the working tree to the latest default branch too (this clone is ours alone).
                                var reset = GitRunner.Run(new[] { "reset", "--hard", "--quiet", "origin/HEAD" }, path, TimeSpan.FromMinutes(2));
                                if (reset.ExitCode != 0)
                                    _logger.Warning($"Could not update sample working tree: {reset.Error}");
                                _logger.Info("Sample repository refreshed");
                            }
                            else
                                _logger.Warning($"Could not refresh sample repository (using cached copy): {fetch.Error}");
                            _sampleLastRefreshUtc = DateTime.UtcNow;
                        }
                        return path;
                    }

                    _logger.Info($"Cloning sample repository into {path}...");
                    DeleteDirectoryQuietly(path); // clear any half-finished clone
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    var clone = GitRunner.Run(new[] { "clone", "--no-recurse-submodules", "--", url, path }, timeout: CloneTimeout);
                    if (clone.ExitCode != 0)
                    {
                        _logger.Warning($"Could not clone sample repository: {(clone.TimedOut ? "timed out" : clone.Error)}");
                        DeleteDirectoryQuietly(path);
                        return null;
                    }

                    _sampleLastRefreshUtc = DateTime.UtcNow;
                    _logger.Success("Sample repository ready");
                    return path;
                }
                catch (Exception ex)
                {
                    _logger.Warning($"Sample repository unavailable: {ex.Message}");
                    return null;
                }
            }
        }

        internal static bool AllowLocalRepositories =>
            string.Equals(Environment.GetEnvironmentVariable("SCALPEL_ALLOW_LOCAL_REPOS"), "true", StringComparison.OrdinalIgnoreCase);

        private static TimeSpan CloneTimeout =>
            int.TryParse(Environment.GetEnvironmentVariable("SCALPEL_CLONE_TIMEOUT_SECONDS"), out var seconds) && seconds > 0
                ? TimeSpan.FromSeconds(seconds)
                : TimeSpan.FromMinutes(5);

        /// <summary>Removes credentials, query strings and fragments from repository URLs before logging or reporting them.</summary>
        internal static string RedactRepository(string repository)
        {
            if (Uri.TryCreate(repository, UriKind.Absolute, out var uri) &&
                (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
            {
                var builder = new UriBuilder(uri) { UserName = string.Empty, Password = string.Empty, Query = string.Empty, Fragment = string.Empty };
                return builder.Uri.GetLeftPart(UriPartial.Path);
            }
            return repository;
        }

        private void DeleteDirectoryQuietly(string path)
        {
            try
            {
                if (!Directory.Exists(path)) return;
                // git marks pack files read-only, which makes Directory.Delete fail on Windows.
                foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                }
                Directory.Delete(path, recursive: true);
            }
            catch (Exception ex)
            {
                _logger.Warning($"Could not delete temporary clone {path}: {ex.Message}");
            }
        }

        private bool IsRepositoryUrl(string repository)
        {
            return repository.StartsWith("http://") ||
                   repository.StartsWith("https://") ||
                   repository.StartsWith("git@") ||
                   repository.EndsWith(".git");
        }

        /// <summary>
        /// Extracts repository URL and branch name from repository input.
        /// Supports formats like:
        /// - https://github.com/user/repo/tree/develop
        /// - https://gitlab.com/group/project/-/tree/develop
        /// - https://gitlab.com/group/project/-/tree/develop?ref_type=heads
        /// - https://github.com/user/repo.git
        /// - git@github.com:user/repo.git
        /// </summary>
        private (string repositoryUrl, string branchName) ParseRepositoryUrl(string repositoryInput)
        {
            string repositoryUrl = repositoryInput;
            string branchName = null;

            // Handle GitHub tree URLs: https://github.com/user/repo/tree/branch-name
            var githubTreeMatch = Regex.Match(repositoryInput, @"(https?://github\.com/[^/]+/[^/]+)/tree/(.+?)(?:\?|$)");
            if (githubTreeMatch.Success)
            {
                repositoryUrl = githubTreeMatch.Groups[1].Value + ".git";
                branchName = githubTreeMatch.Groups[2].Value;
                return (repositoryUrl, branchName);
            }

            // Handle GitLab tree URLs: https://gitlab.com/group/project/-/tree/branch-name
            var gitlabTreeMatch = Regex.Match(repositoryInput, @"(https?://[^/]+/[^/]+/[^/]+)/-/tree/(.+?)(?:\?|$)");
            if (gitlabTreeMatch.Success)
            {
                repositoryUrl = gitlabTreeMatch.Groups[1].Value + ".git";
                branchName = gitlabTreeMatch.Groups[2].Value;
                return (repositoryUrl, branchName);
            }

            // Handle git SSH URLs with branch (if specified with #): git@github.com:user/repo.git#branch-name
            var sshBranchMatch = Regex.Match(repositoryInput, @"(git@.+\.git)#(.+)");
            if (sshBranchMatch.Success)
            {
                repositoryUrl = sshBranchMatch.Groups[1].Value;
                branchName = sshBranchMatch.Groups[2].Value;
                return (repositoryUrl, branchName);
            }

            // Handle https URLs with branch (if specified with #): https://github.com/user/repo.git#branch-name
            var httpsBranchMatch = Regex.Match(repositoryInput, @"(https?://.+\.git)#(.+)");
            if (httpsBranchMatch.Success)
            {
                repositoryUrl = httpsBranchMatch.Groups[1].Value;
                branchName = httpsBranchMatch.Groups[2].Value;
                return (repositoryUrl, branchName);
            }

            // Handle Bitbucket URLs: https://bitbucket.org/owner/repo/src/branch
            var bitbucketMatch = Regex.Match(repositoryInput, @"(https?://bitbucket\.org/[^/]+/[^/]+)/src/(.+?)(?:\?|$)");
            if (bitbucketMatch.Success)
            {
                repositoryUrl = bitbucketMatch.Groups[1].Value + ".git";
                branchName = bitbucketMatch.Groups[2].Value;
                return (repositoryUrl, branchName);
            }

            // Handle Azure DevOps URLs: https://dev.azure.com/org/project/_git/repo?version=GBbranch
            var azureMatch = Regex.Match(repositoryInput, @"(https?://dev\.azure\.com/[^/]+/[^/]+/_git/[^?]+)(?:\?version=GB(.+))?");
            if (azureMatch.Success)
            {
                repositoryUrl = azureMatch.Groups[1].Value; // Azure clone URL needs no .git suffix
                branchName = azureMatch.Groups[2].Success ? azureMatch.Groups[2].Value : null;
                return (repositoryUrl, branchName);
            }

            return (repositoryUrl, branchName);
        }

        private string? CloneRepository(string repositoryUrl, string? branchName = null, bool allowSsh = true, bool shallow = false)
        {
            if (!InputValidator.IsValidCloneUrl(repositoryUrl, allowSsh))
            {
                _logger.Error("Rejected repository URL: only https:// URLs" + (allowSsh ? " and git@host:path SSH URLs" : "") + " are allowed.");
                return null;
            }
            if (branchName != null && !InputValidator.IsValidBranchName(branchName))
            {
                _logger.Error($"Rejected branch name: '{branchName}' contains characters that are not allowed.");
                return null;
            }

            try
            {
                var tempDir = Path.Combine(Path.GetTempPath(), "scalpel-" + Guid.NewGuid().ToString("N").Substring(0, 12));
                Directory.CreateDirectory(tempDir);

                _logger.Info($"Cloning repository to: {tempDir}");
                if (!string.IsNullOrEmpty(branchName))
                {
                    _logger.Info($"Checking out branch: {branchName}");
                }

                // Each value is its own argv entry; "--" ends option parsing before the positional arguments.
                var cloneArgs = new List<string> { "clone", "--no-recurse-submodules" };
                if (shallow)
                {
                    // Only the latest source is needed (e.g. route mapping): far smaller and faster than full history.
                    cloneArgs.Add("--depth");
                    cloneArgs.Add("1");
                }
                if (branchName != null)
                {
                    cloneArgs.Add("--branch");
                    cloneArgs.Add(branchName);
                }
                cloneArgs.Add("--");
                cloneArgs.Add(repositoryUrl);
                cloneArgs.Add(tempDir);

                var result = GitRunner.Run(cloneArgs, timeout: CloneTimeout);

                if (result.ExitCode == 0)
                {
                    _logger.Success($"Repository cloned successfully");
                    return tempDir;
                }

                DeleteDirectoryQuietly(tempDir);
                _logger.Error(result.TimedOut
                    ? "Failed to clone repository: timed out"
                    : $"Failed to clone repository: {result.Error}");
                return null;
            }
            catch (Exception ex)
            {
                _logger.Error($"Exception while cloning repository: {ex.Message}");
                return null;
            }
        }

        private AnalysisResult PerformCompleteAnalysis(RepoContext ctx)
        {
            _logger.Info("Starting comprehensive repository analysis...");

            var commitToReqs = BuildCommitToRequirementsMap(ctx);
            var allCommitFiles = GetAllCommitFiles(ctx, commitToReqs.Keys);
            var fileToReqs = BuildFileToRequirementsMap(ctx, commitToReqs, allCommitFiles);
            var methodToReqs = BuildMethodToRequirementsMap(ctx, commitToReqs, allCommitFiles);

            var analysis = new AnalysisResult
            {
                CommitToRequirements = commitToReqs,
                FileToRequirements = fileToReqs,
                MethodToRequirements = methodToReqs,
                AnalysisDate = DateTime.Now,
                RepositoryPath = ctx.Path
            };

            return analysis;
        }

        private AnalysisResult? AnalyzeRequirementInRepository(RepoContext ctx, string requirementId)
        {
            _logger.Info($"Analyzing requirement: {requirementId}");

            var commits = GetCommitsForRequirement(requirementId, ctx.Path);
            if (commits.Count == 0)
            {
                _logger.Warning($"No commits found for {requirementId}");
                return null;
            }

            var commitToReqs = BuildCommitToRequirementsMap(ctx);
            _logger.Info($"[MERGE] Full commitToReqs: {commitToReqs.Count} commits");
            foreach (var kvp in commitToReqs.Take(5))
            {
                _logger.Debug($"[MERGE]   Commit: {kvp.Key} => {string.Join(", ", kvp.Value)}");
            }
            
            // Build COMPLETE mappings with ALL commits (to show all requirements per file/method)
            var allCommitFiles = GetAllCommitFiles(ctx, commitToReqs.Keys);
            _logger.Info($"[MERGE] All commit files: {allCommitFiles.Count} commits with files");
            var completeFileToReqs = BuildFileToRequirementsMap(ctx, commitToReqs, allCommitFiles);
            _logger.Info($"[MERGE] Complete files: {completeFileToReqs.Count} files");
            var completeMethodToReqs = BuildMethodToRequirementsMap(ctx, commitToReqs, allCommitFiles);
            _logger.Info($"[MERGE] Complete methods: {completeMethodToReqs.Count} methods");
            
            // Filter commits to only those containing the specific requirement ID (for tracking changes)
            var filteredCommitToReqs = commitToReqs.Where(c => c.Value.Contains(requirementId))
                .ToDictionary(x => x.Key, x => x.Value);
            _logger.Info($"[MERGE] Filtering for '{requirementId}'...");
            _logger.Debug($"[MERGE]   Checking {commitToReqs.Count} commits for requirement '{requirementId}'");
            foreach (var kvp in commitToReqs)
            {
                bool hasReq = kvp.Value.Contains(requirementId);
                _logger.Debug($"[MERGE]   Commit {kvp.Key.Substring(0, 8)}: {string.Join(", ", kvp.Value)} - Match: {hasReq}");
            }
            _logger.Info($"[MERGE] Filtered commitToReqs: {filteredCommitToReqs.Count} commits");
            
            var filteredCommitFiles = GetAllCommitFiles(ctx, filteredCommitToReqs.Keys);
            _logger.Info($"[MERGE] Filtered commit files: {filteredCommitFiles.Count} commits with files");
            var filteredFileToReqs = BuildFileToRequirementsMap(ctx, filteredCommitToReqs, filteredCommitFiles);
            _logger.Info($"[MERGE] Filtered files: {filteredFileToReqs.Count} files");
            var filteredMethodToReqs = BuildMethodToRequirementsMap(ctx, filteredCommitToReqs, filteredCommitFiles);
            _logger.Info($"[MERGE] Filtered methods: {filteredMethodToReqs.Count} methods");
            
            // Merge: Use files/methods from filteredMapping, but Requirements from completeMapping
            var mergedFileToReqs = new Dictionary<string, HashSet<string>>();
            foreach (var file in filteredFileToReqs)
            {
                // Include file if it was affected by the specific requirement
                if (completeFileToReqs.ContainsKey(file.Key))
                {
                    mergedFileToReqs[file.Key] = new HashSet<string>(completeFileToReqs[file.Key]);
                    _logger.Debug($"[MERGE] File {file.Key}: merged requirements {string.Join(", ", completeFileToReqs[file.Key])}");
                }
            }
            
            var mergedMethodToReqs = new Dictionary<string, MethodInfo>();
            foreach (var method in filteredMethodToReqs)
            {
                // Include method if it was affected by the specific requirement
                if (completeMethodToReqs.ContainsKey(method.Key))
                {
                    var completeMethod = completeMethodToReqs[method.Key];
                    var methodInfo = new MethodInfo
                    {
                        FilePath = method.Value.FilePath,
                        MethodName = method.Value.MethodName,
                        Requirements = new HashSet<string>(completeMethod.Requirements),  // All requirements from complete mapping
                        ChangeCount = method.Value.ChangeCount,  // Change count for specific requirement
                        LineStart = method.Value.LineStart,  // Line ranges for specific requirement
                        LineEnd = method.Value.LineEnd
                    };
                    mergedMethodToReqs[method.Key] = methodInfo;
                    _logger.Debug($"[MERGE] Method {method.Key}: merged requirements {string.Join(", ", completeMethod.Requirements)}");
                }
            }

            _logger.Info($"[MERGE] Final merged result: {mergedFileToReqs.Count} files, {mergedMethodToReqs.Count} methods");

            var analysis = new AnalysisResult
            {
                CommitToRequirements = filteredCommitToReqs,  // Keep filtered for scoped view in reports
                FileToRequirements = mergedFileToReqs,
                MethodToRequirements = mergedMethodToReqs,
                AnalysisDate = DateTime.Now,
                RepositoryPath = ctx.Path,
                FilteredByRequirementId = requirementId
            };

            return analysis;
        }

        private void AnalyzeWithRepositoriesAndPM(List<string> repositories, string requirementId)
        {
            try
            {
                Task.Run(async () => await AnalyzeWithRepositoriesAndPMAsync(repositories, requirementId)).Wait();
            }
            catch (Exception ex)
            {
                _logger.Error($"Error during PM-enriched analysis: {ex.Message}");
            }
        }

        private async Task AnalyzeWithRepositoriesAndPMAsync(List<string> repositories, string? requirementId)
        {
            _logger.Info($"Analyzing {(repositories.Count > 0 ? repositories.Count + " repositories" : "current repository")} with PM integration...");

            if (repositories.Count == 0)
            {
                repositories.Add(Directory.GetCurrentDirectory());
            }

            var allAnalysisResults = AnalyzeRepositoryList(repositories, requirementId, CreateConfiguredPattern(), fromApi: false);

            if (allAnalysisResults.Count > 0)
            {
                var mergedAnalysis = MergeAnalysisResults(allAnalysisResults);
                DisplayAnalysis(mergedAnalysis);
                await ExportResultsWithPMAsync(mergedAnalysis);
            }
            else
            {
                _logger.Warning("No analysis results to display");
            }
        }

        private async Task ExportResultsWithPMAsync(AnalysisResult analysis)
        {
            var outputDir = Path.GetFullPath(_config.OutputDirectory);
            Directory.CreateDirectory(outputDir);

            // Load PM configuration
            PMPlatformManager pmManager = null;
            Dictionary<string, PMTicket> ticketData = new Dictionary<string, PMTicket>();

            try
            {
                var pmConfigPath = "pm-integration.config.json";
                if (File.Exists(pmConfigPath))
                {
                    _logger.Info("Loading PM configuration...");
                    var pmConfigJson = File.ReadAllText(pmConfigPath);
                    var pmConfig = JsonSerializer.Deserialize<PMConfig>(pmConfigJson);

                    if (pmConfig?.Enabled == true)
                    {
                        // Load API tokens from environment variables if not in config
                        if (string.IsNullOrWhiteSpace(pmConfig.ApiToken))
                        {
                            pmConfig.ApiToken = pmConfig.Platform?.ToLower() switch
                            {
                                "jira" => Environment.GetEnvironmentVariable("JIRA_API_TOKEN"),
                                "clickup" => Environment.GetEnvironmentVariable("CLICKUP_API_TOKEN"),
                                "azuredevops" or "ado" => Environment.GetEnvironmentVariable("ADO_PAT"),
                                _ => null
                            };
                        }

                        if (!string.IsNullOrWhiteSpace(pmConfig.ApiToken))
                        {
                            pmManager = new PMPlatformManager(pmConfig, _logger, _config.OutputDirectory);

                            // Extract all unique requirements from analysis (CommitToRequirements, FileToRequirements, MethodToRequirements)
                            var requirements = new HashSet<string>();
                            
                            // From commit to requirements mapping
                            foreach (var reqs in analysis.CommitToRequirements.Values)
                            {
                                foreach (var req in reqs)
                                {
                                    requirements.Add(req);
                                }
                            }
                            
                            // From file to requirements mapping
                            foreach (var reqs in analysis.FileToRequirements.Values)
                            {
                                foreach (var req in reqs)
                                {
                                    requirements.Add(req);
                                }
                            }
                            
                            // From method to requirements mapping
                            if (analysis.MethodToRequirements != null)
                            {
                                foreach (var methodInfo in analysis.MethodToRequirements.Values)
                                {
                                    if (methodInfo?.Requirements != null)
                                    {
                                        foreach (var req in methodInfo.Requirements)
                                        {
                                            requirements.Add(req);
                                        }
                                    }
                                }
                            }

                            if (requirements.Count > 0)
                            {
                                _logger.Info($"Fetching PM data for {requirements.Count} requirement(s)...");
                                ticketData = await pmManager.GetTicketsForRequirementsAsync(requirements);
                                _logger.Success($"Retrieved PM data for {ticketData.Count} ticket(s)");
                            }
                        }
                        else
                        {
                            _logger.Warning("PM integration enabled but no API token found");
                        }
                    }
                    else
                    {
                        _logger.Info("PM integration is disabled in configuration");
                    }
                }
                else
                {
                    _logger.Info("No PM configuration file found (pm-integration.config.json)");
                }
            }
            catch (Exception ex)
            {
                _logger.Warning($"Failed to initialize PM integration: {ex.Message}");
            }

            // Export reports with PM data
            ExportToJson(analysis, outputDir);
            ExportToHtmlWithPM(analysis, outputDir, ticketData);
            ExportToMarkdown(analysis, outputDir);

            _logger.Success($"Reports exported to: {outputDir}");
        }

        private async Task<Dictionary<string, PMTicket>> FetchPMDataForPlatformAsync(AnalysisResult analysis, string pmPlatform)
        {
            var ticketData = new Dictionary<string, PMTicket>();

            try
            {
                var pmConfigPath = "pm-integration.config.json";
                if (!File.Exists(pmConfigPath))
                {
                    _logger.Warning($"PM configuration file not found: {pmConfigPath}");
                    return ticketData;
                }

                var pmConfigJson = File.ReadAllText(pmConfigPath);
                // Parse JSON to access _platforms object
                var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                using var document = JsonDocument.Parse(pmConfigJson);
                var root = document.RootElement;

                // Extract _platforms object from JSON
                if (!root.TryGetProperty("_platforms", out var platformsElement))
                {
                    _logger.Warning("No _platforms configuration found in pm-integration.config.json");
                    return ticketData;
                }

                // Normalize the requested platform name for lookup (handles aliases like "ado" -> "azuredevops")
                var requestedPlatformNormalized = NormalizePlatformName(pmPlatform);

                // Search through _platforms to find matching platform configuration
                PMConfig pmConfig = null;
                foreach (var platformProperty in platformsElement.EnumerateObject())
                {
                    var platformJson = platformProperty.Value.GetRawText();
                    var tempConfig = JsonSerializer.Deserialize<PMConfig>(platformJson, options);
                    
                    // Match platform using normalized name (e.g., "ado" matches "azuredevops")
                    if (tempConfig != null && NormalizePlatformName(tempConfig.Platform) == requestedPlatformNormalized)
                    {
                        pmConfig = tempConfig;
                        break;
                    }
                }
                
                // Platform configuration not found in _platforms
                if (pmConfig == null)
                {
                    _logger.Warning($"PM platform '{pmPlatform}' not found in _platforms configuration");
                    return ticketData;
                }

                // var pmConfig = JsonSerializer.Deserialize<PMConfig>(pmConfigJson);

                if (pmConfig == null)
                {
                    _logger.Warning("Failed to deserialize PM configuration");
                    return ticketData;
                }

                // Only use config if platform matches
                if (pmConfig.Platform?.ToLower() != pmPlatform?.ToLower())
                {
                    _logger.Warning($"PM platform mismatch. Config has '{pmConfig.Platform}' but requested '{pmPlatform}'");
                    return ticketData;
                }

                // Load API token from environment variable if not in config
                if (string.IsNullOrWhiteSpace(pmConfig.ApiToken))
                {
                    pmConfig.ApiToken = pmPlatform?.ToLower() switch
                    {
                        "jira" => Environment.GetEnvironmentVariable("JIRA_API_TOKEN"),
                        "clickup" => Environment.GetEnvironmentVariable("CLICKUP_API_TOKEN"),
                        "azuredevops" or "ado" => Environment.GetEnvironmentVariable("ADO_PAT"),
                        _ => null
                    };
                }

                if (string.IsNullOrWhiteSpace(pmConfig.ApiToken))
                {
                    _logger.Warning($"No API token found for platform: {pmPlatform}");
                    return ticketData;
                }

                var outputDir = Path.GetFullPath(_config.OutputDirectory);
                var pmManager = new PMPlatformManager(pmConfig, _logger, outputDir);

                // Extract all unique requirements from analysis (CommitToRequirements, FileToRequirements, MethodToRequirements)
                var requirements = new HashSet<string>();
                
                // From commit to requirements mapping
                foreach (var reqs in analysis.CommitToRequirements.Values)
                {
                    foreach (var req in reqs)
                    {
                        requirements.Add(req);
                    }
                }
                
                // From file to requirements mapping
                foreach (var reqs in analysis.FileToRequirements.Values)
                {
                    foreach (var req in reqs)
                    {
                        requirements.Add(req);
                    }
                }
                
                // From method to requirements mapping
                if (analysis.MethodToRequirements != null)
                {
                    foreach (var methodInfo in analysis.MethodToRequirements.Values)
                    {
                        if (methodInfo?.Requirements != null)
                        {
                            foreach (var req in methodInfo.Requirements)
                            {
                                requirements.Add(req);
                            }
                        }
                    }
                }

                if (requirements.Count > 0)
                {
                    _logger.Info($"Fetching PM data from {pmPlatform} for {requirements.Count} requirement(s)...");
                    ticketData = await pmManager.GetTicketsForRequirementsAsync(requirements);
                    _logger.Success($"Retrieved PM data for {ticketData.Count} ticket(s) from {pmPlatform}");
                }
            }
            catch (Exception ex)
            {
                _logger.Warning($"Failed to fetch PM data for platform {pmPlatform}: {ex.Message}");
            }

            return ticketData;
        }

        
        // Helper method to normalize platform names
        // Handles aliases: "ado" -> "azuredevops"
        private string NormalizePlatformName(string? platform)
        {
            return platform?.ToLower() switch
            {
                "ado" => "azuredevops",
                "jira" => "jira",
                "clickup" => "clickup",
                "azuredevops" => "azuredevops",
                _ => platform?.ToLower() ?? ""
            };
        }

        private void ExportToHtmlWithPM(AnalysisResult analysis, string outputDir, Dictionary<string, PMTicket> ticketData)
        {
            var html = _reportService.GenerateHtmlReport(analysis, ticketData);
            var path = Path.Combine(outputDir, "traceability-report.html");
            File.WriteAllText(path, html);
            _logger.Success($"HTML report: {path}");
        }

        public AnalysisResult AnalyzeRepositoriesForApi(List<string> repositories, string? requirementId, string? requirementPattern = null)
        {
            _logger.Info($"API: Analyzing {repositories.Count} repositories...");

            Regex pattern;
            if (!string.IsNullOrWhiteSpace(requirementPattern))
            {
                _logger.Info($"Using override requirement pattern: {requirementPattern}");
                if (!InputValidator.TryCreatePattern(requirementPattern, out var custom, out var error))
                    throw new ArgumentException(error);
                pattern = custom!;
            }
            else
            {
                pattern = CreateConfiguredPattern();
            }

            var allAnalysisResults = AnalyzeRepositoryList(repositories, requirementId, pattern, fromApi: true);

            if (allAnalysisResults.Count > 0)
            {
                return MergeAnalysisResults(allAnalysisResults);
            }

            return new AnalysisResult
            {
                CommitToRequirements = new Dictionary<string, List<string>>(),
                FileToRequirements = new Dictionary<string, HashSet<string>>(),
                MethodToRequirements = new Dictionary<string, MethodInfo>(),
                AnalysisDate = DateTime.Now,
                RepositoryPaths = repositories.Select(RedactRepository).ToList()
            };
        }

        private const int MaxRepositoriesPerRequest = 10;
        private static readonly HashSet<string> SupportedFormats = new(StringComparer.OrdinalIgnoreCase) { "json", "html", "csv" };
        private readonly SemaphoreSlim _apiConcurrency = new(
            int.TryParse(Environment.GetEnvironmentVariable("SCALPEL_MAX_CONCURRENT_REPORTS"), out var n) && n > 0 ? n : 2);

        /// <summary>Returns a client-facing error message, or null when the request is acceptable.</summary>
        private string? ValidateApiRequest(GenerateRequest request)
        {
            var repos = request.Repositories?.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).ToList() ?? new List<string>();
            if (repos.Count == 0)
                return "At least one repository URL is required.";
            if (repos.Count > MaxRepositoriesPerRequest)
                return $"At most {MaxRepositoriesPerRequest} repositories can be analyzed per request.";
            request.Repositories = repos;

            foreach (var repo in repos)
            {
                if (IsRepositoryUrl(repo))
                {
                    var (url, branch) = ParseRepositoryUrl(repo);
                    if (!InputValidator.IsValidCloneUrl(url, allowSsh: false))
                        return $"Repository '{repo}' is not allowed: only https:// URLs are accepted.";
                    if (branch != null && !InputValidator.IsValidBranchName(branch))
                        return $"Branch name in '{repo}' contains characters that are not allowed.";
                }
                else if (!AllowLocalRepositories)
                {
                    return $"Repository '{repo}' is not allowed: only https:// URLs are accepted.";
                }
            }

            var reqId = request.RequirementIds?.FirstOrDefault(r => !string.IsNullOrWhiteSpace(r))?.Trim();
            if (reqId != null && !InputValidator.IsValidRequirementId(reqId))
                return $"Requirement ID '{reqId}' is not valid. Use letters, digits, '.', '_' or '-' (for example PSW-1234).";

            if (!string.IsNullOrWhiteSpace(request.RequirementPattern))
            {
                if (!InputValidator.TryCreatePattern(request.RequirementPattern, out _, out var patternError))
                    return patternError;
            }
            else if (!InputValidator.TryCreatePattern(_config.RequirementPattern, out _, out _))
            {
                return "No requirement pattern was given and the server's configured RequirementPattern is invalid. Please provide one.";
            }

            if (!string.IsNullOrWhiteSpace(request.Format) && !SupportedFormats.Contains(request.Format))
                return "Format must be json, html or csv.";

            return null;
        }

        public void StartWebHost()
        {
            // Intelligently find wwwroot directory to work both with `dotnet run` and compiled exe
            string contentRoot;
            string webRoot;
            
            // First, try current working directory (when running with dotnet run from project root)
            var cwd = Directory.GetCurrentDirectory();
            var wwwrootInCwd = Path.Combine(cwd, "wwwroot");
            
            var wwwrootNextToExe = Path.Combine(AppContext.BaseDirectory, "wwwroot");

            if (Directory.Exists(wwwrootInCwd))
            {
                contentRoot = cwd;
                webRoot = wwwrootInCwd;
            }
            else if (Directory.Exists(wwwrootNextToExe))
            {
                // Published/release binaries ship wwwroot next to the executable
                contentRoot = AppContext.BaseDirectory;
                webRoot = wwwrootNextToExe;
            }
            else
            {
                // Fallback: navigate from assembly location (when running as exe from bin directory)
                var exePath = AppContext.BaseDirectory;
                // Navigate up from bin/Debug/net8/ (or bin/Release/net8/) to project root
                var projectRoot = Path.GetFullPath(Path.Combine(exePath, "..", "..", ".."));
                contentRoot = projectRoot;
                webRoot = Path.Combine(projectRoot, "wwwroot");
            }
            
            // Create builder with web root specified at initialization time (required in .NET 8)
            var options = new WebApplicationOptions
            {
                ApplicationName = "TraceMatrix",
                ContentRootPath = contentRoot,
                WebRootPath = webRoot
            };
            
            var builder = WebApplication.CreateBuilder(options);
            var app = builder.Build();

            // Bind address: loopback by default; containers set SCALPEL_HOST=0.0.0.0 explicitly.
            var bindHost = Environment.GetEnvironmentVariable("SCALPEL_HOST");
            if (string.IsNullOrWhiteSpace(bindHost)) bindHost = "127.0.0.1";
            var loopbackOnly = bindHost is "127.0.0.1" or "localhost" or "::1" or "[::1]";

            app.UseDefaultFiles();
            app.UseStaticFiles();

            app.MapPost("/api/generate-report", async (HttpContext ctx) =>
            {
                var rejection = WebRequestGuard.Check(ctx.Request, loopbackOnly);
                if (rejection != null)
                {
                    _logger.Warning($"API request rejected: {rejection.Value.reason}");
                    ctx.Response.StatusCode = rejection.Value.status;
                    await ctx.Response.WriteAsync(rejection.Value.reason);
                    return;
                }

                GenerateRequest? request;
                try
                {
                    request = await JsonSerializer.DeserializeAsync<GenerateRequest>(ctx.Request.Body);
                }
                catch (JsonException)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync("Request body is not valid JSON");
                    return;
                }
                request ??= new GenerateRequest();

                var validationError = ValidateApiRequest(request);
                if (validationError != null)
                {
                    _logger.Warning($"API request rejected: {validationError}");
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync(validationError);
                    return;
                }

                // Clones are expensive: cap concurrent analyses instead of queueing unbounded work.
                if (!await _apiConcurrency.WaitAsync(TimeSpan.Zero))
                {
                    ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    await ctx.Response.WriteAsync("The server is busy with other reports. Please try again shortly.");
                    return;
                }

                try
                {
                    var repos = request.Repositories!.Select(r => r.Trim()).ToList();
                    var reqId = request.RequirementIds?.FirstOrDefault(r => !string.IsNullOrWhiteSpace(r))?.Trim();

                    var analysis = await Task.Run(() => AnalyzeRepositoriesForApi(repos, reqId, request.RequirementPattern));
                    var format = (request.Format ?? "json").ToLowerInvariant();

                    // Fetch PM data if platform specified
                    Dictionary<string, PMTicket> ticketData = new Dictionary<string, PMTicket>();
                    if (!string.IsNullOrWhiteSpace(request.PmPlatform))
                    {
                        ticketData = await FetchPMDataForPlatformAsync(analysis, request.PmPlatform);
                    }

                    if (format == "json")
                    {
                        var json = SerializeAnalysisToJsonString(analysis);
                        ctx.Response.ContentType = "application/json";
                        await ctx.Response.WriteAsync(json);
                        return;
                    }
                    else if (format == "html")
                    {
                        var html = _reportService.GenerateHtmlReport(analysis, ticketData.Count > 0 ? ticketData : null);
                        ctx.Response.ContentType = "text/html";
                        ctx.Response.Headers["Content-Disposition"] = "attachment; filename=traceability-report.html";
                        await ctx.Response.WriteAsync(html);
                        return;
                    }
                    else if (format == "csv")
                    {
                        var csv = GenerateCsvFromAnalysis(analysis);
                        ctx.Response.ContentType = "text/csv";
                        ctx.Response.Headers["Content-Disposition"] = "attachment; filename=traceability-report.csv";
                        await ctx.Response.WriteAsync(csv);
                        return;
                    }

                    ctx.Response.StatusCode = 400;
                    await ctx.Response.WriteAsync("Unknown format");
                }
                catch (RegexMatchTimeoutException)
                {
                    _logger.Warning("API request aborted: requirement pattern took too long to evaluate");
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync("The requirement pattern is too slow to evaluate. Please simplify it.");
                }
                catch (Exception ex)
                {
                    _logger.Error($"API error: {ex.Message}");
                    ctx.Response.StatusCode = 500;
                    await ctx.Response.WriteAsync("Server error");
                }
                finally
                {
                    _apiConcurrency.Release();
                }
            });

            // "What will my change affect?": requirements to retest for the files/methods being changed.
            app.MapPost("/api/impact", async (HttpContext ctx) =>
            {
                var rejection = WebRequestGuard.Check(ctx.Request, loopbackOnly);
                if (rejection != null)
                {
                    ctx.Response.StatusCode = rejection.Value.status;
                    await ctx.Response.WriteAsync(rejection.Value.reason);
                    return;
                }

                ImpactRequest? request;
                try
                {
                    request = await JsonSerializer.DeserializeAsync<ImpactRequest>(ctx.Request.Body);
                }
                catch (JsonException)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync("Request body is not valid JSON");
                    return;
                }
                request ??= new ImpactRequest();

                var validationError = ValidateApiRequest(request) ?? ImpactService.ValidateTargets(request.Targets);
                if (validationError != null)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync(validationError);
                    return;
                }

                if (!await _apiConcurrency.WaitAsync(TimeSpan.Zero))
                {
                    ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    await ctx.Response.WriteAsync("The server is busy with other reports. Please try again shortly.");
                    return;
                }

                try
                {
                    var repos = request.Repositories!.Select(r => r.Trim()).ToList();
                    // A full (unfiltered) analysis: every requirement that ever touched each file/method.
                    var analysis = await Task.Run(() => AnalyzeRepositoriesForApi(repos, null, request.RequirementPattern));

                    Dictionary<string, PMTicket>? tickets = null;
                    if (!string.IsNullOrWhiteSpace(request.PmPlatform))
                    {
                        tickets = await FetchPMDataForPlatformAsync(analysis, request.PmPlatform);
                    }

                    var impact = ImpactService.FindImpact(analysis, request.Targets!, tickets);

                    // Which other services call endpoints in the changed code (API map). Best effort:
                    // a failure here must not hide the requirement results.
                    try
                    {
                        var apiMap = await Task.Run(() => MapRepositoryApis(repos, fromApi: true));
                        impact = impact with { Consumers = ImpactService.FindConsumers(apiMap, request.Targets!) };
                    }
                    catch (Exception ex)
                    {
                        _logger.Warning($"Impact: API map unavailable: {ex.Message}");
                    }

                    ctx.Response.ContentType = "application/json";
                    await ctx.Response.WriteAsync(JsonSerializer.Serialize(impact, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                }
                catch (RegexMatchTimeoutException)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync("The requirement pattern is too slow to evaluate. Please simplify it.");
                }
                catch (Exception ex)
                {
                    _logger.Error($"Impact API error: {ex.Message}");
                    ctx.Response.StatusCode = 500;
                    await ctx.Response.WriteAsync("Server error");
                }
                finally
                {
                    _apiConcurrency.Release();
                }
            });

            // API dependency map, phase 1: the HTTP endpoints each repository (service) exposes.
            app.MapPost("/api/routes", async (HttpContext ctx) =>
            {
                var rejection = WebRequestGuard.Check(ctx.Request, loopbackOnly);
                if (rejection != null)
                {
                    ctx.Response.StatusCode = rejection.Value.status;
                    await ctx.Response.WriteAsync(rejection.Value.reason);
                    return;
                }

                GenerateRequest? request;
                try
                {
                    request = await JsonSerializer.DeserializeAsync<GenerateRequest>(ctx.Request.Body);
                }
                catch (JsonException)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync("Request body is not valid JSON");
                    return;
                }
                request ??= new GenerateRequest();

                var validationError = ValidateApiRequest(request);
                if (validationError != null)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync(validationError);
                    return;
                }

                if (!await _apiConcurrency.WaitAsync(TimeSpan.Zero))
                {
                    ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    await ctx.Response.WriteAsync("The server is busy with other reports. Please try again shortly.");
                    return;
                }

                try
                {
                    var repos = request.Repositories!.Select(r => r.Trim()).ToList();
                    var result = await Task.Run(() => MapRepositoryRoutes(repos, fromApi: true));
                    ctx.Response.ContentType = "application/json";
                    await ctx.Response.WriteAsync(JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                }
                catch (Exception ex)
                {
                    _logger.Error($"Routes API error: {ex.Message}");
                    ctx.Response.StatusCode = 500;
                    await ctx.Response.WriteAsync("Server error");
                }
                finally
                {
                    _apiConcurrency.Release();
                }
            });

            // API dependency map, phases 1 + 2: endpoints each service exposes and the HTTP calls it makes.
            app.MapPost("/api/api-map", async (HttpContext ctx) =>
            {
                var rejection = WebRequestGuard.Check(ctx.Request, loopbackOnly);
                if (rejection != null)
                {
                    ctx.Response.StatusCode = rejection.Value.status;
                    await ctx.Response.WriteAsync(rejection.Value.reason);
                    return;
                }

                GenerateRequest? request;
                try
                {
                    request = await JsonSerializer.DeserializeAsync<GenerateRequest>(ctx.Request.Body);
                }
                catch (JsonException)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync("Request body is not valid JSON");
                    return;
                }
                request ??= new GenerateRequest();

                var validationError = ValidateApiRequest(request);
                if (validationError != null)
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await ctx.Response.WriteAsync(validationError);
                    return;
                }

                if (!await _apiConcurrency.WaitAsync(TimeSpan.Zero))
                {
                    ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    await ctx.Response.WriteAsync("The server is busy with other reports. Please try again shortly.");
                    return;
                }

                try
                {
                    var repos = request.Repositories!.Select(r => r.Trim()).ToList();
                    var result = await Task.Run(() => MapRepositoryApis(repos, fromApi: true));
                    ctx.Response.ContentType = "application/json";
                    await ctx.Response.WriteAsync(JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                }
                catch (Exception ex)
                {
                    _logger.Error($"API map error: {ex.Message}");
                    ctx.Response.StatusCode = 500;
                    await ctx.Response.WriteAsync("Server error");
                }
                finally
                {
                    _apiConcurrency.Release();
                }
            });

            app.MapGet("/api/health", () => Results.Json(new { status = "ok" }));

            // Determine port: Priority: PORT env var > ASPNETCORE_URLS > default 5001
            var port = 5001;
            var portEnv = Environment.GetEnvironmentVariable("PORT");
            if (!string.IsNullOrEmpty(portEnv) && int.TryParse(portEnv, out var envPort))
            {
                port = envPort;
            }
            
            var urlHost = bindHost.Contains(':') && !bindHost.StartsWith("[") ? $"[{bindHost}]" : bindHost;
            _logger.Info($"Starting web server on http://{urlHost}:{port}");
            if (!loopbackOnly)
            {
                _logger.Warning("The web server is reachable from other machines and has no authentication. Only expose it on a trusted network.");
            }
            _logger.Info($"Content root: {contentRoot}");

            // Pre-clone the sample repository in the background so the demo button is fast from the first click.
            if (!string.IsNullOrWhiteSpace(_config.SampleRepository))
            {
                _ = Task.Run(() =>
                {
                    try
                    {
                        if (EnsureSampleClone() == null) return;
                        // Warm the cache with the demo button's request, and with the full analysis
                        // used by the "What will my change affect?" sample.
                        AnalyzeRepositoryList(new[] { _config.SampleRepository! }, _config.SampleRequirementId, CreateConfiguredPattern(), fromApi: true);
                        AnalyzeRepositoryList(new[] { _config.SampleRepository! }, null, CreateConfiguredPattern(), fromApi: true);
                        _logger.Success("Sample report pre-generated");
                    }
                    catch (Exception ex)
                    {
                        _logger.Warning($"Could not pre-generate sample report: {ex.Message}");
                    }
                });
            }
            _logger.Info($"Static files from: {Path.Combine(contentRoot, "wwwroot")}");

            try
            {
                app.Run($"http://{urlHost}:{port}");
            }
            catch (Exception ex)
            {
                _logger.Error($"Failed to start web server: {ex.Message}");
                if (ex.Message.Contains("Address already in use"))
                {
                    _logger.Info($"Port {port} is already in use. Try setting PORT environment variable to a different port.");
                }
                throw;
            }
        }

        private string SerializeAnalysisToJsonString(AnalysisResult analysis)
        {
            return JsonSerializer.Serialize(analysis, new JsonSerializerOptions { WriteIndented = true });
        }

        private string GenerateCsvFromAnalysis(AnalysisResult analysis)
        {
            var csv = new System.Text.StringBuilder();
            csv.AppendLine("File,Requirements,Risk Level,Change Count");

            foreach (var entry in analysis.FileToRequirements.OrderByDescending(f => f.Value.Count))
            {
                var reqs = string.Join(";", entry.Value);
                var riskLevel = GetRiskLevel(entry.Value.Count);
                csv.AppendLine($"{ReportService.CsvField(entry.Key)},{ReportService.CsvField(reqs)},{ReportService.CsvField(riskLevel)},{entry.Value.Count}");
            }

            return csv.ToString();
        }

        private AnalysisResult MergeAnalysisResults(List<AnalysisResult> results)
        {
            var mergedAnalysis = new AnalysisResult
            {
                CommitToRequirements = new Dictionary<string, List<string>>(),
                FileToRequirements = new Dictionary<string, HashSet<string>>(),
                MethodToRequirements = new Dictionary<string, MethodInfo>(),
                AnalysisDate = DateTime.Now,
                RepositoryPaths = results.Select(r => r.RepositoryPath).ToList()
            };

            var usedPrefixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var result in results)
            {
                var repoPrefix = RepositoryShortName(result.RepositoryPath);
                var candidate = repoPrefix;
                for (var n = 2; !usedPrefixes.Add(candidate); n++)
                {
                    candidate = $"{repoPrefix}-{n}";
                }
                repoPrefix = candidate;
                mergedAnalysis.RepositoryNames.Add(repoPrefix);
                foreach (var (commit, reqs) in result.CommitToRequirements)
                {
                    var key = $"{repoPrefix}:{commit}";
                    mergedAnalysis.CommitToRequirements[key] = reqs;
                }

                foreach (var (file, reqs) in result.FileToRequirements)
                {
                    var key = $"{repoPrefix}/{file}";
                    if (!mergedAnalysis.FileToRequirements.ContainsKey(key))
                    {
                        mergedAnalysis.FileToRequirements[key] = new HashSet<string>();
                    }
                    foreach (var req in reqs)
                    {
                        mergedAnalysis.FileToRequirements[key].Add(req);
                    }
                }

                foreach (var (method, info) in (result.MethodToRequirements ?? new Dictionary<string, MethodInfo>()))
                {
                    var key = $"{repoPrefix}/{info.FilePath}::{info.MethodName}";
                    if (!mergedAnalysis.MethodToRequirements.ContainsKey(key))
                    {
                        var newInfo = (MethodInfo)info.Clone();
                        newInfo.FilePath = $"{repoPrefix}/{info.FilePath}";
                        mergedAnalysis.MethodToRequirements[key] = newInfo;
                    }
                }
            }

            return mergedAnalysis;
        }

        /// <summary>"https://host/org/repo.git" -> "repo", "C:\\src\\app\\" -> "app".</summary>
        private static string RepositoryShortName(string? repository)
        {
            var trimmed = (repository ?? string.Empty).TrimEnd('/', '\\');
            var name = trimmed.Substring(Math.Max(trimmed.LastIndexOfAny(new[] { '/', '\\', ':' }) + 1, 0));
            if (name.EndsWith(".git", StringComparison.OrdinalIgnoreCase))
            {
                name = name.Substring(0, name.Length - 4);
            }
            return string.IsNullOrWhiteSpace(name) ? "repo" : name;
        }

        private void AnalyzeFileImpact(string filePath)
        {
            _logger.Info($"Analyzing impact of: {filePath}");

            var requirements = GetRequirementsForFile(filePath);
            var dependentFiles = GetDependentFiles(filePath);
            var consumers = GetFileConsumers(filePath);

            Console.WriteLine($"\n📄 File: {filePath}");
            Console.WriteLine($"   Requirements: {string.Join(", ", requirements)}");
            Console.WriteLine($"   Risk Level: {GetRiskLevel(requirements.Count)}");
            Console.WriteLine($"\n   Dependent Files ({dependentFiles.Count}):");
            foreach (var dep in dependentFiles.Take(10))
            {
                Console.WriteLine($"   - {dep}");
            }

            if (dependentFiles.Count > 10)
            {
                Console.WriteLine($"   ... and {dependentFiles.Count - 10} more");
            }
        }

        private void FindHotspots()
        {
            _logger.Info("Finding code hotspots...");
            var ctx = CurrentDirectoryContext();

            var fileChangeFrequency = GetFileChangeFrequency(ctx);
            var complexity = AnalyzeComplexity(ctx);

            var hotspots = fileChangeFrequency
                .Join(complexity,
                    f => f.Key,
                    c => c.Key,
                    (f, c) => new Hotspot
                    {
                        FilePath = f.Key,
                        ChangeFrequency = f.Value,
                        Complexity = c.Value,
                        HotspotScore = f.Value * c.Value
                    })
                .OrderByDescending(h => h.HotspotScore)
                .Take(20)
                .ToList();

            Console.WriteLine("\n🔥 Code Hotspots (High Change + High Complexity):");
            Console.WriteLine("─────────────────────────────────────────────────");
            foreach (var hotspot in hotspots)
            {
                Console.WriteLine($"{hotspot.FilePath}");
                Console.WriteLine($"  Changes: {hotspot.ChangeFrequency} | Complexity: {hotspot.Complexity} | Score: {hotspot.HotspotScore:F2}");
            }
        }

        private void GenerateReport(string format)
        {
            _logger.Info($"Generating {format} report...");
            var ctx = CurrentDirectoryContext();

            var analysis = new AnalysisResult
            {
                CommitToRequirements = BuildCommitToRequirementsMap(ctx),
                FileToRequirements = BuildFileToRequirementsMap(ctx, null),
                AnalysisDate = DateTime.Now,
                RepositoryPath = ctx.Path
            };

            switch (format.ToLower())
            {
                case "html":
                    ExportToHtml(analysis);
                    break;
                case "json":
                    ExportToJson(analysis);
                    break;
                case "csv":
                    ExportToCsv(analysis);
                    break;
                case "markdown":
                    ExportToMarkdown(analysis);
                    break;
                default:
                    _logger.Error($"Unknown format: {format}");
                    break;
            }
        }

        private Dictionary<string, List<string>> BuildCommitToRequirementsMap(RepoContext ctx)
        {
            _logger.Info("🔍 [C2R] Starting BuildCommitToRequirementsMap...");
            var logLines = RunGitCommand(ctx.Path, "log", "--pretty=format:%H %s", "--all", "--no-merges");
            if (string.IsNullOrWhiteSpace(logLines))
            {
                _logger.Warning("⚠️ [C2R] No commits found in repository");
                return new Dictionary<string, List<string>>();
            }

            var lines = logLines.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);
            _logger.Info($"📊 [C2R] Found {lines.Length} commit log lines to process");
            var commitToRequirements = new Dictionary<string, List<string>>();

            foreach (var line in lines)
            {
                if (line.Length < 40)
                {
                    _logger.Warning($"⚠️ [C2R] Line too short (<40 chars), skipping: {line}");
                    continue;
                }

                var commitHash = line.Substring(0, 40);
                var subject = line.Length > 41 ? line.Substring(41) : string.Empty;
                var matches = ctx.Pattern.Matches(subject);
                if (matches.Count == 0)
                {
                    _logger.Debug($"[C2R] No requirements found in: {line.Substring(0, Math.Min(60, line.Length))}");
                    continue;
                }
                var requirements = matches.Select(m => m.Value).Distinct().ToList();
                commitToRequirements[commitHash] = requirements;
                _logger.Debug($"✓ [C2R] Commit {commitHash.Substring(0, 8)}... -> {string.Join(", ", requirements)}");
            }

            _logger.Info($"✅ [C2R] Complete: {commitToRequirements.Count} commits with requirements");
            return commitToRequirements;
        }

        private List<string> GetCommitsForRequirement(string requirementId, string repositoryPath = null)
        {
            if (!InputValidator.IsValidRequirementId(requirementId))
            {
                _logger.Warning($"Rejected requirement ID '{requirementId}': only letters, digits, '.', '_' and '-' are allowed.");
                return new List<string>();
            }

            // --grep=<value> is a single argv entry, so the ID can never become a separate git option.
            var output = RunGitCommand(repositoryPath, "log", $"--grep={requirementId}", "--fixed-strings", "--oneline", "--no-merges");
            return string.IsNullOrWhiteSpace(output)
                ? new List<string>()
                : output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        }

        private HashSet<string> GetRequirementsForFile(string filePath)
        {
            var ctx = CurrentDirectoryContext();
            var fileToReqs = BuildFileToRequirementsMap(ctx, null);
            return fileToReqs.ContainsKey(filePath) ? fileToReqs[filePath] : new HashSet<string>();
        }

        private List<string> GetDependentFiles(string filePath)
        {
            return new List<string>();
        }

        private List<string> GetFileConsumers(string filePath)
        {
            return new List<string>();
        }

        private Dictionary<string, int> GetFileChangeFrequency(RepoContext ctx)
        {
            var output = RunGitCommand(ctx.Path, "log", "--name-only", "--pretty=format:");
            var files = output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);

            return files
                .GroupBy(f => f.Trim())
                .Where(g => !string.IsNullOrWhiteSpace(g.Key))
                .ToDictionary(g => g.Key, g => g.Count());
        }

        private Dictionary<string, int> AnalyzeComplexity(RepoContext ctx)
        {
            var complexity = new Dictionary<string, int>();

            var csFiles = Directory.GetFiles(ctx.Path, "*.cs", SearchOption.AllDirectories);

            foreach (var file in csFiles)
            {
                try
                {
                    var code = File.ReadAllText(file);
                    var tree = CSharpSyntaxTree.ParseText(code);
                    var root = tree.GetRoot();

                    var methodCount = root.DescendantNodes().OfType<MethodDeclarationSyntax>().Count();
                    var classCount = root.DescendantNodes().OfType<ClassDeclarationSyntax>().Count();
                    var ifCount = root.DescendantNodes().OfType<IfStatementSyntax>().Count();
                    var loopCount = root.DescendantNodes().OfType<ForStatementSyntax>().Count() +
                                   root.DescendantNodes().OfType<WhileStatementSyntax>().Count();

                    var relativePath = Path.GetRelativePath(ctx.Path, file);
                    complexity[relativePath] = methodCount + classCount + ifCount + loopCount;
                }
                catch
                {
                }
            }

            return complexity;
        }

        private string GetRiskLevel(int requirementCount)
        {
            return requirementCount switch
            {
                0 => "⚪ None",
                1 => "🟢 Low",
                2 or 3 => "🟡 Medium",
                4 or 5 => "🟠 High",
                _ => "🔴 Critical"
            };
        }

        private void DisplayAnalysis(AnalysisResult analysis)
        {
            Console.WriteLine("\n╔═══════════════════════════════════════════════╗");
            Console.WriteLine("║     REQUIREMENT TRACEABILITY ANALYSIS         ║");
            Console.WriteLine("╚═══════════════════════════════════════════════╝");

            Console.WriteLine($"\n📊 Summary:");
            Console.WriteLine($"   Total Commits with Requirements: {analysis.CommitToRequirements.Count}");
            Console.WriteLine($"   Total Files Affected: {analysis.FileToRequirements.Count}");
            Console.WriteLine($"   Total Methods Tracked: {analysis.MethodToRequirements?.Count ?? 0}");

            var entangled = analysis.FileToRequirements.Where(f => f.Value.Count > 1).ToList();
            Console.WriteLine($"   High-Risk Files (multiple requirements): {entangled.Count}");

            if (entangled.Any())
            {
                Console.WriteLine("\n⚠️  Top 10 Entangled Files:");
                foreach (var file in entangled.OrderByDescending(f => f.Value.Count).Take(10))
                {
                    Console.WriteLine($"   {file.Key}");
                    Console.WriteLine($"      Requirements: {string.Join(", ", file.Value)} ({file.Value.Count} reqs)");
                }
            }
        }

        private void ExportResults(AnalysisResult analysis)
        {
            var outputDir = Path.GetFullPath(_config.OutputDirectory);
            Directory.CreateDirectory(outputDir);

            ExportToJson(analysis, outputDir);
            ExportToHtml(analysis, outputDir);
            ExportToMarkdown(analysis, outputDir);

            _logger.Success($"Reports exported to: {outputDir}");
        }

        private void ExportToJson(AnalysisResult analysis, string outputDir = "")
        {
            var json = JsonSerializer.Serialize(analysis, new JsonSerializerOptions { WriteIndented = true });
            var path = Path.Combine(outputDir, "traceability-report.json");
            File.WriteAllText(path, json);
            _logger.Success($"JSON report: {path}");
        }

        private void ExportToHtml(AnalysisResult analysis, string outputDir = "")
        {
            var html = _reportService.GenerateHtmlReport(analysis);
            var path = Path.Combine(outputDir, "traceability-report.html");
            File.WriteAllText(path, html);
            _logger.Success($"HTML report: {path}");
        }

        private void ExportToCsv(AnalysisResult analysis, string outputDir = "")
        {
            var csv = new System.Text.StringBuilder();
            csv.AppendLine("File,Requirements,Risk Level,Change Count");

            foreach (var entry in analysis.FileToRequirements.OrderByDescending(f => f.Value.Count))
            {
                var reqs = string.Join(";", entry.Value);
                var riskLevel = GetRiskLevel(entry.Value.Count);
                csv.AppendLine($"{ReportService.CsvField(entry.Key)},{ReportService.CsvField(reqs)},{ReportService.CsvField(riskLevel)},{entry.Value.Count}");
            }

            var path = Path.Combine(outputDir, "traceability-report.csv");
            File.WriteAllText(path, csv.ToString());
            _logger.Success($"CSV report: {path}");
        }

        private void ExportToMarkdown(AnalysisResult analysis, string outputDir = "")
        {
            var md = new System.Text.StringBuilder();
            md.AppendLine("# Requirement Traceability Report");
            md.AppendLine($"\n**Generated:** {analysis.AnalysisDate}");
            md.AppendLine($"**Repository:** {analysis.RepositoryPath}");
            md.AppendLine("\n## Summary");
            md.AppendLine($"- Total Commits: {analysis.CommitToRequirements.Count}");
            md.AppendLine($"- Total Files: {analysis.FileToRequirements.Count}");

            md.AppendLine("\n## High-Risk Files");
            md.AppendLine("| File | Requirements | Count |");
            md.AppendLine("|------|--------------|-------|");

            foreach (var file in analysis.FileToRequirements.Where(f => f.Value.Count > 1).OrderByDescending(f => f.Value.Count))
            {
                md.AppendLine($"| {file.Key.Replace("|", "\\|")} | {string.Join(", ", file.Value).Replace("|", "\\|")} | {file.Value.Count} |");
            }

            var path = Path.Combine(outputDir, "traceability-report.md");
            File.WriteAllText(path, md.ToString());
            _logger.Success($"Markdown report: {path}");
        }

        private string GenerateHtmlReport(AnalysisResult analysis)
        {
            return _reportService.GenerateHtmlReport(analysis);
        }

        private int GetRiskNumericValue(int requirementCount)
        {
            return requirementCount switch
            {
                0 => 0,
                1 => 1,
                2 or 3 => 3,
                4 or 5 => 4,
                _ => 6
            };
        }

        private Dictionary<string, List<(int start, int end)>> GetChangedLineRangesByFile(RepoContext ctx, string commitHash)
        {
            _logger.Debug($"[LR] Parsing line ranges for commit {commitHash.Substring(0, 8)}...");
            var diffOutput = RunGitCommand(ctx.Path, "show", commitHash);
            var changedLineRangesByFile = new Dictionary<string, List<(int start, int end)>>();
            string currentFile = null;
            int lineRangesFound = 0;
            var actualChangedLines = new Dictionary<string, HashSet<int>>();  // Track which lines actually have +/- in diff

            var lines = diffOutput.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            _logger.Debug($"[LR] Git show output: {lines.Length} lines, {diffOutput.Length} bytes");
            
            for (int i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                
                // Reset on new file section
                if (line.StartsWith("diff --git"))
                {
                    currentFile = null;
                    // Extract file path from "diff --git a/path b/path"
                    var parts = line.Split(' ');
                    if (parts.Length >= 4)
                    {
                        var aPath = parts[2].Substring(2);  // Remove 'a/' prefix
                        _logger.Debug($"[LR] New diff section for file: {aPath}");
                    }
                }
                
                // Look for +++ line which shows the file path (more reliable than diff --git line)
                // Only process changed files (with +++ line), skip deleted files (only have ---)
                if (line.StartsWith("+++ b/"))
                {
                    // Format: "+++ b/path/to/file.cs"
                    currentFile = line.Substring(6);  // Remove "+++ b/" prefix
                    // Normalize path separators to forward slashes
                    currentFile = currentFile.Replace("\\", "/");
                    if (!changedLineRangesByFile.ContainsKey(currentFile))
                    {
                        changedLineRangesByFile[currentFile] = new List<(int start, int end)>();
                        actualChangedLines[currentFile] = new HashSet<int>();
                    }
                    _logger.Debug($"[LR]   Processing file: {currentFile}");
                }
                else if (line.StartsWith("@@") && currentFile != null)
                {
                    // Format: "@@ -10,5 +15,8 @@"
                    // We want the +15,8 part (new file line numbers)
                    var match = Regex.Match(line, @"\+(\d+)(?:,(\d+))?");
                    if (match.Success)
                    {
                        int start = int.Parse(match.Groups[1].Value);
                        int length = match.Groups[2].Success ? int.Parse(match.Groups[2].Value) : 1;
                        var range = (start, start + length - 1);  // -1 because end should be inclusive
                        changedLineRangesByFile[currentFile].Add(range);
                        lineRangesFound++;
                        _logger.Debug($"[LR]     Hunk: lines {start}-{start + length - 1} (length: {length})");
                    }
                    else
                    {
                        _logger.Debug($"[LR]     WARNING: Could not parse @@ line: {line}");
                    }
                }
            }

            _logger.Debug($"[LR] Found {lineRangesFound} hunk(s) in {changedLineRangesByFile.Count} file(s)");
            foreach (var kvp in changedLineRangesByFile)
            {
                _logger.Debug($"[LR] File {kvp.Key}: {kvp.Value.Count} hunk(s) - Ranges: {string.Join(", ", kvp.Value.Select(r => $"{r.start}-{r.end}"))}");
            }
            return changedLineRangesByFile;
        }

        private IEnumerable<MethodDeclarationSyntax> GetMethodsFromSource(string code)
        {
            try
            {
                var tree = CSharpSyntaxTree.ParseText(code);
                var root = tree.GetRoot();
                return root.DescendantNodes().OfType<MethodDeclarationSyntax>();
            }
            catch
            {
                return Enumerable.Empty<MethodDeclarationSyntax>();
            }
        }

        private (int start, int end) GetMethodLineRange(MethodDeclarationSyntax method)
        {
            var span = method.SyntaxTree.GetLineSpan(method.Span);
            return (span.StartLinePosition.Line + 1, span.EndLinePosition.Line + 1);
        }

        private bool Overlaps((int start, int end) a, (int start, int end) b)
        {
            return a.start <= b.end && b.start <= a.end;
        }

        private string RunGitCommand(string? repositoryPath, params string[] arguments)
        {
            try
            {
                var display = string.Join(' ', arguments);
                _logger.Debug($"[GIT] Running: git {display.Substring(0, Math.Min(80, display.Length))}");

                // core.quotePath=false keeps non-ASCII paths verbatim so they can be looked up again.
                var result = GitRunner.Run(new[] { "-c", "core.quotePath=false" }.Concat(arguments), repositoryPath);

                if (result.TimedOut)
                {
                    _logger.Error("[GIT] Command timed out");
                    return result.Output;
                }

                if (!string.IsNullOrWhiteSpace(result.Error) && result.ExitCode != 0)
                {
                    _logger.Error($"[GIT] Error: {result.Error}");
                    return result.Output; // Return whatever output we got even if there's an error
                }

                _logger.Debug($"[GIT] Output: {result.Output.Length} bytes, exit code: {result.ExitCode}");
                return result.Output;
            }
            catch (Exception ex)
            {
                _logger.Error($"[GIT] Failed to run command: {ex.Message}");
                return string.Empty;
            }
        }

        private Dictionary<string, HashSet<string>> BuildFileToRequirementsMap(
            RepoContext ctx,
            Dictionary<string, List<string>> commitToRequirements,
            Dictionary<string, string[]> allCommitFiles = null)
        {
            _logger.Info("🔍 [F2R] Starting BuildFileToRequirementsMap...");
            commitToRequirements ??= BuildCommitToRequirementsMap(ctx);
            _logger.Info($"[F2R] commitToRequirements: {commitToRequirements.Count} entries");
            
            allCommitFiles ??= GetAllCommitFiles(ctx, commitToRequirements.Keys);
            _logger.Info($"[F2R] allCommitFiles: {allCommitFiles.Count} entries");

            var fileToRequirements = new Dictionary<string, HashSet<string>>();
            int skippedCommits = 0;

            foreach (var (commitHash, requirements) in commitToRequirements)
            {
                if (!allCommitFiles.ContainsKey(commitHash))
                {
                    _logger.Warning($"⚠️ [F2R] Missing file mapping for commit {commitHash.Substring(0, 8)}...");
                    skippedCommits++;
                    continue;
                }

                var filesChanged = allCommitFiles[commitHash];
                _logger.Debug($"[F2R] Commit {commitHash.Substring(0, 8)}... + {filesChanged.Length} file(s) + {requirements.Count} req(s)");

                foreach (var file in filesChanged)
                {
                    if (!fileToRequirements.ContainsKey(file))
                    {
                        fileToRequirements[file] = new HashSet<string>();
                    }

                    foreach (var req in requirements)
                    {
                        fileToRequirements[file].Add(req);
                    }
                }
            }

            _logger.Info($"✅ [F2R] Complete: {fileToRequirements.Count} files, {skippedCommits} commits skipped (missing mapping)");
            return fileToRequirements;
        }

        private Dictionary<string, MethodInfo> BuildMethodToRequirementsMap(
            RepoContext ctx,
            Dictionary<string, List<string>> commitToRequirements,
            Dictionary<string, string[]> allCommitFiles = null)
        {
            _logger.Info("🔍 [M2R] Starting BuildMethodToRequirementsMap...");
            allCommitFiles ??= GetAllCommitFiles(ctx, commitToRequirements.Keys);
            _logger.Info($"[M2R] Processing {commitToRequirements.Count} commits, {allCommitFiles.Count} have files");
            
            var methodToReqs = new Dictionary<string, MethodInfo>();
            int processingErrors = 0;
            int skippedCommits = 0;
            int processedFiles = 0;

            foreach (var (commitHash, requirements) in commitToRequirements)
            {
                if (!allCommitFiles.ContainsKey(commitHash))
                {
                    _logger.Warning($"⚠️ [M2R] Missing file mapping for commit {commitHash.Substring(0, 8)}...");
                    skippedCommits++;
                    continue;
                }

                var filesChanged = allCommitFiles[commitHash];
                _logger.Debug($"[M2R] Commit {commitHash.Substring(0, 8)}... has {filesChanged.Length} file(s)");
                
                var changedLineRangesByFile = GetChangedLineRangesByFile(ctx, commitHash);
                _logger.Debug($"[M2R] Got line ranges for {changedLineRangesByFile.Count} file(s)");

                foreach (var file in filesChanged.Where(f => f.EndsWith(".cs")))
                {
                    var normalizedFile = file.Replace("\\", "/");
                    // Get line ranges for THIS specific file
                    var fileLineRanges = new List<(int start, int end)>();
                    
                    if (changedLineRangesByFile.ContainsKey(normalizedFile))
                    {
                        fileLineRanges = changedLineRangesByFile[normalizedFile];
                    }
                    else if (changedLineRangesByFile.ContainsKey(file))
                    {
                        fileLineRanges = changedLineRangesByFile[file];
                    }

                    if (fileLineRanges.Count == 0)
                    {
                        _logger.Debug($"[M2R] No line ranges for {file}");
                        continue;
                    }

                    processedFiles++;
                    var rangeStr = string.Join(", ", fileLineRanges.Select(r => $"{r.start}-{r.end}"));
                    _logger.Debug($"[M2R] Processing {file} with {fileLineRanges.Count} changed range(s): [{rangeStr}]");

                    try
                    {
                        // Hunk line numbers refer to the file as of this commit, so parse that version
                        // (not the working tree, which may have moved or removed the code since).
                        var sourceAtCommit = RunGitCommand(ctx.Path, "show", $"{commitHash}:{normalizedFile}");
                        if (string.IsNullOrEmpty(sourceAtCommit))
                        {
                            _logger.Debug($"[M2R] Could not read {file} at {commitHash.Substring(0, 8)}");
                            continue;
                        }
                        var methods = GetMethodsFromSource(sourceAtCommit).ToList();
                        _logger.Debug($"[M2R]   Found {methods.Count()} method(s)");
                        int matchCount = 0;

                        foreach (var method in methods)
                        {
                            var (methodStart, methodEnd) = GetMethodLineRange(method);

                            foreach (var change in fileLineRanges)
                            {
                                if (Overlaps((methodStart, methodEnd), change))
                                {
                                    var key = $"{file}::{method.Identifier.Text}";
                                    matchCount++;
                                    _logger.Debug($"[M2R]   ✓ Match {matchCount}: {method.Identifier.Text} (lines {methodStart}-{methodEnd}) overlaps with {change.start}-{change.end}");

                                    if (!methodToReqs.ContainsKey(key))
                                    {
                                        methodToReqs[key] = new MethodInfo
                                        {
                                            FilePath = file,
                                            MethodName = method.Identifier.Text,
                                            Requirements = new HashSet<string>(),
                                            ChangeCount = 0,
                                            LineStart = methodStart,
                                            LineEnd = methodEnd,
                                            RequirementDetails = new Dictionary<string, (int, int, int)>()
                                        };
                                    }

                                    foreach (var req in requirements)
                                    {
                                        methodToReqs[key].Requirements.Add(req);
                                        
                                        // Track per-requirement line ranges and changes
                                        if (!methodToReqs[key].RequirementDetails.ContainsKey(req))
                                        {
                                            methodToReqs[key].RequirementDetails[req] = (change.start, change.end, 1);
                                        }
                                        else
                                        {
                                            // Increment change count for this requirement
                                            var (start, end, count) = methodToReqs[key].RequirementDetails[req];
                                            methodToReqs[key].RequirementDetails[req] = (Math.Min(start, change.start), Math.Max(end, change.end), count + 1);
                                        }
                                    }
                                    methodToReqs[key].ChangeCount++;
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.Warning($"⚠️ [M2R] Error processing {file}: {ex.Message}");
                        processingErrors++;
                    }
                }
            }

            _logger.Info($"✅ [M2R] Complete: {methodToReqs.Count} methods mapped, {processedFiles} files processed, {skippedCommits} commits skipped, {processingErrors} error(s)");
            return methodToReqs;
        }

        private Dictionary<string, string[]> GetAllCommitFiles(RepoContext ctx, IEnumerable<string> commitHashes)
        {
            _logger.Info("🔍 [C2F] Starting GetAllCommitFiles...");
            var result = new Dictionary<string, string[]>();
            var commitList = commitHashes.ToList();
            _logger.Info($"📊 [C2F] Processing {commitList.Count} commits");

            if (commitList.Count == 0)
            {
                _logger.Warning("⚠️ [C2F] No commits provided");
                return result;
            }

            // Process each commit individually for reliable parsing
            foreach (var commitHash in commitList)
            {
                _logger.Debug($"[C2F] Getting files for commit {commitHash.Substring(0, 8)}...");
                var output = RunGitCommand(ctx.Path, "show", "--pretty=format:%H", "--name-only", commitHash);

                if (string.IsNullOrWhiteSpace(output))
                {
                    _logger.Warning($"⚠️ [C2F] No output for commit {commitHash.Substring(0, 8)}...");
                    continue;
                }

                var lines = output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);
                _logger.Debug($"[C2F] Got {lines.Length} lines for commit {commitHash.Substring(0, 8)}...");
                
                var files = new List<string>();

                // First line should be the commit hash from --pretty=format:%H
                // Skip it and process remaining lines as file paths
                for (int i = 1; i < lines.Length; i++)
                {
                    var trimmed = lines[i].Trim();
                    if (!string.IsNullOrWhiteSpace(trimmed))
                    {
                        files.Add(trimmed);
                        _logger.Debug($"[C2F]   File: {trimmed}");
                    }
                }

                if (files.Any())
                {
                    result[commitHash] = files.ToArray();
                    // _logger.Info($"✓ [C2F] Commit {commitHash.Substring(0, 8)}... -> {files.Count} file(s)");
                }
                else
                {
                    _logger.Warning($"⚠️ [C2F] No files found for commit {commitHash.Substring(0, 8)}...");
                }
            }

            _logger.Info($"✅ [C2F] Complete: {result.Count} commit(s) mapped to files");
            return result;
        }

        private void ShowHelp()
        {
            Console.WriteLine(@"
╔═══════════════════════════════════════════════════════════════╗
║                       TRACE MATRIX                            ║
║            Requirement Traceability & Impact Analysis         ║
╚═══════════════════════════════════════════════════════════════╝

USAGE:
  scalpel [command] [options]

COMMANDS:
  analyze [options] [reqId]  Analyze requirement(s) in repository/-ies
  impact <filepath>          Show impact analysis for a specific file
  report <format>            Generate report (html|json|csv|markdown)
  hotspots                  Find code hotspots (high change + complexity)
  routes [--repos ...]       List the HTTP endpoints each repository (service)
                             exposes (controllers + minimal APIs); writes
                             scalpel-reports/api-endpoints.json
  calls [--repos ...]        List the HTTP calls each service makes (HttpClient,
                             typed/named clients, Refit) with their target;
                             writes scalpel-reports/api-calls.json
  dependencies [--repos ...] Connect each call to the endpoint it reaches and
                             show which service depends on which; writes
                             scalpel-reports/api-dependencies.json

ANALYSIS OPTIONS:
  --repos <repo1,repo2,...>  Specify multiple repository URLs or paths
                             (comma-separated, no spaces after commas)
                             If omitted, uses current directory
  
  --pm                       Enrich HTML report with PM platform data
                             (JIRA, ClickUp, or Azure DevOps)
                             Requires pm-integration.config.json configuration
  
  reqId (optional)           Analyze specific requirement across repositories
                             If omitted, performs complete analysis

EXAMPLES:
  scalpel                                       (Full analysis of current repo)
  scalpel analyze --repos /path/to/repo1,/path/to/repo2
                                               (Full analysis of multiple repos)
  scalpel analyze Req123                        (Requirement in current repo)
  scalpel analyze --repos /path/to/repo1,/path/to/repo2 Req123
                                               (Requirement across multiple repos)
  scalpel analyze --pm Req123                   (Requirement with PM enrichment)
  scalpel analyze --repos /path/to/repo1 --pm  (Full analysis with PM data)
  scalpel routes --repos /path/to/orders,/path/to/billing
                                               (Endpoints exposed by each service)

PM INTEGRATION:
  The --pm flag enriches HTML reports with ticket data from your PM platform:
  - JIRA Cloud (Atlassian Cloud API v3)
  - ClickUp (API v2)
  - Azure DevOps (REST API 7.0)
  
  Setup:
  1. Create pm-integration.config.json in current directory
  2. Configure with platform, credentials, and project details
  3. Support for environment variables: JIRA_API_TOKEN, CLICKUP_API_TOKEN, ADO_PAT
  4. Run analysis with --pm flag
  
  Output: enriched-report.html with clickable ticket links and metadata

REPOSITORY FORMATS:
  Local paths:              /absolute/path  or  C:\\Windows\\path
  
  Git URLs:                 https://github.com/org/repo.git
                           git@github.com:org/repo.git
  
  GitHub with branch:       https://github.com/org/repo/tree/branch-name
  GitLab with branch:       https://gitlab.com/group/project/-/tree/branch-name
                           https://gitlab.com/group/project/-/tree/branch-name?ref_type=heads
  
  Git URLs with branch:     https://github.com/org/repo.git#branch-name
                           git@github.com:org/repo.git#branch-name

BRANCH SPECIFICATION:
  When you specify a repository URL with branch information, the analysis
  will be performed only on that specific branch. Supported formats:
  
  - GitHub tree URLs:       https://github.com/org/repo/tree/develop
  - GitLab tree URLs:       https://gitlab.com/group/project/-/tree/develop
  - Hash-based notation:    https://url/repo.git#branch-name
  
  Examples:
  scalpel analyze --repos 'https://github.com/org/repo/tree/develop' PSW-123
  scalpel analyze --repos 'https://gitlab.com/group/proj/-/tree/staging' 
  scalpel analyze --repos 'https://github.com/org/repo.git#feature-branch' Req456

CONFIG:
  Edit scalpel.config.json to customize:
  - Requirement ID patterns
  - Output directory
  - File filters
  - Risk thresholds
  
  PM Integration configurations:
  - Create pm-integration.config.json for PM platform setup
  - See examples in documentation for each platform
");
        }
    }
}
