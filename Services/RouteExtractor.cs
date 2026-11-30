using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Scalpel.Enterprise
{
    /// <summary>
    /// Phase 1 of the API dependency map: finds the HTTP endpoints a service exposes by reading its
    /// C# source syntactically (no build or NuGet restore needed).
    ///
    /// Supported: attribute-routed controllers ([Route], [Http*], [AcceptVerbs], [controller]/[action]/[area]
    /// tokens, [ActionName], [NonAction], absolute "/" routes, routes and actions inherited from base
    /// controllers), conventional routes (MapControllerRoute / MapDefaultControllerRoute) and minimal APIs
    /// (Map*, MapMethods, MapGroup prefixes through variables, fluent chains and extension methods).
    /// Route strings may be literals, constants, concatenations, interpolations of constants or nameof().
    /// Anything that cannot be resolved is reported as a <see cref="RouteWarning"/>.
    /// </summary>
    public sealed class RouteExtractor
    {
        public const string AnyMethod = "ANY";
        private const int MaxResolutionDepth = 8;

        private static readonly Dictionary<string, string> MinimalVerbs = new(StringComparer.Ordinal)
        {
            ["MapGet"] = "GET",
            ["MapPost"] = "POST",
            ["MapPut"] = "PUT",
            ["MapDelete"] = "DELETE",
            ["MapPatch"] = "PATCH",
        };

        private static readonly Dictionary<string, string> VerbAttributes = new(StringComparer.Ordinal)
        {
            ["HttpGet"] = "GET",
            ["HttpPost"] = "POST",
            ["HttpPut"] = "PUT",
            ["HttpDelete"] = "DELETE",
            ["HttpPatch"] = "PATCH",
            ["HttpHead"] = "HEAD",
            ["HttpOptions"] = "OPTIONS",
        };

        private const string DefaultConventionalPattern = "{controller=Home}/{action=Index}/{id?}";

        private readonly string _service;
        private readonly List<(SyntaxTree tree, string file)> _trees = new();
        private readonly Dictionary<string, string> _constants = new(StringComparer.Ordinal);
        private readonly Dictionary<string, List<ClassDeclarationSyntax>> _classes = new(StringComparer.Ordinal);
        private readonly Dictionary<SyntaxTree, string> _fileOf = new();
        private readonly List<ApiEndpoint> _endpoints = new();
        private readonly List<RouteWarning> _warnings = new();

        private RouteExtractor(string service, IEnumerable<(string relativePath, string code)> files)
        {
            _service = service;
            foreach (var (path, code) in files)
            {
                var tree = CSharpSyntaxTree.ParseText(code, path: path);
                var file = path.Replace('\\', '/');
                _trees.Add((tree, file));
                _fileOf[tree] = file;
            }
        }

        /// <summary>Extracts endpoints from in-memory sources (relative path + code).</summary>
        public static (List<ApiEndpoint> endpoints, List<RouteWarning> warnings) Extract(
            string service, IEnumerable<(string relativePath, string code)> files)
        {
            var extractor = new RouteExtractor(service, files);
            extractor.Run();
            return (extractor._endpoints, extractor._warnings);
        }

        /// <summary>
        /// Extracts endpoints from a repository working tree. Only files tracked by git are read, so build
        /// output and untracked folders are skipped; test projects are skipped too (their test hosts
        /// define routes that are not part of the service).
        /// </summary>
        public static (List<ApiEndpoint> endpoints, List<RouteWarning> warnings) ExtractFromRepository(string service, string repositoryPath)
        {
            var files = ListSourceFiles(repositoryPath)
                .Where(f => !IsTestPath(f))
                .Select(f => (relativePath: f, code: SafeRead(Path.Combine(repositoryPath, f))))
                .Where(f => f.code != null)
                .Select(f => (f.relativePath, f.code!));
            return Extract(service, files);
        }

        internal static bool IsTestPath(string relativePath)
        {
            foreach (var segment in relativePath.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries).SkipLast(1))
            {
                var s = segment.ToLowerInvariant();
                if (s is "test" or "tests" || s.EndsWith(".tests") || s.EndsWith(".test") ||
                    s.EndsWith(".unittests") || s.EndsWith(".integrationtests") || s.EndsWith(".specs"))
                    return true;
            }
            return false;
        }

        private static IEnumerable<string> ListSourceFiles(string repositoryPath)
        {
            var result = GitRunner.Run(new[] { "-c", "core.quotePath=false", "ls-files", "-z", "--", "*.cs" }, repositoryPath);
            if (result.ExitCode == 0)
            {
                return result.Output.Split('\0', StringSplitOptions.RemoveEmptyEntries);
            }

            // Not a git repository: fall back to the file system, skipping build output.
            return Directory.EnumerateFiles(repositoryPath, "*.cs", SearchOption.AllDirectories)
                .Select(f => Path.GetRelativePath(repositoryPath, f).Replace('\\', '/'))
                .Where(f => !f.Split('/').Any(s => s is "bin" or "obj" or ".git" or "node_modules"));
        }

        private static string? SafeRead(string path)
        {
            try { return File.ReadAllText(path); }
            catch { return null; }
        }

        // ------------------------------------------------------------------ driver

        private void Run()
        {
            IndexDeclarations();
            ExtractControllers();
            ExtractMinimalApis();
        }

        private void IndexDeclarations()
        {
            var pendingConstants = new List<(string[] keys, ExpressionSyntax value)>();

            foreach (var (tree, _) in _trees)
            {
                var root = tree.GetRoot();
                foreach (var cls in root.DescendantNodes().OfType<ClassDeclarationSyntax>())
                {
                    var name = cls.Identifier.Text;
                    if (!_classes.TryGetValue(name, out var list)) _classes[name] = list = new List<ClassDeclarationSyntax>();
                    list.Add(cls);
                }

                foreach (var field in root.DescendantNodes().OfType<FieldDeclarationSyntax>())
                {
                    var isConstLike = field.Modifiers.Any(SyntaxKind.ConstKeyword) ||
                                      (field.Modifiers.Any(SyntaxKind.StaticKeyword) && field.Modifiers.Any(SyntaxKind.ReadOnlyKeyword));
                    if (!isConstLike) continue;

                    var typeNames = field.Ancestors().OfType<TypeDeclarationSyntax>().Reverse().Select(t => t.Identifier.Text).ToList();
                    foreach (var variable in field.Declaration.Variables)
                    {
                        if (variable.Initializer?.Value is not { } value) continue;
                        var keys = new List<string> { variable.Identifier.Text };
                        // Type.Name and Outer.Inner.Name
                        for (var i = typeNames.Count - 1; i >= 0; i--)
                        {
                            keys.Add(string.Join(".", typeNames.Skip(i)) + "." + variable.Identifier.Text);
                        }
                        pendingConstants.Add((keys.ToArray(), value));
                    }
                }
            }

            // Constants may reference other constants; resolve in a few passes.
            for (var pass = 0; pass < 4 && pendingConstants.Count > 0; pass++)
            {
                foreach (var item in pendingConstants.ToList())
                {
                    var value = TryResolveString(item.value);
                    if (value == null) continue;
                    foreach (var key in item.keys) _constants.TryAdd(key, value);
                    pendingConstants.Remove(item);
                }
            }
        }

        // ------------------------------------------------------------------ string resolution

        /// <summary>Resolves a compile-time string: literals, constants, concatenation, constant interpolation, nameof().</summary>
        private string? TryResolveString(ExpressionSyntax? expression)
        {
            switch (expression)
            {
                case null:
                    return null;
                case LiteralExpressionSyntax literal when literal.IsKind(SyntaxKind.StringLiteralExpression):
                    return literal.Token.ValueText;
                case ParenthesizedExpressionSyntax paren:
                    return TryResolveString(paren.Expression);
                case BinaryExpressionSyntax binary when binary.IsKind(SyntaxKind.AddExpression):
                    var left = TryResolveString(binary.Left);
                    var right = TryResolveString(binary.Right);
                    return left != null && right != null ? left + right : null;
                case InterpolatedStringExpressionSyntax interpolated:
                    var parts = new List<string>();
                    foreach (var content in interpolated.Contents)
                    {
                        if (content is InterpolatedStringTextSyntax text) parts.Add(text.TextToken.ValueText);
                        else if (content is InterpolationSyntax hole)
                        {
                            var holeValue = TryResolveString(hole.Expression);
                            if (holeValue == null) return null;
                            parts.Add(holeValue);
                        }
                    }
                    return string.Concat(parts);
                case InvocationExpressionSyntax invocation when invocation.Expression is IdentifierNameSyntax { Identifier.Text: "nameof" }
                                                             && invocation.ArgumentList.Arguments.Count == 1:
                    var target = invocation.ArgumentList.Arguments[0].Expression.ToString();
                    return target.Substring(target.LastIndexOf('.') + 1);
                case IdentifierNameSyntax identifier:
                    return _constants.TryGetValue(identifier.Identifier.Text, out var c1) ? c1 : null;
                case MemberAccessExpressionSyntax member:
                    var full = member.ToString();
                    if (_constants.TryGetValue(full, out var c2)) return c2;
                    // Namespace-qualified access: try the trailing Type.Name
                    var lastTwo = member.Expression is MemberAccessExpressionSyntax inner
                        ? inner.Name.Identifier.Text + "." + member.Name.Identifier.Text
                        : null;
                    return lastTwo != null && _constants.TryGetValue(lastTwo, out var c3) ? c3 : null;
                default:
                    return null;
            }
        }

        // ------------------------------------------------------------------ attributes

        private static string AttributeName(AttributeSyntax attribute)
        {
            var name = attribute.Name switch
            {
                QualifiedNameSyntax q => q.Right.Identifier.Text,
                AliasQualifiedNameSyntax a => a.Name.Identifier.Text,
                SimpleNameSyntax s => s.Identifier.Text,
                _ => attribute.Name.ToString()
            };
            return name.EndsWith("Attribute", StringComparison.Ordinal) ? name.Substring(0, name.Length - "Attribute".Length) : name;
        }

        private static IEnumerable<AttributeSyntax> Attributes(MemberDeclarationSyntax member) =>
            member.AttributeLists.SelectMany(l => l.Attributes);

        private static bool HasAttribute(MemberDeclarationSyntax member, string name) =>
            Attributes(member).Any(a => AttributeName(a) == name);

        private static ExpressionSyntax? PositionalArgument(AttributeSyntax attribute, int index) =>
            attribute.ArgumentList?.Arguments
                .Where(a => a.NameEquals == null && a.NameColon == null)
                .Skip(index)
                .FirstOrDefault()?.Expression;

        private static ExpressionSyntax? NamedArgument(AttributeSyntax attribute, string name) =>
            attribute.ArgumentList?.Arguments
                .FirstOrDefault(a => a.NameEquals?.Name.Identifier.Text == name || a.NameColon?.Name.Identifier.Text == name)?.Expression;

        // ------------------------------------------------------------------ controllers

        private ClassDeclarationSyntax? FindBaseClass(ClassDeclarationSyntax cls)
        {
            var first = cls.BaseList?.Types.FirstOrDefault()?.Type;
            var name = first switch
            {
                GenericNameSyntax g => g.Identifier.Text,
                QualifiedNameSyntax q => q.Right.Identifier.Text,
                SimpleNameSyntax s => s.Identifier.Text,
                _ => null
            };
            return name != null && _classes.TryGetValue(name, out var list) ? list.FirstOrDefault(c => c != cls) : null;
        }

        /// <summary>The class itself followed by its base classes that exist in this repository.</summary>
        private List<ClassDeclarationSyntax> ClassChain(ClassDeclarationSyntax cls)
        {
            var chain = new List<ClassDeclarationSyntax>();
            for (var current = cls; current != null && !chain.Contains(current) && chain.Count < MaxResolutionDepth; current = FindBaseClass(current))
            {
                chain.Add(current);
            }
            return chain;
        }

        private static string? BaseTypeName(ClassDeclarationSyntax cls) =>
            cls.BaseList?.Types.FirstOrDefault()?.Type switch
            {
                GenericNameSyntax g => g.Identifier.Text,
                QualifiedNameSyntax q => q.Right.Identifier.Text,
                SimpleNameSyntax s => s.Identifier.Text,
                _ => null
            };

        private bool IsController(ClassDeclarationSyntax cls)
        {
            if (cls.Modifiers.Any(SyntaxKind.AbstractKeyword) || cls.Modifiers.Any(SyntaxKind.StaticKeyword)) return false;
            if (!cls.Modifiers.Any(SyntaxKind.PublicKeyword)) return false;
            if (HasAttribute(cls, "NonController")) return false;
            if (cls.Identifier.Text.EndsWith("Controller", StringComparison.Ordinal)) return true;

            foreach (var c in ClassChain(cls))
            {
                if (HasAttribute(c, "ApiController") || HasAttribute(c, "Controller")) return true;
                var baseName = BaseTypeName(c);
                if (baseName is "Controller" or "ControllerBase" || (baseName?.EndsWith("Controller", StringComparison.Ordinal) ?? false)) return true;
            }
            return false;
        }

        /// <summary>[Route] templates on the controller, inherited from the nearest base class that declares any.</summary>
        private List<string?> ControllerRouteTemplates(ClassDeclarationSyntax cls, out bool attributeRouted)
        {
            foreach (var c in ClassChain(cls))
            {
                var routes = Attributes(c).Where(a => AttributeName(a) == "Route").ToList();
                if (routes.Count == 0) continue;

                attributeRouted = true;
                var templates = new List<string?>();
                foreach (var route in routes)
                {
                    var expr = PositionalArgument(route, 0) ?? NamedArgument(route, "Template");
                    var value = TryResolveString(expr);
                    if (value == null)
                    {
                        Warn(c, route, $"Controller route template could not be resolved: {expr}");
                        continue;
                    }
                    templates.Add(value);
                }
                return templates;
            }

            attributeRouted = false;
            return new List<string?>();
        }

        private string? ControllerArea(ClassDeclarationSyntax cls)
        {
            foreach (var c in ClassChain(cls))
            {
                var area = Attributes(c).FirstOrDefault(a => AttributeName(a) == "Area");
                if (area != null) return TryResolveString(PositionalArgument(area, 0) ?? NamedArgument(area, "AreaName"));
            }
            return null;
        }

        private sealed record ConventionalCandidate(ClassDeclarationSyntax Controller, MethodDeclarationSyntax Action, List<string> Verbs);

        private void ExtractControllers()
        {
            var conventional = new List<ConventionalCandidate>();

            foreach (var cls in _classes.Values.SelectMany(v => v).Where(IsController))
            {
                var controllerName = cls.Identifier.Text.EndsWith("Controller", StringComparison.Ordinal)
                    ? cls.Identifier.Text.Substring(0, cls.Identifier.Text.Length - "Controller".Length)
                    : cls.Identifier.Text;
                var area = ControllerArea(cls);
                var classTemplates = ControllerRouteTemplates(cls, out var attributeRouted);

                foreach (var action in ActionMethods(cls))
                {
                    var actionName = ActionName(action);
                    var specs = ActionRouteSpecs(cls, action, out var actionHasRoute);

                    if (!attributeRouted && !actionHasRoute)
                    {
                        conventional.Add(new ConventionalCandidate(cls, action, specs.Select(s => s.verb).Distinct().ToList()));
                        continue;
                    }

                    var prefixes = attributeRouted ? classTemplates : new List<string?> { null };
                    foreach (var (verb, template) in specs)
                    {
                        foreach (var prefix in prefixes)
                        {
                            var route = template != null && (template.StartsWith("/") || template.StartsWith("~/"))
                                ? RouteTemplate.Combine(template)
                                : RouteTemplate.Combine(prefix, template);
                            route = ReplaceTokens(route, controllerName, actionName, area);
                            Add(verb, route, "controller", $"{cls.Identifier.Text}.{action.Identifier.Text}", action, action.Identifier);
                        }
                    }
                }
            }

            ExtractConventionalRoutes(conventional);
        }

        /// <summary>Public instance methods of the controller and of its base classes in this repository.</summary>
        private IEnumerable<MethodDeclarationSyntax> ActionMethods(ClassDeclarationSyntax cls)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var c in ClassChain(cls))
            {
                foreach (var method in c.Members.OfType<MethodDeclarationSyntax>())
                {
                    if (!method.Modifiers.Any(SyntaxKind.PublicKeyword)) continue;
                    if (method.Modifiers.Any(SyntaxKind.StaticKeyword) || method.Modifiers.Any(SyntaxKind.AbstractKeyword)) continue;
                    if (HasAttribute(method, "NonAction")) continue;
                    // An override in a derived class hides the base declaration
                    var signature = method.Identifier.Text + "/" + method.ParameterList.Parameters.Count;
                    if (!seen.Add(signature)) continue;
                    yield return method;
                }
            }
        }

        private string ActionName(MethodDeclarationSyntax action)
        {
            var actionNameAttribute = Attributes(action).FirstOrDefault(a => AttributeName(a) == "ActionName");
            var explicitName = actionNameAttribute != null ? TryResolveString(PositionalArgument(actionNameAttribute, 0)) : null;
            if (explicitName != null) return explicitName;

            var name = action.Identifier.Text;
            // ASP.NET Core strips "Async" from action names by default (SuppressAsyncSuffixInActionNames)
            return name.EndsWith("Async", StringComparison.Ordinal) && name.Length > 5 ? name.Substring(0, name.Length - 5) : name;
        }

        /// <summary>(verb, template) pairs declared on an action. A null template means "the controller route".</summary>
        private List<(string verb, string? template)> ActionRouteSpecs(ClassDeclarationSyntax cls, MethodDeclarationSyntax action, out bool hasRouteTemplate)
        {
            var specs = new List<(string verb, string? template)>();
            var verbsWithoutTemplate = new List<string>();
            var routeTemplates = new List<string>();
            hasRouteTemplate = false;
            // Any unresolved template means we cannot tell where the action is mapped: report only what resolved.
            var hadUnresolved = false;

            foreach (var attribute in Attributes(action))
            {
                var name = AttributeName(attribute);
                if (VerbAttributes.TryGetValue(name, out var verb))
                {
                    var expr = PositionalArgument(attribute, 0) ?? NamedArgument(attribute, "Template");
                    if (expr == null)
                    {
                        verbsWithoutTemplate.Add(verb);
                        continue;
                    }
                    var template = TryResolveString(expr);
                    if (template == null)
                    {
                        Warn(cls, attribute, $"Route template on {cls.Identifier.Text}.{action.Identifier.Text} could not be resolved: {expr}");
                        hadUnresolved = true;
                        continue;
                    }
                    hasRouteTemplate = true;
                    specs.Add((verb, template));
                }
                else if (name == "AcceptVerbs")
                {
                    var verbs = attribute.ArgumentList?.Arguments
                        .Where(a => a.NameEquals == null && a.NameColon == null)
                        .Select(a => TryResolveString(a.Expression)?.ToUpperInvariant())
                        .Where(v => v != null)
                        .Cast<string>()
                        .ToList() ?? new List<string>();
                    var routeExpr = NamedArgument(attribute, "Route");
                    var template = TryResolveString(routeExpr);
                    if (template != null)
                    {
                        hasRouteTemplate = true;
                        specs.AddRange((verbs.Count > 0 ? verbs : new List<string> { AnyMethod }).Select(v => (v, (string?)template)));
                    }
                    else if (routeExpr != null)
                    {
                        Warn(cls, attribute, $"Route template on {cls.Identifier.Text}.{action.Identifier.Text} could not be resolved: {routeExpr}");
                        hadUnresolved = true;
                    }
                    else
                    {
                        verbsWithoutTemplate.AddRange(verbs);
                    }
                }
                else if (name == "Route")
                {
                    var expr = PositionalArgument(attribute, 0) ?? NamedArgument(attribute, "Template");
                    var template = TryResolveString(expr);
                    if (template == null)
                    {
                        Warn(cls, attribute, $"Route template on {cls.Identifier.Text}.{action.Identifier.Text} could not be resolved: {expr}");
                        hadUnresolved = true;
                        continue;
                    }
                    hasRouteTemplate = true;
                    routeTemplates.Add(template);
                }
            }

            // [Route] on an action combines with every verb attribute that has no template of its own.
            foreach (var template in routeTemplates)
            {
                foreach (var verb in verbsWithoutTemplate.DefaultIfEmpty(AnyMethod))
                {
                    specs.Add((verb, template));
                }
            }

            if (hadUnresolved)
            {
                // Treated as route-declaring, so the action is not mistaken for a conventional one.
                hasRouteTemplate = true;
                return specs.Distinct().ToList();
            }

            if (routeTemplates.Count == 0)
            {
                specs.AddRange(verbsWithoutTemplate.Select(v => (v, (string?)null)));
            }

            if (specs.Count == 0)
            {
                // No route attributes: the action answers on the controller route for any verb.
                specs.Add((AnyMethod, null));
            }

            return specs.Distinct().ToList();
        }

        private static string ReplaceTokens(string route, string controller, string action, string? area) =>
            route.Replace("[controller]", controller, StringComparison.OrdinalIgnoreCase)
                 .Replace("[action]", action, StringComparison.OrdinalIgnoreCase)
                 .Replace("[area]", area ?? "", StringComparison.OrdinalIgnoreCase);

        private void ExtractConventionalRoutes(List<ConventionalCandidate> candidates)
        {
            if (candidates.Count == 0) return;

            var patterns = new List<string>();
            foreach (var (tree, _) in _trees)
            {
                foreach (var invocation in tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    var name = InvokedName(invocation);
                    if (name == "MapDefaultControllerRoute")
                    {
                        patterns.Add(DefaultConventionalPattern);
                    }
                    else if (name is "MapControllerRoute" or "MapAreaControllerRoute")
                    {
                        var args = invocation.ArgumentList.Arguments;
                        var patternArg = args.FirstOrDefault(a => a.NameColon?.Name.Identifier.Text == "pattern")?.Expression
                                         ?? (name == "MapAreaControllerRoute" ? args.ElementAtOrDefault(2) : args.ElementAtOrDefault(1))?.Expression;
                        var pattern = TryResolveString(patternArg);
                        if (pattern != null) patterns.Add(pattern);
                        else Warn(invocation, $"Conventional route pattern could not be resolved: {patternArg}");
                    }
                }
            }

            if (patterns.Count == 0)
            {
                foreach (var candidate in candidates.Take(1))
                {
                    Warn(candidate.Action,
                        $"{candidates.Count} controller action(s) have no route attribute and no conventional route (MapControllerRoute) was found; they were not mapped.");
                }
                return;
            }

            foreach (var candidate in candidates)
            {
                var controller = candidate.Controller.Identifier.Text;
                if (controller.EndsWith("Controller", StringComparison.Ordinal)) controller = controller.Substring(0, controller.Length - "Controller".Length);
                var area = ControllerArea(candidate.Controller);
                var action = ActionName(candidate.Action);

                foreach (var pattern in patterns.Distinct())
                {
                    var requiresArea = pattern.Contains("{area", StringComparison.OrdinalIgnoreCase);
                    if (requiresArea && area == null) continue;

                    var route = SubstituteConventionalToken(pattern, "controller", controller);
                    route = SubstituteConventionalToken(route, "action", action);
                    if (area != null) route = SubstituteConventionalToken(route, "area", area);

                    foreach (var verb in candidate.Verbs.DefaultIfEmpty(AnyMethod))
                    {
                        Add(verb, RouteTemplate.Clean(route), "conventional", $"{candidate.Controller.Identifier.Text}.{candidate.Action.Identifier.Text}",
                            candidate.Action, candidate.Action.Identifier);
                    }
                }
            }
        }

        /// <summary>Replaces "{controller}", "{controller=Home}" or "{controller:constraint}" with a concrete value.</summary>
        private static string SubstituteConventionalToken(string pattern, string token, string value)
        {
            var start = pattern.IndexOf("{" + token, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return pattern;
            var next = pattern.Length > start + token.Length + 1 ? pattern[start + token.Length + 1] : '}';
            if (next != '}' && next != '=' && next != ':' && next != '?') return pattern;
            var end = pattern.IndexOf('}', start);
            return end < 0 ? pattern : pattern.Substring(0, start) + value + pattern.Substring(end + 1);
        }

        // ------------------------------------------------------------------ minimal APIs

        private static string? InvokedName(InvocationExpressionSyntax invocation) =>
            invocation.Expression switch
            {
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                IdentifierNameSyntax i => i.Identifier.Text,
                GenericNameSyntax g => g.Identifier.Text,
                MemberBindingExpressionSyntax b => b.Name.Identifier.Text,
                _ => null
            };

        private void ExtractMinimalApis()
        {
            foreach (var (tree, _) in _trees)
            {
                foreach (var invocation in tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    if (invocation.Expression is not MemberAccessExpressionSyntax member) continue;
                    var name = member.Name.Identifier.Text;
                    var args = invocation.ArgumentList.Arguments;

                    List<string> verbs;
                    if (MinimalVerbs.TryGetValue(name, out var verb))
                    {
                        if (args.Count < 2 || member.Name is GenericNameSyntax) continue;
                        verbs = new List<string> { verb };
                    }
                    else if (name == "MapMethods")
                    {
                        if (args.Count < 3) continue;
                        verbs = StringsInCollection(args[1].Expression).Select(v => v.ToUpperInvariant()).ToList();
                        if (verbs.Count == 0) verbs.Add(AnyMethod);
                    }
                    else if (name == "Map")
                    {
                        // Map(pattern, handler) only: avoids AutoMapper-style mapper.Map(source).
                        if (args.Count != 2 || member.Name is GenericNameSyntax || TryResolveString(PatternArgument(invocation)) == null) continue;
                        verbs = new List<string> { AnyMethod };
                    }
                    else if (name == "MapHealthChecks")
                    {
                        if (args.Count < 1) continue;
                        verbs = new List<string> { "GET" };
                    }
                    else
                    {
                        continue;
                    }

                    var patternExpr = PatternArgument(invocation);
                    var pattern = TryResolveString(patternExpr);
                    if (pattern == null)
                    {
                        Warn(invocation, $"Route pattern of {name} could not be resolved: {patternExpr}");
                        continue;
                    }

                    var handler = name == "MapHealthChecks" ? "health checks" : DescribeHandler(args.Count > 1 ? args[args.Count - 1].Expression : null);
                    foreach (var prefix in ResolvePrefixes(member.Expression, 0, new HashSet<SyntaxNode>()))
                    {
                        var route = RouteTemplate.Combine(prefix, pattern);
                        foreach (var v in verbs.Distinct())
                        {
                            Add(v, route, "minimal", handler, invocation, member.Name.Identifier);
                        }
                    }
                }
            }
        }

        private static ExpressionSyntax? PatternArgument(InvocationExpressionSyntax invocation)
        {
            var args = invocation.ArgumentList.Arguments;
            return (args.FirstOrDefault(a => a.NameColon?.Name.Identifier.Text == "pattern") ?? args.FirstOrDefault())?.Expression;
        }

        private IEnumerable<string> StringsInCollection(ExpressionSyntax expression)
        {
            IEnumerable<ExpressionSyntax> items = expression switch
            {
                ArrayCreationExpressionSyntax a when a.Initializer != null => a.Initializer.Expressions,
                ImplicitArrayCreationExpressionSyntax ia => ia.Initializer.Expressions,
                CollectionExpressionSyntax c => c.Elements.OfType<ExpressionElementSyntax>().Select(e => e.Expression),
                ObjectCreationExpressionSyntax o when o.Initializer != null => o.Initializer.Expressions,
                _ => new[] { expression }
            };
            return items.Select(TryResolveString).Where(s => s != null).Cast<string>();
        }

        private static string DescribeHandler(ExpressionSyntax? handler) =>
            handler switch
            {
                null => "unknown",
                LambdaExpressionSyntax or AnonymousMethodExpressionSyntax => "lambda",
                _ => handler.ToString()
            };

        /// <summary>
        /// Route prefixes contributed by the receiver of a Map* call: MapGroup calls (directly, through
        /// variables, or through fluent configuration calls), and parameters of methods whose call sites
        /// pass a group. Plain builders (app, endpoints, ...) contribute "".
        /// </summary>
        private List<string> ResolvePrefixes(ExpressionSyntax receiver, int depth, HashSet<SyntaxNode> visiting)
        {
            if (depth > MaxResolutionDepth || !visiting.Add(receiver)) return new List<string> { "" };
            try
            {
                switch (receiver)
                {
                    case ParenthesizedExpressionSyntax paren:
                        return ResolvePrefixes(paren.Expression, depth + 1, visiting);

                    case InvocationExpressionSyntax call when call.Expression is MemberAccessExpressionSyntax callMember:
                        var outer = ResolvePrefixes(callMember.Expression, depth + 1, visiting);
                        if (callMember.Name.Identifier.Text != "MapGroup")
                        {
                            // Fluent configuration (WithTags, RequireAuthorization, ...) returns the same builder.
                            return outer;
                        }
                        var groupExpr = PatternArgument(call) ?? call.ArgumentList.Arguments.FirstOrDefault()?.Expression;
                        var group = TryResolveString(groupExpr);
                        if (group == null)
                        {
                            Warn(call, $"MapGroup prefix could not be resolved: {groupExpr}");
                            return new List<string>();
                        }
                        return outer.Select(p => RouteTemplate.Combine(p, group)).ToList();

                    case IdentifierNameSyntax identifier:
                        return ResolveIdentifierPrefixes(identifier, depth, visiting);

                    default:
                        return new List<string> { "" };
                }
            }
            finally
            {
                visiting.Remove(receiver);
            }
        }

        private List<string> ResolveIdentifierPrefixes(IdentifierNameSyntax identifier, int depth, HashSet<SyntaxNode> visiting)
        {
            var name = identifier.Identifier.Text;
            var scope = (SyntaxNode?)identifier.Ancestors().FirstOrDefault(a =>
                            a is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax or AccessorDeclarationSyntax)
                        ?? identifier.SyntaxTree.GetRoot();

            // Local variable: var group = app.MapGroup("/orders");
            var declarator = scope.DescendantNodes().OfType<VariableDeclaratorSyntax>()
                .Where(v => v.Identifier.Text == name && v.Initializer != null && v.SpanStart < identifier.SpanStart)
                .LastOrDefault();
            if (declarator != null)
            {
                return ResolvePrefixes(declarator.Initializer!.Value, depth + 1, visiting);
            }

            // Reassignment: group = app.MapGroup("/v2");
            var assignment = scope.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                .Where(a => a.Left is IdentifierNameSyntax l && l.Identifier.Text == name && a.SpanStart < identifier.SpanStart)
                .LastOrDefault();
            if (assignment != null)
            {
                return ResolvePrefixes(assignment.Right, depth + 1, visiting);
            }

            // Method parameter: follow the method's call sites.
            if (scope is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax)
            {
                var parameters = scope switch
                {
                    BaseMethodDeclarationSyntax m => m.ParameterList.Parameters,
                    LocalFunctionStatementSyntax f => f.ParameterList.Parameters,
                    _ => default
                };
                var index = parameters.IndexOf(p => p.Identifier.Text == name);
                if (index >= 0)
                {
                    var methodName = scope switch
                    {
                        MethodDeclarationSyntax m => m.Identifier.Text,
                        LocalFunctionStatementSyntax f => f.Identifier.Text,
                        _ => null
                    };
                    var isExtension = parameters.Count > 0 && parameters[0].Modifiers.Any(SyntaxKind.ThisKeyword);
                    var declaringType = scope.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.Text;
                    if (methodName != null)
                    {
                        var prefixes = CallSiteArguments(methodName, index, isExtension, declaringType)
                            .SelectMany(arg => ResolvePrefixes(arg, depth + 1, visiting))
                            .Distinct()
                            .ToList();
                        if (prefixes.Count > 0) return prefixes;
                    }
                }
            }

            // Root builder (app, endpoints, builder) or a call site we could not find.
            return new List<string> { "" };
        }

        /// <summary>The expressions passed for parameter <paramref name="index"/> at every call of <paramref name="methodName"/>.</summary>
        private IEnumerable<ExpressionSyntax> CallSiteArguments(string methodName, int index, bool isExtension, string? declaringType)
        {
            foreach (var (tree, _) in _trees)
            {
                foreach (var call in tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    if (InvokedName(call) != methodName) continue;
                    var args = call.ArgumentList.Arguments;

                    // receiver.Method(a, b) as an extension call: parameter 0 is the receiver.
                    var receiverCall = isExtension && call.Expression is MemberAccessExpressionSyntax m
                                       && (declaringType == null || m.Expression.ToString() != declaringType);
                    if (receiverCall)
                    {
                        var member = (MemberAccessExpressionSyntax)call.Expression;
                        if (index == 0) yield return member.Expression;
                        else if (index - 1 < args.Count) yield return args[index - 1].Expression;
                    }
                    else if (index < args.Count)
                    {
                        yield return args[index].Expression;
                    }
                }
            }
        }

        // ------------------------------------------------------------------ output

        private void Add(string verb, string route, string kind, string handler, SyntaxNode node, SyntaxToken anchor)
        {
            var endpoint = new ApiEndpoint(
                _service,
                verb.ToUpperInvariant(),
                route,
                RouteTemplate.Normalize(route),
                kind,
                handler,
                _fileOf.TryGetValue(node.SyntaxTree, out var file) ? file : node.SyntaxTree.FilePath,
                anchor.GetLocation().GetLineSpan().StartLinePosition.Line + 1);

            if (!_endpoints.Contains(endpoint)) _endpoints.Add(endpoint);
        }

        private void Warn(SyntaxNode node, string message) =>
            _warnings.Add(new RouteWarning(
                _service,
                _fileOf.TryGetValue(node.SyntaxTree, out var file) ? file : node.SyntaxTree.FilePath,
                node.GetLocation().GetLineSpan().StartLinePosition.Line + 1,
                message));

        private void Warn(ClassDeclarationSyntax cls, AttributeSyntax attribute, string message) => Warn((SyntaxNode)attribute, message);
    }
}
