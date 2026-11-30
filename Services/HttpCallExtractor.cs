using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Scalpel.Enterprise
{
    /// <summary>
    /// Phase 2 of the API dependency map: finds the outgoing HTTP calls a service makes, by reading its
    /// C# source syntactically.
    ///
    /// Supported: HttpClient calls (Get/Post/Put/Patch/Delete[Async], the *AsJsonAsync / *FromJsonAsync
    /// helpers, GetString/Stream/ByteArrayAsync, SendAsync with an HttpRequestMessage), typed and named
    /// clients registered with AddHttpClient (base address from the registration), base addresses read
    /// from appsettings*.json, new HttpClient { BaseAddress = ... }, and Refit interfaces registered with
    /// AddRefitClient or RestService.For. Calls whose URL cannot be determined are still reported, as
    /// "unresolved", so the gaps are visible.
    /// </summary>
    public sealed class HttpCallExtractor
    {
        private const int MaxDepth = 8;

        private static readonly Dictionary<string, string> HttpClientMethods = new(StringComparer.Ordinal)
        {
            ["GetAsync"] = "GET",
            ["GetFromJsonAsync"] = "GET",
            ["GetFromJsonAsAsyncEnumerable"] = "GET",
            ["GetStringAsync"] = "GET",
            ["GetStreamAsync"] = "GET",
            ["GetByteArrayAsync"] = "GET",
            ["PostAsync"] = "POST",
            ["PostAsJsonAsync"] = "POST",
            ["PutAsync"] = "PUT",
            ["PutAsJsonAsync"] = "PUT",
            ["PatchAsync"] = "PATCH",
            ["PatchAsJsonAsync"] = "PATCH",
            ["DeleteAsync"] = "DELETE",
            ["DeleteFromJsonAsync"] = "DELETE",
            ["SendAsync"] = "",
        };

        private static readonly Dictionary<string, string> RefitAttributes = new(StringComparer.Ordinal)
        {
            ["Get"] = "GET",
            ["Post"] = "POST",
            ["Put"] = "PUT",
            ["Patch"] = "PATCH",
            ["Delete"] = "DELETE",
            ["Head"] = "HEAD",
            ["Options"] = "OPTIONS",
        };

        /// <summary>A base address and a human-readable description of where it came from.</summary>
        private sealed record Base(string? Value, string Source);

        private static readonly Base UnknownBase = new(null, "unknown: the client's base address was not found");

        private readonly string _service;
        private readonly SourceIndex _index;
        private readonly List<ApiCall> _calls = new();

        // Registrations: typed client class/interface name, named client, Refit interface -> where registered and base.
        // A name can be registered more than once (e.g. a web app and a mobile app in one repository).
        private sealed record Registration(Base Base, string File, IReadOnlySet<string> Namespaces);
        private readonly Dictionary<string, List<Registration>> _typedClients = new(StringComparer.Ordinal);
        private readonly Dictionary<string, List<Registration>> _namedClients = new(StringComparer.Ordinal);
        private readonly Dictionary<string, List<Registration>> _refitClients = new(StringComparer.Ordinal);

        private static void Register(Dictionary<string, List<Registration>> map, string key, Base b, string file, SyntaxNode at)
        {
            if (!map.TryGetValue(key, out var list)) map[key] = list = new List<Registration>();
            list.Add(new Registration(b, file, NamespacesVisibleAt(at)));
        }

        /// <summary>Namespaces a registration can see without qualification: its usings and its enclosing namespaces.</summary>
        private static IReadOnlySet<string> NamespacesVisibleAt(SyntaxNode node)
        {
            var set = new HashSet<string>(StringComparer.Ordinal);
            if (node.SyntaxTree.GetRoot() is CompilationUnitSyntax unit)
            {
                foreach (var u in unit.Usings) if (u.Name != null) set.Add(u.Name.ToString());
            }
            foreach (var ns in node.Ancestors().OfType<BaseNamespaceDeclarationSyntax>())
            {
                set.Add(ns.Name.ToString());
                foreach (var u in ns.Usings) if (u.Name != null) set.Add(u.Name.ToString());
            }
            var fileScoped = node.SyntaxTree.GetRoot().DescendantNodes().OfType<FileScopedNamespaceDeclarationSyntax>().FirstOrDefault();
            if (fileScoped != null) set.Add(fileScoped.Name.ToString());
            return set;
        }

        private static string? NamespaceOf(SyntaxNode node) =>
            node.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().FirstOrDefault()?.Name.ToString()
            ?? node.SyntaxTree.GetRoot().DescendantNodes().OfType<FileScopedNamespaceDeclarationSyntax>().FirstOrDefault()?.Name.ToString();

        /// <summary>
        /// The registration for a client used from <paramref name="usedInFile"/>: the one in the closest folder
        /// (same project), then one with a known base address.
        /// </summary>
        private Base? Lookup(Dictionary<string, List<Registration>> map, string key, SyntaxNode usedAt)
        {
            if (!map.TryGetValue(key, out var list) || list.Count == 0) return null;
            var usedInFile = _index.FileOf(usedAt);
            var usedInNamespace = NamespaceOf(usedAt);
            return list
                .OrderByDescending(r => CommonFolderDepth(r.File, usedInFile))
                // the registration that can see the class's namespace registered that class
                .ThenBy(r => usedInNamespace != null && r.Namespaces.Contains(usedInNamespace) ? 0 : 1)
                .ThenBy(r => r.Base.Value == null ? 1 : 0)
                .First().Base;
        }

        private static int CommonFolderDepth(string a, string b)
        {
            var x = a.Split('/');
            var y = b.Split('/');
            var depth = 0;
            while (depth < x.Length - 1 && depth < y.Length - 1 && string.Equals(x[depth], y[depth], StringComparison.OrdinalIgnoreCase)) depth++;
            return depth;
        }

        private HttpCallExtractor(string service, SourceIndex index)
        {
            _service = service;
            _index = index;
        }

        public static List<ApiCall> Extract(string service, SourceIndex index)
        {
            var extractor = new HttpCallExtractor(service, index);
            extractor.CollectRegistrations();
            extractor.ExtractHttpClientCalls();
            extractor.ExtractRefitCalls();
            return extractor._calls;
        }

        public static List<ApiCall> Extract(string service, IEnumerable<(string relativePath, string code)> files,
            IEnumerable<(string relativePath, string json)>? configFiles = null) =>
            Extract(service, SourceIndex.FromSources(files, configFiles));

        private IEnumerable<InvocationExpressionSyntax> AllInvocations() =>
            _index.Trees.SelectMany(t => t.tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>());

        // ------------------------------------------------------------------ registrations

        private void CollectRegistrations()
        {
            foreach (var invocation in AllInvocations())
            {
                var name = SourceIndex.InvokedName(invocation);
                if (name is not ("AddHttpClient" or "AddRefitClient" or "For")) continue;

                var member = invocation.Expression as MemberAccessExpressionSyntax;
                var typeArgs = (member?.Name as GenericNameSyntax)?.TypeArgumentList.Arguments.Select(SimpleTypeName).ToList()
                               ?? new List<string>();

                if (name == "For")
                {
                    // RestService.For<IOrdersApi>("https://orders")
                    if (member?.Expression.ToString().EndsWith("RestService", StringComparison.Ordinal) != true || typeArgs.Count != 1) continue;
                    var arg = invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression;
                    var b = arg != null ? ResolveBase(arg, 0) : UnknownBase;
                    Register(_refitClients, typeArgs[0], b.Value != null ? b with { Source = $"RestService.For<{typeArgs[0]}> {Describe(b)} ({Where(invocation)})" } : b, _index.FileOf(invocation), invocation);
                    continue;
                }

                var configured = ConfiguredBase(invocation);
                var source = configured.Value != null
                    ? $"{name}{(typeArgs.Count > 0 ? "<" + string.Join(", ", typeArgs) + ">" : "")} {Describe(configured)} ({Where(invocation)})"
                    : configured.Source;
                var registered = configured with { Source = source };

                if (name == "AddRefitClient")
                {
                    if (typeArgs.Count > 0) Register(_refitClients, typeArgs[0], registered, _index.FileOf(invocation), invocation);
                    continue;
                }

                // AddHttpClient("name", ...), AddHttpClient<T>(...), AddHttpClient<TInterface, TImpl>(...)
                foreach (var t in typeArgs) Register(_typedClients, t, registered, _index.FileOf(invocation), invocation);
                var clientName = _index.TryResolveString(invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression);
                if (clientName != null) Register(_namedClients, clientName, registered, _index.FileOf(invocation), invocation);
            }
        }

        private static string Describe(Base b) => b.Source.StartsWith("unknown", StringComparison.Ordinal) ? "" : "via " + b.Source;

        /// <summary>The BaseAddress set in a registration's configure lambda or a chained ConfigureHttpClient.</summary>
        private Base ConfiguredBase(InvocationExpressionSyntax registration)
        {
            var lambdas = registration.ArgumentList.Arguments.Select(a => a.Expression).OfType<LambdaExpressionSyntax>().ToList();

            // Fluent chain: services.AddHttpClient<T>().ConfigureHttpClient(c => c.BaseAddress = ...)
            SyntaxNode node = registration;
            while (node.Parent is MemberAccessExpressionSyntax parentMember && parentMember.Parent is InvocationExpressionSyntax parentCall)
            {
                if (parentMember.Name.Identifier.Text == "ConfigureHttpClient")
                {
                    lambdas.AddRange(parentCall.ArgumentList.Arguments.Select(a => a.Expression).OfType<LambdaExpressionSyntax>());
                }
                node = parentCall;
            }

            foreach (var lambda in lambdas)
            {
                var assignment = lambda.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                    .FirstOrDefault(a => a.Left is MemberAccessExpressionSyntax m && m.Name.Identifier.Text == "BaseAddress");
                if (assignment != null) return ResolveBase(assignment.Right, 0);
            }
            return new Base(null, $"unknown: no BaseAddress set in the registration ({Where(registration)})");
        }

        // ------------------------------------------------------------------ base addresses

        private Base ResolveBase(ExpressionSyntax expression, int depth)
        {
            if (depth > MaxDepth) return UnknownBase;
            switch (expression)
            {
                case ParenthesizedExpressionSyntax p:
                    return ResolveBase(p.Expression, depth + 1);
                case PostfixUnaryExpressionSyntax bang when bang.IsKind(SyntaxKind.SuppressNullableWarningExpression):
                    return ResolveBase(bang.Operand, depth + 1);
                case ObjectCreationExpressionSyntax creation when SimpleTypeName(creation.Type) == "Uri" && creation.ArgumentList?.Arguments.Count > 0:
                    return ResolveBase(creation.ArgumentList.Arguments[0].Expression, depth + 1);
                case ImplicitObjectCreationExpressionSyntax implicitCreation when implicitCreation.ArgumentList.Arguments.Count > 0:
                    return ResolveBase(implicitCreation.ArgumentList.Arguments[0].Expression, depth + 1);
                case BinaryExpressionSyntax coalesce when coalesce.IsKind(SyntaxKind.CoalesceExpression):
                    var primary = ResolveBase(coalesce.Left, depth + 1);
                    return primary.Value != null ? primary : ResolveBase(coalesce.Right, depth + 1);
                case ConditionalExpressionSyntax conditional:
                    // platform == Android ? "http://10.0.2.2:11632/" : "http://localhost:11632/"
                    var whenTrue = ResolveBase(conditional.WhenTrue, depth + 1);
                    var whenFalse = ResolveBase(conditional.WhenFalse, depth + 1);
                    var chosen = whenTrue.Value != null ? whenTrue : whenFalse;
                    if (chosen.Value == null) return chosen;
                    var other = ReferenceEquals(chosen, whenTrue) ? whenFalse.Value : null;
                    return chosen with { Source = other != null && other != chosen.Value ? $"{chosen.Source}, depends on a condition (or {other})" : chosen.Source };
            }

            var literal = _index.TryResolveString(expression);
            if (literal != null) return new Base(literal, "literal");

            var key = ConfigKey(expression);
            if (key != null)
            {
                return _index.ConfigValues.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value)
                    ? new Base(value, $"config \"{key}\"")
                    : new Base(null, $"unknown: config \"{key}\" is not set in any appsettings*.json");
            }

            // A local, field or property: follow its value
            var traced = TraceValue(expression);
            if (traced != null) return ResolveBase(traced, depth + 1);

            return new Base(null, $"unknown: base address comes from {Short(expression)}");
        }

        /// <summary>The configuration key read by config["A:B"], GetValue("A:B"), GetSection("A")["B"], GetConnectionString("x").</summary>
        private string? ConfigKey(ExpressionSyntax expression)
        {
            switch (expression)
            {
                case PostfixUnaryExpressionSyntax bang when bang.IsKind(SyntaxKind.SuppressNullableWarningExpression):
                    return ConfigKey(bang.Operand);
                case ParenthesizedExpressionSyntax p:
                    return ConfigKey(p.Expression);
                case ElementAccessExpressionSyntax element when element.ArgumentList.Arguments.Count == 1:
                    var key = _index.TryResolveString(element.ArgumentList.Arguments[0].Expression);
                    if (key == null) return null;
                    var section = SectionPath(element.Expression);
                    if (section != null) return section + ":" + key;
                    return LooksLikeConfiguration(element.Expression) ? key : null;
                case MemberAccessExpressionSyntax { Name.Identifier.Text: "Value" } valueAccess:
                    return SectionPath(valueAccess.Expression);
                case InvocationExpressionSyntax call when call.Expression is MemberAccessExpressionSyntax m:
                    var method = m.Name.Identifier.Text;
                    var arg = _index.TryResolveString(call.ArgumentList.Arguments.FirstOrDefault()?.Expression);
                    if (arg == null) return null;
                    if (method == "GetConnectionString") return "ConnectionStrings:" + arg;
                    if (method == "GetValue")
                    {
                        var parent = SectionPath(m.Expression);
                        return parent != null ? parent + ":" + arg : arg;
                    }
                    return null;
                default:
                    return null;
            }
        }

        /// <summary>"A:B" for configuration.GetSection("A").GetSection("B") / GetRequiredSection.</summary>
        private string? SectionPath(ExpressionSyntax expression)
        {
            if (expression is InvocationExpressionSyntax call && call.Expression is MemberAccessExpressionSyntax m &&
                m.Name.Identifier.Text is "GetSection" or "GetRequiredSection")
            {
                var name = _index.TryResolveString(call.ArgumentList.Arguments.FirstOrDefault()?.Expression);
                if (name == null) return null;
                var parent = SectionPath(m.Expression);
                return parent != null ? parent + ":" + name : name;
            }
            return null;
        }

        private static bool LooksLikeConfiguration(ExpressionSyntax receiver)
        {
            var text = receiver.ToString();
            return text.Contains("onfig", StringComparison.Ordinal) || text.Contains("Settings", StringComparison.Ordinal);
        }

        /// <summary>
        /// The expression a local variable, field or property is set to: a local initializer/assignment
        /// before the use, a field initializer or assignment anywhere in the class (typically the
        /// constructor), or an expression-bodied property.
        /// </summary>
        private ExpressionSyntax? TraceValue(ExpressionSyntax expression)
        {
            // Type.Member on a class in this repository: MauiProgram.MobileBffHost
            if (expression is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax owner } staticAccess &&
                _index.Classes.TryGetValue(owner.Identifier.Text, out var owners))
            {
                var memberName = staticAccess.Name.Identifier.Text;
                foreach (var cls in owners)
                {
                    var staticField = cls.Members.OfType<FieldDeclarationSyntax>().SelectMany(f => f.Declaration.Variables)
                        .FirstOrDefault(v => v.Identifier.Text == memberName);
                    if (staticField?.Initializer != null) return staticField.Initializer.Value;
                    var staticProperty = cls.Members.OfType<PropertyDeclarationSyntax>().FirstOrDefault(p => p.Identifier.Text == memberName);
                    if (staticProperty?.ExpressionBody != null) return staticProperty.ExpressionBody.Expression;
                    if (staticProperty?.Initializer != null) return staticProperty.Initializer.Value;
                }
                return null;
            }

            string? name = expression switch
            {
                IdentifierNameSyntax id => id.Identifier.Text,
                MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } m => m.Name.Identifier.Text,
                _ => null
            };
            if (name == null) return null;

            var scope = (SyntaxNode?)expression.Ancestors().FirstOrDefault(a => a is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax or AccessorDeclarationSyntax)
                        ?? expression.SyntaxTree.GetRoot();

            var local = scope.DescendantNodes().OfType<VariableDeclaratorSyntax>()
                .Where(v => v.Identifier.Text == name && v.Initializer != null && v.SpanStart < expression.SpanStart)
                .LastOrDefault();
            var localAssignment = scope.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                .Where(a => IsNamed(a.Left, name) && a.SpanStart < expression.SpanStart)
                .LastOrDefault();
            if (localAssignment != null && (local == null || localAssignment.SpanStart > local.SpanStart)) return localAssignment.Right;
            if (local != null) return local.Initializer!.Value;

            var type = expression.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault();
            if (type == null) return null;

            var field = type.Members.OfType<FieldDeclarationSyntax>().SelectMany(f => f.Declaration.Variables)
                .FirstOrDefault(v => v.Identifier.Text == name);
            if (field?.Initializer != null) return field.Initializer.Value;

            var property = type.Members.OfType<PropertyDeclarationSyntax>().FirstOrDefault(p => p.Identifier.Text == name);
            if (property?.ExpressionBody != null) return property.ExpressionBody.Expression;
            if (property?.Initializer != null) return property.Initializer.Value;

            // Assigned in the constructor or another member
            return type.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                .FirstOrDefault(a => IsNamed(a.Left, name))?.Right;
        }

        private static bool IsNamed(ExpressionSyntax target, string name) =>
            target is IdentifierNameSyntax id && id.Identifier.Text == name ||
            target is MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } m && m.Name.Identifier.Text == name;

        // ------------------------------------------------------------------ which client is used

        /// <summary>The base address of the HttpClient an expression refers to, or null when the expression is not an HttpClient.</summary>
        private (bool isHttpClient, Base baseAddress, string client) IdentifyClient(ExpressionSyntax receiver, int depth = 0)
        {
            if (depth > MaxDepth) return (false, UnknownBase, "HttpClient");

            switch (receiver)
            {
                case ParenthesizedExpressionSyntax p:
                    return IdentifyClient(p.Expression, depth + 1);

                // factory.CreateClient("orders")
                case InvocationExpressionSyntax call when SourceIndex.InvokedName(call) == "CreateClient":
                    var clientName = _index.TryResolveString(call.ArgumentList.Arguments.FirstOrDefault()?.Expression);
                    if (clientName != null && Lookup(_namedClients, clientName, call) is { } named)
                        return (true, named, $"'{clientName}'");
                    return (true, new Base(null, clientName != null
                        ? $"unknown: named client '{clientName}' is not registered with a BaseAddress"
                        : "unknown: CreateClient() without a resolvable name"), clientName != null ? $"'{clientName}'" : "HttpClient");

                // new HttpClient { BaseAddress = ... }
                case ObjectCreationExpressionSyntax creation when SimpleTypeName(creation.Type) == "HttpClient":
                    return (true, BaseFromInitializer(creation.Initializer), "HttpClient");
                case ImplicitObjectCreationExpressionSyntax:
                    return (false, UnknownBase, "HttpClient");
            }

            var name = receiver switch
            {
                IdentifierNameSyntax id => id.Identifier.Text,
                MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } m => m.Name.Identifier.Text,
                _ => null
            };
            if (name == null) return (false, UnknownBase, "HttpClient");

            // What the variable holds decides first: var x = factory.CreateClient("orders") or new HttpClient {...}
            var value = TraceValue(receiver);
            if (value is InvocationExpressionSyntax or ObjectCreationExpressionSyntax)
            {
                var fromValue = IdentifyClient(value, depth + 1);
                if (fromValue.isHttpClient) return fromValue;
            }

            // Otherwise its declared type, or (when undeclared here, e.g. a base-class property) its name
            var declaredType = DeclaredType(receiver, name);
            var isHttpClient = declaredType != null
                ? IsHttpClientType(declaredType)
                : name.Contains("client", StringComparison.OrdinalIgnoreCase) || name.Contains("http", StringComparison.OrdinalIgnoreCase);
            if (!isHttpClient) return (false, UnknownBase, "HttpClient");

            // BaseAddress assigned directly: client.BaseAddress = new Uri(...)
            var scope = (SyntaxNode?)receiver.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault() ?? receiver.SyntaxTree.GetRoot();
            var direct = scope.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                .FirstOrDefault(a => a.Left is MemberAccessExpressionSyntax m && m.Name.Identifier.Text == "BaseAddress" &&
                                     m.Expression is IdentifierNameSyntax target && target.Identifier.Text == name);
            if (direct != null) return (true, ResolveBase(direct.Right, 0), "HttpClient");

            // Typed client: HttpClient injected into a class registered with AddHttpClient<T>
            var type = receiver.Ancestors().OfType<ClassDeclarationSyntax>().FirstOrDefault();
            if (type != null)
            {
                foreach (var candidate in TypeAndInterfaces(type))
                {
                    if (Lookup(_typedClients, candidate, receiver) is { } typed) return (true, typed, type.Identifier.Text);
                }
                return (true, new Base(null, $"unknown: {type.Identifier.Text} is not registered with AddHttpClient<{type.Identifier.Text}>"), type.Identifier.Text);
            }

            return (true, UnknownBase, "HttpClient");
        }

        private Base BaseFromInitializer(InitializerExpressionSyntax? initializer)
        {
            var assignment = initializer?.Expressions.OfType<AssignmentExpressionSyntax>()
                .FirstOrDefault(a => a.Left is IdentifierNameSyntax { Identifier.Text: "BaseAddress" });
            return assignment != null ? ResolveBase(assignment.Right, 0) : new Base(null, "unknown: new HttpClient() without BaseAddress");
        }

        private static IEnumerable<string> TypeAndInterfaces(ClassDeclarationSyntax type)
        {
            yield return type.Identifier.Text;
            foreach (var baseType in type.BaseList?.Types ?? default)
                yield return SimpleTypeName(baseType.Type);
        }

        /// <summary>The declared type of a local, parameter, field or property, as written in source.</summary>
        private static string? DeclaredType(SyntaxNode usage, string name)
        {
            foreach (var ancestor in usage.Ancestors())
            {
                switch (ancestor)
                {
                    case BaseMethodDeclarationSyntax method:
                        var parameter = method.ParameterList.Parameters.FirstOrDefault(p => p.Identifier.Text == name);
                        if (parameter?.Type != null) return parameter.Type.ToString();
                        var local = method.DescendantNodes().OfType<VariableDeclarationSyntax>()
                            .FirstOrDefault(d => d.Variables.Any(v => v.Identifier.Text == name));
                        if (local != null && local.Type.ToString() != "var") return local.Type.ToString();
                        if (local != null) return null; // var: decided from its value
                        break;
                    case TypeDeclarationSyntax type:
                        var field = type.Members.OfType<FieldDeclarationSyntax>()
                            .FirstOrDefault(f => f.Declaration.Variables.Any(v => v.Identifier.Text == name));
                        if (field != null) return field.Declaration.Type.ToString();
                        var property = type.Members.OfType<PropertyDeclarationSyntax>().FirstOrDefault(p => p.Identifier.Text == name);
                        if (property != null) return property.Type.ToString();
                        // Primary constructor parameter: class OrdersClient(HttpClient http)
                        var primary = (type as ClassDeclarationSyntax)?.ParameterList?.Parameters.FirstOrDefault(p => p.Identifier.Text == name);
                        if (primary?.Type != null) return primary.Type.ToString();
                        return null;
                }
            }
            return null;
        }

        private static bool IsHttpClientType(string type)
        {
            var t = type.TrimEnd('?');
            t = t.Substring(t.LastIndexOf('.') + 1);
            return t == "HttpClient";
        }

        private static string SimpleTypeName(TypeSyntax type) =>
            type switch
            {
                GenericNameSyntax g => g.Identifier.Text,
                QualifiedNameSyntax q => SimpleTypeName(q.Right),
                SimpleNameSyntax s => s.Identifier.Text,
                NullableTypeSyntax n => SimpleTypeName(n.ElementType),
                _ => type.ToString()
            };

        // ------------------------------------------------------------------ HttpClient calls

        private void ExtractHttpClientCalls()
        {
            foreach (var invocation in AllInvocations())
            {
                if (invocation.Expression is not MemberAccessExpressionSyntax member) continue;
                var name = member.Name.Identifier.Text;
                if (!HttpClientMethods.TryGetValue(name, out var verb)) continue;
                if (invocation.ArgumentList.Arguments.Count == 0) continue;

                var (isHttpClient, baseAddress, client) = IdentifyClient(member.Expression);
                if (!isHttpClient) continue;

                ExpressionSyntax? urlExpression;
                if (name == "SendAsync")
                {
                    (verb, urlExpression) = FromRequestMessage(invocation.ArgumentList.Arguments[0].Expression);
                }
                else
                {
                    urlExpression = invocation.ArgumentList.Arguments.FirstOrDefault(a => a.NameColon?.Name.Identifier.Text is "requestUri")?.Expression
                                    ?? invocation.ArgumentList.Arguments[0].Expression;
                }

                AddCall(verb, urlExpression, baseAddress, "httpclient", client, invocation);
            }
        }

        /// <summary>Method and URL of new HttpRequestMessage(HttpMethod.Post, url), its initializer, or a local holding one.</summary>
        private (string verb, ExpressionSyntax? url) FromRequestMessage(ExpressionSyntax argument)
        {
            var creation = argument as BaseObjectCreationExpressionSyntax ?? TraceValue(argument) as BaseObjectCreationExpressionSyntax;
            if (creation == null) return ("ANY", null);

            string? verb = null;
            ExpressionSyntax? url = null;
            var args = creation.ArgumentList?.Arguments ?? default;
            if (args.Count >= 1) verb = VerbOf(args[0].Expression);
            if (args.Count >= 2) url = args[1].Expression;

            foreach (var assignment in creation.Initializer?.Expressions.OfType<AssignmentExpressionSyntax>() ?? Enumerable.Empty<AssignmentExpressionSyntax>())
            {
                var property = (assignment.Left as IdentifierNameSyntax)?.Identifier.Text;
                if (property == "Method") verb = VerbOf(assignment.Right) ?? verb;
                if (property == "RequestUri") url = assignment.Right;
            }

            // request.Method = HttpMethod.Put; request.RequestUri = new Uri(...);
            if (argument is IdentifierNameSyntax local)
            {
                var scope = argument.Ancestors().FirstOrDefault(a => a is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax) ?? argument.SyntaxTree.GetRoot();
                foreach (var assignment in scope.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                             .Where(a => a.Left is MemberAccessExpressionSyntax m && m.Expression is IdentifierNameSyntax target &&
                                         target.Identifier.Text == local.Identifier.Text && a.SpanStart < argument.SpanStart))
                {
                    var property = ((MemberAccessExpressionSyntax)assignment.Left).Name.Identifier.Text;
                    if (property == "Method") verb = VerbOf(assignment.Right) ?? verb;
                    if (property == "RequestUri") url = assignment.Right;
                }
            }

            return (verb ?? "ANY", url);
        }

        private string? VerbOf(ExpressionSyntax expression) =>
            expression switch
            {
                MemberAccessExpressionSyntax m when m.Expression.ToString().EndsWith("HttpMethod", StringComparison.Ordinal) => m.Name.Identifier.Text.ToUpperInvariant(),
                ObjectCreationExpressionSyntax c when SimpleTypeName(c.Type) == "HttpMethod" => _index.TryResolveString(c.ArgumentList?.Arguments.FirstOrDefault()?.Expression)?.ToUpperInvariant(),
                _ => null
            };

        // ------------------------------------------------------------------ Refit

        private void ExtractRefitCalls()
        {
            foreach (var iface in _index.Interfaces.Values.SelectMany(v => v))
            {
                foreach (var method in iface.Members.OfType<MethodDeclarationSyntax>())
                {
                    foreach (var attribute in method.AttributeLists.SelectMany(l => l.Attributes))
                    {
                        var attributeName = attribute.Name.ToString();
                        attributeName = attributeName.Substring(attributeName.LastIndexOf('.') + 1);
                        if (attributeName.EndsWith("Attribute", StringComparison.Ordinal)) attributeName = attributeName[..^"Attribute".Length];
                        if (!RefitAttributes.TryGetValue(attributeName, out var verb)) continue;

                        var templateExpression = attribute.ArgumentList?.Arguments.FirstOrDefault()?.Expression;
                        if (templateExpression == null) continue;

                        var registered = Lookup(_refitClients, iface.Identifier.Text, iface) is { } b
                            ? b
                            : new Base(null, $"unknown: {iface.Identifier.Text} is not registered with AddRefitClient or RestService.For");
                        AddCall(verb, templateExpression, registered, "refit", iface.Identifier.Text, method, relativeToBasePath: true,
                            callerOverride: $"{iface.Identifier.Text}.{method.Identifier.Text}");
                    }
                }
            }
        }

        // ------------------------------------------------------------------ URL templates

        /// <summary>A URL built from text and holes (values only known at runtime, e.g. {id}).</summary>
        private sealed class UrlTemplate
        {
            public List<(string? text, ExpressionSyntax? hole)> Parts { get; } = new();
            public bool IsOnlyHole => Parts.Count == 1 && Parts[0].hole != null;
            public void Text(string t) { if (t.Length > 0) Parts.Add((t, null)); }
            public void Hole(ExpressionSyntax e) => Parts.Add((null, e));
            public void Append(UrlTemplate other) => Parts.AddRange(other.Parts);
        }

        /// <param name="arguments">
        /// When building the return value of a helper method: its parameter names mapped to the
        /// arguments of the call being analysed, e.g. baseUri -> remoteServiceBaseUrl.
        /// </param>
        private UrlTemplate BuildTemplate(ExpressionSyntax? expression, int depth, IReadOnlyDictionary<string, ExpressionSyntax>? arguments = null)
        {
            var template = new UrlTemplate();
            if (expression == null) return template;
            if (depth > MaxDepth)
            {
                template.Hole(expression);
                return template;
            }

            UrlTemplate Build(ExpressionSyntax? e) => BuildTemplate(e, depth + 1, arguments);

            // A helper method's parameter: continue with the caller's argument (in the caller's context)
            if (arguments != null && expression is IdentifierNameSyntax parameter &&
                arguments.TryGetValue(parameter.Identifier.Text, out var argument))
            {
                return BuildTemplate(argument, depth + 1);
            }

            var constant = _index.TryResolveString(expression);
            if (constant != null)
            {
                template.Text(constant);
                return template;
            }

            switch (expression)
            {
                case ParenthesizedExpressionSyntax p:
                    return Build(p.Expression);
                case PostfixUnaryExpressionSyntax bang when bang.IsKind(SyntaxKind.SuppressNullableWarningExpression):
                    return Build(bang.Operand);
                case InterpolatedStringExpressionSyntax interpolated:
                    foreach (var content in interpolated.Contents)
                    {
                        if (content is InterpolatedStringTextSyntax text) template.Text(text.TextToken.ValueText);
                        else if (content is InterpolationSyntax hole) template.Append(Build(hole.Expression));
                    }
                    return template;
                case BinaryExpressionSyntax binary when binary.IsKind(SyntaxKind.AddExpression):
                    template.Append(Build(binary.Left));
                    template.Append(Build(binary.Right));
                    return template;
                case ObjectCreationExpressionSyntax creation when SimpleTypeName(creation.Type) == "Uri" && creation.ArgumentList?.Arguments.Count > 0:
                    var uriArgs = creation.ArgumentList.Arguments;
                    // new Uri(baseUri, "relative") vs new Uri("url", UriKind.Relative)
                    if (uriArgs.Count == 2 && !uriArgs[1].Expression.ToString().Contains("UriKind", StringComparison.Ordinal))
                    {
                        template.Append(Build(uriArgs[0].Expression));
                        template.Append(Build(uriArgs[1].Expression));
                        return template;
                    }
                    return Build(uriArgs[0].Expression);
                case InvocationExpressionSyntax format when format.Expression.ToString() is "string.Format" or "String.Format"
                                                          && format.ArgumentList.Arguments.Count >= 1:
                    var pattern = _index.TryResolveString(format.ArgumentList.Arguments[0].Expression);
                    if (pattern == null) break;
                    var formatArgs = format.ArgumentList.Arguments.Skip(1).Select(a => a.Expression).ToList();
                    var position = 0;
                    foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(pattern, @"\{(\d+)(?:[^}]*)\}"))
                    {
                        template.Text(pattern.Substring(position, m.Index - position));
                        var argIndex = int.Parse(m.Groups[1].Value);
                        if (argIndex < formatArgs.Count) template.Append(Build(formatArgs[argIndex]));
                        else template.Hole(format);
                        position = m.Index + m.Length;
                    }
                    template.Text(pattern.Substring(position));
                    return template;
                // String clean-up does not change the endpoint: $"...?{qs}".TrimEnd('&', '?')
                case InvocationExpressionSyntax trim when trim.Expression is MemberAccessExpressionSyntax trimMember &&
                                                          trimMember.Name.Identifier.Text is "Trim" or "TrimEnd" or "TrimStart" or "ToLower"
                                                              or "ToLowerInvariant" or "ToUpper" or "ToUpperInvariant" or "ToString":
                    return Build(trimMember.Expression);
                case InvocationExpressionSyntax helperCall:
                    // A helper that builds the URL: GetAllCatalogItemsUri(remoteServiceBaseUrl, page, ...)
                    var helper = FindUrlHelper(helperCall);
                    if (helper != null)
                    {
                        var map = new Dictionary<string, ExpressionSyntax>(StringComparer.Ordinal);
                        var parameters = helper.Value.method.ParameterList.Parameters;
                        var callArgs = helperCall.ArgumentList.Arguments;
                        for (var i = 0; i < parameters.Count && i < callArgs.Count; i++)
                        {
                            var target = callArgs[i].NameColon?.Name.Identifier.Text ?? parameters[i].Identifier.Text;
                            map[target] = callArgs[i].Expression;
                        }
                        return BuildTemplate(helper.Value.returned, depth + 1, map);
                    }
                    break;
                case IdentifierNameSyntax or MemberAccessExpressionSyntax:
                    var traced = TraceValue(expression);
                    if (traced != null) return Build(traced);
                    break;
            }

            template.Hole(expression);
            return template;
        }

        /// <summary>
        /// A method in this repository with the invoked name and argument count that returns a single
        /// expression (expression body or one return statement): the URL it builds.
        /// </summary>
        private (MethodDeclarationSyntax method, ExpressionSyntax returned)? FindUrlHelper(InvocationExpressionSyntax call)
        {
            var name = SourceIndex.InvokedName(call);
            if (name == null) return null;
            var argCount = call.ArgumentList.Arguments.Count;

            // Same type first, then a static helper on a named type (UrlBuilder.Orders(...))
            IEnumerable<TypeDeclarationSyntax> candidates = call.Ancestors().OfType<TypeDeclarationSyntax>().Take(1);
            if (call.Expression is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax typeName } &&
                _index.Classes.TryGetValue(typeName.Identifier.Text, out var named))
            {
                candidates = candidates.Concat(named);
            }

            foreach (var type in candidates)
            {
                var method = type.Members.OfType<MethodDeclarationSyntax>()
                    .FirstOrDefault(m => m.Identifier.Text == name && m.ParameterList.Parameters.Count == argCount);
                if (method == null) continue;
                if (method.ExpressionBody != null) return (method, method.ExpressionBody.Expression);
                var returns = method.Body?.DescendantNodes().OfType<ReturnStatementSyntax>()
                    .Where(r => r.Expression != null && !r.Ancestors().Any(a => a is LambdaExpressionSyntax or LocalFunctionStatementSyntax))
                    .ToList();
                if (returns?.Count == 1) return (method, returns[0].Expression!);
            }
            return null;
        }

        /// <summary>A placeholder name for a hole: {id} for id or order.Id, {*} for anything else.</summary>
        private static string HoleName(ExpressionSyntax hole)
        {
            var text = hole switch
            {
                IdentifierNameSyntax id => id.Identifier.Text,
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                _ => "*"
            };
            return "{" + text + "}";
        }

        private void AddCall(string verb, ExpressionSyntax? urlExpression, Base baseAddress, string kind, string client, SyntaxNode node,
            bool relativeToBasePath = false, string? callerOverride = null)
        {
            var caller = callerOverride ?? CallerOf(node);
            var file = _index.FileOf(node);
            var line = SourceIndex.LineOf(node);
            var method = string.IsNullOrEmpty(verb) ? "ANY" : verb;

            var template = BuildTemplate(urlExpression, 0);
            if (template.Parts.Count == 0 || template.IsOnlyHole)
            {
                var from = urlExpression != null ? Short(urlExpression) : "an unknown request";
                _calls.Add(new ApiCall(_service, method, null, null, baseAddress.Value, HostOf(baseAddress.Value), baseAddress.Source,
                    kind, client, caller, file, line, CallResolution.Unresolved, $"URL comes from {from}, which is only known at runtime."));
                return;
            }

            var parts = template.Parts.ToList();

            // scheme://host built from runtime values: $"{request.Scheme}://{request.Host}/health"
            var schemeIndex = parts.FindIndex(p => p.text != null && p.text.Contains("://", StringComparison.Ordinal));
            if (schemeIndex >= 0 && parts.Take(schemeIndex).Any(p => p.hole != null) || HostFromHoles(parts))
            {
                var rendered = string.Concat(parts.Select(p => p.text ?? HoleName(p.hole!)));
                var split = System.Text.RegularExpressions.Regex.Match(rendered, @"^(?<base>[^/?#]*://[^/?#]*)(?<path>.*)$");
                baseAddress = new Base(null, $"unknown: scheme and host are built at runtime ({Short(urlExpression!)})");
                parts = new List<(string? text, ExpressionSyntax? hole)> { (split.Success ? split.Groups["path"].Value : "", null) };
            }

            // A leading hole followed by a path ("{_baseUrl}/api/orders") is the base address.
            if (parts[0].hole != null && parts.Count > 1)
            {
                var leading = ResolveBase(parts[0].hole!, 0);
                if (baseAddress.Value == null || leading.Value != null) baseAddress = leading;
                parts.RemoveAt(0);
            }

            // Nothing about the path is known: $"{_apiUrl}{uri}" in a wrapper that takes uri as a parameter
            if (parts.All(p => p.hole != null))
            {
                _calls.Add(new ApiCall(_service, method, null, null, baseAddress.Value, HostOf(baseAddress.Value), baseAddress.Source,
                    kind, client, caller, file, line, CallResolution.Unresolved,
                    $"The path comes from {string.Join(", ", parts.Select(p => Short(p.hole!)))}, which is only known at runtime (a wrapper around HttpClient?)."));
                return;
            }

            var url = string.Concat(parts.Select(p => p.text ?? HoleName(p.hole!)));

            // Absolute URL: split scheme://host from the path
            string path;
            var absolute = System.Text.RegularExpressions.Regex.Match(url, @"^(?<base>[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]+)(?<path>.*)$");
            if (absolute.Success)
            {
                baseAddress = new Base(absolute.Groups["base"].Value, "absolute URL in the call");
                path = absolute.Groups["path"].Value;
            }
            else if (url.StartsWith("://", StringComparison.Ordinal) || url.Length == 0)
            {
                path = "/";
            }
            else
            {
                path = url;
                // Relative URLs resolve against the base address path ("https://x/api/" + "orders" = "/api/orders").
                // Refit always appends its template to the base path.
                var basePath = BasePath(baseAddress.Value);
                if (basePath.Length > 1 && (relativeToBasePath || !path.StartsWith("/", StringComparison.Ordinal)))
                {
                    path = basePath.TrimEnd('/') + "/" + path.TrimStart('/');
                }
            }

            var cleanPath = RouteTemplate.Clean(path);
            var resolution = baseAddress.Value != null ? CallResolution.Resolved : CallResolution.Partial;
            var note = resolution == CallResolution.Partial ? "The path is known, but not which service it goes to." : null;
            _calls.Add(new ApiCall(_service, method, cleanPath, RouteTemplate.Normalize(cleanPath), baseAddress.Value, HostOf(baseAddress.Value),
                baseAddress.Source, kind, client, caller, file, line, resolution, note));
        }

        /// <summary>"https://{host}/..." : a literal scheme followed directly by a hole for the host.</summary>
        private static bool HostFromHoles(List<(string? text, ExpressionSyntax? hole)> parts)
        {
            for (var i = 0; i < parts.Count - 1; i++)
            {
                if (parts[i].text != null && parts[i].text!.EndsWith("://", StringComparison.Ordinal) && parts[i + 1].hole != null)
                    return true;
            }
            return false;
        }

        private static string BasePath(string? baseAddress)
        {
            if (baseAddress == null) return "";
            var m = System.Text.RegularExpressions.Regex.Match(baseAddress, @"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]+(?<path>/[^?#]*)?");
            return m.Success && m.Groups["path"].Success ? m.Groups["path"].Value : "";
        }

        private static string? HostOf(string? baseAddress)
        {
            if (baseAddress == null) return null;
            var m = System.Text.RegularExpressions.Regex.Match(baseAddress, @"^[a-zA-Z][a-zA-Z0-9+.-]*://(?<host>[^/:?#]+)");
            return m.Success ? m.Groups["host"].Value : null;
        }

        private static string CallerOf(SyntaxNode node)
        {
            var member = node.Ancestors().FirstOrDefault(a => a is BaseMethodDeclarationSyntax or PropertyDeclarationSyntax or LocalFunctionStatementSyntax);
            var type = node.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.Text;
            var memberName = member switch
            {
                MethodDeclarationSyntax m => m.Identifier.Text,
                ConstructorDeclarationSyntax => ".ctor",
                PropertyDeclarationSyntax p => p.Identifier.Text,
                LocalFunctionStatementSyntax f => f.Identifier.Text,
                _ => null
            };
            if (type == null) return memberName ?? "Program";
            return memberName != null ? $"{type}.{memberName}" : type;
        }

        private string Where(SyntaxNode node) => $"{_index.FileOf(node)}:{SourceIndex.LineOf(node)}";

        private static string Short(ExpressionSyntax expression)
        {
            var text = expression.ToString().Replace("\r", " ").Replace("\n", " ");
            return text.Length > 80 ? text.Substring(0, 77) + "..." : text;
        }
    }
}
