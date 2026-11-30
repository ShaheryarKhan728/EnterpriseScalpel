using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Scalpel.Enterprise
{
    /// <summary>
    /// A parsed view of one repository's C# source (syntax only, no build) shared by the API map
    /// extractors: syntax trees, string constants, classes and interfaces, and flattened
    /// appsettings*.json values ("Services:Orders" -> "https://orders").
    /// </summary>
    public sealed class SourceIndex
    {
        public List<(SyntaxTree tree, string file)> Trees { get; } = new();
        public Dictionary<string, string> Constants { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, List<ClassDeclarationSyntax>> Classes { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, List<InterfaceDeclarationSyntax>> Interfaces { get; } = new(StringComparer.Ordinal);

        /// <summary>Configuration keys (case-insensitive, ':'-separated) to values, first file wins.</summary>
        public Dictionary<string, string> ConfigValues { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>.NET projects in the repository: folder ("" for the root) and project name, deepest folder first.</summary>
        public List<(string folder, string name)> Projects { get; } = new();

        private readonly Dictionary<SyntaxTree, string> _fileOf = new();

        private SourceIndex() { }

        /// <summary>
        /// The .NET project a file belongs to: the project whose folder contains it most specifically,
        /// e.g. "src/Catalog.API/Apis/CatalogApi.cs" -> "Catalog.API". Null when there are no projects.
        /// </summary>
        public string? ProjectOf(string relativeFile)
        {
            var file = relativeFile.Replace('\\', '/');
            foreach (var (folder, name) in Projects)
            {
                if (folder.Length == 0 || file.StartsWith(folder + "/", StringComparison.OrdinalIgnoreCase)) return name;
            }
            return null;
        }

        /// <summary>Builds an index from in-memory C# sources and optional JSON configuration and .csproj files.</summary>
        public static SourceIndex FromSources(
            IEnumerable<(string relativePath, string code)> files,
            IEnumerable<(string relativePath, string json)>? configFiles = null,
            IEnumerable<string>? projectFiles = null)
        {
            var index = new SourceIndex();
            foreach (var project in projectFiles ?? Enumerable.Empty<string>())
            {
                var path = project.Replace('\\', '/');
                var slash = path.LastIndexOf('/');
                index.Projects.Add((slash < 0 ? "" : path.Substring(0, slash), Path.GetFileNameWithoutExtension(path)));
            }
            // Deepest folder first, so nested projects win over a project at a parent folder
            index.Projects.Sort((a, b) => b.folder.Length.CompareTo(a.folder.Length));

            foreach (var (path, code) in files)
            {
                var file = path.Replace('\\', '/');
                var tree = CSharpSyntaxTree.ParseText(code, path: file);
                index.Trees.Add((tree, file));
                index._fileOf[tree] = file;
            }

            // appsettings.json before environment-specific files, so the base value wins on conflicts
            foreach (var (_, json) in (configFiles ?? Enumerable.Empty<(string, string)>())
                         .OrderBy(c => Path.GetFileName(c.Item1).Equals("appsettings.json", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
                         .ThenBy(c => c.Item1, StringComparer.OrdinalIgnoreCase))
            {
                index.LoadConfig(json);
            }

            index.IndexDeclarations();
            return index;
        }

        /// <summary>
        /// Indexes a repository working tree. Only files tracked by git are read (so build output and
        /// untracked folders are skipped); test projects are skipped too.
        /// </summary>
        public static SourceIndex FromRepository(string repositoryPath)
        {
            var tracked = ListTrackedFiles(repositoryPath).Where(f => !IsTestPath(f)).ToList();

            var sources = tracked
                .Where(f => f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase))
                .Select(f => (relativePath: f, code: SafeRead(Path.Combine(repositoryPath, f))))
                .Where(f => f.code != null)
                .Select(f => (f.relativePath, f.code!));

            var configs = tracked
                .Where(f => Path.GetFileName(f).StartsWith("appsettings", StringComparison.OrdinalIgnoreCase)
                            && f.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                .Select(f => (relativePath: f, json: SafeRead(Path.Combine(repositoryPath, f))))
                .Where(f => f.json != null)
                .Select(f => (f.relativePath, f.json!));

            var projects = tracked.Where(f => f.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase));

            return FromSources(sources, configs, projects);
        }

        // ------------------------------------------------------------------ files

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

        private static IEnumerable<string> ListTrackedFiles(string repositoryPath)
        {
            var result = GitRunner.Run(new[] { "-c", "core.quotePath=false", "ls-files", "-z", "--", "*.cs", "*.json", "*.csproj" }, repositoryPath);
            if (result.ExitCode == 0)
            {
                return result.Output.Split('\0', StringSplitOptions.RemoveEmptyEntries);
            }

            // Not a git repository: fall back to the file system, skipping build output.
            return Directory.EnumerateFiles(repositoryPath, "*.*", SearchOption.AllDirectories)
                .Where(f => f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ||
                            f.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
                .Select(f => Path.GetRelativePath(repositoryPath, f).Replace('\\', '/'))
                .Where(f => !f.Split('/').Any(s => s is "bin" or "obj" or ".git" or "node_modules"));
        }

        private static string? SafeRead(string path)
        {
            try { return File.ReadAllText(path); }
            catch { return null; }
        }

        private void LoadConfig(string json)
        {
            try
            {
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
                Flatten(doc.RootElement, "");
            }
            catch (JsonException)
            {
                // Not valid JSON: ignore the file.
            }
        }

        private void Flatten(JsonElement element, string prefix)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    foreach (var property in element.EnumerateObject())
                        Flatten(property.Value, prefix.Length == 0 ? property.Name : prefix + ":" + property.Name);
                    break;
                case JsonValueKind.Array:
                    var i = 0;
                    foreach (var item in element.EnumerateArray())
                        Flatten(item, prefix + ":" + i++);
                    break;
                case JsonValueKind.String:
                    ConfigValues.TryAdd(prefix, element.GetString() ?? "");
                    break;
                case JsonValueKind.Number:
                case JsonValueKind.True:
                case JsonValueKind.False:
                    ConfigValues.TryAdd(prefix, element.ToString());
                    break;
            }
        }

        // ------------------------------------------------------------------ declarations

        private void IndexDeclarations()
        {
            var pendingConstants = new List<(string[] keys, ExpressionSyntax value)>();

            foreach (var (tree, _) in Trees)
            {
                var root = tree.GetRoot();
                foreach (var type in root.DescendantNodes().OfType<TypeDeclarationSyntax>())
                {
                    if (type is ClassDeclarationSyntax cls)
                    {
                        if (!Classes.TryGetValue(cls.Identifier.Text, out var list)) Classes[cls.Identifier.Text] = list = new();
                        list.Add(cls);
                    }
                    else if (type is InterfaceDeclarationSyntax iface)
                    {
                        if (!Interfaces.TryGetValue(iface.Identifier.Text, out var list)) Interfaces[iface.Identifier.Text] = list = new();
                        list.Add(iface);
                    }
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
                    foreach (var key in item.keys) Constants.TryAdd(key, value);
                    pendingConstants.Remove(item);
                }
            }
        }

        // ------------------------------------------------------------------ helpers

        /// <summary>Resolves a compile-time string: literals, constants, concatenation, constant interpolation, nameof().</summary>
        public string? TryResolveString(ExpressionSyntax? expression)
        {
            switch (expression)
            {
                case null:
                    return null;
                case LiteralExpressionSyntax literal when literal.IsKind(SyntaxKind.StringLiteralExpression):
                    return literal.Token.ValueText;
                case ParenthesizedExpressionSyntax paren:
                    return TryResolveString(paren.Expression);
                case PostfixUnaryExpressionSyntax bang when bang.IsKind(SyntaxKind.SuppressNullableWarningExpression):
                    return TryResolveString(bang.Operand);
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
                    return Constants.TryGetValue(identifier.Identifier.Text, out var c1) ? c1 : null;
                case MemberAccessExpressionSyntax member:
                    var full = member.ToString();
                    if (Constants.TryGetValue(full, out var c2)) return c2;
                    // Namespace-qualified access: try the trailing Type.Name
                    var lastTwo = member.Expression is MemberAccessExpressionSyntax inner
                        ? inner.Name.Identifier.Text + "." + member.Name.Identifier.Text
                        : null;
                    return lastTwo != null && Constants.TryGetValue(lastTwo, out var c3) ? c3 : null;
                default:
                    return null;
            }
        }

        public static string? InvokedName(InvocationExpressionSyntax invocation) =>
            invocation.Expression switch
            {
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                IdentifierNameSyntax i => i.Identifier.Text,
                GenericNameSyntax g => g.Identifier.Text,
                MemberBindingExpressionSyntax b => b.Name.Identifier.Text,
                _ => null
            };

        public string FileOf(SyntaxNode node) =>
            _fileOf.TryGetValue(node.SyntaxTree, out var file) ? file : node.SyntaxTree.FilePath;

        public static int LineOf(SyntaxNode node) => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;

        public static int LineOf(SyntaxToken token) => token.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
    }
}
