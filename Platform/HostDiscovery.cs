using System.Text;
using System.Text.RegularExpressions;

namespace ProxyBridge;

internal sealed record HostDetails(string Address, string User, int Port);

internal static class HostDiscovery
{
    public static Task<IReadOnlyList<string>> GetAliasesAsync() => Task.Run(() =>
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var system = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh")
            : "/etc/ssh";
        return ReadAliases(home, system);
    });

    internal static IReadOnlyList<string> ReadAliases(string home, string system)
    {
        var aliases = new List<string>();
        var seenAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var visited = new HashSet<string>(OperatingSystem.IsWindows()
            ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        var userDir = Path.Combine(home, ".ssh");
        Visit(Path.Combine(userDir, "config"), userDir, 0);
        Visit(Path.Combine(system, "ssh_config"), system, 0);
        return aliases;

        void Visit(string file, string includeRoot, int depth)
        {
            if (depth > 16) return;
            try
            {
                if (!File.Exists(file) || !visited.Add(Path.GetFullPath(file))) return;
                foreach (var line in File.ReadLines(file))
                {
                    var m = Regex.Match(line, @"^\s*(Host|Include)(?:\s*=\s*|\s+)(.*)$", RegexOptions.IgnoreCase);
                    if (!m.Success) continue;
                    foreach (var word in Words(m.Groups[2].Value))
                    {
                        if (m.Groups[1].Value.Equals("Host", StringComparison.OrdinalIgnoreCase))
                        {
                            if (IsTarget(word) && seenAliases.Add(word)) aliases.Add(word);
                            continue;
                        }
                        var path = word.StartsWith("~/", StringComparison.Ordinal)
                            ? Path.Combine(home, word[2..]) : Path.Combine(includeRoot, word);
                        foreach (var inc in Expand(path)) Visit(inc, includeRoot, depth + 1);
                    }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            { /* OpenSSH resolves the selected host independently. */ }
        }
    }

    private static IEnumerable<string> Words(string line)
    {
        var word = new StringBuilder();
        char quote = '\0';
        for (var i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '\\' && i + 1 < line.Length && (char.IsWhiteSpace(line[i + 1]) || line[i + 1] is '"' or '\'' or '#'))
                word.Append(line[++i]);
            else if (quote != '\0')
            {
                if (c == quote) quote = '\0'; else word.Append(c);
            }
            else if (c is '"' or '\'') quote = c;
            else if (c == '#' && word.Length == 0) break;
            else if (char.IsWhiteSpace(c))
            {
                if (word.Length > 0) { yield return word.ToString(); word.Clear(); }
            }
            else word.Append(c);
        }
        if (word.Length > 0) yield return word.ToString();
    }

    private static IEnumerable<string> Expand(string path)
    {
        if (path.IndexOfAny(['*', '?', '[']) < 0) return [path];
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full)!;
        IEnumerable<string> parents = [root];
        foreach (var part in full[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.IndexOfAny(['*', '?', '[']) < 0)
            {
                parents = parents.Select(p => Path.Combine(p, part));
                continue;
            }
            parents = parents.Where(Directory.Exists)
                .SelectMany(p => Directory.EnumerateFileSystemEntries(p))
                .Where(p => GlobMatch(Path.GetFileName(p), part));
        }
        return parents.Order(StringComparer.Ordinal).ToArray();
    }

    private static bool GlobMatch(string name, string pattern)
    {
        var re = new StringBuilder("^");
        for (int i = 0; i < pattern.Length; i++)
        {
            if (pattern[i] == '*') re.Append(".*");
            else if (pattern[i] == '?') re.Append('.');
            else if (pattern[i] == '[' && pattern.IndexOf(']', i + 1) is int end && end > i + 1)
            {
                var chars = pattern[(i + 1)..end];
                re.Append('[').Append(chars[0] == '!' ? "^" + chars[1..] : chars).Append(']');
                i = end;
            }
            else re.Append(Regex.Escape(pattern[i].ToString()));
        }
        return Regex.IsMatch(name, re.Append('$').ToString(),
            OperatingSystem.IsWindows() ? RegexOptions.IgnoreCase : RegexOptions.None, TimeSpan.FromMilliseconds(100));
    }

    internal static bool IsTarget(string value) => value.Length is > 0 and < 256 && value[0] != '-' &&
        Regex.IsMatch(value, @"\A[\p{L}\p{N}_.:@%+\-]+\z");

    public static async Task<HostDetails> ResolveAsync(string host)
    {
        if (!IsTarget(host)) throw new ArgumentException("请输入 SSH 别名、主机名或 用户名@地址。");
        var result = await SshClient.QueryAsync(SshClient.Executable, "-G", "--", host).ConfigureAwait(false);
        if (result.Code != 0) throw new IOException("无法解析这个 Host，请检查本机 SSH 配置。");
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in result.Output.Split('\n'))
        {
            int i = line.IndexOf(' ');
            if (i > 0) fields.TryAdd(line[..i], line[(i + 1)..].Trim());
        }
        if (!fields.TryGetValue("hostname", out var address) || !fields.TryGetValue("user", out var user) ||
            !int.TryParse(fields.GetValueOrDefault("port"), out var port) || port is < 1 or > 65535)
            throw new IOException("OpenSSH 未返回有效的连接参数。");
        return new(address, user, port);
    }
}
