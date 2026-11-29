using System;
using System.Collections.Generic;
using System.Formats.Tar;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

// Packager --version 2.3.0 --binary <linux bastionops> --packaging <packaging/linux> --out <dir>
// Produces bastionops_<v>_amd64.deb and bastionops-<v>-linux-x64.run.
// It only reads its inputs and writes the two files; it installs nothing.

internal static class Packager
{
    private const UnixFileMode Mode755 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                                         UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                                         UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode Mode644 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode Mode600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode Mode700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private static readonly DateTimeOffset Epoch = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero); // reproducible archives

    private static int Main(string[] args)
    {
        string Arg(string name) =>
            args.SkipWhile(a => a != name).Skip(1).FirstOrDefault() ?? throw new ArgumentException($"missing {name}");
        try
        {
            string version = Arg("--version");
            string binary = Path.GetFullPath(Arg("--binary"));
            string packaging = Path.GetFullPath(Arg("--packaging"));
            string output = Path.GetFullPath(Arg("--out"));
            Directory.CreateDirectory(output);

            byte[] agent = System.IO.File.ReadAllBytes(binary);
            string sha256 = Convert.ToHexString(SHA256.HashData(agent)).ToLowerInvariant();

            string deb = Path.Combine(output, $"bastionops_{version}_amd64.deb");
            BuildDeb(deb, version, agent, sha256, packaging);
            string run = Path.Combine(output, $"bastionops-{version}-linux-x64.run");
            BuildRun(run, version, agent, sha256, packaging);

            Console.WriteLine($"agent sha256 {sha256}");
            Console.WriteLine(deb);
            Console.WriteLine(run);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Packager error: {ex.Message}");
            return 1;
        }
    }

    // ---------------- .deb ----------------

    private static void BuildDeb(string path, string version, byte[] agent, string sha256, string packaging)
    {
        var data = new List<Entry>
        {
            Dir("./opt/"), Dir("./opt/bastionops/"),
            File("./opt/bastionops/bastionops", agent, Mode755),
            File("./opt/bastionops/bastionops.sha256", Text($"{sha256}  /opt/bastionops/bastionops\n"), Mode644),
            Dir("./usr/"), Dir("./usr/bin/"),
            Link("./usr/bin/bastionops", "/opt/bastionops/bastionops"),
            Dir("./usr/share/"), Dir("./usr/share/doc/"), Dir("./usr/share/doc/bastionops/"),
            File("./usr/share/doc/bastionops/README.md", ReadText(packaging, "README.md"), Mode644),
            Dir("./etc/"), Dir("./etc/bastionops/", Mode700),
            File("./etc/bastionops/config.json", ReadText(packaging, "config.json"), Mode600),
            Dir("./usr/lib/"), Dir("./usr/lib/systemd/"), Dir("./usr/lib/systemd/system/"),
            File("./usr/lib/systemd/system/bastionops.service", ReadText(packaging, "bastionops.service"), Mode644),
            File("./usr/lib/systemd/system/bastionops-failsafe.service", ReadText(packaging, "bastionops-failsafe.service"), Mode644),
            File("./usr/lib/systemd/system/bastionops-failsafe.timer", ReadText(packaging, "bastionops-failsafe.timer"), Mode644)
        };

        long installedKb = data.Where(e => e.Content is not null).Sum(e => (long)e.Content.Length) / 1024 + 1;
        string md5sums = string.Concat(data
            .Where(e => e.Type == TarEntryType.RegularFile)
            .Select(e => $"{Convert.ToHexString(MD5.HashData(e.Content)).ToLowerInvariant()}  {e.Name[2..]}\n"));

        string control =
            "Package: bastionops\n" +
            $"Version: {version}\n" +
            "Section: admin\n" +
            "Priority: optional\n" +
            "Architecture: amd64\n" +
            "Maintainer: Straton Defense & Security S.A.C.\n" +
            "Depends: systemd\n" + // static binary: no libc, libssl or .NET runtime needed
            "Recommends: nftables\n" +
            $"Installed-Size: {installedKb}\n" +
            "Homepage: https://straton.com\n" +
            "Description: BastionOps host protection agent (Straton Defense & Security)\n" +
            " Behavior-first endpoint protection for Linux: process, persistence,\n" +
            " network, authentication and kernel-module monitoring with tamper-evident\n" +
            " telemetry. Optional host isolation through nftables always expires on its\n" +
            " own and is removed by an independent systemd timer.\n";

        var controlEntries = new List<Entry>
        {
            File("./control", Text(control), Mode644),
            File("./conffiles", Text("/etc/bastionops/config.json\n"), Mode644),
            File("./md5sums", Text(md5sums), Mode644),
            File("./postinst", ReadText(packaging, Path.Combine("deb", "postinst")), Mode755),
            File("./prerm", ReadText(packaging, Path.Combine("deb", "prerm")), Mode755),
            File("./postrm", ReadText(packaging, Path.Combine("deb", "postrm")), Mode755)
        };

        using FileStream stream = new(path, FileMode.Create, FileAccess.Write);
        stream.Write(Encoding.ASCII.GetBytes("!<arch>\n"));
        WriteArMember(stream, "debian-binary", Text("2.0\n"));
        WriteArMember(stream, "control.tar.gz", TarGz(controlEntries));
        WriteArMember(stream, "data.tar.gz", TarGz(data));
    }

    private static void WriteArMember(Stream stream, string name, byte[] content)
    {
        string header =
            name.PadRight(16) +
            Epoch.ToUnixTimeSeconds().ToString().PadRight(12) +
            "0".PadRight(6) + "0".PadRight(6) +
            "100644".PadRight(8) +
            content.Length.ToString().PadRight(10) +
            "`\n";
        if (header.Length != 60)
            throw new InvalidOperationException("ar header size");
        stream.Write(Encoding.ASCII.GetBytes(header));
        stream.Write(content);
        if (content.Length % 2 == 1)
            stream.WriteByte((byte)'\n');
    }

    // ---------------- .run ----------------

    private static void BuildRun(string path, string version, byte[] agent, string sha256, string packaging)
    {
        string header = ReadTextString(packaging, "run-header.sh")
            .Replace("@VERSION@", version)
            .Replace("@SHA256@", sha256);
        if (!header.EndsWith("__BASTIONOPS_PAYLOAD_BELOW__\n", StringComparison.Ordinal))
            throw new InvalidOperationException("run-header.sh must end with the payload marker line");

        var payload = new List<Entry>
        {
            File("bastionops", agent, Mode755),
            File("config.json", ReadText(packaging, "config.json"), Mode600),
            File("README.md", ReadText(packaging, "README.md"), Mode644),
            File("bastionops.service", ReadText(packaging, "bastionops.service"), Mode644),
            File("bastionops-failsafe.service", ReadText(packaging, "bastionops-failsafe.service"), Mode644),
            File("bastionops-failsafe.timer", ReadText(packaging, "bastionops-failsafe.timer"), Mode644)
        };

        using FileStream stream = new(path, FileMode.Create, FileAccess.Write);
        stream.Write(Encoding.UTF8.GetBytes(header));
        stream.Write(TarGz(payload));
    }

    // ---------------- tar helpers ----------------

    private sealed record Entry(string Name, TarEntryType Type, byte[] Content, UnixFileMode Mode, string LinkTarget);

    private static Entry File(string name, byte[] content, UnixFileMode mode) => new(name, TarEntryType.RegularFile, content, mode, null);
    private static Entry Dir(string name, UnixFileMode mode = Mode755) => new(name, TarEntryType.Directory, null, mode, null);
    private static Entry Link(string name, string target) => new(name, TarEntryType.SymbolicLink, null, Mode755, target);

    private static byte[] TarGz(IEnumerable<Entry> entries)
    {
        using var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.SmallestSize, leaveOpen: true))
        using (var tar = new TarWriter(gzip, TarEntryFormat.Gnu, leaveOpen: true))
        {
            foreach (Entry entry in entries)
            {
                var item = new GnuTarEntry(entry.Type, entry.Name)
                {
                    Mode = entry.Mode,
                    Uid = 0,
                    Gid = 0,
                    UserName = "root",
                    GroupName = "root",
                    ModificationTime = Epoch
                };
                if (entry.Type == TarEntryType.SymbolicLink)
                    item.LinkName = entry.LinkTarget;
                if (entry.Content is not null)
                    item.DataStream = new MemoryStream(entry.Content);
                tar.WriteEntry(item);
            }
        }
        return buffer.ToArray();
    }

    // Text files go to Linux: force LF line endings, UTF-8 without BOM.
    private static string ReadTextString(string root, string relative) =>
        System.IO.File.ReadAllText(Path.Combine(root, relative)).Replace("\r\n", "\n");

    private static byte[] ReadText(string root, string relative) => Text(ReadTextString(root, relative));

    private static byte[] Text(string value) => new UTF8Encoding(false).GetBytes(value.Replace("\r\n", "\n"));
}
