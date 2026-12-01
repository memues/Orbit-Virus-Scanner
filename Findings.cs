using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Orbit;

/// <summary>A detection reported by one of the engines. Actions apply to <see cref="Path"/>.</summary>
public sealed class Finding : INotifyPropertyChanged
{
    bool selected = true;
    public required string Engine { get; init; }
    public required string Threat { get; init; }
    public required string Path { get; init; }
    public string Detail { get; init; } = "";
    public bool Selected { get => selected; set { selected = value; PropertyChanged?.Invoke(this, new(nameof(Selected))); } }
    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class QuarantineItem : INotifyPropertyChanged
{
    bool selected;
    public string Id { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string Threat { get; set; } = "";
    public string Engine { get; set; } = "";
    public DateTime Quarantined { get; set; }
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public FileAttributes Attributes { get; set; } = FileAttributes.Normal;
    public string When => Quarantined.ToLocalTime().ToString("g");
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Selected { get => selected; set { selected = value; PropertyChanged?.Invoke(this, new(nameof(Selected))); } }
    public event PropertyChangedEventHandler? PropertyChanged;
}

/// <summary>
/// Per-user quarantine in %LOCALAPPDATA%\OrbitVirusScanner\quarantine. Files are stored XOR-encoded so they cannot be
/// launched or re-detected by accident. Only files the signed-in account may read and delete can be quarantined;
/// nothing here needs administrator rights.
/// </summary>
internal sealed class Quarantine
{
    static readonly byte[] Magic = "ORBITQ1\n"u8.ToArray();
    const byte Key = 0x5A;
    readonly string dir;
    string Index => System.IO.Path.Combine(dir, "index.json");
    public Quarantine(string root) { dir = Directory.CreateDirectory(System.IO.Path.Combine(root, "quarantine")).FullName; }

    public List<QuarantineItem> Load()
    {
        try { return File.Exists(Index) ? JsonSerializer.Deserialize<List<QuarantineItem>>(File.ReadAllText(Index)) ?? new() : new(); }
        catch (JsonException) { return new(); }
    }
    void Save(List<QuarantineItem> items)
    {
        var temp = Index + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(items, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temp, Index, true);
    }
    string Blob(string id) => System.IO.Path.Combine(dir, id + ".oq");

    static async Task Transform(Stream input, Stream output, CancellationToken ct)
    {
        var buffer = new byte[131072]; int n;
        while ((n = await input.ReadAsync(buffer, ct)) > 0)
        {
            for (int i = 0; i < n; i++) buffer[i] ^= Key;
            await output.WriteAsync(buffer.AsMemory(0, n), ct);
        }
    }

    public async Task<QuarantineItem> Add(Finding finding, CancellationToken ct)
    {
        var source = finding.Path;
        if (!File.Exists(source)) throw new FileNotFoundException("The file no longer exists.", source);
        var id = Guid.NewGuid().ToString("N");
        var blob = Blob(id);
        string sha;
        long size;
        FileAttributes attributes = FileAttributes.Normal;
        try
        {
            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, 131072, true))
            using (var output = new FileStream(blob, FileMode.CreateNew, FileAccess.Write, FileShare.None, 131072, true))
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                size = input.Length;
                await output.WriteAsync(Magic, ct);
                var buffer = new byte[131072]; int n;
                while ((n = await input.ReadAsync(buffer, ct)) > 0)
                {
                    hash.AppendData(buffer, 0, n);
                    for (int i = 0; i < n; i++) buffer[i] ^= Key;
                    await output.WriteAsync(buffer.AsMemory(0, n), ct);
                }
                sha = Convert.ToHexString(hash.GetHashAndReset());
            }
            attributes = File.GetAttributes(source);
            if ((attributes & FileAttributes.ReadOnly) != 0) File.SetAttributes(source, attributes & ~FileAttributes.ReadOnly);
            File.Delete(source);
        }
        catch
        {
            try { File.Delete(blob); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw;
        }
        var item = new QuarantineItem { Id = id, OriginalPath = source, Threat = finding.Threat, Engine = finding.Engine, Quarantined = DateTime.UtcNow, Sha256 = sha, Size = size, Attributes = attributes };
        var items = Load(); items.Add(item); Save(items);
        return item;
    }

    /// <summary>Restores to the original path, or next to it with a "(restored)" suffix when that name is taken.</summary>
    public async Task<string> Restore(QuarantineItem item, CancellationToken ct)
    {
        var blob = Blob(item.Id);
        if (!File.Exists(blob)) throw new FileNotFoundException("The quarantined copy is missing.");
        var target = item.OriginalPath;
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(target)!);
        if (File.Exists(target))
        {
            var stem = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(target)!, System.IO.Path.GetFileNameWithoutExtension(target));
            var ext = System.IO.Path.GetExtension(target);
            int n = 1;
            do target = $"{stem} (restored{(n > 1 ? " " + n : "")}){ext}"; while (File.Exists(target) && ++n < 1000);
        }
        var temp = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var input = new FileStream(blob, FileMode.Open, FileAccess.Read, FileShare.Read, 131072, true))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 131072, true))
            {
                var header = new byte[Magic.Length];
                if (await input.ReadAsync(header, ct) != Magic.Length || !header.SequenceEqual(Magic)) throw new InvalidDataException("Unrecognised quarantine file.");
                await Transform(input, output, ct);
            }
            using (var check = File.OpenRead(temp))
                if (!Convert.ToHexString(await SHA256.HashDataAsync(check, ct)).Equals(item.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Checksum mismatch while restoring.");
            File.Move(temp, target);
            var keep = item.Attributes & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.Archive);
            if (keep != 0) try { File.SetAttributes(target, keep); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
        Forget(item);
        return target;
    }

    public void Delete(QuarantineItem item) => Forget(item);

    void Forget(QuarantineItem item)
    {
        var blob = Blob(item.Id);
        if (File.Exists(blob)) File.Delete(blob);
        var items = Load(); items.RemoveAll(i => i.Id == item.Id); Save(items);
    }
}

/// <summary>Counts the files a scan will visit, with the same rules the engines use, to turn output into a percentage.</summary>
internal sealed class ScanProgress
{
    long scanned, total = -1;
    public long Scanned => Interlocked.Read(ref scanned);
    public long Total => Interlocked.Read(ref total);
    public string Phase = "";
    public volatile string? Current;
    public DateTime Started = DateTime.UtcNow;
    public void Tick() => Interlocked.Increment(ref scanned);
    public void Add(long n) => Interlocked.Add(ref scanned, n);

    public static EnumerationOptions Options(bool recursive) => new()
    {
        RecurseSubdirectories = recursive,
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        ReturnSpecialDirectories = false,
    };

    public static IEnumerable<string> Files(string target, bool recursive)
    {
        if (File.Exists(target)) { yield return target; yield break; }
        if (!Directory.Exists(target)) yield break;
        foreach (var f in Directory.EnumerateFiles(target, "*", Options(recursive)))
            if (!f.Contains("\\System Volume Information\\", StringComparison.OrdinalIgnoreCase)) yield return f;
    }

    public Task Count(IEnumerable<string> targets, bool recursive, CancellationToken ct) => Task.Run(() =>
    {
        long n = 0;
        foreach (var t in targets)
            foreach (var _ in Files(t, recursive))
                if ((++n & 4095) == 0) ct.ThrowIfCancellationRequested();
        Interlocked.Exchange(ref total, n);
    }, ct);
}
