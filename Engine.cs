using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Orbit;

internal sealed class Engine
{
    static readonly HttpClient Client = new() { Timeout = TimeSpan.FromMinutes(15) };
    static readonly Regex ReleaseVersion = new(@"^\d+\.\d+\.\d+$");
    public string Root { get; }
    public string Database => Path.Combine(Root, "database");
    string Engines => Path.Combine(Root,"engines");
    string Pointer => Path.Combine(Root,"active.txt");
    public Engine(string root) {
        Root = root;
        Directory.CreateDirectory(Database);
        Directory.CreateDirectory(Engines);
    }
    public string? Version {
        get {
            if (!File.Exists(Pointer)) return null;
            var v=File.ReadAllText(Pointer).Trim();
            return ReleaseVersion.IsMatch(v) && File.Exists(Path.Combine(Engines,v,"clamscan.exe")) ? v : null;
        }
    }
    public bool HasDefinitions => Directory.EnumerateFiles(Database).Any(f=>new[]{".cvd",".cld",".hdb",".ndb"}.Contains(Path.GetExtension(f),StringComparer.OrdinalIgnoreCase));
    public async Task Install(Action<string> report,CancellationToken ct) {
        using var request=new HttpRequestMessage(HttpMethod.Get,"https://api.github.com/repos/Cisco-Talos/clamav/releases/latest");
        request.Headers.UserAgent.ParseAdd("OrbitVirusScanner/1.0");
        using var response=await Client.SendAsync(request,ct);
        response.EnsureSuccessStatusCode();
        using var doc=JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var tag=doc.RootElement.GetProperty("tag_name").GetString()!;
        if (!tag.StartsWith("clamav-",StringComparison.Ordinal) || !ReleaseVersion.IsMatch(tag[7..])) throw new InvalidDataException("Unexpected release tag.");
        var version=tag[7..];
        var name=$"{tag}.win.x64.zip";
        var asset=doc.RootElement.GetProperty("assets").EnumerateArray().Single(a=>a.GetProperty("name").GetString()==name);
        var url=$"https://github.com/Cisco-Talos/clamav/releases/download/{tag}/{name}";
        var digest=asset.GetProperty("digest").GetString()??"";
        if (asset.GetProperty("browser_download_url").GetString()!=url || !Regex.IsMatch(digest,"^sha256:[0-9a-fA-F]{64}$")) throw new InvalidDataException("Missing or unexpected official download metadata.");
        if (Version==version) {report("The latest engine is already installed.");return;}
        var stage=Directory.CreateDirectory(Path.Combine(Engines,Guid.NewGuid().ToString("N"))).FullName;
        try {
            var zip=Path.Combine(stage,"release.zip");
            var size=asset.GetProperty("size").GetInt64();
            if(size<=0 || size>1024L*1024*1024) throw new InvalidDataException("Unexpected archive size.");
            using(var download=await Client.GetAsync(url,HttpCompletionOption.ResponseHeadersRead,ct)){
                download.EnsureSuccessStatusCode();
                using var input=await download.Content.ReadAsStreamAsync(ct);
                using var output=File.Create(zip);
                byte[] buffer=new byte[131072]; long total=0; int n,previous=-1;
                while ((n=await input.ReadAsync(buffer,ct))>0){
                    total+=n;
                    if(total>size)throw new InvalidDataException("Archive too large.");
                    await output.WriteAsync(buffer.AsMemory(0,n),ct);
                    int percent=(int)(100*total/size);
                    if(percent/10!=previous){previous=percent/10; report($"Downloading {version} · {percent}%");}
                }
                if(total!=size)throw new EndOfStreamException("Incomplete engine download.");
            }
            using(var file=File.OpenRead(zip)){
                var hash=Convert.ToHexString(await SHA256.HashDataAsync(file,ct));
                if(!hash.Equals(digest[7..],StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Archive checksum mismatch.");
            }
            report("Extracting the verified engine…");
            var unpack=Path.Combine(stage,"unpacked");
            await Task.Run(()=>ZipFile.ExtractToDirectory(zip,unpack),ct);
            ct.ThrowIfCancellationRequested();
            var payload=Path.Combine(unpack,$"{tag}.win.x64");
            foreach(var tool in new[]{"clamscan.exe","freshclam.exe","libclamav.dll"})
                if(!File.Exists(Path.Combine(payload,tool))) throw new InvalidDataException("Incomplete official distribution.");
            var destination=Path.Combine(Engines,version);
            if(!Directory.Exists(destination))Directory.Move(payload,destination);
            var next=Path.Combine(stage,"active.txt");
            File.WriteAllText(next,version);
            File.Move(next,Pointer,true);
            report($"Verified and installed ClamAV {version}.");
        } finally {Directory.Delete(stage,true);}
    }
    public string Config() {
        var path=Path.Combine(Root,"freshclam.conf");
        File.WriteAllText(path,"DatabaseMirror database.clamav.net\nDatabaseDirectory \""+Database+"\"\n",new UTF8Encoding(false));
        return path;
    }
    public async Task<int> Run(string tool,IEnumerable<string> args,Action<string> report,CancellationToken ct) {
        var version=Version??throw new InvalidOperationException("Download the scanning engine first.");
        string dir=Path.Combine(Engines,version);
        return await Execute(Path.Combine(dir,tool+".exe"),dir,args,report,ct);
    }
    // KicomAV reads its signature folder from SYSTEM_RULES_BASE. Point it at a folder inside Orbit's user data
    // so signature updates work without a hand-written ~/.kicomav/.env file and without administrator rights.
    internal static void ToolEnvironment(ProcessStartInfo start,string root){
        var name=Path.GetFileNameWithoutExtension(start.FileName);
        if(name is not ("k2" or "k2c" or "k2d"))return;
        var rules=Directory.CreateDirectory(Path.Combine(root,"kicom-rules")).FullName;
        start.Environment["SYSTEM_RULES_BASE"]=rules;
        start.Environment["KICOMAV_SUPPRESS_WARNINGS"]="1";
        start.Environment["COLUMNS"]="4096"; // keep full paths in result lines (no "..." truncation)
        // KicomAV keeps its cache under ~/.kicomav. Keep it inside Orbit's data folder so an elevated Orbit never
        // loads state from the user-writable profile.
        var home=Directory.CreateDirectory(Path.Combine(root,"kicom-home")).FullName;
        start.Environment["USERPROFILE"]=home;start.Environment["HOME"]=home;
    }
    internal static async Task<int> Execute(string exe,string dir,IEnumerable<string> args,Action<string> report,CancellationToken ct){
        var start=new ProcessStartInfo(exe){UseShellExecute=false,WorkingDirectory=dir,RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=true,CreateNoWindow=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
        start.Environment["PYTHONUTF8"]="1";
        start.Environment["PYTHONIOENCODING"]="utf-8";
        start.Environment["PYTHONUNBUFFERED"]="1"; // print each KicomAV result at once, so a cancel loses nothing
        ToolEnvironment(start,dir);
        foreach(var a in args)start.ArgumentList.Add(a);
        using var p=Process.Start(start)??throw new IOException("Cannot start "+Path.GetFileName(exe));
        p.StandardInput.Close();
        async Task Drain(StreamReader reader){while(await reader.ReadLineAsync() is string line) report(line);}
        async Task Wait(){try{await p.WaitForExitAsync(ct);}catch(OperationCanceledException){if(!p.HasExited)p.Kill(true);throw;}}
        await Task.WhenAll(Drain(p.StandardOutput),Drain(p.StandardError),Wait());
        return p.ExitCode;
    }
}
