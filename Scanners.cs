using System;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Orbit;
internal sealed class Scanners {
    readonly string root;
    static readonly HttpClient web = new(){Timeout=TimeSpan.FromMinutes(10)};
    public Scanners(string root){this.root=root;}
    string Yara => Path.Combine(root,"yara-4.6.0");
    string Python => Path.Combine(root,"python-3.13.17");
    string Runtime => Path.Combine(Python,"tools","python.exe");
    string Kicom => Path.Combine(root,"kicom-0.41","Scripts");
    public string Tool(string name) => name switch{
        "yara64" or "yarac64" => Path.Combine(Yara,name+".exe"),
        "k2" or "k2c" or "k2d" => Path.Combine(Kicom,name+".exe"),
        _=>throw new ArgumentException("Unknown utility.")
    };
    async Task Unpack(string url,string sha,string dest,CancellationToken ct){
        if(Directory.Exists(dest))return;
        string temp=Directory.CreateDirectory(Path.Combine(root,Guid.NewGuid().ToString("N"))).FullName;
        try {
            var zip=Path.Combine(temp,"download.zip");
            using(var input=await web.GetStreamAsync(url,ct))
            using(var output=File.Create(zip)) await input.CopyToAsync(output,ct);
            using(var input=File.OpenRead(zip))
                if(Convert.ToHexString(await SHA256.HashDataAsync(input,ct))!=sha)throw new InvalidDataException("Checksum verification failed.");
            var payload=Path.Combine(temp,"payload");
            await Task.Run(()=>ZipFile.ExtractToDirectory(zip,payload),ct);
            ct.ThrowIfCancellationRequested();
            Directory.Move(payload,dest);
        } finally {Directory.Delete(temp,true);}
    }
    public Task InstallYara(CancellationToken ct)=>Unpack("https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip","5E7124F173ED442458429AC0F79A4DB2C024CC183C595737D477A7575D81E6DC",Yara,ct);
    public async Task InstallKicom(Action<string> log,CancellationToken ct){
        log("Downloading the private CPython runtime from NuGet…");
        await Unpack("https://api.nuget.org/v3-flatcontainer/python/3.13.17/python.3.13.17.nupkg","DCE409744B088F94C6E37BA41F8100C384C27E029E843237364C602D30D475E5",Python,ct);
        var env=Path.GetDirectoryName(Kicom)!;
        if(!File.Exists(Path.Combine(Kicom,"python.exe")) && await Engine.Execute(Runtime,root,new[]{"-I","-m","venv",env},log,ct)!=0)throw new IOException("Could not create the isolated KicomAV environment.");
        var requirements=Path.Combine(root,"kicom-requirements.txt");
        using(var source=typeof(Scanners).Assembly.GetManifestResourceStream("Orbit.KicomRequirements")!)
        using(var dst=File.Create(requirements))await source.CopyToAsync(dst,ct);
        var args=new[]{"-I","-m","pip","--isolated","--disable-pip-version-check","install","--index-url","https://pypi.org/simple","--require-hashes","--only-binary=:all:","-r",requirements};
        if(await Engine.Execute(Path.Combine(Kicom,"python.exe"),root,args,log,ct)!=0 || !File.Exists(Tool("k2")))throw new IOException("KicomAV installation incomplete. See activity for details.");
    }
}
