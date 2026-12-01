using System;
using System.IO;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Orbit;
public partial class MainWindow : Window
{
    readonly Engine engine=new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"OrbitVirusScanner"));
    readonly ConcurrentQueue<string> lines=new();
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromMilliseconds(120)};
    CancellationTokenSource? active;
    bool closing;
    public MainWindow(){
        InitializeComponent();
        foreach(var name in new[]{"yara64","yarac64","k2","k2c","k2d"})Tool.Items.Add(new ComboBoxItem{Content=name});
        Status.Text=engine.Version is string v ? $"ClamAV {v}   ·   "+(engine.HasDefinitions?"Definitions available":"Update signatures before scanning") : "First use   ·   Download the engine, then update signatures";
        if(engine.Version==null)Tabs.SelectedIndex=1;
        timer.Tick+=(_,_)=>Flush();timer.Start();
        Closing+=(_,e)=>{if(active!=null){e.Cancel=true;closing=true;active.Cancel();}};
        Closed+=(_,_)=>timer.Stop();
    }
    void Flush(){
        var buffer=new System.Text.StringBuilder();
        while(buffer.Length<64000 && lines.TryDequeue(out var line))buffer.AppendLine(line);
        if(buffer.Length==0)return;
        if(Log.Text.Length>250000)Log.Text=Log.Text[^120000..];
        Log.AppendText(buffer.ToString());Log.ScrollToEnd();
    }
    void Report(string message)=>lines.Enqueue(message);
    async Task Job(string title,Func<CancellationToken,Task<string>> action){
        if(active!=null)return;
        active=new(); Tabs.IsEnabled=false;CancelButton.IsEnabled=true;Status.Text=title;Report(title);
        try{Status.Text=await action(active.Token);}
        catch(OperationCanceledException){Status.Text="Cancelled · incomplete results";}
        catch(Exception ex){Status.Text="Operation failed";Report(ex.Message);}
        finally{Report(Status.Text);Flush();active.Dispose();active=null;Tabs.IsEnabled=true;CancelButton.IsEnabled=false;if(closing)Close();}
    }
    void PickFile(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFileDialog();if(d.ShowDialog(this)==true)Target.Text=d.FileName;}
    void PickFolder(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFolderDialog();if(d.ShowDialog(this)==true)Target.Text=d.FolderName;}
    void Cancel(object sender,RoutedEventArgs e)=>active?.Cancel();
    async void Install(object sender,RoutedEventArgs e)=>await Job("Checking the official release…",async ct=>{await engine.Install(Report,ct);return $"ClamAV {engine.Version} installed";});
    async void Update(object sender,RoutedEventArgs e)=>await Job("Updating signature databases…",async ct=>{
        var code=await engine.Run("freshclam",new[]{"--config-file="+engine.Config()},Report,ct);
        if(code!=0 || !engine.HasDefinitions)throw new IOException($"FreshClam did not complete the update (exit {code}). See activity above.");
        return "Signature databases ready";});
    async void Scan(object sender,RoutedEventArgs e)=>await Job("Scanning…",async ct=>{
        if(!engine.HasDefinitions)throw new IOException("Download the engine and update signatures first.");
        if(!Directory.Exists(Target.Text)&&!File.Exists(Target.Text))throw new IOException("Choose an accessible file or folder.");
        var args=new List<string>{"--database="+engine.Database,"--infected","--stdout","--scan-archive="+(Archives.IsChecked==true?"yes":"no")};
        if(Recursive.IsChecked==true)args.Add("--recursive");if(Pua.IsChecked==true)args.Add("--detect-pua");if(Encrypted.IsChecked==true)args.Add("--alert-encrypted");
        args.Add(Target.Text);
        bool warning=false;
        int code=await engine.Run("clamscan",args,line=>{if(line.Contains("WARNING:",StringComparison.OrdinalIgnoreCase)||line.Contains("ERROR",StringComparison.OrdinalIgnoreCase))warning=true;Report(line);},ct);
        return code switch{0 when !warning=>"Scan complete · no detections reported",0=>"Scan finished with warnings · review coverage",1=>"Detections reported · review activity",_=>$"Scan incomplete · engine exit {code}"};});
    async void HelpTool(object sender,RoutedEventArgs e)=>await Job("Reading command reference…",async ct=>{
        var name=(string)((ComboBoxItem)Tool.SelectedItem).Content;
        var rc=Extra(name)?await RunExtra(name,new[]{"--help"},ct):await engine.Run(name,new[]{"--help"},Report,ct);return $"{name} · exit {rc}";});
    Scanners ExtraTools=>new(engine.Root);
    static bool Extra(string tool)=>tool is "yara64" or "yarac64" or "k2" or "k2c" or "k2d";
    Task<int> RunExtra(string tool,string[] args,CancellationToken ct){
        var exe=ExtraTools.Tool(tool);
        if(!File.Exists(exe))throw new FileNotFoundException("Install the engine from its tab first.");
        return Engine.Execute(exe,engine.Root,args,Report,ct);
    }
    string SelectedTarget()=>File.Exists(Target.Text)||Directory.Exists(Target.Text)?Target.Text:throw new IOException("Choose a file or folder first.");
    string SelectedRules()=>File.Exists(RulesPath.Text)?RulesPath.Text:throw new IOException("Choose a trusted YARA rule file first.");
    void PickRules(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFileDialog{Filter="YARA rules|*.yar;*.yara|All files|*.*"};if(d.ShowDialog(this)==true)RulesPath.Text=d.FileName;}
    async void InstallYara(object sender,RoutedEventArgs e)=>await Job("Installing YARA…",async ct=>{await ExtraTools.InstallYara(ct);return "YARA 4.6.0 ready";});
    async void Match(object sender,RoutedEventArgs e)=>await Job("Matching YARA rules…",async ct=>{
        var rc=await RunExtra("yara64",new[]{"-r","--no-follow-symlinks",SelectedRules(),SelectedTarget()},ct);return rc==0?"YARA finished · rule matches appear in activity":$"YARA error · exit {rc}";});
    async void Compile(object sender,RoutedEventArgs e){
        var d=new Microsoft.Win32.SaveFileDialog{Filter="Compiled rules|*.yarc",DefaultExt=".yarc"};
        if(d.ShowDialog(this)!=true)return;
        await Job("Compiling rules…",async ct=>{
            string temp=d.FileName+"."+Guid.NewGuid().ToString("N")+".tmp";
            try{var rc=await RunExtra("yarac64",new[]{SelectedRules(),temp},ct);if(rc!=0)throw new IOException($"Compiler exit {rc}");File.Move(temp,d.FileName,true);return "Compiled rules saved";}
            finally{File.Delete(temp);}
        });
    }
    async void InstallKicom(object sender,RoutedEventArgs e)=>await Job("Installing KicomAV and verified dependencies…",async ct=>{await ExtraTools.InstallKicom(Report,ct);return "KicomAV 0.41 ready";});
    async void KicomUpdate(object sender,RoutedEventArgs e)=>await Job("Updating KicomAV signatures…",async ct=>{
        bool failed=false;
        var rc=await Engine.Execute(ExtraTools.Tool("k2"),engine.Root,new[]{"--update","--no-color"},line=>{if(line.Contains("fail",StringComparison.OrdinalIgnoreCase)||line.Contains("error",StringComparison.OrdinalIgnoreCase))failed=true;Report(line);},ct);
        return rc==0&&!failed?"KicomAV updater finished · review activity":"KicomAV update failed · review activity";});
    async void KicomScan(object sender,RoutedEventArgs e)=>await Job("Scanning with KicomAV…",async ct=>{
        bool summary=false;
        var rc=await Engine.Execute(ExtraTools.Tool("k2"),engine.Root,new[]{"--no-color",SelectedTarget()},line=>{if(line.Contains("Infected files",StringComparison.OrdinalIgnoreCase))summary=true;Report(line);},ct);
        return rc==0&&summary?"KicomAV scan finished · review detections and I/O errors":"KicomAV scan incomplete · review activity";});
    void Open(string path){try{Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}catch(Exception ex){Report(ex.Message);}}
    void RunTool(object sender,RoutedEventArgs e){
        var name=(string)((ComboBoxItem)Tool.SelectedItem).Content;
        var executable=Extra(name)?ExtraTools.Tool(name):Path.Combine(engine.Root,"engines",engine.Version??"",name+".exe");
        if(!File.Exists(executable)){Report("Install the selected engine first.");return;}
        var args=Arguments.Text.Split(new[]{"\r\n","\n"},StringSplitOptions.RemoveEmptyEntries);
        var detail=name=="clamsubmit"?"This utility can submit samples to Cisco Talos. ":
            name=="clamscan"||name=="clamdscan"?"Options can move, copy or delete files. ":"";
        if(MessageBox.Show(this,detail+"Run "+name+" with these arguments?\n\n"+string.Join("\n",args),
            "Review native command",MessageBoxButton.OKCancel,MessageBoxImage.Question)!=MessageBoxResult.OK)return;
        try{
            var process=new ProcessStartInfo(executable){UseShellExecute=false,WorkingDirectory=engine.Root};
            foreach(var arg in args)process.ArgumentList.Add(arg);
            using var launched=Process.Start(process);
            Report(name+" launched under your Windows account.");
        }catch(Exception ex){Report(ex.Message);}
    }
    void OpenData(object sender,RoutedEventArgs e)=>Open(engine.Root);
    void ToolsFolder(object sender,RoutedEventArgs e){if(engine.Version is string v)Open(Path.Combine(engine.Root,"engines",v));else Report("Download the engine first.");}
    void Manual(object sender,RoutedEventArgs e)=>Open("https://docs.clamav.net/");
}
