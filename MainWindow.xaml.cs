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
        var rc=await engine.Run(name,new[]{"--help"},Report,ct);return $"{name} · exit {rc}";});
    void Open(string path){try{Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}catch(Exception ex){Report(ex.Message);}}
    void RunTool(object sender,RoutedEventArgs e){
        if(engine.Version is not string version){Report("Download the engine first.");return;}
        var name=(string)((ComboBoxItem)Tool.SelectedItem).Content;
        var args=Arguments.Text.Split(new[]{"\r\n","\n"},StringSplitOptions.RemoveEmptyEntries);
        var detail=name=="clamsubmit"?"This utility can submit samples to Cisco Talos. ":
            name=="clamscan"||name=="clamdscan"?"Options can move, copy or delete files. ":"";
        if(MessageBox.Show(this,detail+"Run "+name+" with these arguments?\n\n"+string.Join("\n",args),
            "Review native command",MessageBoxButton.OKCancel,MessageBoxImage.Question)!=MessageBoxResult.OK)return;
        try{
            var dir=Path.Combine(engine.Root,"engines",version);
            var process=new ProcessStartInfo(Path.Combine(dir,name+".exe")){UseShellExecute=false,WorkingDirectory=engine.Root};
            foreach(var arg in args)process.ArgumentList.Add(arg);
            using var launched=Process.Start(process);
            Report(name+" launched under your Windows account.");
        }catch(Exception ex){Report(ex.Message);}
    }
    void OpenData(object sender,RoutedEventArgs e)=>Open(engine.Root);
    void ToolsFolder(object sender,RoutedEventArgs e){if(engine.Version is string v)Open(Path.Combine(engine.Root,"engines",v));else Report("Download the engine first.");}
    void Manual(object sender,RoutedEventArgs e)=>Open("https://docs.clamav.net/");
}
