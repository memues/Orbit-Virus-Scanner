using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Orbit;

/// <summary>One engine's (or the Findings tab's) operation state. Different slots run at the same time.</summary>
sealed class Slot
{
    public required string Name { get; init; }
    public required UIElement[] Actions { get; init; }
    public Border? Run { get; init; }
    public ProgressBar? Bar { get; init; }
    public TextBlock? Text { get; init; }
    public TextBlock? Current { get; init; }
    public Button? Cancel { get; init; }
    public CancellationTokenSource? Cts;
    public volatile ScanProgress? Progress;
    public string Title = "";
    public bool Busy => Cts != null;
}

/// <summary>What one engine tab will scan. Each engine keeps its own choice.</summary>
sealed class TargetChoice
{
    public bool EntirePc;
    public string Path = "";
}

public partial class MainWindow : Window
{
    readonly Engine engine=new(Elevation.DataRoot());
    readonly ConcurrentQueue<string> lines=new();
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromMilliseconds(150)};
    readonly ObservableCollection<Finding> findings=new();
    readonly ObservableCollection<QuarantineItem> quarantined=new();
    readonly Dictionary<string,int> added=new();
    readonly Quarantine vault;
    readonly Slot clam, yara, kicom, triage;
    readonly Slot[] slots;
    readonly Dictionary<string,TargetChoice> targets=new(){["ClamAV"]=new(),["YARA"]=new(),["KicomAV"]=new()};
    bool closing;
    string idleStatus="";

    public MainWindow(){
        InitializeComponent();
        vault=new(engine.Root);
        clam=new(){Name="ClamAV",Actions=new UIElement[]{ClamActions},Run=ClamRun,Bar=ClamBar,Text=ClamProgress,Current=ClamCurrent,Cancel=ClamCancel};
        yara=new(){Name="YARA",Actions=new UIElement[]{YaraActions},Run=YaraRun,Bar=YaraBar,Text=YaraProgress,Current=YaraCurrent,Cancel=YaraCancel};
        kicom=new(){Name="KicomAV",Actions=new UIElement[]{KicomActions},Run=KicomRun,Bar=KicomBar,Text=KicomProgress,Current=KicomCurrent,Cancel=KicomCancel};
        triage=new(){Name="Findings",Actions=new UIElement[]{FindingsActions,QuarantineActions}};
        slots=new[]{clam,yara,kicom,triage};
        // clamscan and freshclam are covered by Start scan / Update signatures, so only tools without a GUI equivalent are listed.
        BuildTools(ClamTools,clam,new[]{"clamconf","sigtool","clamd","clamdscan","clamdtop","clambc","clamsubmit"},
            ("Open tools folder",ToolsFolder),("ClamAV manual",()=>Open("https://docs.clamav.net/")));
        BuildTools(YaraTools,yara,new[]{"yara64","yarac64"},("YARA documentation",()=>Open("https://yara.readthedocs.io/")));
        BuildTools(KicomTools,kicom,new[]{"k2","k2c","k2d"},("KicomAV project page",()=>Open("https://github.com/hanul93/kicomav")));
        idleStatus=engine.Version is string v ? $"ClamAV {v}   ·   "+(engine.HasDefinitions?"Definitions available":"Update signatures before scanning") : "First use   ·   Download the ClamAV engine, then update signatures";
        if(Elevation.IsElevated){
            Title+="  (Administrator)";idleStatus="Administrator   ·   "+idleStatus;
            EntirePcNote.Text="Running as administrator: Entire PC scans every local fixed drive, including Windows system folders and other users' profiles. Engines, signatures and quarantine are kept in %ProgramData%\\OrbitVirusScanner, writable only by administrators. Files locked by Windows (for example pagefile.sys) are skipped and counted.";
        }
        Status.Text=idleStatus;
        FindingsGrid.ItemsSource=findings;QuarantineGrid.ItemsSource=quarantined;
        foreach(var q in vault.Load())quarantined.Add(q);
        findings.CollectionChanged+=(_,_)=>RefreshHeader();quarantined.CollectionChanged+=(_,_)=>RefreshHeader();RefreshHeader();
        timer.Tick+=(_,_)=>{Flush();ShowProgress();};timer.Start();
        Closing+=(_,e)=>{if(slots.Any(s=>s.Busy)){e.Cancel=true;closing=true;foreach(var s in slots)s.Cts?.Cancel();}};
        Closed+=(_,_)=>timer.Stop();
    }

    // ---------- activity, progress and job plumbing ----------
    void Flush(){
        var buffer=new StringBuilder();
        while(buffer.Length<64000 && lines.TryDequeue(out var line))buffer.AppendLine(line);
        if(buffer.Length==0)return;
        if(Log.Text.Length>250000)Log.Text=Log.Text[^120000..];
        Log.AppendText(buffer.ToString());Log.ScrollToEnd();
    }
    void Report(string message)=>lines.Enqueue(message);
    /// <summary>A reporter that labels every line with the engine, since several engines can write at once.</summary>
    Action<string> Say(Slot s)=>line=>lines.Enqueue($"[{s.Name}] {line}");

    static string Percent(ScanProgress p,out string detail){
        long total=p.Total,done=total>0?Math.Min(p.Scanned,total):p.Scanned;
        var elapsed=DateTime.UtcNow-p.Started;
        var clock=elapsed.TotalHours>=1?elapsed.ToString(@"h\:mm\:ss"):elapsed.ToString(@"m\:ss");
        if(total<=0){detail=$"{done:N0} files  ·  counting…  ·  {clock}{p.Phase}";return "";}
        int pct=(int)Math.Min(99,done*100/total);
        string eta="";
        if(pct>=2&&done<total){var left=TimeSpan.FromSeconds(elapsed.TotalSeconds*(total-done)/Math.Max(1,done));eta=left.TotalHours>=1?$"  ·  ~{left:h\\:mm} h left":$"  ·  ~{Math.Max(1,(int)left.TotalMinutes)} min left";}
        detail=$"{pct}%  ·  {done:N0} of {total:N0} files  ·  {clock}{eta}{p.Phase}";
        return pct+"%";
    }
    void ShowProgress(){
        var running=new List<string>();
        foreach(var s in slots){
            if(!s.Busy)continue;
            var p=s.Progress;
            if(p==null){running.Add($"{s.Name}: {s.Title.TrimEnd('…')}");continue;}
            var pct=Percent(p,out var detail);
            if(s.Bar!=null){s.Bar.IsIndeterminate=pct=="";if(pct!="")s.Bar.Value=int.Parse(pct.TrimEnd('%'));}
            if(s.Text!=null)s.Text.Text=detail;
            if(s.Current!=null&&p.Current is string c)s.Current.Text=c;
            running.Add($"{s.Name} {(pct==""?"counting files":pct)}");
        }
        Status.Text=running.Count>0?"Running   ·   "+string.Join("   ·   ",running):idleStatus;
    }
    async Task Job(Slot s,string title,Func<CancellationToken,Task<string>> action){
        if(s.Busy){Say(s)("An operation is already running. Cancel it or wait for it to finish.");return;}
        var cts=new CancellationTokenSource();s.Cts=cts;s.Title=title;s.Progress=null;
        foreach(var a in s.Actions)a.IsEnabled=false;
        if(s.Run!=null){s.Run.Visibility=Visibility.Visible;s.Bar!.Visibility=Visibility.Visible;s.Bar.IsIndeterminate=true;s.Text!.Text=title;s.Current!.Text="";s.Cancel!.Visibility=Visibility.Visible;s.Cancel.IsEnabled=true;}
        CancelAll.IsEnabled=true;Say(s)(title);ShowProgress();
        added.TryGetValue(s.Name,out int before);
        string result;
        try{result=await action(cts.Token);}
        catch(OperationCanceledException){result="Cancelled · incomplete results";}
        catch(Exception ex){result="Failed · "+ex.Message;}
        // Let detections still queued for the UI thread land before counting them.
        await Dispatcher.InvokeAsync(()=>{},DispatcherPriority.Background);
        added.TryGetValue(s.Name,out int after);
        if(after>before&&!result.Contains("Findings tab",StringComparison.Ordinal))result+=$" · {after-before} detection(s) listed on the Findings tab";
        var p=s.Progress;s.Progress=null;
        if(p!=null&&p.Total>0)Say(s)($"Files checked: {Math.Min(p.Scanned,p.Total):N0} of {p.Total:N0}");
        Say(s)(result);
        s.Cts=null;cts.Dispose();
        foreach(var a in s.Actions)a.IsEnabled=true;
        if(s.Run!=null){s.Bar!.IsIndeterminate=false;s.Bar.Visibility=Visibility.Collapsed;s.Text!.Text=result;s.Current!.Text="";s.Cancel!.Visibility=Visibility.Collapsed;}
        idleStatus=$"{s.Name}: {result}";
        CancelAll.IsEnabled=slots.Any(x=>x.Busy);
        Flush();ShowProgress();
        if(closing&&!slots.Any(x=>x.Busy))Close();
    }
    Slot SlotOf(object sender)=>(((FrameworkElement)sender).Tag as string) switch{"ClamAV"=>clam,"YARA"=>yara,"KicomAV"=>kicom,_=>triage};
    void CancelJob(object sender,RoutedEventArgs e){var s=SlotOf(sender);s.Cts?.Cancel();if(s.Cancel!=null)s.Cancel.IsEnabled=false;}
    void CancelEverything(object sender,RoutedEventArgs e){foreach(var s in slots){s.Cts?.Cancel();if(s.Cancel!=null)s.Cancel.IsEnabled=false;}}
    void ClearLog(object sender,RoutedEventArgs e){while(lines.TryDequeue(out _)){}Log.Clear();}
    ScanProgress BeginProgress(Slot s,IEnumerable<string> roots,bool recursive,CancellationToken ct){
        var p=new ScanProgress();s.Progress=p;var say=Say(s);
        _=p.Count(roots.ToArray(),recursive,ct).ContinueWith(t=>{if(t.IsFaulted)say("File count unavailable: "+t.Exception?.GetBaseException().Message);},TaskScheduler.Default);
        return p;
    }

    // ---------- targets (one per engine) ----------
    void ShowTarget(string engineName){
        var t=targets[engineName];
        var text=t.EntirePc?"Entire PC  ·  "+string.Join("  ",LocalDrives()):t.Path.Length>0?t.Path:"No target selected";
        switch(engineName){case "ClamAV":ClamTarget.Text=text;break;case "YARA":YaraTarget.Text=text;break;default:KicomTarget.Text=text;break;}
    }
    void PickFile(object sender,RoutedEventArgs e){var n=SlotOf(sender).Name;var d=new Microsoft.Win32.OpenFileDialog();if(d.ShowDialog(this)==true){targets[n].EntirePc=false;targets[n].Path=d.FileName;ShowTarget(n);}}
    void PickFolder(object sender,RoutedEventArgs e){var n=SlotOf(sender).Name;var d=new Microsoft.Win32.OpenFolderDialog();if(d.ShowDialog(this)==true){targets[n].EntirePc=false;targets[n].Path=d.FolderName;ShowTarget(n);}}
    void PickEntirePc(object sender,RoutedEventArgs e){
        var n=SlotOf(sender).Name;
        if(LocalDrives().Length==0){Report("No local fixed drive is available.");return;}
        targets[n].EntirePc=true;ShowTarget(n);
    }
    void ScanEntirePc(object sender,RoutedEventArgs e){
        if(LocalDrives().Length==0){Report("No local fixed drive is available.");return;}
        targets["ClamAV"].EntirePc=true;ShowTarget("ClamAV");Scan(sender,e);
    }
    static string[] LocalDrives(){
        var list=new List<string>();
        foreach(var d in DriveInfo.GetDrives()){
            try{if(d.DriveType==DriveType.Fixed&&d.IsReady)list.Add(d.RootDirectory.FullName);}catch(IOException){}catch(UnauthorizedAccessException){}
        }
        return list.ToArray();
    }
    /// <summary>Snapshot of an engine's target at start, so changing it later does not affect a running scan.</summary>
    (string[] Roots,bool Whole) Resolve(string engineName){
        var t=targets[engineName];
        if(t.EntirePc){var d=LocalDrives();return d.Length>0?(d,true):throw new IOException("No local fixed drive is available.");}
        return File.Exists(t.Path)||Directory.Exists(t.Path)?(new[]{t.Path},false):throw new IOException("Choose a file, a folder or Entire PC first.");
    }
    // Lines engines print for items the current Windows account may not open. These are skipped, not failures.
    static bool IsSkipped(string line)=>
        line.Contains("Access denied",StringComparison.OrdinalIgnoreCase)||line.Contains("Permission denied",StringComparison.OrdinalIgnoreCase)||
        line.Contains("Can't open",StringComparison.OrdinalIgnoreCase)||line.Contains("Can't access",StringComparison.OrdinalIgnoreCase)||
        line.Contains("Can't read",StringComparison.OrdinalIgnoreCase)||line.Contains("could not open",StringComparison.OrdinalIgnoreCase)||
        line.Contains("Errno 13",StringComparison.OrdinalIgnoreCase)||line.Contains("Access is denied",StringComparison.OrdinalIgnoreCase)||
        line.Contains("WinError 5]",StringComparison.OrdinalIgnoreCase)||line.Contains("WinError 32]",StringComparison.OrdinalIgnoreCase)||
        line.StartsWith("PermissionError",StringComparison.Ordinal);
    const int SkipLinesShown=25;
    static string Skipped(int n)=>n==0?"":Elevation.IsElevated?$" · {n:N0} locked or protected item(s) skipped":$" · {n:N0} protected item(s) skipped (administrator or other-user only)";

    // ---------- findings ----------
    void AddFinding(string engineName,string threat,string path)=>Dispatcher.InvokeAsync(()=>{
        if(findings.Any(f=>f.Path.Equals(path,StringComparison.OrdinalIgnoreCase)&&f.Threat==threat))return;
        findings.Add(new Finding{Engine=engineName,Threat=threat,Path=path});
        added[engineName]=added.GetValueOrDefault(engineName)+1;
    });
    void RefreshHeader()=>FindingsTab.Header=findings.Count+quarantined.Count==0?"Findings":$"Findings ({findings.Count}) · Quarantine ({quarantined.Count})";
    List<Finding> CheckedFindings(){
        var list=findings.Where(f=>f.Selected).ToList();
        if(list.Count==0)list=FindingsGrid.SelectedItems.OfType<Finding>().ToList();
        if(list.Count==0)Report("Select at least one detection first.");
        return list;
    }
    void SelectAllFindings(object sender,RoutedEventArgs e){bool all=findings.All(f=>f.Selected);foreach(var f in findings)f.Selected=!all;}
    void DismissSelected(object sender,RoutedEventArgs e){foreach(var f in CheckedFindings())findings.Remove(f);}
    void OpenFindingLocation(object sender,RoutedEventArgs e){
        var f=FindingsGrid.SelectedItem as Finding??findings.FirstOrDefault(x=>x.Selected);
        if(f==null){Report("Select a detection first.");return;}
        if(File.Exists(f.Path))Process.Start(new ProcessStartInfo("explorer.exe",$"/select,\"{f.Path}\""));
        else if(Path.GetDirectoryName(f.Path) is string d&&Directory.Exists(d))Open(d);
        else Report("The file no longer exists: "+f.Path);
    }
    static string Why(Exception ex)=>ex switch{
        UnauthorizedAccessException=>Elevation.IsElevated?"access denied (protected by Windows) — left unchanged":"needs administrator rights or belongs to another user — left unchanged",
        IOException io when io.HResult==unchecked((int)0x80070020)=>"in use by another program (a running scan may hold it) — try again",
        FileNotFoundException=>"no longer exists",
        _=>ex.Message};
    async void QuarantineSelected(object sender,RoutedEventArgs e){
        var list=CheckedFindings();if(list.Count==0)return;var say=Say(triage);
        await Job(triage,$"Quarantining {list.Count} file(s)…",async ct=>{
            int ok=0;
            foreach(var f in list){
                ct.ThrowIfCancellationRequested();
                try{var q=await vault.Add(f,ct);quarantined.Add(q);findings.Remove(f);ok++;say("Quarantined: "+f.Path);}
                catch(Exception ex)when(ex is not OperationCanceledException){say($"Not quarantined: {f.Path} · {Why(ex)}");}
            }
            return ok==list.Count?$"{ok} file(s) quarantined":$"{ok} of {list.Count} file(s) quarantined · review activity";});
    }
    async void DeleteSelected(object sender,RoutedEventArgs e){
        var list=CheckedFindings();if(list.Count==0)return;var say=Say(triage);
        if(MessageBox.Show(this,$"Permanently delete {list.Count} file(s)? This cannot be undone. Quarantine keeps a restorable copy instead.\n\n"+string.Join("\n",list.Take(12).Select(f=>f.Path))+(list.Count>12?"\n…":""),
            "Delete detections",MessageBoxButton.OKCancel,MessageBoxImage.Warning)!=MessageBoxResult.OK)return;
        await Job(triage,$"Deleting {list.Count} file(s)…",ct=>{
            int ok=0;
            foreach(var f in list){
                try{
                    if(!File.Exists(f.Path))throw new FileNotFoundException();
                    var a=File.GetAttributes(f.Path);if((a&FileAttributes.ReadOnly)!=0)File.SetAttributes(f.Path,a&~FileAttributes.ReadOnly);
                    File.Delete(f.Path);findings.Remove(f);ok++;say("Deleted: "+f.Path);
                }catch(Exception ex){say($"Not deleted: {f.Path} · {Why(ex)}");}
            }
            return Task.FromResult(ok==list.Count?$"{ok} file(s) deleted":$"{ok} of {list.Count} file(s) deleted · review activity");});
    }
    List<QuarantineItem> CheckedQuarantine(){
        var list=quarantined.Where(q=>q.Selected).ToList();
        if(list.Count==0)list=QuarantineGrid.SelectedItems.OfType<QuarantineItem>().ToList();
        if(list.Count==0)Report("Select at least one quarantined file first.");
        return list;
    }
    async void RestoreSelected(object sender,RoutedEventArgs e){
        var list=CheckedQuarantine();if(list.Count==0)return;var say=Say(triage);
        if(MessageBox.Show(this,$"Restore {list.Count} file(s) that an engine reported as a threat? Only restore files you trust.",
            "Restore from quarantine",MessageBoxButton.OKCancel,MessageBoxImage.Warning)!=MessageBoxResult.OK)return;
        await Job(triage,$"Restoring {list.Count} file(s)…",async ct=>{
            int ok=0;
            foreach(var q in list){
                try{var to=await vault.Restore(q,ct);quarantined.Remove(q);ok++;say("Restored: "+to);}
                catch(Exception ex)when(ex is not OperationCanceledException){say($"Not restored: {q.OriginalPath} · {Why(ex)}");}
            }
            return $"{ok} of {list.Count} file(s) restored";});
    }
    async void PurgeSelected(object sender,RoutedEventArgs e){
        var list=CheckedQuarantine();if(list.Count==0)return;var say=Say(triage);
        if(MessageBox.Show(this,$"Permanently delete {list.Count} quarantined file(s)? This cannot be undone.",
            "Delete from quarantine",MessageBoxButton.OKCancel,MessageBoxImage.Warning)!=MessageBoxResult.OK)return;
        await Job(triage,"Deleting quarantined files…",ct=>{
            int ok=0;
            foreach(var q in list){try{vault.Delete(q);quarantined.Remove(q);ok++;}catch(Exception ex){say($"Not deleted: {q.OriginalPath} · {Why(ex)}");}}
            return Task.FromResult($"{ok} quarantined file(s) deleted");});
    }

    // ---------- ClamAV ----------
    async void Install(object sender,RoutedEventArgs e)=>await Job(clam,"Checking the official release…",async ct=>{await engine.Install(Say(clam),ct);return $"ClamAV {engine.Version} installed";});
    async void Update(object sender,RoutedEventArgs e)=>await Job(clam,"Updating signature databases…",async ct=>{
        var code=await engine.Run("freshclam",new[]{"--config-file="+engine.Config()},Say(clam),ct);
        if(code!=0 || !engine.HasDefinitions)throw new IOException($"FreshClam did not complete the update (exit {code}). See activity above.");
        return "Signature databases ready";});
    static readonly string[] ClamFileResults={": OK",": Empty file",": Excluded",": Symbolic link",": Not supported file type"};
    static bool ClamHit(string line,out string path,out string threat){
        path=threat="";
        if(!line.EndsWith(" FOUND",StringComparison.Ordinal))return false;
        int split=line.LastIndexOf(": ",line.Length-6,StringComparison.Ordinal);
        if(split<=0)return false;
        path=line[..split];threat=line[(split+2)..^6];return true;
    }
    async void Scan(object sender,RoutedEventArgs e)=>await Job(clam,"Scanning with ClamAV…",async ct=>{
        if(!engine.HasDefinitions)throw new IOException("Download the engine and update signatures first.");
        var (roots,whole)=Resolve("ClamAV");
        bool recursive=Recursive.IsChecked==true||whole;
        var say=Say(clam);
        // clamscan writes each result to --log immediately, while its piped stdout is buffered. If the scan is
        // cancelled the process is stopped, so detections still in that buffer are recovered from the log.
        var logFile=Path.Combine(Directory.CreateDirectory(Path.Combine(engine.Root,"tmp")).FullName,"clamscan-"+Guid.NewGuid().ToString("N")+".log");
        var args=new List<string>{"--database="+engine.Database,"--stdout","--log="+logFile,"--scan-archive="+(Archives.IsChecked==true?"yes":"no")};
        if(recursive)args.Add("--recursive");if(Pua.IsChecked==true)args.Add("--detect-pua");if(Encrypted.IsChecked==true)args.Add("--alert-encrypted");
        args.Add("--exclude-dir=System Volume Information$");
        if(whole)say("Entire PC scan: "+string.Join(", ",roots)+". This can take a long time; Cancel stops it and keeps the detections found so far.");
        args.AddRange(roots);
        var p=BeginProgress(clam,roots,recursive,ct);
        bool warning=false,cancelled=false;int skipped=0,code=-1;
        try{
            code=await engine.Run("clamscan",args,line=>{
                if(ClamHit(line,out var path,out var threat)){p.Tick();AddFinding("ClamAV",threat,path);say(line);return;}
                foreach(var r in ClamFileResults)if(line.EndsWith(r,StringComparison.Ordinal)){p.Tick();p.Current=line[..^r.Length];return;}
                if(IsSkipped(line)){p.Tick();if(++skipped>SkipLinesShown)return;}
                else if(line.Contains("WARNING:",StringComparison.OrdinalIgnoreCase)||line.Contains("ERROR",StringComparison.OrdinalIgnoreCase))warning=true;
                say(line);},ct);
        }catch(OperationCanceledException){cancelled=true;}
        int found=0;
        try{
            if(File.Exists(logFile)){
                using var reader=new StreamReader(new FileStream(logFile,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete));
                while(await reader.ReadLineAsync() is string line)
                    if(ClamHit(line,out var path,out var threat)){found++;AddFinding("ClamAV",threat,path);}
            }
        }finally{try{File.Delete(logFile);}catch(IOException){}}
        if(skipped>SkipLinesShown)say($"… {skipped-SkipLinesShown:N0} more protected item(s) skipped.");
        if(cancelled)return found>0?$"Cancelled · {found} detection(s) found before stopping are listed on the Findings tab":"Cancelled · no detections before stopping";
        if(found>0||code==1)return $"Detections reported ({found}) · review the Findings tab"+Skipped(skipped);
        if(code==0||(code==2&&skipped>0&&!warning))return (warning?"Scan finished with warnings · review coverage":"Scan complete · no detections reported")+Skipped(skipped);
        return $"Scan incomplete · engine exit {code}";});

    // ---------- command-line tools, grouped under the engine they belong to ----------
    void BuildTools(Expander host,Slot slot,string[] tools,params (string Label,Action Click)[] extra){
        var panel=new StackPanel();
        panel.Children.Add(new TextBlock{TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,8),
            Text="Enter one argument per line without shell quotes. The tool runs in its own console window "+(Elevation.IsElevated?"as administrator.":"with your Windows account.")});
        var combo=new ComboBox{Width=240,HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,0,0,8),ItemsSource=tools,SelectedIndex=0};
        AutomationProperties.SetName(combo,slot.Name+" tool");
        var args=new TextBox{AcceptsReturn=true,Height=64,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Margin=new Thickness(0,0,0,8)};
        AutomationProperties.SetName(args,slot.Name+" tool arguments");
        var buttons=new WrapPanel();
        void Add(string label,Action click){var b=new Button{Content=label};b.Click+=(_,_)=>click();buttons.Children.Add(b);}
        Add("Run selected tool",()=>RunTool((string)combo.SelectedItem,args.Text));
        Add("Show command reference",()=>HelpTool(slot,(string)combo.SelectedItem));
        foreach(var (label,click) in extra)Add(label,click);
        panel.Children.Add(combo);panel.Children.Add(args);panel.Children.Add(buttons);
        host.Content=panel;
    }
    Scanners ExtraTools=>new(engine.Root);
    static bool Extra(string tool)=>tool is "yara64" or "yarac64" or "k2" or "k2c" or "k2d";
    string ToolPath(string name)=>Extra(name)?ExtraTools.Tool(name):Path.Combine(engine.Root,"engines",engine.Version??"",name+".exe");
    async void HelpTool(Slot slot,string name)=>await Job(slot,$"Reading the {name} command reference…",async ct=>{
        var exe=ToolPath(name);
        if(!File.Exists(exe))throw new FileNotFoundException("Install the engine first.");
        var rc=await Engine.Execute(exe,Path.GetDirectoryName(exe)!,new[]{"--help"},Say(slot),ct);return $"{name} · exit {rc}";});
    void RunTool(string name,string argText){
        var executable=ToolPath(name);
        if(!File.Exists(executable)){Report("Install the engine for "+name+" first.");return;}
        var args=argText.Split(new[]{"\r\n","\n"},StringSplitOptions.RemoveEmptyEntries);
        var detail=name=="clamsubmit"?"This utility can submit samples to Cisco Talos. ":
            name is "clamscan" or "clamdscan" or "k2"?"Options can move, copy or delete files. ":"";
        if(MessageBox.Show(this,detail+"Run "+name+" with these arguments?\n\n"+string.Join("\n",args),
            "Review native command",MessageBoxButton.OKCancel,MessageBoxImage.Question)!=MessageBoxResult.OK)return;
        try{
            var process=new ProcessStartInfo(executable){UseShellExecute=false,WorkingDirectory=engine.Root};
            Engine.ToolEnvironment(process,engine.Root);
            foreach(var arg in args)process.ArgumentList.Add(arg);
            using var launched=Process.Start(process);
            Report(name+" launched "+(Elevation.IsElevated?"as administrator.":"under your Windows account."));
        }catch(Exception ex){Report(ex.Message);}
    }
    Task<int> RunExtra(Slot slot,string tool,string[] args,CancellationToken ct){
        var exe=ExtraTools.Tool(tool);
        if(!File.Exists(exe))throw new FileNotFoundException("Install the engine from its tab first.");
        return Engine.Execute(exe,engine.Root,args,Say(slot),ct);
    }

    // ---------- YARA ----------
    string SelectedRules()=>File.Exists(RulesPath.Text)?RulesPath.Text:throw new IOException("Choose a trusted YARA rule file first.");
    void PickRules(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFileDialog{Filter="YARA rules|*.yar;*.yara;*.yarc|All files|*.*"};if(d.ShowDialog(this)==true)RulesPath.Text=d.FileName;}
    async void InstallYara(object sender,RoutedEventArgs e)=>await Job(yara,"Installing YARA…",async ct=>{await ExtraTools.InstallYara(ct);return "YARA 4.6.0 ready";});
    static bool IsCompiled(string rules){using var f=File.OpenRead(rules);var head=new byte[4];return f.Read(head)==4&&head.SequenceEqual("YARA"u8.ToArray());}
    const int YaraBatch=500;
    async void Match(object sender,RoutedEventArgs e)=>await Job(yara,"Matching YARA rules…",async ct=>{
        var rules=SelectedRules();var exe=ExtraTools.Tool("yara64");
        if(!File.Exists(exe))throw new FileNotFoundException("Install YARA from its tab first.");
        var (roots,whole)=Resolve("YARA");var say=Say(yara);
        var work=Directory.CreateDirectory(Path.Combine(engine.Root,"tmp",Guid.NewGuid().ToString("N"))).FullName;
        try{
            // Compile once, then feed files in batches so the GUI can show real progress.
            var compiled=rules;
            if(!IsCompiled(rules)){
                compiled=Path.Combine(work,"rules.yarc");
                if(await RunExtra(yara,"yarac64",new[]{rules,compiled},ct)!=0)throw new IOException("The rule file did not compile. See activity.");
            }
            var p=BeginProgress(yara,roots,true,ct);
            int skipped=0,matches=0,failed=0;
            var list=Path.Combine(work,"files.txt");
            var utf16=new UnicodeEncoding(false,false);
            // A batch is never interrupted: cancelling stops after the current batch, so every match yara has
            // already printed is kept (its piped output is only flushed when the process ends).
            async Task Run(List<string> batch){
                await File.WriteAllTextAsync(list,string.Join("\r\n",batch)+"\r\n",utf16);
                var rc=await Engine.Execute(exe,engine.Root,new[]{"-C","--scan-list",compiled,list},line=>{
                    if(IsSkipped(line)){if(Interlocked.Increment(ref skipped)<=SkipLinesShown)say(line);return;}
                    int space=line.IndexOf(' ');
                    if(space>0&&File.Exists(line[(space+1)..])){Interlocked.Increment(ref matches);AddFinding("YARA",line[..space],line[(space+1)..]);}
                    say(line);},CancellationToken.None);
                if(rc!=0)failed++;
                p.Add(batch.Count);
                p.Current=batch[^1];
            }
            bool stopped=false;
            await Task.Run(async()=>{
                foreach(var root in roots){
                    if(whole)p.Phase="  ·  "+root;
                    var batch=new List<string>(YaraBatch);
                    foreach(var file in ScanProgress.Files(root,true)){
                        if(ct.IsCancellationRequested){stopped=true;break;}
                        batch.Add(file);
                        if(batch.Count==YaraBatch){await Run(batch);batch.Clear();}
                    }
                    if(batch.Count>0)await Run(batch);
                    if(stopped)break;
                }
            });
            if(skipped>SkipLinesShown)say($"… {skipped-SkipLinesShown:N0} more protected item(s) skipped.");
            if(stopped)return matches>0?$"Cancelled · {matches} match(es) found before stopping are listed on the Findings tab":"Cancelled · no matches before stopping";
            if(failed>0)return $"YARA reported errors in {failed} batch(es) · review activity";
            return (matches>0?$"Detections reported ({matches}) · review the Findings tab":"YARA finished · no rule matches")+Skipped(skipped);
        }finally{try{Directory.Delete(work,true);}catch(IOException){}}});
    async void Compile(object sender,RoutedEventArgs e){
        var d=new Microsoft.Win32.SaveFileDialog{Filter="Compiled rules|*.yarc",DefaultExt=".yarc"};
        if(d.ShowDialog(this)!=true)return;
        await Job(yara,"Compiling rules…",async ct=>{
            string temp=d.FileName+"."+Guid.NewGuid().ToString("N")+".tmp";
            try{var rc=await RunExtra(yara,"yarac64",new[]{SelectedRules(),temp},ct);if(rc!=0)throw new IOException($"Compiler exit {rc}");File.Move(temp,d.FileName,true);return "Compiled rules saved";}
            finally{File.Delete(temp);}
        });
    }

    // ---------- KicomAV ----------
    async void InstallKicom(object sender,RoutedEventArgs e)=>await Job(kicom,"Installing KicomAV and verified dependencies…",async ct=>{await ExtraTools.InstallKicom(Say(kicom),ct);return "KicomAV 0.41 ready";});
    async void KicomUpdate(object sender,RoutedEventArgs e)=>await Job(kicom,"Updating KicomAV signatures…",async ct=>{
        var exe=ExtraTools.Tool("k2");
        if(!File.Exists(exe))throw new FileNotFoundException("Install KicomAV from its tab first.");
        bool failed=false;var say=Say(kicom);
        var rc=await Engine.Execute(exe,engine.Root,new[]{"--update","--no-color"},line=>{if(line.Contains("fail",StringComparison.OrdinalIgnoreCase)||line.Contains("error",StringComparison.OrdinalIgnoreCase))failed=true;say(line);},ct);
        return rc==0&&!failed?"KicomAV signatures updated · review activity":"KicomAV update failed · review activity";});
    static readonly Regex KicomHit=new(@"^(?<path>.+?) (?<state>infected|suspect|warning|unknown) : (?<name>.+)$",RegexOptions.Compiled);
    // KicomAV reports archive members as "archive (member)"; act on the archive file itself.
    static string KicomFile(string shown){
        if(File.Exists(shown))return shown;
        for(int i=shown.IndexOf(" (",StringComparison.Ordinal);i>0;i=shown.IndexOf(" (",i+2,StringComparison.Ordinal))
            if(File.Exists(shown[..i]))return shown[..i];
        return shown;
    }
    async void KicomScan(object sender,RoutedEventArgs e)=>await Job(kicom,"Scanning with KicomAV…",async ct=>{
        var exe=ExtraTools.Tool("k2");
        if(!File.Exists(exe))throw new FileNotFoundException("Install KicomAV from its tab first.");
        var (roots,whole)=Resolve("KicomAV");var say=Say(kicom);
        var p=BeginProgress(kicom,roots,true,ct);
        int complete=0,skipped=0,found=0;bool cancelled=false;
        foreach(var root in roots){
            if(ct.IsCancellationRequested){cancelled=true;break;}
            if(whole){p.Phase="  ·  "+root;say("Scanning "+root);}
            bool summary=false;
            // KicomAV prints a Python traceback for each folder the account cannot list. Collapse those into one
            // "skipped" line; any other traceback is shown in full. Output is unbuffered (PYTHONUNBUFFERED), so
            // every detection printed before a cancel is kept.
            List<string>? trace=null;var gate=new object();
            int rc=-1;
            try{rc=await Engine.Execute(exe,engine.Root,new[]{"--no-color","-I",root},line=>{lock(gate)KicomLine(line);},ct);}
            catch(OperationCanceledException){cancelled=true;}
            void KicomLine(string line){
                if(line.StartsWith("Unexpected error during scan",StringComparison.Ordinal)){if(trace!=null)foreach(var t in trace)say(t);trace=new(){line};return;}
                if(trace!=null){
                    trace.Add(line);
                    if(line.StartsWith("Traceback",StringComparison.Ordinal)||line.StartsWith(" ",StringComparison.Ordinal)||line.Length==0){if(trace.Count<60)return;}
                    else if(IsSkipped(line)){trace=null;if(++skipped<=SkipLinesShown)say("Skipped (no permission): "+line);return;}
                    foreach(var t in trace)say(t);trace=null;return;
                }
                if(line.EndsWith(" ok",StringComparison.Ordinal)){p.Tick();p.Current=line[..^3];return;}
                var hit=KicomHit.Match(line);
                if(hit.Success){p.Tick();found++;AddFinding("KicomAV",hit.Groups["name"].Value.Trim(),KicomFile(hit.Groups["path"].Value.Trim()));}
                else if(line.Contains("Infected files",StringComparison.OrdinalIgnoreCase))summary=true;
                else if(IsSkipped(line)){p.Tick();if(++skipped>SkipLinesShown)return;}
                say(line);}
            if(trace!=null)foreach(var t in trace)say(t);
            if(cancelled)break;
            if(rc==0&&summary)complete++;
        }
        if(skipped>SkipLinesShown)say($"… {skipped-SkipLinesShown:N0} more protected item(s) skipped.");
        if(cancelled)return found>0?$"Cancelled · {found} detection(s) found before stopping are listed on the Findings tab":"Cancelled · no detections before stopping";
        if(found>0)return $"Detections reported ({found}) · review the Findings tab"+Skipped(skipped);
        return complete==roots.Length?"KicomAV scan finished · no detections reported"+Skipped(skipped):"KicomAV scan incomplete · review activity";});

    // ---------- misc ----------
    void Open(string path){try{Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}catch(Exception ex){Report(ex.Message);}}
    void OpenData(object sender,RoutedEventArgs e)=>Open(engine.Root);
    void ToolsFolder(){if(engine.Version is string v)Open(Path.Combine(engine.Root,"engines",v));else Report("Download the ClamAV engine first.");}
}
