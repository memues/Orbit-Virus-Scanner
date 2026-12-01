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
using System.Windows.Controls;
using System.Windows.Threading;

namespace Orbit;
public partial class MainWindow : Window
{
    readonly Engine engine=new(Elevation.DataRoot());
    readonly ConcurrentQueue<string> lines=new();
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromMilliseconds(150)};
    readonly ObservableCollection<Finding> findings=new();
    readonly ObservableCollection<QuarantineItem> quarantined=new();
    readonly Quarantine vault;
    CancellationTokenSource? active;
    volatile ScanProgress? progress;
    bool closing, entirePc;
    string jobTitle="";

    public MainWindow(){
        InitializeComponent();
        vault=new(engine.Root);
        foreach(var name in new[]{"yara64","yarac64","k2","k2c","k2d"})Tool.Items.Add(new ComboBoxItem{Content=name});
        Status.Text=engine.Version is string v ? $"ClamAV {v}   ·   "+(engine.HasDefinitions?"Definitions available":"Update signatures before scanning") : "First use   ·   Download the engine, then update signatures";
        if(Elevation.IsElevated){
            Title+="  (Administrator)";Status.Text="Administrator   ·   "+Status.Text;
            EntirePcNote.Text="Running as administrator: Entire PC scans every local fixed drive, including Windows system folders and other users' profiles. Engines, signatures and quarantine are kept in %ProgramData%\\OrbitVirusScanner, writable only by administrators. Files locked by Windows (for example pagefile.sys) are skipped and counted.";
        }
        FindingsGrid.ItemsSource=findings;QuarantineGrid.ItemsSource=quarantined;
        foreach(var q in vault.Load())quarantined.Add(q);
        findings.CollectionChanged+=(_,_)=>RefreshHeader();quarantined.CollectionChanged+=(_,_)=>RefreshHeader();RefreshHeader();
        timer.Tick+=(_,_)=>{Flush();ShowProgress();};timer.Start();
        Closing+=(_,e)=>{if(active!=null){e.Cancel=true;closing=true;active.Cancel();}};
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
    void ShowProgress(){
        var p=progress;
        if(p==null){ProgressPanel.Visibility=Visibility.Collapsed;return;}
        ProgressPanel.Visibility=Visibility.Visible;
        if(p.Current is string current)Status.Text=jobTitle+"   ·   "+current;
        long total=p.Total,done=total>0?Math.Min(p.Scanned,total):p.Scanned;
        var elapsed=DateTime.UtcNow-p.Started;
        var clock=elapsed.TotalHours>=1?elapsed.ToString(@"h\:mm\:ss"):elapsed.ToString(@"m\:ss");
        if(total>0){
            int pct=(int)Math.Min(99,done*100/total);
            Progress.IsIndeterminate=false;Progress.Value=pct;
            string eta="";
            if(pct>=2&&done<total){var left=TimeSpan.FromSeconds(elapsed.TotalSeconds*(total-done)/Math.Max(1,done));eta=left.TotalHours>=1?$" · ~{left:h\\:mm} h left":$" · ~{Math.Max(1,(int)left.TotalMinutes)} min left";}
            ProgressText.Text=$"{pct}%  ·  {done:N0} of {total:N0} files  ·  {clock}{eta}{p.Phase}";
        }else{
            Progress.IsIndeterminate=true;
            ProgressText.Text=$"{done:N0} files  ·  counting…  ·  {clock}{p.Phase}";
        }
    }
    void SetBusy(bool busy){
        foreach(TabItem t in Tabs.Items){
            if(t==FindingsTab){FindingsActions.IsEnabled=!busy;QuarantineActions.IsEnabled=!busy;}
            else if(t.Content is UIElement u)u.IsEnabled=!busy;
        }
        CancelButton.IsEnabled=busy;
    }
    async Task Job(string title,Func<CancellationToken,Task<string>> action){
        if(active!=null)return;
        active=new();SetBusy(true);jobTitle=title;Status.Text=title;Report(title);
        try{Status.Text=await action(active.Token);}
        catch(OperationCanceledException){Status.Text="Cancelled · incomplete results";}
        catch(Exception ex){Status.Text="Operation failed";Report(ex.Message);}
        finally{
            var p=progress;progress=null;
            if(p!=null&&p.Total>0)Report($"Files checked: {Math.Min(p.Scanned,p.Total):N0} of {p.Total:N0}");
            Report(Status.Text);Flush();ShowProgress();active.Dispose();active=null;SetBusy(false);
            if(findings.Count>0&&Status.Text.StartsWith("Detections",StringComparison.Ordinal))Tabs.SelectedItem=FindingsTab;
            if(closing)Close();
        }
    }
    void Cancel(object sender,RoutedEventArgs e)=>active?.Cancel();
    void ClearLog(object sender,RoutedEventArgs e){while(lines.TryDequeue(out _)){}Log.Clear();}
    ScanProgress BeginProgress(IEnumerable<string> targets,bool recursive,CancellationToken ct){
        var p=new ScanProgress();progress=p;
        _=p.Count(targets.ToArray(),recursive,ct).ContinueWith(t=>{if(t.IsFaulted)Report("File count unavailable: "+t.Exception?.GetBaseException().Message);},TaskScheduler.Default);
        return p;
    }

    // ---------- targets ----------
    void PickFile(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFileDialog();if(d.ShowDialog(this)==true){entirePc=false;Target.Text=d.FileName;}}
    void PickFolder(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFolderDialog();if(d.ShowDialog(this)==true){entirePc=false;Target.Text=d.FolderName;}}
    void PickEntirePc(object sender,RoutedEventArgs e){
        var drives=LocalDrives();
        if(drives.Length==0){Report("No local fixed drive is available.");return;}
        entirePc=true;Target.Text="Entire PC  ·  "+string.Join("  ",drives);
    }
    void ScanEntirePc(object sender,RoutedEventArgs e){PickEntirePc(sender,e);if(entirePc)Scan(sender,e);}
    // Every local fixed drive, scanned from its root with the user's own token. Nothing here requests elevation.
    static string[] LocalDrives(){
        var list=new List<string>();
        foreach(var d in DriveInfo.GetDrives()){
            try{if(d.DriveType==DriveType.Fixed&&d.IsReady)list.Add(d.RootDirectory.FullName);}catch(IOException){}catch(UnauthorizedAccessException){}
        }
        return list.ToArray();
    }
    string[] Targets(){
        if(!entirePc)return new[]{SelectedTarget()};
        var drives=LocalDrives();
        return drives.Length>0?drives:throw new IOException("No local fixed drive is available.");
    }
    string SelectedTarget()=>File.Exists(Target.Text)||Directory.Exists(Target.Text)?Target.Text:throw new IOException("Choose a file, a folder or Entire PC first.");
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
        IOException io when io.HResult==unchecked((int)0x80070020)=>"in use by another program — close it and try again",
        FileNotFoundException=>"no longer exists",
        _=>ex.Message};
    async void QuarantineSelected(object sender,RoutedEventArgs e){
        var list=CheckedFindings();if(list.Count==0)return;
        await Job($"Quarantining {list.Count} file(s)…",async ct=>{
            int ok=0;
            foreach(var f in list){
                ct.ThrowIfCancellationRequested();
                try{var q=await vault.Add(f,ct);quarantined.Add(q);findings.Remove(f);ok++;Report("Quarantined: "+f.Path);}
                catch(Exception ex)when(ex is not OperationCanceledException){Report($"Not quarantined: {f.Path} · {Why(ex)}");}
            }
            return ok==list.Count?$"{ok} file(s) quarantined":$"{ok} of {list.Count} file(s) quarantined · review activity";});
    }
    async void DeleteSelected(object sender,RoutedEventArgs e){
        var list=CheckedFindings();if(list.Count==0)return;
        if(MessageBox.Show(this,$"Permanently delete {list.Count} file(s)? This cannot be undone. Quarantine keeps a restorable copy instead.\n\n"+string.Join("\n",list.Take(12).Select(f=>f.Path))+(list.Count>12?"\n…":""),
            "Delete detections",MessageBoxButton.OKCancel,MessageBoxImage.Warning)!=MessageBoxResult.OK)return;
        await Job($"Deleting {list.Count} file(s)…",ct=>{
            int ok=0;
            foreach(var f in list){
                try{
                    if(!File.Exists(f.Path))throw new FileNotFoundException();
                    var a=File.GetAttributes(f.Path);if((a&FileAttributes.ReadOnly)!=0)File.SetAttributes(f.Path,a&~FileAttributes.ReadOnly);
                    File.Delete(f.Path);findings.Remove(f);ok++;Report("Deleted: "+f.Path);
                }catch(Exception ex){Report($"Not deleted: {f.Path} · {Why(ex)}");}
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
        var list=CheckedQuarantine();if(list.Count==0)return;
        if(MessageBox.Show(this,$"Restore {list.Count} file(s) that an engine reported as a threat? Only restore files you trust.",
            "Restore from quarantine",MessageBoxButton.OKCancel,MessageBoxImage.Warning)!=MessageBoxResult.OK)return;
        await Job($"Restoring {list.Count} file(s)…",async ct=>{
            int ok=0;
            foreach(var q in list){
                try{var to=await vault.Restore(q,ct);quarantined.Remove(q);ok++;Report("Restored: "+to);}
                catch(Exception ex)when(ex is not OperationCanceledException){Report($"Not restored: {q.OriginalPath} · {Why(ex)}");}
            }
            return $"{ok} of {list.Count} file(s) restored";});
    }
    async void PurgeSelected(object sender,RoutedEventArgs e){
        var list=CheckedQuarantine();if(list.Count==0)return;
        if(MessageBox.Show(this,$"Permanently delete {list.Count} quarantined file(s)? This cannot be undone.",
            "Delete from quarantine",MessageBoxButton.OKCancel,MessageBoxImage.Warning)!=MessageBoxResult.OK)return;
        await Job("Deleting quarantined files…",ct=>{
            int ok=0;
            foreach(var q in list){try{vault.Delete(q);quarantined.Remove(q);ok++;}catch(Exception ex){Report($"Not deleted: {q.OriginalPath} · {Why(ex)}");}}
            return Task.FromResult($"{ok} quarantined file(s) deleted");});
    }

    // ---------- ClamAV ----------
    async void Install(object sender,RoutedEventArgs e)=>await Job("Checking the official release…",async ct=>{await engine.Install(Report,ct);return $"ClamAV {engine.Version} installed";});
    async void Update(object sender,RoutedEventArgs e)=>await Job("Updating signature databases…",async ct=>{
        var code=await engine.Run("freshclam",new[]{"--config-file="+engine.Config()},Report,ct);
        if(code!=0 || !engine.HasDefinitions)throw new IOException($"FreshClam did not complete the update (exit {code}). See activity above.");
        return "Signature databases ready";});
    static readonly string[] ClamFileResults={": OK",": Empty file",": Excluded",": Symbolic link",": Not supported file type"};
    async void Scan(object sender,RoutedEventArgs e)=>await Job("Scanning with ClamAV…",async ct=>{
        if(!engine.HasDefinitions)throw new IOException("Download the engine and update signatures first.");
        var targets=Targets();
        bool recursive=Recursive.IsChecked==true||entirePc;
        // No --infected: clamscan then prints one result line per file, which drives the percentage.
        var args=new List<string>{"--database="+engine.Database,"--stdout","--scan-archive="+(Archives.IsChecked==true?"yes":"no")};
        if(recursive)args.Add("--recursive");if(Pua.IsChecked==true)args.Add("--detect-pua");if(Encrypted.IsChecked==true)args.Add("--alert-encrypted");
        args.Add("--exclude-dir=System Volume Information$");
        if(entirePc)Report("Entire PC scan with your Windows account: "+string.Join(", ",targets)+". This can take a long time; Cancel stops it.");
        args.AddRange(targets);
        var p=BeginProgress(targets,recursive,ct);
        bool warning=false;int skipped=0,found=0;
        int code=await engine.Run("clamscan",args,line=>{
            if(line.EndsWith(" FOUND",StringComparison.Ordinal)){
                p.Tick();found++;
                int split=line.LastIndexOf(": ",line.Length-6,StringComparison.Ordinal);
                if(split>0)AddFinding("ClamAV",line[(split+2)..^6],line[..split]);
                Report(line);return;
            }
            foreach(var r in ClamFileResults)if(line.EndsWith(r,StringComparison.Ordinal)){p.Tick();p.Current=line[..^r.Length];return;}
            if(IsSkipped(line)){p.Tick();if(++skipped>SkipLinesShown)return;}
            else if(line.Contains("WARNING:",StringComparison.OrdinalIgnoreCase)||line.Contains("ERROR",StringComparison.OrdinalIgnoreCase))warning=true;
            Report(line);},ct);
        if(skipped>SkipLinesShown)Report($"… {skipped-SkipLinesShown:N0} more protected item(s) skipped.");
        if(found>0||code==1)return $"Detections reported ({found}) · review the Findings tab"+Skipped(skipped);
        if(code==0||(code==2&&skipped>0&&!warning))return (warning?"Scan finished with warnings · review coverage":"Scan complete · no detections reported")+Skipped(skipped);
        return $"Scan incomplete · engine exit {code}";});

    // ---------- toolkit ----------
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

    // ---------- YARA ----------
    string SelectedRules()=>File.Exists(RulesPath.Text)?RulesPath.Text:throw new IOException("Choose a trusted YARA rule file first.");
    void PickRules(object sender,RoutedEventArgs e){var d=new Microsoft.Win32.OpenFileDialog{Filter="YARA rules|*.yar;*.yara;*.yarc|All files|*.*"};if(d.ShowDialog(this)==true)RulesPath.Text=d.FileName;}
    async void InstallYara(object sender,RoutedEventArgs e)=>await Job("Installing YARA…",async ct=>{await ExtraTools.InstallYara(ct);return "YARA 4.6.0 ready";});
    static bool IsCompiled(string rules){using var f=File.OpenRead(rules);var head=new byte[4];return f.Read(head)==4&&head.SequenceEqual("YARA"u8.ToArray());}
    const int YaraBatch=2000;
    async void Match(object sender,RoutedEventArgs e)=>await Job("Matching YARA rules…",async ct=>{
        var rules=SelectedRules();var yara=ExtraTools.Tool("yara64");
        if(!File.Exists(yara))throw new FileNotFoundException("Install YARA from its tab first.");
        var targets=Targets();
        var work=Directory.CreateDirectory(Path.Combine(engine.Root,"tmp",Guid.NewGuid().ToString("N"))).FullName;
        try{
            // Compile once, then feed files in batches so the GUI can show real progress.
            var compiled=rules;
            if(!IsCompiled(rules)){
                compiled=Path.Combine(work,"rules.yarc");
                if(await RunExtra("yarac64",new[]{rules,compiled},ct)!=0)throw new IOException("The rule file did not compile. See activity.");
            }
            var p=BeginProgress(targets,true,ct);
            int skipped=0,matches=0,failed=0;
            var list=Path.Combine(work,"files.txt");
            var utf16=new UnicodeEncoding(false,false);
            async Task Run(List<string> batch){
                await File.WriteAllTextAsync(list,string.Join("\r\n",batch)+"\r\n",utf16,ct);
                var rc=await Engine.Execute(yara,engine.Root,new[]{"-C","--scan-list",compiled,list},line=>{
                    if(IsSkipped(line)){if(++skipped<=SkipLinesShown)Report(line);return;}
                    int space=line.IndexOf(' ');
                    if(space>0&&File.Exists(line[(space+1)..])){matches++;AddFinding("YARA",line[..space],line[(space+1)..]);}
                    Report(line);},ct);
                if(rc!=0)failed++;
                p.Add(batch.Count);
                p.Current=batch[^1];
            }
            bool whole=entirePc;
            // Enumerate off the UI thread; Report/AddFinding/progress are thread-safe.
            await Task.Run(async()=>{
                foreach(var target in targets){
                    if(whole)p.Phase="  ·  "+target;
                    var batch=new List<string>(YaraBatch);
                    foreach(var file in ScanProgress.Files(target,true)){
                        batch.Add(file);
                        if(batch.Count==YaraBatch){await Run(batch);batch.Clear();}
                    }
                    if(batch.Count>0)await Run(batch);
                }
            },ct);
            if(skipped>SkipLinesShown)Report($"… {skipped-SkipLinesShown:N0} more protected item(s) skipped.");
            if(failed>0)return $"YARA reported errors in {failed} batch(es) · review activity";
            return (matches>0?$"Detections reported ({matches}) · review the Findings tab":"YARA finished · no rule matches")+Skipped(skipped);
        }finally{try{Directory.Delete(work,true);}catch(IOException){}}});
    async void Compile(object sender,RoutedEventArgs e){
        var d=new Microsoft.Win32.SaveFileDialog{Filter="Compiled rules|*.yarc",DefaultExt=".yarc"};
        if(d.ShowDialog(this)!=true)return;
        await Job("Compiling rules…",async ct=>{
            string temp=d.FileName+"."+Guid.NewGuid().ToString("N")+".tmp";
            try{var rc=await RunExtra("yarac64",new[]{SelectedRules(),temp},ct);if(rc!=0)throw new IOException($"Compiler exit {rc}");File.Move(temp,d.FileName,true);return "Compiled rules saved";}
            finally{File.Delete(temp);}
        });
    }

    // ---------- KicomAV ----------
    async void InstallKicom(object sender,RoutedEventArgs e)=>await Job("Installing KicomAV and verified dependencies…",async ct=>{await ExtraTools.InstallKicom(Report,ct);return "KicomAV 0.41 ready";});
    async void KicomUpdate(object sender,RoutedEventArgs e)=>await Job("Updating KicomAV signatures…",async ct=>{
        var exe=ExtraTools.Tool("k2");
        if(!File.Exists(exe))throw new FileNotFoundException("Install KicomAV from its tab first.");
        bool failed=false;
        var rc=await Engine.Execute(exe,engine.Root,new[]{"--update","--no-color"},line=>{if(line.Contains("fail",StringComparison.OrdinalIgnoreCase)||line.Contains("error",StringComparison.OrdinalIgnoreCase))failed=true;Report(line);},ct);
        return rc==0&&!failed?"KicomAV signatures updated · review activity":"KicomAV update failed · review activity";});
    static readonly Regex KicomHit=new(@"^(?<path>.+?) (?<state>infected|suspect|warning|unknown) : (?<name>.+)$",RegexOptions.Compiled);
    // KicomAV reports archive members as "archive (member)"; act on the archive file itself.
    static string KicomFile(string shown){
        if(File.Exists(shown))return shown;
        for(int i=shown.IndexOf(" (",StringComparison.Ordinal);i>0;i=shown.IndexOf(" (",i+2,StringComparison.Ordinal))
            if(File.Exists(shown[..i]))return shown[..i];
        return shown;
    }
    async void KicomScan(object sender,RoutedEventArgs e)=>await Job("Scanning with KicomAV…",async ct=>{
        var exe=ExtraTools.Tool("k2");
        if(!File.Exists(exe))throw new FileNotFoundException("Install KicomAV from its tab first.");
        var targets=Targets();
        var p=BeginProgress(targets,true,ct);
        int complete=0,skipped=0,found=0;
        foreach(var target in targets){
            ct.ThrowIfCancellationRequested();
            if(entirePc){p.Phase="  ·  "+target;Report("KicomAV · "+target);}
            bool summary=false;
            // KicomAV prints a Python traceback for each folder the account cannot list. Collapse those into one
            // "skipped" line; any other traceback is shown in full.
            List<string>? trace=null;var gate=new object();
            var rc=await Engine.Execute(exe,engine.Root,new[]{"--no-color","-I",target},line=>{lock(gate)KicomLine(line);},ct);
            void KicomLine(string line){
                if(line.StartsWith("Unexpected error during scan",StringComparison.Ordinal)){if(trace!=null)foreach(var t in trace)Report(t);trace=new(){line};return;}
                if(trace!=null){
                    trace.Add(line);
                    if(line.StartsWith("Traceback",StringComparison.Ordinal)||line.StartsWith(" ",StringComparison.Ordinal)||line.Length==0){if(trace.Count<60)return;}
                    else if(IsSkipped(line)){trace=null;if(++skipped<=SkipLinesShown)Report("Skipped (no permission): "+line);return;}
                    foreach(var t in trace)Report(t);trace=null;return;
                }
                if(line.EndsWith(" ok",StringComparison.Ordinal)){p.Tick();p.Current=line[..^3];return;}
                var hit=KicomHit.Match(line);
                if(hit.Success){p.Tick();found++;AddFinding("KicomAV",hit.Groups["name"].Value.Trim(),KicomFile(hit.Groups["path"].Value.Trim()));}
                else if(line.Contains("Infected files",StringComparison.OrdinalIgnoreCase))summary=true;
                else if(IsSkipped(line)){p.Tick();if(++skipped>SkipLinesShown)return;}
                Report(line);}
            if(trace!=null)foreach(var t in trace)Report(t);
            if(rc==0&&summary)complete++;
        }
        if(skipped>SkipLinesShown)Report($"… {skipped-SkipLinesShown:N0} more protected item(s) skipped.");
        if(found>0)return $"Detections reported ({found}) · review the Findings tab"+Skipped(skipped);
        return complete==targets.Length?"KicomAV scan finished · no detections reported"+Skipped(skipped):"KicomAV scan incomplete · review activity";});

    // ---------- misc ----------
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
            Engine.ToolEnvironment(process,engine.Root);
            foreach(var arg in args)process.ArgumentList.Add(arg);
            using var launched=Process.Start(process);
            Report(name+" launched under your Windows account.");
        }catch(Exception ex){Report(ex.Message);}
    }
    void OpenData(object sender,RoutedEventArgs e)=>Open(engine.Root);
    void ToolsFolder(object sender,RoutedEventArgs e){if(engine.Version is string v)Open(Path.Combine(engine.Root,"engines",v));else Report("Download the engine first.");}
    void Manual(object sender,RoutedEventArgs e)=>Open("https://docs.clamav.net/");
}
