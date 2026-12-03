using System;
using System.Threading;
using System.Windows;
namespace Orbit;
internal static class Program {
    // One window per edition: two instances would race on the same quarantine index and engine folders.
#if TESTINSTANCE
    const string Name=@"Local\OrbitVirusScanner-1-test";
#else
    const string Name=@"Local\OrbitVirusScanner-1";
#endif
    [STAThread] static void Main(){
        using var instance=new Mutex(true,Name,out bool first);
        using var show=new EventWaitHandle(false,EventResetMode.AutoReset,Name+"-show");
        // A second launch brings the open window to the front instead of showing an error.
        if(!first){show.Set();return;}
        var app=new Application();
        var window=new MainWindow();
        var wait=ThreadPool.RegisterWaitForSingleObject(show,(_,_)=>window.Dispatcher.BeginInvoke(()=>{
            if(window.WindowState==WindowState.Minimized)window.WindowState=WindowState.Normal;
            window.Activate();window.Topmost=true;window.Topmost=false;}),null,-1,false);
        app.Run(window);
        wait.Unregister(null);
    }
}
