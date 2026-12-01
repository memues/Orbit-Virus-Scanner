using System;
using System.Threading;
using System.Windows;
namespace Orbit;
internal static class Program {
    [STAThread] static void Main(){
        using var instance=new Mutex(true,@"Local\OrbitVirusScanner-1",out bool first);
        if(!first){MessageBox.Show("Orbit Virus Scanner is already running.");return;}
        new Application().Run(new MainWindow());
    }
}
