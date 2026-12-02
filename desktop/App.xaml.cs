using System;
using System.Windows;
using ServiceController = System.ServiceProcess.ServiceController;
using ServiceControllerStatus = System.ServiceProcess.ServiceControllerStatus;

namespace RDP2FA;

public partial class App : System.Windows.Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Length == 1 && String.Equals(e.Args[0], "--start-service", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using (var service = new ServiceController("2FA-RDP-Service"))
                {
                    if (service.Status != ServiceControllerStatus.Running)
                        service.Start();
                    service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                }
                Shutdown(0);
            }
            catch
            {
                Shutdown(1);
            }
            return;
        }

        base.OnStartup(e);
    }
}
