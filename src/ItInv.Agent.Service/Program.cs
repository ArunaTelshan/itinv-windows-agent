// IT Inventory Agent: the Windows service (LocalSystem).
// It installs and looks after the PowerShell engine (engine/agent-template.ps1) and answers the
// desktop app on a local named pipe. The engine does the device work; the service never runs
// code or commands it was sent.
using ItInv.Agent.Service;
using Microsoft.Extensions.Logging.EventLog;

// The installer runs "--remove-agent" when the product is uninstalled (not on an upgrade).
if (args.Contains("--remove-agent", StringComparer.OrdinalIgnoreCase))
{
    return RemoveAgent.Run();
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = Paths.ServiceName);
builder.Logging.AddFilter<EventLogLoggerProvider>("ItInv", LogLevel.Information);   // Event Viewer > Application
builder.Services.AddSingleton<EngineHost>();
builder.Services.AddSingleton<Tools>().AddSingleton<Details>().AddSingleton<RemoteHost>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<EngineHost>());
builder.Services.AddHostedService<Supervisor>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<RemoteHost>());
builder.Services.AddHostedService<PipeServer>();
builder.Build().Run();
return 0;
