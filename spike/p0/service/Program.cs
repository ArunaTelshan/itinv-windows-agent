// P0 spike: a Windows service (LocalSystem) with a local named-pipe server for the desktop app.
// It does not talk to any inventory server.
using ItInv.P0.Service;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "ItInvAgentP0");
// P0: every pipe call goes to the Application event log (source ItInvAgentP0), not only warnings
builder.Logging.AddFilter<Microsoft.Extensions.Logging.EventLog.EventLogLoggerProvider>("ItInv", LogLevel.Information);
builder.Services.AddHostedService<PipeServer>();
builder.Build().Run();
