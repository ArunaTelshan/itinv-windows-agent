// P0 spike: a Windows service (LocalSystem) with a local named-pipe server for the desktop app.
// It does not talk to any inventory server.
using ItInv.P0.Service;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "ItInvAgentP0");
builder.Services.AddHostedService<PipeServer>();
builder.Build().Run();
