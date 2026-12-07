namespace ItInv.Agent.Service;

/// <summary>
/// "--remove-agent": run by the installer (as SYSTEM) when the product is uninstalled, never on an upgrade.
/// The installed agent removes itself (its scheduled tasks, App / web control rules, browser values, folder),
/// then the service's own folder goes. It always ends with 0 so a problem here never blocks the uninstall;
/// what happened is written to the Windows event log by the agent and to the installer's log.
/// </summary>
public static class RemoveAgent
{
    public static int Run()
    {
        try
        {
            var agent = Engine.Find();
            if (agent is not null)
            {
                Console.WriteLine($"Removing the agent in {agent.Dir}");
                var r = Engine.RunAsync(agent.Script, ["-Uninstall", "-Quiet", "-NoPause"], TimeSpan.FromMinutes(5), CancellationToken.None).GetAwaiter().GetResult();
                Console.WriteLine($"Agent uninstall: exit {r.ExitCode}{(r.TimedOut ? " (timed out)" : "")}");
                Console.WriteLine(r.Output);
            }
            else Console.WriteLine("No installed agent found.");
            if (Directory.Exists(Paths.DataDir)) Directory.Delete(Paths.DataDir, recursive: true);
        }
        catch (Exception e) { Console.WriteLine("Remove agent: " + e); }
        return 0;
    }
}
