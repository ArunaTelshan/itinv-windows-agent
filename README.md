# IT Inventory Windows agent

The Windows device agent for IT Inventory: a Windows service, the PowerShell engine that does the device work, a
desktop app for the person using the PC, and an MSI installer. Licensed under the Apache License 2.0.

> **Status: early releases.** The MSI installs the service, the engine and the desktop app. Builds are not code-signed yet
> (see [Code signing policy](CODE_SIGNING_POLICY.md)).

## What is in it
| Part | Folder | What it does |
|---|---|---|
| Engine | `engine/` | `agent-template.ps1`: the device agent (Windows PowerShell 5.1). It reports the PC's hardware, software and health to the organisation's inventory server, and applies the policies IT sets there (settings, software, local admin password, app and device control, web control). `agent-template.sig.json` is the publisher's signature over it. |
| Service | `src/ItInv.Agent.Service` | Runs as SYSTEM. Installs the engine on first start, runs its check-ins and keeps its live channel and web filter running (the engine's own scheduled tasks stay as the fallback), and answers the desktop app on a local named pipe with a short list of fixed commands. |
| Installer | `installer/` | WiX MSI for x64 and arm64. |
| Desktop app | `src/ItInv.Agent.App` | WinUI 3, runs as the signed-in person. Shows this PC as the inventory knows it (asset tag, model, who it is assigned to), the IT controls on it, a quick health check and how to reach IT, with *Sync now*. On a PC without the agent, an administrator can connect it here (server address and enrolment token). It only talks to the local service; it never goes on the network itself. |

## Installing
```
msiexec /i itinv-agent-<version>-x64.msi /qn SERVERURL=https://inventory.example.com/ ENROLLTOKEN=<token>
```
- `SERVERURL`: the inventory server (several addresses may be separated by `;`).
- `ENROLLTOKEN`: the enrolment token from the inventory's agent install page. It only lets a PC ask to join;
  depending on the server's settings the PC is matched to its asset or waits for IT's approval.

The installer stores both values for the service, which moves them at once into its own folder
(`C:\ProgramData\IT Inventory Agent Service`, SYSTEM and administrators only). On first start the service runs the
engine's setup: it fetches the current agent from the server, checks the publisher's signature with the keys built
into the engine, and installs it. A PC that already has the agent keeps it as it is.

Works with Group Policy, Intune, or any software deployment tool. Upgrades need no properties.

**Uninstall** removes the service, the agent, its scheduled tasks and every setting it applied. Add `KEEPAGENT=1`
to remove only the service.

## How the code is trusted
- The engine replaces itself only with code signed by the publisher's own keys (listed in `agent-template.ps1`,
  never held by the inventory server), and only with a newer version. The server only provides addresses and names,
  which the engine fills in itself as data.
- The service runs only the engine that came with the installation, or an agent installed in a folder that only
  SYSTEM and administrators can change. It never runs a command, script or path sent by a client.
- The named pipe accepts only local, interactive callers. Windows tells the service who is calling (from the
  calling program's own account); the request can't claim to be someone else.
- Connecting a PC to a server (the app's *Connect this PC*) is accepted only from an elevated administrator and only
  while no agent is installed, because the server an agent reports to manages the PC.
- The app trusts the pipe only when it is owned by SYSTEM and served by the service's own process.

## Building
GitHub Actions builds everything (`.github/workflows/build.yml`): the service and the app with Native AOT, and the MSI for x64
and arm64. A tag `vX.Y.Z` publishes a release with both MSIs and `SHA256SUMS.txt`. The workflow also checks that
`engine/agent-template.ps1` matches its signature. A new engine is copied in with `tools/sync-engine.ps1`.

## Privacy
See [PRIVACY.md](PRIVACY.md). In short: the agent sends information only to the inventory server chosen by the
organisation that installs it. Nothing goes to the authors of this project.

## Licence
Apache License 2.0, see [LICENSE](LICENSE).
