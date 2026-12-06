# IT Inventory Windows agent

The Windows device agent for IT Inventory: a Windows service, a desktop app for the person using the PC, and an MSI
installer. Licensed under the Apache License 2.0.

> **Status: early work (P0 checks).** Nothing here is ready for use yet. The `spike/p0` folder holds small test
> builds used to check the technology (service, named-pipe security, WinUI 3 app, MSI). They do not connect to any
> server.

## What it will do
- **Service** (runs as SYSTEM): keeps the device's settings in line with the policies IT sets in the inventory, and
  runs a short list of fixed maintenance tools for the person using the PC.
- **Desktop app**: shows this device and who it belongs to, its health and the policies that apply, with
  *Sync now*, help, and the tools IT switched on (for example clearing temporary files or restarting the print
  spooler), without giving the person administrator rights.
- **MSI**: for deployment with Group Policy, Intune or any software deployment tool.

## Privacy
The agent sends information only to the IT Inventory server chosen by the organisation that installs it.

## Building
GitHub Actions builds everything (see `.github/workflows`). The P0 build produces test MSIs as workflow artifacts.

## Licence
Apache License 2.0, see [LICENSE](LICENSE).
