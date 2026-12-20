# Privacy statement

This program does not transfer any information to the authors of this project or to any other party, except the
IT Inventory server chosen by the organisation that installs it (the `SERVERURL` given at installation, and the
addresses that server lists).

What the agent sends to that server, and what it does on the PC, is decided by that organisation. It includes:
- the PC's hardware, Windows version and settings, installed software, health and security state;
- the names of the Windows accounts that use the PC;
- when the organisation switches the features on: the PC's Windows location, blocked programs and devices, and
  blocked websites.

During a remote support session, the PC's screen and the chat are sent to the technician who started the session: through
that server, or directly to the technician's browser when the organisation allows direct connections. To set up a direct
connection, the PC tells the browser its network addresses, and asks an address finder (a STUN server) or a relay
(a TURN server) chosen by the organisation for its public address. Such a server sees the PC's internet address, and a
relay passes the session on encrypted, so it cannot read it.

It does not read documents, files, e-mail, browsing history or passwords. Local administrator passwords that the
agent manages for the organisation are sent only to that server, and never written to disk or to the agent's log.

Questions about the data an organisation keeps should go to that organisation's IT department.
