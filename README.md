<p align="center">
  <img src="docs/icon.png" width="96" alt="">
</p>

<h1 align="center">Linkglass</h1>

<p align="center">
  <b>Your UniFi network in a Windows app.</b><br>
  Every device, port, client, Wi-Fi channel, address and firewall policy,<br>
  read live from your own console and drawn by your graphics card, in HDR.<br>
  One small exe, nothing to install, and read-only until you allow changes.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows11&logoColor=white" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/C%2B%2B20-Win32%20%2B%20Direct2D-00599C?logo=cplusplus&logoColor=white" alt="C++20, Win32 and Direct2D">
  <img src="https://img.shields.io/badge/single%20exe-under%206%20MB-00D5FF" alt="Single exe under 6 MB">
  <img src="https://img.shields.io/badge/licence-MIT-6DFF45" alt="MIT licence">
</p>

<p align="center">
  <img src="docs/screenshot.png" alt="The Overview: the internet line's traffic on top, below it a drawing of the gateway, three switches and three access points with every port and cable, the clients of each access point placed by signal strength, and a list of clients with their speeds on the right.">
</p>

<p align="center"><sub>Rendered by the app itself in <code>--demo</code> mode: an invented house, invented traffic.</sub></p>

<p align="center"><sub>For UniFi networks. Not made by, affiliated with or endorsed by Ubiquiti Inc.</sub></p>

## Why it exists

The console's own web interface is good, and it is a heavy page: it needs a
browser, takes a while to load, and signs you out while you are looking at it.
Linkglass asks the same console the same questions and draws the answers
itself. It is there in about a second and stays signed in, so it can be left
open next to your work all day.

- **Live.** The internet line, the gateway's ports and each network are measured
  every second, clients every two. Switches and access points report to the
  console about twice a minute, and the app says how old their figures are.
- **Drawn the way it is wired.** The Overview has every device with its ports in
  the order they have on the real thing, and the cables between them. Point at a
  client and its whole way to the internet lights up, with the slowest cable on
  that way named.
- **It notices what got worse.** A cable that ran at 1 Gbps last week and runs at
  100 Mbps today, errors that keep coming in on a port, two access points
  sharing a channel, a client at the edge of the Wi-Fi.
- **It remembers.** Which client connected, left or roamed, which device
  restarted, when the internet was down. What it can still find out about the time
  it was closed is filled in when it opens. For anything older it asks the console,
  which knows where a client was connected in the last 90 days, how busy the Wi-Fi was
  in the last 60, and who changed which setting.
- **It tells you when something breaks.** While it runs, Windows shows a notification
  when the internet or a device goes down, a link gets slower or a threat was blocked.
  You choose which.
- **It shows where the traffic went.** Usage by client and app for as long as the
  console keeps it, up to 90 days, and the console's log of connections: who opened
  them, where they went, and which policy allowed or blocked them.
- **It shows what was blocked and why.** Every attempt in that log is listed with the
  policy, filter or signature that stopped it. If it was something you need, you can
  allow it from the same page.
- **It can change things when you want it to.** Block a client or limit its speed, edit
  firewall policies, port forwards, DNS records and content filters, change the settings
  of a port, an access point or a Wi-Fi network, restart a device, install its new
  firmware, and run a speed test. This is off until you allow it, and you confirm every
  change. See [How it talks to your console](#how-it-talks-to-your-console).

## See it in ten seconds

```powershell
.\linkglass.exe --demo
```

opens an invented house with a gateway, three switches, three access points and
41 clients. Nothing is read from any network, and your own console stays set up
the way it was.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshot-switch.png" alt="A 24-port switch: its front panel with every port coloured by speed, traffic over its uplink, and a list of the connected devices"></td>
    <td width="50%"><img src="docs/screenshot-wifi.png" alt="The Wi-Fi page: the channels of three access points and those of neighbouring networks, channel utilisation for each radio, and the clients with the weakest signal"></td>
  </tr>
  <tr>
    <td align="center"><sub>Ports, link speeds and traffic of a switch</sub></td>
    <td align="center"><sub>Wi-Fi channels and channel utilisation</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-flows.png" alt="The Flows page: top clients, destinations and blocking policies above a list of connections, with the details of one of them on the right"></td>
    <td width="50%"><img src="docs/screenshot-traffic.png" alt="The Traffic page: usage per hour as bars, a table of clients with their top app, download and upload, and a list of apps on the right"></td>
  </tr>
  <tr>
    <td align="center"><sub>Flows: every connection the console has logged</sub></td>
    <td align="center"><sub>Traffic history by client and app</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-history.png" alt="The connection history of a phone: its signal over the last seven days, the access point it was connected to at each time, a list of its sessions, and on the right how it roamed during one of them"></td>
    <td width="50%"><img src="docs/screenshot-wifi-history.png" alt="Wi-Fi history: the channel utilisation of every radio over the last seven days with the channel it was on, a list of clients with their retries, the signal between the access points, and the channel changes"></td>
  </tr>
  <tr>
    <td align="center"><sub>Connection and roaming history of a client</sub></td>
    <td align="center"><sub>Wi-Fi history of every radio</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-blocked.png" alt="The Blocked page: how much was blocked for which reason, a list of the attempts, and on the right the details of one of them with buttons to exclude the address, suppress the signature or block the source"></td>
    <td width="50%"><img src="docs/screenshot-neighbours.png" alt="A table of the Wi-Fi networks nearby with their channel, width, manufacturer, security and signal, and the details of one of them on the right"></td>
  </tr>
  <tr>
    <td align="center"><sub>Blocked traffic and the reason for it</sub></td>
    <td align="center"><sub>Neighbouring Wi-Fi networks</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-firewall.png" alt="The Firewall page: a matrix of zones, the policies between two of them in order, and a simulated connection with the policy that decides it"></td>
    <td width="50%"><img src="docs/screenshot-networks.png" alt="The Networks page: four networks with their address ranges, and a map of every address in one of them"></td>
  </tr>
  <tr>
    <td align="center"><sub>Zone matrix, policies and connection test</sub></td>
    <td align="center"><sub>Networks and their IP addresses</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-policy.png" alt="Editing a firewall policy: its name, action and protocol, source and destination, connection state and schedule, and below them what it does in one sentence"></td>
    <td width="50%"><img src="docs/screenshot-port.png" alt="The settings of a switch port: name, status, native network, tagged VLANs, PoE and link speed, and below them what the change means for the TV on that port"></td>
  </tr>
  <tr>
    <td align="center"><sub>Editing a firewall policy</sub></td>
    <td align="center"><sub>Settings of a port</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-ports.png" alt="The Ports page: a table of the active ports of the gateway and all switches with the connected device, network, link speed, PoE power, traffic and errors"></td>
    <td width="50%"><img src="docs/screenshot-audit.png" alt="The audit: a list of who changed which setting, with the values before and after, and on the right how often each admin and setting appears"></td>
  </tr>
  <tr>
    <td align="center"><sub>The ports of all devices in one table</sub></td>
    <td align="center"><sub>Audit: who changed what, before and after</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-client.png" alt="The Clients page: a table of everything that is connected, and on the right a tablet with its traffic, its settings such as speed limit, fixed IP and note, and its top apps"></td>
    <td width="50%"><img src="docs/screenshot-rules.png" alt="The blocking rules: every policy, filter and protection that blocks something in one table, and on the right a content filter with its networks and categories, region blocking and intrusion prevention"></td>
  </tr>
  <tr>
    <td align="center"><sub>A client's traffic, settings and apps</sub></td>
    <td align="center"><sub>Everything that blocks, with content filters and region blocking</sub></td>
  </tr>
</table>

## Get started

**1. Get it.** Download `linkglass.exe` from the
[latest release](https://github.com/FutureConfig/linkglass/releases/latest). That
one file is the whole program. Put it in a folder you can write to, and it can
[update itself](#updates) later.

The exe is not code-signed yet, so Windows SmartScreen will warn the first time
you run it (*More info*, then *Run anyway*). If you would rather not trust a
download, build it yourself: with the MSVC C++ build tools (Visual Studio 2022
or the standalone Build Tools) and a Windows 10/11 SDK installed,

```powershell
git clone https://github.com/FutureConfig/linkglass.git
cd linkglass
.\build.cmd
```

produces `build\linkglass.exe`.

**2. Make a key.** In UniFi Network, go to **Settings**, **Control Plane**,
**Integrations** and choose **Create API key**.

**3. Open the app.** It looks for a console at this PC's gateway and shows what it
found. Paste the key and it is in. If your console is somewhere else, type its
address.

It needs a console that runs UniFi OS and is reachable from this PC: a gateway
such as a Dream Machine or a Cloud Gateway, or a Cloud Key. So far it has been
tested on Windows 11 with UniFi Network 11.2; making changes has only been tested
against a simulated console. Windows 10 should do as well, but hasn't been tried.
Older versions of UniFi Network that can make an API key should work, with some
panels left empty.

## The pages

- **Overview**: the internet connection, the devices and the links between them,
  the busiest clients, recent events, and a health list that names what is worth a
  look.
- **A device**: a gateway or switch with its front panel, coloured by speed,
  network, PoE or traffic. Pick one port or hold Ctrl for several, and the graph
  and the details follow, with the MAC addresses behind the port and what was plugged
  in there before. SFP modules have a list of their own, with the type and, for
  optical ones, transmit and receive power, temperature, bias current and voltage. An
  access point shows its radios, their channel utilisation and its clients. You can
  restart or rename the device, let its LED flash to find it, turn off the LED of an
  access point, power-cycle a PoE port and run a speed test from here. For each port you
  can edit the name, native network, tagged VLANs, PoE and link speed or turn it off, and
  for each radio the channel, width, transmit power and minimum RSSI. If the console has
  new firmware for the device you can install it, and go back to the previous version as
  long as the console keeps that.
- **Clients**: everything that is connected, what left in the last day, what is
  blocked, and older ones that only the console still knows. Filter by any part of a
  name, address, manufacturer or location. Each client has its traffic, live or for up
  to 30 days, its top apps, how long it was on each access point, its network path with
  the latency of every hop, and its events. Its connection history goes back up to 90
  days: every session with signal, roaming and traffic. You can rename it, add a note,
  change its device type, give it a fixed IP and a local DNS name, limit its Wi-Fi
  speed, keep it on one access point, reconnect it, and block it from the network or
  only from the internet. This PC can ping it and wake it with Wake-on-LAN. The console
  forgets an old one if you remove it here.
- **Wi-Fi**: your channels and the neighbouring ones in one picture, with advice on
  where there is more room; channel utilisation for every radio; the weakest
  signals; failed connection attempts; and your Wi-Fi networks, which you can turn on
  and off and give a new password, other security or a schedule. A second tab lists
  every network your access points have heard in the last 30 days, with its channel,
  manufacturer, security and signal. Mark the ones you know, and new ones stand out. The
  third tab has the utilisation and interference measured on every channel, and starts a
  new scan: a quick one of one band, or a full one, which disconnects the access point's
  clients for 5 to 10 minutes. The History tab shows utilisation, retries, signal and
  traffic of every radio for up to 60 days together with the channels it was on, how well
  the access points hear each other, and every channel change.
- **Ports**: the ports of all switches in one table, the spanning tree with its root
  bridge and a warning when every switch has the same priority, and a list of what was
  plugged in and unplugged.
- **Networks**: VLANs, address ranges and a map of every IP address: in use,
  offline, free or reserved. The other tabs have the DHCP leases, with the time each
  one expires, the local DNS records, which you can add, edit and delete, and the
  gateway's routing table with the policy-based routes and a switch for each.
- **Firewall**: which zone can reach which, every policy in the order it is
  evaluated, policies that can never match, and a connection test that says which
  policy would decide, and whether one stops the replies. No traffic is sent for that; it
  goes by the policies. You can add policies of your own, edit, move, disable and delete
  them, and switch syslog and flow logging for any policy. The question before a change
  names the networks that would lose their addresses, DNS or internet access, and warns
  you if something becomes reachable from the internet. Port forwards are listed with the
  data they received, and you can add, edit, disable and delete them.
- **Blocked**: the traffic that was stopped, by reason, client and policy, with
  attempts on a forwarded port marked. From there you can allow what a policy blocked,
  exclude an address from intrusion prevention or suppress a signature. Policies that
  block without flow logging are listed as well, because their traffic is missing from
  the log. The Rules tab has everything that blocks in one table: policies, blocked
  clients, intrusion prevention, region blocking and content filters. Region blocking
  and content filters, which also block ads, can be edited there. If a filter stopped a
  website you need, you can allow its domain from the list of blocked traffic.
- **Logs**: Events has everything Linkglass noticed itself, by day, including the
  changes you made from here. System Log is the console's own log, which you can search
  and filter by severity, type and client. Audit lists who changed a setting, when and
  from which address, with the value before and after.
- **Flows**: the connections the console has logged, new ones as they come in. Each
  has its source and destination, the app, the policy that allowed or blocked it,
  its risk and the amount of data. Filter by name, address, domain, client, country,
  service or port. The figures above the list cover the last hour, day, week or
  month. You can block the address, domain, app or country of a flow, for one client
  or all of them, at any time or only at certain hours.
- **Traffic**: usage over 24 hours, 7, 30 or 90 days, for everybody or one client,
  with the share of each app. Data Usage adds up each internet connection by day and
  month.

Every table can be saved as a CSV file, with the button at its top right.

**Ctrl+K** finds any device, client, port, network, address or DNS record from anywhere.
**Ctrl+F** goes to the filter on a page that has one, **Ctrl+1** to **Ctrl+0** open
the pages, and **Esc** goes back.

## How it talks to your console

- **Reading and changing are kept apart.** Everything you see comes through
  `HttpsReader` in [`shared/http.cpp`](shared/http.cpp). It sends `GET`, and a `POST`
  to four addresses that only look something up but want the filter in the body: the
  log of flows, the system log, its totals, and the MAC addresses behind a port.
  Changes go through `HttpsWriter`, and only four files send any:
  [`src/change.cpp`](src/change.cpp), [`src/items.cpp`](src/items.cpp),
  [`src/policies.cpp`](src/policies.cpp) and [`src/settings.cpp`](src/settings.cpp).
- **You confirm every change.** The app is read-only until you allow changes, which
  you can do in Settings or when you make the first one. Another console starts out
  read-only again. Before a change is sent you see what it does, such as how many
  clients lose their connection, and whether this PC is one of them. It is sent once,
  and only if the console still has what you were shown. Then the app checks the
  console's own data and tells you whether the change was applied. A restart, a power
  cycle or a reconnect doesn't show there, so for those it only says that the console
  accepted the request.
- **Some changes go through UniFi's published API.** That covers restarting a device,
  power-cycling a PoE port, adding, editing, moving, disabling and deleting firewall
  policies, switching syslog and flow logging for any policy, and editing DNS records.
  Blocking a client from the internet creates a policy named after it, for the firewall
  zone the client is in, and allowing it again deletes that policy. If you have edited the
  policy, the app leaves it alone.
- **Allowing and blocking traffic creates policies you can see.** Each one has
  "(Linkglass)" at the end of its name and goes to the top of the custom policies for
  its two zones, so that it is evaluated before the others. You can edit or delete it
  like any other custom policy, on the Firewall page or in the Rules tab of the Blocked
  page.
- **Settings are changed one at a time, and the rest is compared.** UniFi stores the
  settings of all ports of a switch as one list, and those of the radios of an access
  point as another. The app fetches the list right before the change, replaces only what
  you edited, and compares the list again afterwards. If anything else is different then,
  it says what.
- **It won't cut itself off.** Linkglass refuses to block the PC it runs on, or the
  client the console runs on if that isn't the gateway. It also refuses a firewall change
  after which this PC couldn't reach the console, even if that is only at some hours of the
  week, and one where it can't be sure because a policy depends on something it can't check.
  The ports that connect this PC and the console to the network can only be renamed.
- **The others go through the API behind UniFi's own web interface.** The published one
  has nothing for the settings of a client, port or radio, the name and LED of a device,
  firmware, scans, speed tests, port forwards, policy-based routes, content filters, region
  blocking or the exclusions of intrusion prevention, and changing a Wi-Fi network through
  it can reset some of the network's advanced settings. The other API is undocumented, so a
  UniFi update can break these changes. If the console refuses one, you see its error.
- **Straight to the console, on your own network.** No cloud, no account, no usage
  statistics. Besides the console, the app only connects to GitHub, for
  [new versions](#updates) of itself, and you can turn that off. A ping or a Wake-on-LAN
  packet goes to a client directly, when you ask for it.
- **It knows your console again.** Most consoles sign their own certificate, so
  Windows can't vouch for them. The app shows the certificate's fingerprint when
  you connect, remembers it, and checks it on every request before anything is
  sent. If something with another certificate answers at that address, it gets
  nothing, and the app tells you and asks. A certificate that Windows trusts for
  that address, such as one from Let's Encrypt, can be renewed without a question.
- **The key stays yours.** Windows encrypts it for your account on this PC. It is
  only sent to the console with the remembered certificate.
- **Secrets are left alone.** Some of the console's answers have Wi-Fi passwords and
  device keys in them. The app skips those fields and never stores an answer, so it
  can't show, keep or log them. The exception is a Wi-Fi password you change here: the
  new one is sent once, compared with the one the console has afterwards, and then
  overwritten in the app's memory. The old one is never shown. When a password was
  changed, the audit says so and leaves out both values.
- **What it reads is the same data the web interface uses**, which goes further than
  UniFi's published API. That part is undocumented and can change with a UniFi
  update. If something is missing after one, the panel concerned says so and the
  rest carries on.

What it keeps, in `%LOCALAPPDATA%\Linkglass`: `settings.json` with the console's
name and address, its certificate's fingerprint, the encrypted key, whether changes
are allowed, which notifications you want, whether to check for updates and how you
left the window; one `events-….jsonl` for each console with what happened in the last 30
days and how fast each cable ran, as text; one `around-….json` for each console with the
hardware addresses of the neighbouring Wi-Fi networks, when each was first heard and
which ones you marked as known; and a small log of the app's own errors. Delete any of
them to start that one afresh.

Windows only shows notifications from an app it can name. So the first one also puts an
`icon.png` in that folder, and the app's name and icon in the registry under
`HKEY_CURRENT_USER\Software\Classes\AppUserModelId\FutureConfig.Linkglass`.

## Pictures you can share

```powershell
.\linkglass.exe --mask
```

shows your own network with stand-ins for what tells whose it is: the names of
devices, clients, networks and providers, hardware addresses, serial numbers,
public addresses, and the domains and countries among the flows. They are replaced
before anything is drawn, the same thing gets the same stand-in everywhere, and a
new set is made each time the app opens. Makers, models, app names, port numbers
and the last part of private addresses stay as they are. Changes aren't available
in this mode.

## Updates

Once a network is open, and once a day after that, Linkglass asks GitHub for the latest
release of this repository. If there is no answer, it tries again half an hour later. The
request has the app's name and version in it and nothing about you or your network, though
GitHub sees the address it comes from, as it does for any visitor. If there is a newer
version, a bar along the bottom of the window offers it. **What's New** opens its release
notes, and **Not Now** puts the bar away until the next check.

Nothing is downloaded until you click **Install Update**. Then Linkglass

1. asks GitHub again, in case there is another release by now;
2. downloads that release's `linkglass.exe` and the checksum published with it;
3. checks that the file has the size GitHub lists, that checksum, and the right version
   inside it;
4. puts the new file in place of the running one and restarts. While the old copy still
   runs, its file is called `linkglass.exe.old-version`. The new copy then deletes it.

**Cancel** stops the download. Your settings, the key and the history stay as they are. If
you are in the middle of something, such as a change or saving a file, the restart waits
until it is finished. If one of these checks fails, nothing is replaced and the bar says
why. If the new version can't be started, or crashes right away, the old one goes back to
its place.

The checksum tells you that the download arrived the way it was published. It comes from
the same place as the app, so it wouldn't help if somebody took over this repository.

A copy in a folder it can't write to, such as Program Files, shows the download page
instead of installing, and so does one in the `build` folder it was built in. Version
0.3.0 and older can't update themselves: download the latest release once by hand.

**Settings** has a checkbox for the automatic check, and links to check now and to see all
releases. With the checkbox off, Linkglass only asks GitHub when you click **Check Now** or
**Install Update**. The same goes for `--demo` and `--mask`.

## What it doesn't do yet

- Change everything the web interface can. New networks and Wi-Fi networks, internet
  connections, VPNs, port profiles, link aggregation, and updates for several devices at
  once or at night are still set up there.
- More than one site on a console, or more than one console at a time.
- Work away from home without a VPN to it.
- Protect, Talk, Access and the other UniFi applications.

## Building and layout

```powershell
.\build.cmd            # build\linkglass.exe
.\build.cmd dev        # build\linkglass-dev.exe, which leaves a running one alone
.\build.cmd test       # builds and runs the tests, which need no network
.\build.cmd release    # and build\linkglass-<version>-win-x64.zip
```

No third-party code: only what comes with Windows and its SDK.

Except for `dev`, each build of the app also writes its checksum to
`build\linkglass.exe.sha256`. A release needs `linkglass.exe` and that file under exactly
these names and a tag such as `v0.4.0`, because that is what an update looks for.

| File | Role |
|---|---|
| `shared/` | The part that isn't about networks, grown out of [Farsight](https://github.com/FutureConfig/farsight) and [Heirloom](https://github.com/FutureConfig/heirloom) and meant for all three: text, files, JSON and encryption (`util`), the reader and the writer with their certificate check (`http`), updates (`update`), and the Direct2D interface on an HDR swap chain (`ui`, `draw`) |
| `src/read.cpp`, `src/model.h` | From the console's answers to a picture of the network |
| `src/live.*` | Asks the console, each part as often as it changes; keeps the last hours; notices what happened |
| `src/past.*` | Usage by client and app, and the log of flows, fetched as far back as a page needs them |
| `src/record.*` | The other histories the console keeps: Wi-Fi, connections, ports, data usage, its log and the audit |
| `src/change.*`, `src/items.cpp`, `src/policies.cpp`, `src/settings.cpp` | Everything that changes something: what it is called, what it affects, what is sent, and whether it worked. `items` has port forwards, DNS records, policy-based routes, content filters and region blocking, `policies` the firewall, and `settings` ports, radios, Wi-Fi networks and firmware; `send.h` is what they share |
| `src/reach.*` | Ping and Wake-on-LAN, which this PC does without the console |
| `src/rules.*` | Reads the firewall the way the gateway does, for the connection test |
| `src/blocks.*` | What was blocked and by what, and the policy or exclusion that would change that |
| `src/air.*` | The neighbouring Wi-Fi networks: since when they are there, and which channels they share with yours |
| `src/health.*` | What is worth a look |
| `src/mask.cpp` | The stand-ins behind `--mask` |
| `src/demo*` | The invented house behind `--demo`: it answers like a console, so all the rest runs as usual |
| `src/pages/` | One file for each page or tab, plus the frame around them (`chrome`), the first connection (`connect`), the boxes for editing something (`forms`, `policy`, `setups`), shared pieces (`parts`, `trends`), notifications (`notify`), the bar for updates (`updates`) and CSV files (`export`) |
| `src/main.cpp` | The window, the drawing thread and the settings |
| `src/version.h` | The app's name and version, and the repository its updates come from |
| `tests/tests.cpp` | Everything that works without a window |

For trying things out:

- `--env <file>` takes the address and the key from a file with `UNIFI_HOST=` and
  `UNIFI_API_KEY=` lines, and stores nothing. It trusts whatever certificate it
  meets there, so use it on a network you trust.
- `--size 1440x900` sets the size of the window's inside.
- `--script "wait 2; view wifi; shot wifi.png; quit"` plays steps into the window
  while it stays behind the others. The pictures here are made that way. Such a run
  starts without your settings and leaves none behind; `--keep` makes it use them. It
  doesn't ask GitHub for anything either.
- `--updates http://127.0.0.1:8080` asks a server on this PC instead of GitHub, for
  trying out an update. It has to answer the same paths.

## Licence

MIT. See [LICENSE](LICENSE).

UniFi and Ubiquiti are trademarks of Ubiquiti Inc., used here only to say what this
app works with.
