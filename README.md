<p align="center">
  <img src="docs/icon.png" width="96" alt="">
</p>

<h1 align="center">Linkglass</h1>

<p align="center">
  <b>Your UniFi network in a Windows app.</b><br>
  Every device, port, client, Wi-Fi channel, address and firewall rule,<br>
  read live from your own console and drawn by your graphics card, in HDR.<br>
  One small exe, nothing to install, and no way for it to change anything.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows11&logoColor=white" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/C%2B%2B20-Win32%20%2B%20Direct2D-00599C?logo=cplusplus&logoColor=white" alt="C++20, Win32 and Direct2D">
  <img src="https://img.shields.io/badge/single%20exe-about%202%20MB-00D5FF" alt="Single exe of about 2 MB">
  <img src="https://img.shields.io/badge/licence-MIT-6DFF45" alt="MIT licence">
</p>

<p align="center">
  <img src="docs/screenshot.png" alt="The Overview: the internet line's traffic on top, below it a drawing of the gateway, three switches and three access points with every socket and cable, the clients of each access point placed by signal strength, and a list of clients with their speeds on the right.">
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
- **Drawn the way it is wired.** The Overview has every device with its sockets in
  the order they have on the real thing, and the cables between them. Point at a
  client and its whole way to the internet lights up, with the slowest cable on
  that way named.
- **It notices what got worse.** A cable that ran at 1 Gbps last week and runs at
  100 Mbps today, errors that keep coming in on a port, two access points
  sharing a channel, a client at the edge of the Wi-Fi.
- **It remembers.** Who came, left and moved, which device restarted, when the
  line was down. What it can still find out about the time it was closed is filled
  in when it opens.
- **It only reads.** There is one place in the code that opens a request, and it
  says `GET`. See [How it talks to your console](#how-it-talks-to-your-console).

## See it in ten seconds

```powershell
.\linkglass.exe --demo
```

opens an invented house with a gateway, three switches, three access points and
41 clients. Nothing is read from any network, and your own console stays set up
the way it was.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshot-switch.png" alt="A 24-port switch: its front panel with every socket coloured by speed, traffic over its uplink, and a list of what is plugged in where"></td>
    <td width="50%"><img src="docs/screenshot-wifi.png" alt="The Wi-Fi page: the channels of three access points and those of the neighbours drawn as humps, airtime for each radio, and the clients with the weakest signal"></td>
  </tr>
  <tr>
    <td align="center"><sub>A switch, socket by socket</sub></td>
    <td align="center"><sub>Your channels among the neighbours'</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-firewall.png" alt="The Firewall page: a grid of which zone can reach which, the policies of one pair in order, and a trial connection with the policy that decides it"></td>
    <td width="50%"><img src="docs/screenshot-networks.png" alt="The Networks page: four networks with their address ranges, and a map of every address in one of them"></td>
  </tr>
  <tr>
    <td align="center"><sub>Try a connection: which policy decides it, and why</sub></td>
    <td align="center"><sub>Every address of a network at a glance</sub></td>
  </tr>
</table>

## Get started

**1. Get it.** Download `linkglass.exe` from the
[latest release](https://github.com/FutureConfig/linkglass/releases/latest). That
one file is the whole program; put it anywhere.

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
tested on Windows 11 with UniFi Network 11.2. Windows 10 should do as well, but
hasn't been tried. Older versions of UniFi Network that can make an API key should
work, with some panels left empty.

## What is where

- **Overview**: the internet line, the wiring, who is on and how fast, what
  happened, and a health list that names what is worth a look.
- **A device**: a gateway or switch with its front panel, coloured by speed,
  network, PoE or traffic. Pick one port or hold Ctrl for several, and the graph
  and the details follow. An access point shows its radios, how busy the air is
  and who is on it.
- **Clients**: everything that is here, and what left in the last day. Filter by
  any part of a name, address, maker or place. Each one has its traffic, its way to
  the internet, its signal and its history.
- **Wi-Fi**: your channels and the neighbours' in one picture, with advice on where
  there is more room; airtime for every radio; the weakest signals; and who had
  trouble joining.
- **Networks**: VLANs, address ranges and a map of every address: in use, away,
  free, or kept for somebody.
- **Firewall**: which zone can reach which, every policy in the order it is read,
  policies that can never match, and a trial that says which one would decide a
  connection. Nothing is sent for that; it reads the rules.
- **Events**: everything that happened, by day, with filters.

**Ctrl+K** finds any device, client, port, network or address from anywhere.
**Ctrl+F** goes to the filter on a page that has one. **Esc** goes back.

## How it talks to your console

- **It can only read.** Every request goes through
  [`shared/http.cpp`](shared/http.cpp), which has no way to choose a method or
  attach a body: it opens a `GET`, and nothing else in the app opens a request.
- **Straight to the console, on your own network.** No cloud, no account, no usage
  statistics, no update check. The app connects to nothing else.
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
  can't show, keep or log them.
- **It reads the same data as the web interface**, which goes further than UniFi's
  published API. That part is undocumented and can change with a UniFi update. If
  something is missing after one, the panel concerned says so and the rest carries
  on.

What it keeps, in `%LOCALAPPDATA%\Linkglass`: `settings.json` with the console's
name and address, its certificate's fingerprint, the encrypted key and how you left
the window; one `events-….jsonl` for each console with what happened in the last 30
days and how fast each cable ran, as text; and a small log of the app's own errors.
Delete any of them to start that one afresh.

## Pictures you can share

```powershell
.\linkglass.exe --mask
```

shows your own network with stand-ins for what tells whose it is: the names of
devices, clients, networks and providers, hardware addresses and public addresses.
They are replaced before anything is drawn, the same thing gets the same stand-in
everywhere, and a new set is made each time the app opens. Makers, models, port
numbers and the last part of private addresses stay as they are.

## What it doesn't do yet

- Change anything. That would be a separate step, with a confirmation for each
  change.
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

| File | Role |
|---|---|
| `shared/` | The part that isn't about networks, grown out of [Farsight](https://github.com/FutureConfig/farsight) and [Heirloom](https://github.com/FutureConfig/heirloom) and meant for all three: text, files, JSON and encryption (`util`), the `GET`-only reader with certificate check (`http`), and the Direct2D interface on an HDR swap chain (`ui`, `draw`) |
| `src/read.cpp`, `src/model.h` | From the console's answers to a picture of the network |
| `src/live.*` | Asks the console, each part as often as it changes; keeps the last hours; notices what happened |
| `src/rules.*` | Reads the firewall the way the gateway does, for the trial connection |
| `src/health.*` | What is worth a look |
| `src/mask.cpp` | The stand-ins behind `--mask` |
| `src/demo.cpp` | The invented house behind `--demo`: it answers like a console, so all the rest runs as usual |
| `src/pages/` | One file for each page, plus the frame around them (`chrome`), the first connection (`connect`) and shared pieces (`parts`) |
| `src/main.cpp` | The window, the drawing thread and the settings |
| `src/version.h` | The app's name and version |
| `tests/tests.cpp` | Everything that works without a window |

For trying things out:

- `--env <file>` takes the address and the key from a file with `UNIFI_HOST=` and
  `UNIFI_API_KEY=` lines, and stores nothing. It trusts whatever certificate it
  meets there, so use it on a network you trust.
- `--size 1440x900` sets the size of the window's inside.
- `--script "wait 2; view wifi; shot wifi.png; quit"` plays steps into the window
  while it stays behind the others. The pictures here are made that way. Such a run
  starts without your settings and leaves none behind; `--keep` makes it use them.

## Licence

MIT. See [LICENSE](LICENSE).

UniFi and Ubiquiti are trademarks of Ubiquiti Inc., used here only to say what this
app works with.
