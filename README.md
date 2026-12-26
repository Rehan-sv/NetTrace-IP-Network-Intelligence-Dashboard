<h1 align="center">NetTrace</h1>

<p align="center">
  <b>Type an IP address or a domain. See where it is, who runs it and what looks unusual.</b><br />
  A network investigation dashboard that runs in your browser, on a computer or a phone.
</p>

<p align="center">
  <a href="https://rehan-sv.github.io/NetTrace-IP-Network-Intelligence-Dashboard/"><b>▶ Open the live app</b></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/JavaScript-vanilla-F7DF1E?logo=javascript&logoColor=black" alt="Plain JavaScript" />
  <img src="https://img.shields.io/badge/Leaflet-1.9.4-199900?logo=leaflet&logoColor=white" alt="Leaflet 1.9.4" />
  <img src="https://img.shields.io/badge/dependencies_to_install-none-22C55E" alt="No dependencies to install" />
  <img src="https://img.shields.io/badge/status-prototype-F59E0B" alt="Status: prototype" />
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#run-it">Run it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#the-risk-score">Risk score</a> ·
  <a href="#known-limits">Known limits</a>
</p>

![A lookup of github.com: location and network owner on the left, a dark map with the route in the middle, and the Investigator's explanation on the right](docs/dashboard.png)

<p align="center"><sub>A lookup of <code>github.com</code>. The app's own name on screen is <b>Sentinel Route</b>.</sub></p>

## Features

| Feature | What you get |
|---|---|
| **IP and domain lookup** | Country, city, time zone, coordinates, provider, organisation and network number (ASN) |
| **TLS certificate check** | Who issued it, when it expires, which names it covers, and problems such as an expired or self-signed certificate |
| **Tor, VPN and proxy check** | Whether Shodan lists the address as one |
| **Risk score** | 0 to 100, with every reason listed, so you can see why |
| **Investigator chat** | Explains the result and answers questions such as "who owns this?" or "is it a VPN?" |
| **Route view** | An animated path from you to the target, with distance (the hops are simulated) |
| **Export** | Save the investigation as JSON or as a text report |

## Run it

**[Open the live app](https://rehan-sv.github.io/NetTrace-IP-Network-Intelligence-Dashboard/)**, type `8.8.8.8` or `github.com`, and press Enter.
You can also paste a full link.

To run your own copy, you need any small local web server. With Python installed:

```bash
git clone https://github.com/Rehan-sv/NetTrace-IP-Network-Intelligence-Dashboard.git
cd NetTrace-IP-Network-Intelligence-Dashboard/SentinelRoute
python -m http.server 8000
```

Then open **http://localhost:8000**.

## How it works

```mermaid
flowchart LR
    A["IP or domain"] --> I["Google DNS<br/>finds the address"]
    I --> B["ipwho.is<br/>location and network"]
    I --> J["Shodan InternetDB<br/>Tor, VPN, proxy"]
    A --> H["networkcalc.com<br/>TLS certificate"]
    B --> C["Risk rules"]
    J --> C
    B --> D["Distance and<br/>simulated route"]
    C --> E["Dashboard"]
    D --> E
    C --> F["Investigator<br/>explanation"]
    H --> E
    H --> F
    F --> E
    E --> G["JSON or text export"]
```

There is no server of its own. The browser asks these free services directly and does the rest on your
computer. None of them needs a key:

| Service | Used for |
|---|---|
| [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh) | Finds the IP address behind a domain |
| [ipwho.is](https://ipwhois.io) | Location, network owner and type of network |
| [GeoJS](https://www.geojs.io) | Your own approximate location, and a backup when ipwho.is is busy |
| [Shodan InternetDB](https://internetdb.shodan.io) | Tor, VPN and proxy tags |
| [networkcalc.com](https://networkcalc.com) | TLS certificate details |
| [OpenStreetMap](https://www.openstreetmap.org/copyright) | Map background, darkened to match the theme |

**Your privacy:** the app has no accounts, cookies or tracking of its own. The address you look up goes to the
services above, and like any website they can see your IP address. The route starts from the approximate city of
your IP address, so the app never asks for your exact location.

The Investigator is **rule-based**. It matches the network against 15 known cloud providers and fills in
prepared explanations. It does not call a language model.

## The risk score

| Signal | Points |
|---|---|
| Country is on the built-in watch list | +35 |
| Address is listed as Tor, VPN or proxy | +30 |
| Provider name contains a word such as "vpn", "hosting" or "cloud" | +20 |
| Address belongs to a data centre | +15 |

0–20 is **Low**, 21–45 **Medium**, 46–70 **High** and above 70 **Critical**.

> [!IMPORTANT]
> The score says "look closer", not "this is malicious". Ordinary websites run in data centres, so
> `8.8.8.8` scores 15. The country list is a simple hand-picked rule and says nothing about any person.

## Known limits

- **The route is simulated.** A browser cannot run a real traceroute. The hops, their addresses and the
  latency are estimates for display.
- **The certificate check is a basic one.** It reads the dates, the names and the issuer. It does not verify
  the full chain of trust or grade the server's encryption.
- **"Not listed" is not proof.** Many VPNs and proxies never appear in Shodan's list.
- **The main location service has a daily limit**, shared by all visitors. After that, the backup takes over. It has
  less detail: the city may be missing, and the network type is unknown, so the score can be too low.
- **Locations are approximate**, as with every IP database.

## Tests

With Node.js 20 or newer, from the repository folder:

```bash
node --test
```

## Project structure

```text
SentinelRoute/
├── index.html    Page layout
├── style.css     Dark theme
├── app.js        Map, panels, risk score, route and export
├── lookup.js     Finds the address, its location, owner and Tor/VPN tags
└── modules.js    TLS inspector and Investigator
tests/            Tests for the lookup and the certificate check
docs/             Picture used on this page
```

## Next steps

- [ ] Add a small backend for a real traceroute
- [ ] Automated tests for the risk rules

## Responsible use

NetTrace shows public information only. Use it for learning, and for systems you own or have permission to
investigate.

## Author

**Rehan SV**, Computer Science and Engineering, Amrita Vishwa Vidyapeetham<br />
[GitHub](https://github.com/Rehan-sv) · [LinkedIn](https://www.linkedin.com/in/rehan-sv/)

Found a problem or have an idea? [Open an issue](https://github.com/Rehan-sv/NetTrace-IP-Network-Intelligence-Dashboard/issues).
