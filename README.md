<h1 align="center">NetTrace</h1>

<p align="center">
  <b>Type an IP address or a domain. See where it is, who runs it and what looks unusual.</b><br />
  A network investigation dashboard that runs in your browser, with nothing to install or build.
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
| **Risk score** | 0 to 100, with every reason listed, so you can see why |
| **Investigator chat** | Explains the result and answers questions such as "who owns this?" or "is it a VPN?" |
| **Route view** | An animated path from you to the target, with distance (the hops are simulated) |
| **Export** | Save the investigation as JSON or as a text report |

## Run it

You need a modern browser and any small local web server. With Python installed:

```bash
git clone https://github.com/Rehan-sv/NetTrace-IP-Network-Intelligence-Dashboard.git
cd NetTrace-IP-Network-Intelligence-Dashboard/SentinelRoute
python -m http.server 8000
```

Open **http://localhost:8000**, type `8.8.8.8` or `github.com`, and press Enter. Your browser may ask for
your location. It is used only to draw the route and work out the distance. If you say no, the app
estimates it from your IP address.

## How it works

```mermaid
flowchart LR
    A["IP or domain"] --> B["ip-api.com<br/>location and network"]
    A --> H["networkcalc.com<br/>TLS certificate"]
    B --> C["Risk rules"]
    B --> D["Distance and<br/>simulated route"]
    C --> E["Dashboard"]
    D --> E
    C --> F["Investigator<br/>explanation"]
    H --> E
    H --> F
    F --> E
    E --> G["JSON or text export"]
```

There is no server of its own. The browser asks three free services directly and does the rest on your
computer. None of them needs a key:

| Service | Used for |
|---|---|
| [ip-api.com](http://ip-api.com) | Location, network owner, proxy and data centre flags |
| [networkcalc.com](https://networkcalc.com) | TLS certificate details |
| [OpenStreetMap](https://www.openstreetmap.org/copyright) | Map background, darkened to match the theme |

The Investigator is **rule-based**. It matches the network against 15 known cloud providers and fills in
prepared explanations. It does not call a language model.

## The risk score

| Signal | Points |
|---|---|
| Country is on the built-in watch list | +35 |
| Address is flagged as a proxy or VPN | +30 |
| Provider name contains a word such as "vpn", "hosting" or "cloud" | +20 |
| Address belongs to a data centre | +15 |
| Mobile network | −5 |

0–20 is **Low**, 21–45 **Medium**, 46–70 **High** and above 70 **Critical**.

> [!IMPORTANT]
> The score says "look closer", not "this is malicious". Ordinary websites run in data centres, so
> `8.8.8.8` scores 45. The country list is a simple hand-picked rule and says nothing about any person.

## Known limits

- **The route is simulated.** A browser cannot run a real traceroute. The hops, their addresses and the
  latency are estimates for display.
- **The certificate check is a basic one.** It reads the dates, the names and the issuer. It does not verify
  the full chain of trust or grade the server's encryption.
- **It cannot be hosted on an HTTPS site as it is.** The free ip-api.com service is HTTP only, and browsers
  block that from a secure page. Run it locally.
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
├── app.js        Lookup, map, risk score, route and export
└── modules.js    TLS inspector and Investigator
tests/            Tests for the certificate check
docs/             Picture used on this page
```

## Next steps

- [ ] Add a small backend for HTTPS hosting and a real traceroute
- [ ] Automated tests for the risk rules

## Responsible use

NetTrace shows public information only. Use it for learning, and for systems you own or have permission to
investigate.

## Author

**Rehan SV**, Computer Science and Engineering, Amrita Vishwa Vidyapeetham<br />
[GitHub](https://github.com/Rehan-sv) · [LinkedIn](https://www.linkedin.com/in/rehan-sv/)

Found a problem or have an idea? [Open an issue](https://github.com/Rehan-sv/NetTrace-IP-Network-Intelligence-Dashboard/issues).
