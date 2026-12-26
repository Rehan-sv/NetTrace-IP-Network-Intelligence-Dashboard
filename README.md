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

A lookup of `8.8.8.8`, Google's public DNS server (the app's own name on screen is *Sentinel Route*):

<table>
  <tr>
    <td width="47%" valign="top"><img src="docs/target-intelligence.png" alt="Target Intelligence panel for 8.8.8.8: location, provider, network number and a risk score of 45 out of 100" /></td>
    <td width="53%" valign="top"><img src="docs/investigator.png" alt="Investigator panel explaining in plain words who owns the address and why it was flagged" /></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Target Intelligence:</b> location, network owner and risk flags</sub></td>
    <td align="center"><sub><b>Investigator:</b> the same findings in plain words</sub></td>
  </tr>
</table>

## Features

| Feature | What you get |
|---|---|
| **IP and domain lookup** | Country, city, time zone, coordinates, provider, organisation and network number (ASN) |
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
    B --> C["Risk rules"]
    B --> D["Distance and<br/>simulated route"]
    C --> E["Dashboard"]
    D --> E
    C --> F["Investigator<br/>explanation"]
    F --> E
    E --> G["JSON or text export"]
```

There is no server of its own. The browser asks [ip-api.com](http://ip-api.com) directly and does the rest
on your computer.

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
- **The map background needs a key.** CARTO now asks for an API key, so its tiles show an "API key required"
  mark. Markers and the route line still work.
- **TLS certificate details do not load.** SSL Labs does not accept requests sent directly from a web page.
- **It cannot be hosted on an HTTPS site as it is.** The free ip-api.com service is HTTP only, and browsers
  block that from a secure page. Run it locally.
- **Locations are approximate**, as with every IP database.

## Project structure

```text
SentinelRoute/
├── index.html    Page layout
├── style.css     Dark theme
├── app.js        Lookup, map, risk score, route and export
└── modules.js    TLS inspector and Investigator
docs/             Pictures used on this page
```

## Next steps

- [ ] Use map tiles that need no key
- [ ] Add a small backend for TLS details, HTTPS hosting and a real traceroute
- [ ] Automated tests for the risk rules

## Responsible use

NetTrace shows public information only. Use it for learning, and for systems you own or have permission to
investigate.

## Author

**Rehan SV**, Computer Science and Engineering, Amrita Vishwa Vidyapeetham<br />
[GitHub](https://github.com/Rehan-sv) · [LinkedIn](https://www.linkedin.com/in/rehan-sv/)

Found a problem or have an idea? [Open an issue](https://github.com/Rehan-sv/NetTrace-IP-Network-Intelligence-Dashboard/issues).
