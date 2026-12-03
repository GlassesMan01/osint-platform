# OSINT Intelligence Platform

A web-based OSINT (Open Source Intelligence) platform that analyzes any website or domain using 13 free intelligence APIs simultaneously. Enter a target domain and get instant results from tools like VirusTotal, Shodan, IPinfo, AbuseIPDB, and more — all displayed in a clean comparison table with one-click Excel export.

## Links

- **Live Demo**: https://osint-platform-ashen.vercel.app
- **GitHub**: https://github.com/GlassesMan01/osint-platform

## Key Features

- Queries 13 OSINT APIs in parallel for comprehensive domain/IP intelligence
- Displays results in individual tool cards with success/error status
- Side-by-side comparison table across all tools
- Export full analysis to Excel (.xlsx) with multiple sheets
- Minimal dark-themed UI built with vanilla HTML/CSS/JS
- Deployed on Vercel with serverless backend

## Tech Stack

- **Backend**: Node.js, Express.js (serverless on Vercel)
- **Frontend**: HTML5, CSS3, Vanilla JavaScript
- **APIs**: VirusTotal, Shodan, IPinfo, AbuseIPDB, URLScan.io, AlienVault OTX, GreyNoise, HackerTarget, ViewDNS, DNSdumpster, ipapi.co, LeakIX, Pulsedive
- **Export**: SheetJS (xlsx)
- **Hosting**: Vercel
