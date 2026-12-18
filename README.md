![ReconSpectre](banner.svg)

# RECONSPECTRE · Measure the Invisible

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://python.org) ![Kali](https://img.shields.io/badge/Platform-Kali%20Linux-121212) ![Research](https://img.shields.io/badge/Published-IJSET-4ce4f7) ![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.18139609-blue)](https://doi.org/10.5281/zenodo.18139609)

> A research-integrated hybrid reconnaissance framework for empirical attack-surface measurement, combining certificate transparency OSINT, DNS analysis, brute-force enumeration and threaded TCP connect scanning.

## Published research
**ReconSpectre: A Research-Integrated Hybrid Reconnaissance Framework for Empirical Attack-Surface Measurement** — Suman Chandila, Abhishek, Nisha ranjan, Aaradhya Sirohi. Published by *International Journal of Science, Engineering and Technology* (January 2026).

- [Journal publication](https://www.ijset.in/reconspectre-a-research-integrated-hybrid-reconnaissance-framework-for-empirical-attack-surface-measurement/)
- [DOI: 10.5281/zenodo.18139609](https://doi.org/10.5281/zenodo.18139609)

The research describes experimental instrumentation; this repository includes the **specific supplied Python implementation**. Some paper-level research features may not be represented in this version.

## Features verified in supplied code
- Passive certificate transparency enumeration via **crt.sh**.
- DNS brute-force candidate resolution with a built-in prefix list.
- DNS zone-transfer (AXFR) attempts against resolved nameservers.
- WHOIS, `dig` (A/AAAA/MX/NS/TXT) and `nslookup` information gathering.
- Threaded TCP connect scanning, **up to 50 worker threads**, timeout **0.3s** per port.
- Quick (1–1000), web (80–443), extended (1–5000), or custom (1–65535) port ranges.
- Interactive menu, authorization confirmation for full recon, and optional timestamped JSON output to `results/`.

## Install on Kali Linux
```bash
sudo apt update
sudo apt install -y python3 dnsutils whois
git clone https://github.com/2002ABHISHEK/reconspectre.git
cd reconspectre
python3 reconspectre.py
```
Or run with a target as the first positional argument:
```bash
python3 reconspectre.py your-authorized-domain.example
```

## Menu reference
| Menu | Function |
|---|---|
| 1 | Passive, active or hybrid subdomain enumeration |
| 2 | WHOIS / DNS / nslookup (individual or combined) |
| 3 | TCP connect port scan, presets or custom range |
| 4 | Full recon pipeline, with explicit authorization confirmation |
| 5 | Help / command reference |
| 6 | Change target |
| 7 | Exit |

## Front interface
Open `index.html` for the terminal-themed frontend preview. The **real tool is CLI-based** and the browser demo does not scan hosts.

## Output
On request after a module completes, results are written under `results/` as timestamped JSON. Directory placement depends on the script's location.

## Technical notes
This implementation does not expose CLI flags like `--passive-only`, `--threads`, or `--wordlist`; these are menu actions / internal constants in the provided source. It performs **TCP connect scanning**, not stealth or SYN scanning. Active reconnaissance may trigger alerts. Authorization is explicitly checked for full-recon mode; you must independently obtain authorization for other modes as well.

## Citation
```bibtex
@misc{reconspectre2026,
  title={ReconSpectre: A Research-Integrated Hybrid Reconnaissance Framework for Empirical Attack-Surface Measurement},
  author={Chandila, Suman and Abhishek and Ranjan, Nisha and Sirohi, Aaradhya},
  year={2026},
  doi={10.5281/zenodo.18139609},
  url={https://www.ijset.in/reconspectre-a-research-integrated-hybrid-reconnaissance-framework-for-empirical-attack-surface-measurement/}
}
```
