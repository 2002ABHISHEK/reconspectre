<div align="center">

<img src="banner.svg" alt="RECONSPECTRE — Signal Atlas" width="100%">

# RECONSPECTRE — Signal Atlas

**Research documentation · Local report interpretation**

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Linux](https://img.shields.io/badge/Platform-Linux-101510?style=for-the-badge&logo=linux&logoColor=9AFF2D)](https://www.kernel.org/)
[![License](https://img.shields.io/badge/License-MIT-00B85A?style=for-the-badge)](LICENSE)
[![Interface](https://img.shields.io/badge/Interface-CLI-0D2015?style=for-the-badge&logo=gnometerminal&logoColor=9AFF2D)](#terminal-interface)

**Maintained by [Abhishek Jyant](https://github.com/2002ABHISHEK)**

[Overview](#overview) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Quick start](#quick-start) · [Command reference](#command-reference) · [Examples](#worked-example) · [License](#license)

</div>

---

## Overview

ReconSpectre Signal Atlas documents the research-integrated ReconSpectre framework and provides a local review utility for existing JSON research reports. The project combines empirical security-research documentation, historical Linux CLI screens and a simple repeatable report-reading workflow.

| Project attribute | Detail |
|---|---|
| Primary language | Python |
| Current launcher entry point | `recon_report.py` |
| Input | Existing local JSON report |
| Output | Console summary of keys, scalar values and collection counts |
| Network activity | None in the report viewer |
| Research reference | Published journal article and Zenodo DOI |

## Capabilities

| Report-review capability | Description |
|---|---|
| JSON validation | Parses a saved JSON document and reports invalid syntax clearly. |
| Deterministic traversal | Top-level object keys are displayed in sorted order. |
| Collection summaries | Displays entry counts for top-level lists and nested dictionaries. |
| Scalar observations | Displays top-level scalar values with their field names. |
| Standalone local operation | Standard-library implementation; no web requests. |
| Research traceability | Includes journal reference, DOI and historical interface screenshots. |

## Architecture

```mermaid
flowchart LR
  A[Existing authorized research report] --> B[Read local JSON]
  B --> C{Valid JSON?}
  C -->|Yes| D[Classify top-level fields]
  C -->|No| E[Input error]
  D --> F[Sorted summary]
  F --> G[Human interpretation]
```

## Research contribution

**ReconSpectre: A Research-Integrated Hybrid Reconnaissance Framework for Empirical Attack-Surface Measurement**

- [Journal publication — IJSET](https://www.ijset.in/reconspectre-a-research-integrated-hybrid-reconnaissance-framework-for-empirical-attack-surface-measurement/)
- [DOI: 10.5281/zenodo.18139609](https://doi.org/10.5281/zenodo.18139609)
- [Research and implementation notes](RESEARCH.md)

The publication describes a research framework. Historical screens document its original interface; they should not be interpreted as claims that the packaged offline report viewer performs those network functions.

## Quick start

**Requirements:** Python 3.9 or newer, Git and Bash on Linux. Kali Linux, Parrot OS and Debian/Ubuntu use the following package names. Authenticate with GitHub if the repository is private.

```bash
sudo apt update
sudo apt install -y git python3 python3-venv
git clone https://github.com/2002ABHISHEK/reconspectre.git
cd reconspectre
bash run.sh --help
```

Use `bash run.sh` from the cloned repository; the launcher resolves its own working directory. It does not modify system settings or invoke sudo.

## Command reference

| Argument | Purpose |
|---|---|
| `report` | Path to an existing JSON document. |
| `--help` | Display usage information. |

```bash
bash run.sh sample-report.json
```

## Worked example

The provided [sample report](sample-report.json) contains synthetic data:

```json
{
  "scope": "offline fixture",
  "observations": [],
  "notes": "Synthetic sample, not scan results"
}
```

Expected console summary:

```text
notes: Synthetic sample, not scan results
observations: 0 entries
scope: offline fixture
```

### Reading results

Collection counts describe the number of top-level items in the supplied report, not the number of vulnerabilities, hosts or successful observations. Report definitions and methodology must be interpreted together.

## Terminal interface

![Original ReconSpectre startup banner](recon-banner.webp)

<details open>
<summary><strong>Original research framework interface — main menu</strong></summary>

![Historical ReconSpectre main menu](recon-main-menu.webp)

</details>

<details>
<summary><strong>Additional original research interface screenshots</strong></summary>

| Original module interface | Screenshot |
|---|---|
| Subdomain enumeration | ![Subdomain module](recon-subdomains.webp) |
| Information gathering | ![Information module](recon-information.webp) |
| Port scanning | ![Port module](recon-ports.webp) |
| Full reconnaissance | ![Historical pipeline](recon-full-recon.webp) |
| Original command reference | ![Historical command reference](recon-command-reference.webp) |

These screens are historical documentation supplied by the researcher. The current `run.sh` entry point reviews existing local reports only.

</details>

## Repository structure

| File | Function |
|---|---|
| `recon_report.py` | Read and summarize local JSON reports. |
| `reconspectre.py` | Supplied historical framework source. |
| `run.sh` | Report-review launcher. |
| `sample-report.json` | Synthetic JSON fixture. |
| `RESEARCH.md` | Paper reference and implementation notes. |
| `recon-*.webp` | Original screenshots and interface documentation. |
| `index.html` | Static documentation interface. |

## Interpretation and limitations

The current viewer is not an empirical scanner. It does not generate network measurements, verify report claims or recursively count every nested record. Input provenance and experimental conditions must be documented separately.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Repository is not found | Confirm the URL and authenticated access to this private repository. |
| `python3: command not found` | Install Python 3 with your Linux distribution's package manager. |
| File not found | Check the filename, extension and working directory. Quote paths containing spaces. |
| Output is unexpected | Retry with the provided synthetic sample or a known local input. |



## Development roadmap

- Add report-schema validation, deterministic comparison and summary tests.
- Document experimental hypotheses, measurement definitions and data provenance.
- Add a local visualization for already collected, authorized research data.

## Contribution guide

1. Fork or create a development branch if you have repository access.
2. Describe your change and the intended behavior.
3. Add small, deterministic local test fixtures and avoid real user data.
4. Test the relevant workflow and update the documentation before opening a pull request.

## Responsible use

Operate only with data and systems you are authorized to access. Keep sensitive information out of issue reports, screenshots, sample files and shared reports. The documented local utilities do not perform external network assessments.

## License

This repository contains the **MIT License** in [`LICENSE`](LICENSE). MIT applies to code and contributions for which the licensor holds rights; third-party materials retain their original notices and terms. See the attribution notes where applicable.

<div align="center">

**Built for reproducible learning, careful evidence handling and responsible research.**

[GitHub profile](https://github.com/2002ABHISHEK) · [CYBER//ARSENAL](https://github.com/2002ABHISHEK/cyber-arsenal)

</div>
