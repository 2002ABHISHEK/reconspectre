#!/usr/bin/env python3
"""Review an existing ReconSpectre JSON report without sending network traffic."""
import argparse
import json
from pathlib import Path
BANNER = r"""
============================================================
   R E C O N S P E C T R E   /   R E S E A R C H  V I E W
============================================================
"""
def main():
    p=argparse.ArgumentParser(description="Review a local JSON research report")
    p.add_argument("report",nargs="?",type=Path)
    a=p.parse_args();print(BANNER)
    if a.report is None:p.print_help();return
    try:
        data=json.loads(a.report.read_text(encoding="utf-8"))
        if isinstance(data,dict):
            for key in sorted(data):
                v=data[key];print(f"{key}: {len(v)} entries" if isinstance(v,(list,dict)) else f"{key}: {v}")
        else:print(f"Report entries: {len(data)}" if isinstance(data,list) else "Valid JSON value")
    except (OSError,ValueError) as e:p.error(str(e))
if __name__=="__main__":main()
