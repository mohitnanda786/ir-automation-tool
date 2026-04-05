"""Generate a tiny synthetic security.evtx-style XML file for demos."""

from __future__ import annotations

from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "sample_logs" / "security.evtx"

XML_PAYLOAD = """<Events>
<Event><System><EventID>4624</EventID><TimeCreated SystemTime="2026-04-22T08:00:12Z" /></System><EventData><Data Name="TargetUserName">mohit</Data><Data Name="IpAddress">10.10.4.23</Data><Data Name="WorkstationName">WS-221</Data></EventData></Event>
<Event><System><EventID>4625</EventID><TimeCreated SystemTime="2026-04-22T08:01:45Z" /></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">198.51.100.12</Data><Data Name="WorkstationName">VPN-GW01</Data></EventData></Event>
<Event><System><EventID>4688</EventID><TimeCreated SystemTime="2026-04-22T08:03:10Z" /></System><EventData><Data Name="SubjectUserName">svc_backup</Data><Data Name="IpAddress">10.10.4.25</Data><Data Name="WorkstationName">DC-01</Data></EventData></Event>
<Event><System><EventID>4672</EventID><TimeCreated SystemTime="2026-04-22T08:04:40Z" /></System><EventData><Data Name="TargetUserName">administrator</Data><Data Name="IpAddress">203.0.113.9</Data><Data Name="WorkstationName">SRV-APP01</Data></EventData></Event>
</Events>
"""


if __name__ == "__main__":
    OUTPUT.write_text(XML_PAYLOAD, encoding="utf-8")
    print(f"Wrote {OUTPUT}")
