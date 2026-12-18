# CyberSentinel — Job Fair Demo Script

**Before the fair:** run `python3 app.py`, open <http://127.0.0.1:8000>,
and do one test scan on your own network so history is not empty.
Re-test grades on your network (sandbox/proxy networks can distort them).

## 90-second demo

1. **Dashboard** — "This is CyberSentinel, my enterprise security
   assessment platform. It combines all my previous tools into one
   professional product."
2. **Company Domain Scan** — invite the CEO to type his own company
   domain. Tick the permission box together ("the tool asks permission
   first, like every professional scanner") and run the scan.
3. **Results** — point at the Security Score gauge and severity chart.
   Open one Critical/High finding: "Here is the problem, the evidence,
   how an attacker uses it, and the exact fix."
4. **Ports & Firewall** — "These ports are open to the internet. This
   one should be closed — here is why, and the firewall rule to do it."
5. **Fix Center** — show the fix list. "Your admin can apply these
   today; on my own lab server the tool shows the exact commands."
6. **PDF Report** — download the executive report live.
7. If time: **Phishing Link Checker** with a fake look-alike link, or
   **Internal Network** with your lab scan imported (your speciality:
   network scanning & enumeration).

## Likely CEO questions — honest answers

- **"100% guarantee hai?"** — No tool can give that. Clean means
  nothing known-bad was found. Anyone promising 100% is lying.
- **"Google ki vulnerabilities nikaal sakta hai?"** — Big sites have
  huge security teams; the tool will mostly show clean there. Its real
  value is companies like yours, where real problems exist.
- **"Fix khud kar dega?"** — It gives the exact fix. Applying needs
  server access; on my own server/lab it shows the commands to apply.
- **"Andar ke PCs?"** — They are behind your firewall, invisible from
  outside. Run the scan inside the network and import it — that is my
  speciality from my lab projects.
- **"VirusTotal chalta hai?"** — The code is ready; with a free key it
  checks 70+ antivirus engines. Without a key it honestly says
  "not set up" instead of faking a result.

## Do not

- Do not scan a domain you do not own or have permission for.
- Do not press anything twice / do not demo on a domain you have not
  pre-tested on that network.
- Do not promise live payload testing on real websites — Lab Mode only.
