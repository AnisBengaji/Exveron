#!/usr/bin/env bash
# Install the professional security tools Exveron's pro-tool layer orchestrates.
# Run on your Kali VM.  Safe to re-run (idempotent-ish).
set -u
echo "[*] Exveron pro-tool installer"

sudo apt-get update -y

# --- apt-provided (Kali repos) ---------------------------------------------
APT_TOOLS="nmap nikto whatweb hydra sqlmap commix gobuster feroxbuster ffuf wpscan seclists"
echo "[*] apt: $APT_TOOLS"
sudo apt-get install -y $APT_TOOLS || echo "[!] some apt tools failed; continuing"

# --- ProjectDiscovery + dalfox (Go) ----------------------------------------
if ! command -v go >/dev/null 2>&1; then
  echo "[*] installing golang"
  sudo apt-get install -y golang-go
fi
export PATH="$PATH:$HOME/go/bin"
grep -q 'go/bin' ~/.bashrc || echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc

go_install () { echo "[*] go install $1"; go install "$1" >/dev/null 2>&1 || echo "[!] $1 failed"; }
go_install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go_install github.com/projectdiscovery/httpx/cmd/httpx@latest
go_install github.com/projectdiscovery/katana/cmd/katana@latest
go_install github.com/hahwul/dalfox/v2@latest

# nuclei templates
command -v nuclei >/dev/null 2>&1 && { echo "[*] updating nuclei templates"; nuclei -update-templates -silent || true; }

# --- testssl.sh ------------------------------------------------------------
if ! command -v testssl.sh >/dev/null 2>&1; then
  echo "[*] testssl.sh -> /opt/testssl.sh"
  sudo git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl.sh 2>/dev/null \
    && sudo ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh
fi

# --- tplmap (python2, optional/legacy) -------------------------------------
if ! command -v tplmap >/dev/null 2>&1; then
  echo "[*] tplmap -> /opt/tplmap (legacy python2; SSTI also covered by nuclei)"
  sudo git clone --depth 1 https://github.com/epinna/tplmap /opt/tplmap 2>/dev/null \
    && sudo tee /usr/local/bin/tplmap >/dev/null <<'EOF'
#!/usr/bin/env bash
exec python2 /opt/tplmap/tplmap.py "$@"
EOF
  sudo chmod +x /usr/local/bin/tplmap
fi

echo
echo "[*] done. open a new shell (for PATH) then verify with:"
echo "    python3 -c 'from agent import protools; print(protools.tool_status_text())'"

