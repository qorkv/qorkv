# Installing QorKV

QorKV supports native installation across **Docker**, **Ubuntu/Debian (`apt-get`)**, **RHEL/Rocky/AlmaLinux/Fedora (`yum`/`dnf`)**, **macOS**, and **Windows**.

---

## 1. Docker (Multi-Arch: `linux/amd64` & `linux/arm64`)

```bash
docker run -d --name qorkv \
  -p 6381:6381 \
  -p 6382:6382 \
  -p 9121:9121 \
  -v qorkv_data:/qorkv/qorkv_data \
  ghcr.io/qorkv/qorkv:latest
```

Or with Docker Compose:
```bash
docker compose up -d
```

---

## 2. Ubuntu / Debian (`apt-get`)

### Option A — Official GitHub Pages APT Repository
```bash
curl -fsSL https://qorkv.github.io/qorkv/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/qorkv.gpg
echo "deb [signed-by=/usr/share/keyrings/qorkv.gpg] https://qorkv.github.io/qorkv/apt ./" \
  | sudo tee /etc/apt/sources.list.d/qorkv.list
sudo apt-get update
sudo apt-get install -y qorkv
sudo systemctl enable --now qorkv
```

### Direct `.deb` Install from GitHub Releases
```bash
wget https://github.com/qorkv/qorkv/releases/latest/download/qorkv_amd64.deb
sudo apt-get install -y ./qorkv_amd64.deb
sudo systemctl enable --now qorkv
```

### Option B — Cloudsmith Mirror (when enabled)
```bash
curl -1sLf 'https://dl.cloudsmith.io/public/qorkv/qorkv/setup.deb.sh' | sudo -E bash
sudo apt-get install -y qorkv
```

---

## 3. RHEL / Rocky / AlmaLinux / CentOS / Fedora (`yum` / `dnf`)

### Option A — Official GitHub Pages YUM/DNF Repository
```bash
sudo tee /etc/yum.repos.d/qorkv.repo >/dev/null <<'EOF'
[qorkv]
name=QorKV Official Repository
baseurl=https://qorkv.github.io/qorkv/rpm
enabled=1
gpgcheck=1
gpgkey=https://qorkv.github.io/qorkv/gpg.key
EOF

sudo dnf install -y qorkv   # or: sudo yum install -y qorkv
sudo systemctl enable --now qorkv
```

### Direct `.rpm` Install from GitHub Releases
```bash
sudo dnf install -y https://github.com/qorkv/qorkv/releases/latest/download/qorkv-x86_64.rpm
sudo systemctl enable --now qorkv
```

### Option B — Cloudsmith Mirror (when enabled)
```bash
curl -1sLf 'https://dl.cloudsmith.io/public/qorkv/qorkv/setup.rpm.sh' | sudo -E bash
sudo dnf install -y qorkv
```

---

## 4. Building & Installing from Source (Linux / macOS)

```bash
git clone https://github.com/qorkv/qorkv.git
cd qorkv
make
sudo make install
```

This installs `/usr/local/bin/qorkv-server`, `/usr/local/bin/qorkv-bench`, and `/etc/qorkv/qorkv.toml`.

To build `.deb` or `.rpm` packages locally:
```bash
cargo install cargo-deb cargo-generate-rpm --locked
make deb   # outputs target/debian/qorkv_*.deb
make rpm   # outputs target/generate-rpm/qorkv-*.rpm
```

---

## 5. Windows (Native x86_64)

Download `qorkv-x86_64-pc-windows-msvc.zip` from GitHub Releases, or build from source:
```powershell
git clone https://github.com/qorkv/qorkv.git
cd qorkv
cargo build --release
.\target\release\qorkv-server.exe --config config\qorkv.example.toml
```

---

## Maintainer Setup for Automated Releases

When pushing a release tag (`git tag v0.8.0 && git push origin v0.8.0`), `.github/workflows/release.yml` automatically:
1. Builds Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and Windows (`x86_64`) binaries + `.deb` + `.rpm` + `SHA256SUMS.txt`.
2. Publishes multi-arch Docker images (`linux/amd64`, `linux/arm64`) to `ghcr.io/qorkv/qorkv`.
3. **Option A (GitHub Pages):** Publishes `apt/` and `rpm/` repositories automatically (enable **Settings → Pages → Source: GitHub Actions**; optionally add `GPG_PRIVATE_KEY` secret for signed APT/YUM metadata).
4. **Option B (Cloudsmith):** Automatically mirrors `.deb` and `.rpm` packages whenever `CLOUDSMITH_API_KEY` secret and `CLOUDSMITH_REPO` variable (e.g. `qorkv/qorkv`) are set in repository settings.
