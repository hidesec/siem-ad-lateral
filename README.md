# siem-ad-lateral

A focused SIEM stack for detecting lateral movement in Active Directory — built entirely on Samba AD DC and Linux containers, no Windows license required.

Most detection setups assume Windows Event IDs (4624, 4662, 4768...). This one doesn't. Samba has its own log format, and everything here — parsers, rules, test fixtures — is built from direct observation of those logs in a real lab environment. No guesswork, no mapping to Windows equivalents.

---

## What it detects

Three attack patterns, each mapped to MITRE ATT&CK:

| Attack | MITRE | How it's detected |
|---|---|---|
| Authentication brute force | [T1110](https://attack.mitre.org/techniques/T1110/) | ≥5 failed auths from same IP within 60s |
| Kerberos ticket anomaly | [T1558](https://attack.mitre.org/techniques/T1558/) | Abnormal TGT/TGS request patterns |
| DCSync-like directory replication | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | DsGetNCChanges from non-DC accounts |

Rules are YAML files — adding a new detection means writing a YAML file and a test, not touching engine code.

---

## Architecture

```
Samba AD DC (172.28.0.10)
  log.<client-IP>  (SMB auth events per client)
  log.%m           (Samba AD process: DCE/RPC auth + DRSUAPI events)
       │
       ▼  Python tailer (1s polling, all log.* files)
  Normalizer  ─── JSON auth parser + DRSUAPI text parser → normalized events
  (172.28.0.30)
       │
       ▼
  OpenSearch (172.28.0.20) ◄── Detection Engine writes alerts here
  │                             (172.28.0.40, polls every 30s)
       ▼
  Alert API (172.28.0.50)
       │
       ▼
  Frontend / React (172.28.0.60)
```

Everything runs in Docker on a private bridge network (`172.28.0.0/24`). Static IPs are intentional — Kerberos SPN and DNS need to stay consistent.

---

## Prerequisites

### 1. Docker & Docker Compose

Install Docker, then install the Compose v2 plugin system-wide:

```bash
sudo mkdir -p /usr/lib/docker/cli-plugins
sudo curl -SL https://github.com/docker/compose/releases/download/v2.29.2/docker-compose-linux-x86_64 \
  -o /usr/lib/docker/cli-plugins/docker-compose
sudo chmod +x /usr/lib/docker/cli-plugins/docker-compose
docker compose version
```

Agar bisa pakai `docker` tanpa sudo:

```bash
sudo usermod -aG docker $USER
newgrp docker
```

### 2. mmap limit (required for OpenSearch)

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf
```

### 3. Check for port conflicts

Samba needs ports 53, 88, 389, 636, and 445:

```bash
sudo ss -tulpn | grep -E '\s(53|88|389|636|445)\s'
```

`systemd-resolved` commonly claims port 53. To disable its stub listener, edit `/etc/systemd/resolved.conf` and set `DNSStubListener=no`, then restart:

```bash
sudo systemctl restart systemd-resolved
```

---

## Setup

```bash
git clone <repo-url>
cd siem-ad-lateral

cp .env.example .env
```

Edit `.env` dan isi tiga nilai:

```
SAMBA_ADMIN_PASSWORD=
OPENSEARCH_ADMIN_PASSWORD=
JWT_SECRET_KEY=
```

Jalankan semua service:

```bash
docker compose up --build -d
```

Domain `lab.internal` akan diprovision otomatis saat `samba-dc` pertama kali start. Idempotent — restart container tidak akan reprovision.

### Verifikasi setelah start

```bash
docker exec samba-dc samba-tool domain info 172.28.0.10
curl -sk -u 'admin:<OPENSEARCH_ADMIN_PASSWORD>' https://localhost:9200
curl http://localhost:8001/health
curl http://localhost:8002/health
```

Untuk start/stop rutin, lihat `DOCKER_CHEATSHEET.md`.

---

## Adding a detection rule

1. Buat file YAML baru di `detection-engine/rules/`:

```yaml
id: suspicious_smb_enum
title: Suspicious SMB Enumeration
description: Multiple failed SMB auth attempts suggesting share enumeration
severity: medium
mitre_attack: T1021.002
enabled: true
detection:
  event_type: auth_failed
  filters: []
  group_by: src_ip
  threshold:
    count: 3
    window_seconds: 30
alert_dedup_seconds: 300
```

Field `filters` bisa diisi untuk mencocokkan field spesifik di event, contoh:

```yaml
filters:
  - field: metadata.auth_type
    value: Kerberos
```

2. Tulis unit test di `detection-engine/tests/` pakai `apply_threshold` dari `matcher.py`. Rules tanpa test tidak diterima.

3. Reload: `docker compose restart detection-engine`

---

## Collecting lab log samples

Folder `samples/` menyimpan log mentah yang disanitasi dari serangan yang dijalankan di lab ini. Ini adalah ground truth untuk setiap parser.

Setelah domain running, generate serangan dan capture log-nya:

```bash
crackmapexec smb 172.28.0.10 -u users.txt -p passwords.txt --continue-on-success

docker cp samba-dc:/var/log/samba/log.172.28.0.1 ./samples/log.samba.brute_force.sample
```

Hanya file `.sample` yang masuk repo — file `.log` mentah di-exclude oleh `.gitignore`.

---

## Running tests

```bash
cd normalizer && pytest tests/ -v
cd detection-engine && pytest tests/ -v
cd alert-api && pytest tests/ -v
cd frontend && npm test
```

---

## License

MIT
