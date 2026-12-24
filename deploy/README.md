# Vektor Multi-Host Validator Deployment Guide

`deploy/docker-compose.host.yml` builds `validatorDaemon.js` inside Docker and pairs it with a Caddy TLS 1.3 + HTTP/3 (QUIC) front proxy.

## Deploy Across 6 Separate Cloud VMs

1. Create 6 Ubuntu 24.04 VMs (`1 vCPU / 1 GB RAM` each is enough) and open firewall ports **80/tcp**, **443/tcp**, and **443/udp**.
2. Point 6 DNS `A` records at your VM public IPs (for example `val1.yourdomain.com` through `val6.yourdomain.com`).
3. On each VM, install Docker and clone the repo:
   ```bash
   curl -fsSL https://get.docker.com | sudo sh
   git clone <YOUR_GITHUB_REPO_URL> vektor
   cd vektor
   ```
4. Create `deploy/.env.host` on that VM (listing the *other 5* validators in `VEKTOR_PEER_URLS`):
   ```env
   VEKTOR_PUBLIC_DOMAIN=val1.yourdomain.com
   VEKTOR_NODE_ID=val-helix
   VEKTOR_NODE_PORT=4101
   VEKTOR_PEER_URLS=val-nordic=wss://val2.yourdomain.com/p2p,val-aether=wss://val3.yourdomain.com/p2p,val-zurich=wss://val4.yourdomain.com/p2p,val-tokyo=wss://val5.yourdomain.com/p2p,val-singapore=wss://val6.yourdomain.com/p2p
   ```
5. Start the validator and Caddy proxy:
   ```bash
   sudo docker compose -f deploy/docker-compose.host.yml --env-file deploy/.env.host up -d --build
   ```
6. Verify mutual Ed25519 handshakes and BLS12-381 PoP status:
   ```bash
   curl -fsS https://val1.yourdomain.com/healthz
   ```
