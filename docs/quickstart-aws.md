# Quickstart on AWS (milestone 1)

Goal: one EC2 VM runs `dwarpal-server`, a second EC2 VM is the target, and
you log in to the target with a 1-hour certificate instead of a key pair.
About 20 minutes.

## 1. Launch two VMs

- **dwarpal** (t3.small, Ubuntu 24.04). Security group: TCP 8080 from your IP only.
- **target** (t3.micro, Ubuntu 24.04). Security group: TCP 22 from your IP only.

Keep the EC2 key pair for now as a break-glass path; you can remove it from
`authorized_keys` once certificate login works.

## 2. Run the server on `dwarpal`

```sh
# build on your laptop: make build, then copy bin/dwarpal-server and config/ to the VM
scp bin/dwarpal-server -r config ubuntu@DWARPAL_IP:~
ssh ubuntu@DWARPAL_IP
for f in policy inventory users; do cp config/$f.example.yaml config/$f.yaml; done
openssl rand -hex 24   # once per user; paste into config/users.yaml
vi config/inventory.yaml   # set prod-api-1 address to TARGET_PRIVATE_IP:22 (or public IP)
./dwarpal-server -listen :8080 -data-dir ./data
```

The SSH CA key is created at `./data/ssh_user_ca` (mode 0600). Back it up:
losing it means re-trusting a new CA on every target.

Plain HTTP is fine for a trial restricted to your IP. For anything shared,
pass `-tls-cert` and `-tls-key` or put an ALB with TLS in front.

## 3. Trust the CA on `target`

```sh
ssh ubuntu@TARGET_IP
curl -s http://DWARPAL_IP:8080/api/v1/ca/ssh | sudo tee /etc/ssh/dwarpal_user_ca.pub
echo 'TrustedUserCAKeys /etc/ssh/dwarpal_user_ca.pub' | sudo tee /etc/ssh/sshd_config.d/dwarpal.conf
sudo sshd -t && sudo systemctl reload ssh
```

## 4. Request, approve, connect

```sh
# laptop, as alice (engineer)
./bin/dwarpal login --server http://DWARPAL_IP:8080 --token ALICE_TOKEN
./bin/dwarpal ls
./bin/dwarpal request prod-api-1 --role deploy --for 1h --reason "trying dwarpal"

# as carol (approver), with a second config file
DWARPAL_CONFIG=/tmp/carol.json ./bin/dwarpal login --server http://DWARPAL_IP:8080 --token CAROL_TOKEN
DWARPAL_CONFIG=/tmp/carol.json ./bin/dwarpal pending
DWARPAL_CONFIG=/tmp/carol.json ./bin/dwarpal approve req_xxx

# back as alice
./bin/dwarpal status
./bin/dwarpal ssh prod-api-1
```

## 5. Check what to expect

- `ssh-keygen -L -f <config dir>/dwarpal/keys/grt_*-cert.pub` (on Linux `~/.config`, on macOS `~/Library/Application Support`) shows the login,
  an expiry at most 10 minutes away (never past the grant end) and no
  forwarding permissions.
- After `dwarpal revoke grt_xxx`, `dwarpal ssh` refuses to fetch a new cert.
  **Known gap in milestone 1:** a certificate already issued still works for
  new logins until it expires (up to 10 minutes), and an open SSH session is
  not cut. The gateway (milestone 3)
  closes sessions within 10 seconds of a revoke.
- Restarting `dwarpal-server` forgets requests, grants and audit events
  (in-memory store). The CA key survives because it is on disk.
