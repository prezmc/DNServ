# Running DNServ on AWS

This guide sets up a DNServ cluster on Amazon EC2 for clients that reach it
over the internet from a known set of public addresses (offices, sites,
homes). It uses the standard [`docker-compose.yml`](../docker-compose.yml),
so installing, updating and backups work exactly as on any other server.

## What you'll build

- Two EC2 instances in **different availability zones**, each running DNServ
  with an **Elastic IP**. Clients use the two Elastic IPs as their two DNS
  servers. No load balancer is needed.
- An optional **witness** on a tiny instance in a third zone. With only two
  nodes, losing one keeps DNS answering but freezes settings until it's
  back. The witness lets you keep changing settings (see
  [Clustering](clustering.md)).
- Cluster traffic between the nodes on their **private VPC addresses**.
- Port 53 is open only to your clients' public addresses.

## Instance size

| Role | Instance | Disk |
|---|---|---|
| DNS node | t4g.small (2 vCPU, 2 GB) | 20–30 GB gp3 |
| Witness | t4g.nano | 8 GB gp3 |

The image runs on both arm64 (Graviton) and x86-64. For reference,
measured on a 2-core x86 machine with about 1.2 million blocklist rules
(HaGeZi Pro and TIF, StevenBlack, AdGuard DNS filter):

- Memory was about 210 MB idle and about 430 MB at peak under heavy load.
- It answered about 44,000 queries a second with 200 clients and 5% cache
  misses, with a median of 0.8 ms.
- The query history used about 170 bytes per lookup. A million lookups a
  day, kept for the default 30 days, is about 5 GB per node. Change this
  under **System → General → History**.

A t4g.micro (1 GB) will probably run, but leaves little headroom while
blocklists are reloading.

## 1. Network and security groups

Put your clients' public addresses in one **managed prefix list** (VPC →
Managed prefix lists), so you update them in one place. Then create one
security group for both DNS nodes:

| Port | Source | What for |
|---|---|---|
| 53 UDP and TCP | Client prefix list | DNS |
| 853 TCP and UDP | Client prefix list (optional) | DNS over TLS / QUIC |
| 443 TCP | Client prefix list (optional) | DNS over HTTPS and the dashboard over HTTPS |
| 8081 TCP | This security group (self-reference) | Cluster traffic between the nodes and the witness |
| 8080 TCP | Nothing (see [Dashboard access](#dashboard-access)) | Dashboard |

Give the witness its own security group that allows 8081 only from the
nodes' group.

**Never open 53 to 0.0.0.0/0.** An open resolver gets found within hours
and used for reflection attacks. With the allowlist, a spoofed packet can
only bounce answers back to one of your own clients. DNServ refuses
lookups from addresses outside **Allowed networks** (below) with a short
REFUSED, so a security group mistake doesn't make it an open resolver.

## 2. Install on each node

Launch the instance, attach its Elastic IP, and install Docker with the
Compose plugin. On Ubuntu, turn off systemd-resolved's stub listener first
(see [Installing](install.md)). Then:

```bash
mkdir -p ~/dnserv && cd ~/dnserv
curl -fsSLO https://raw.githubusercontent.com/prezmc/DNServ/main/docker-compose.yml
cat > .env <<'EOF'
TZ=Europe/London
DNSERV_CLUSTER_ADVERTISE=10.0.1.25:8081
EOF
docker compose up -d
docker compose logs | grep setup_code
```

Set `DNSERV_CLUSTER_ADVERTISE` to **this instance's private IP**. A node
normally learns its cluster address from the address you open the
dashboard at. On AWS that is usually localhost (through SSM) or the
Elastic IP, and neither works between nodes. The self-referencing
security group rule only matches private addresses.

Run the setup wizard on the first node, then join the second from
**Cluster** with a join code (see the [two-server guide](deploy-two-servers.md)).

## 3. Allow your clients

`Allowed networks` defaults to private ranges only, so lookups from public
addresses are refused until you add them. Under **System → General →
Allowed networks**, list each client address or range, one per line. The
setting syncs to every node. When a client address changes, update both
the prefix list and this setting.

All devices behind one site's router reach DNServ from that site's public
address. Device groups and per-device policies therefore apply per site,
unless devices use DNS over HTTPS/TLS with their own ID.

## 4. Witness (optional)

On the witness instance:

```bash
mkdir -p ~/dnserv-witness && cd ~/dnserv-witness
curl -fsSLO https://raw.githubusercontent.com/prezmc/DNServ/main/deploy/docker-compose.witness.yml
# paste a join code from Cluster into DNSERV_JOIN in the file
docker compose -f docker-compose.witness.yml up -d
```

The witness learns its address from the node it connects to, so it needs
no `.env`.

## Dashboard access

Don't publish 8080 to the internet. The simplest option needs no inbound
rule at all: use **SSM Session Manager port forwarding**.

```bash
aws ssm start-session --target i-0123456789abcdef0 \
  --document-name AWS-StartPortForwardingSession \
  --parameters portNumber=8080,localPortNumber=8080
```

Then open `http://localhost:8080`. The instance needs the SSM agent (built
into Amazon Linux and Ubuntu AMIs) and an instance role with
`AmazonSSMManagedInstanceCore`. Otherwise allow 8080 or 443 from your admin
address only, and turn on [Dashboard HTTPS](https.md) and
[passkeys](sign-in.md#passkeys).

## Checks

- **Real client addresses:** Docker's port publishing keeps the source
  address, and so does an Elastic IP. The **Query log** should show your
  clients' public addresses. If it shows `172.x` addresses instead, check
  that Docker's `/etc/docker/daemon.json` doesn't set `"iptables": false`.
- **Refused lookups:** the `dnserv_refused_total` metric counts lookups from
  outside Allowed networks. If it rises after a client moves, that client's
  new address is missing.
- **Failover:** stop one node (`docker compose stop`) and check that clients
  still resolve through the other Elastic IP.

## Options we don't recommend

- **ECS on Fargate:** UDP 53 needs a Network Load Balancer, `/data` would
  need EFS (SQLite on network storage is a poor fit), and task addresses
  change, while cluster members need stable addresses.
- **Lightsail** works with the same steps if you prefer its pricing. Use
  its firewall's source restrictions in place of security groups.

[Back to the README](../README.md)
