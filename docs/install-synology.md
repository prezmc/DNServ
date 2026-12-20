# Installing on a Synology NAS

This guide uses **Container Manager** (DSM 7.2 and later) and a
**Project**, which is Synology's name for a Docker Compose file. It was
written from a real install, in the order the problems came up.

The short version:

1. Make the data folder in File Station.
2. Find the name of the NAS's network interface.
3. Create a Project with the compose file below, giving DNServ its own IP
   address on your network.
4. Open the dashboard on that address and finish the setup wizard.

Examples here use the network `192.168.1.0/24`, the router at
`192.168.1.1`, the NAS at `192.168.1.10` and DNServ at `192.168.1.53`.
Use your own.

## Why DNServ gets its own IP address

There are two ways to run a container on a Synology:

| | **Own IP address (macvlan), recommended** | Shared IP address (bridge) |
|---|---|---|
| Who made each lookup | **Each device by its own address** | Every lookup looks like it came from one address, such as `172.20.0.1` |
| Per-device names, groups, schedules, history | Work | Don't: all devices are one |
| Ports | All the usual ones, nothing to change | DSM already uses 8080 and 443, so you pick other ones |
| The NAS itself using DNServ for DNS | Can't (see below) | Can |

On the bridge network, Docker hides your devices' addresses behind its
own, so DNServ can't tell your phone from your TV. That is why this guide
gives DNServ its own address (a **macvlan** network). The bridge setup is
[at the end](#bridge-network-instead) if you only want blocking and don't
care which device asked.

**One catch with macvlan:** Linux doesn't let the NAS talk to a macvlan
container on its own network. Your other devices reach DNServ fine, but
the NAS itself can't, so don't set the NAS's own DNS to DNServ's address,
and open the dashboard from another computer. This is how macvlan works,
not a DNServ setting.

## Before you start

- **Port 53:** if the Synology **DNS Server** package is installed, it
  holds port 53. Uninstall it (Package Center) or make sure it isn't
  running. With macvlan this doesn't clash, but two DNS servers on the
  same box is confusing.
- **Pick an address for DNServ** that your router will never hand out by
  DHCP, for example one outside the DHCP range (`192.168.1.53` here). Your
  devices will point at it, so it must not change.

## 1. Make the data folder

In **File Station**, inside the `docker` shared folder, create
`dnserv`, and inside it `data`: `/volume1/docker/dnserv/data`.

- The folder **must exist** before the project starts. Container Manager
  doesn't create it for you.
- Paths are **case-sensitive**. `/volume1/docker/DNServ/Data` and
  `/volume1/docker/dnserv/data` are different folders: use exactly the
  spelling you created.

## 2. Find the network interface name

The macvlan network has to sit on the interface that holds the NAS's LAN
address. Its name differs between models and setups, so check it. Turn on
SSH (**Control Panel > Terminal & SNMP > Enable SSH service**), sign in,
and run:

```bash
ip -br addr
```

Find the line with the NAS's address (`192.168.1.10` here). The first
word is the name you need:

```
ovs_bond0        UP     192.168.1.10/24 ...
```

Common names:

| You see | When |
|---|---|
| `eth0` | One network port, no Open vSwitch |
| `bond0` | Link aggregation (two ports bonded) |
| `ovs_eth0`, `ovs_bond0` | **Open vSwitch** is on, which happens when Virtual Machine Manager is installed |

Using the wrong one fails with `failed to create the macvlan port: device
or resource busy` (for example `eth0` when Open vSwitch has it as
`ovs_bond0`).

## 3. Create the project

In **Container Manager > Project > Create**:

- **Project name:** `dnserv`
- **Path:** `/volume1/docker/dnserv`
- **Source:** *Create docker-compose.yml*, and paste this, with your
  values in the lines marked `# <-`:

```yaml
services:
  dnserv:
    image: prezmcmahon/dnserv:stable
    # Check Docker Hub for a newer image on every Build (Compose otherwise
    # reuses the copy already on the NAS).
    pull_policy: always
    container_name: dnserv
    restart: unless-stopped
    # DNServ's own downloads (blocklists, threat feeds, update checks).
    # On macvlan, Docker's built-in DNS forwards to your router, which
    # often doesn't answer it. These are only for DNServ itself; your
    # devices' lookups still go wherever you choose in DNServ's settings.
    dns:
      - 9.9.9.9
      - 1.1.1.1
    networks:
      lan:
        ipv4_address: 192.168.1.53            # <- DNServ's own address
    volumes:
      - /volume1/docker/dnserv/data:/data     # <- the folder from step 1, same spelling
    environment:
      - TZ=Europe/London                      # <- your time zone

networks:
  lan:
    driver: macvlan
    driver_opts:
      parent: ovs_bond0                       # <- the name from step 2
    ipam:
      config:
        - subnet: 192.168.1.0/24              # <- your network
          gateway: 192.168.1.1                # <- your router
```

Then:

- **Web portal (Web Station):** leave it **unticked**. DNServ has its own
  dashboard and doesn't need DSM's web server in front of it.
- Choose **Build** (with *Start the project once it is created* ticked).

There are no ports to map: on its own address DNServ uses the normal ones
(53, 8080, 443, 853, 8081).

**Telling devices apart by hardware (MAC) address** (so a device keeps
its name when your router gives it a new IP address) needs nothing extra
here: turn it on under **Devices & groups**. On its own address DNServ
sees your devices directly and reads their hardware addresses itself; the
`dnserv-neighbors` helper container that other setups use isn't needed.
If you added it earlier, you can remove it.

## 4. Finish in the browser

1. In **Container Manager > Container > dnserv > Log**, find the line with
   `setup_code`.
2. From another computer (not the NAS), open `http://192.168.1.53:8080`,
   enter the code, create your account and scan the two-factor QR code.
3. In your router, set the **DHCP DNS server** to `192.168.1.53`. Devices
   switch over as they renew their address, or when you reconnect them.

With two DNServ servers, add the second in **Cluster** with a join code,
and give the router both addresses. See the
[two-server guide](deploy-two-servers.md).

## Changing the project later

Container Manager only lets you edit a project's YAML while it is
stopped:

1. **Project > dnserv > Stop**.
2. **Edit** (or the YAML tab), make the change, **Save**.
3. **Build**, which recreates the containers and starts them. Your
   settings and history stay in the data folder.

If you change the network (for example the `parent` interface), Docker
keeps the old network and the build fails. Remove the old network and
container first, over SSH:

```bash
sudo docker rm -f dnserv
sudo docker network rm dnserv_lan     # <project name>_lan
```

## Updating

In Container Manager:

1. **Project**, right-click `dnserv` > **Stop**, and wait for it to stop.
2. Right-click it again > **Build**. With `pull_policy: always` in the
   compose file (as above), this pulls the newest image and starts the
   project with it. Without that line, Build reuses the image already on
   the NAS and nothing changes: add the line (Project > `dnserv` >
   **YAML Configurations**, or edit the file) and Build again. Your
   settings and history stay in the data folder.

To check what's running, over SSH:

```bash
sudo docker inspect dnserv --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

It prints the commit the image was built from; compare it with the latest
on [GitHub](https://github.com/prezmc/DNServ/commits/main).

Container Manager also lists new images under **Overview** (**Update
available** > **Update**), but it only checks every so often, so a new
version can take hours to show there.

Or over SSH, in the project folder, download the new image and then use
**Stop** and **Build** in Container Manager as above:

```bash
sudo docker pull prezmcmahon/dnserv:stable
```

Avoid `docker compose up -d` over SSH: containers started outside
Container Manager may no longer be controllable from it.

The dashboard's **Updates** page can't install updates here: that needs
the updater container from the
[standard compose file](../docker-compose.yml), which hasn't been tried on
a Synology yet.

## Troubleshooting

| What you see | Why | Fix |
|---|---|---|
| `driver failed programming external connectivity ... address already in use` | Something on the NAS already uses that host port (bridge setup only). DSM's web server holds 8080 and 443 | Map to free ports (see [bridge](#bridge-network-instead)). To see what holds a port: `sudo netstat -tulpn \| grep ':8080 '` |
| `failed to create the macvlan port: device or resource busy` | Wrong `parent` interface | Use the name from `ip -br addr` ([step 2](#2-find-the-network-interface-name)), then remove the old network and container ([above](#changing-the-project-later)) |
| `bind source path does not exist` | The data folder isn't there, or its spelling differs | Create it in File Station; check upper and lower case |
| Container restarts over and over, log says `mkdir /data/cluster: permission denied` | DNServ can't write to the data folder. Synology shared folders carry their own access lists | Current versions handle this themselves. On older ones, run `sudo chown -R 65532:65532 /volume1/docker/dnserv/data` over SSH, then start the project again |
| Lists and threat feeds fail to download; log says `server misbehaving` or `lookup ... i/o timeout` | The container's own DNS (Docker's, which forwards to your router) isn't answering | Add the `dns:` lines from the compose file above. Current versions also fall back to DNServ's own upstream servers for these downloads |
| Every lookup in the Query log comes from one address like `172.20.0.1` | The bridge network hides your devices | Use macvlan as in this guide |
| The NAS can't open the dashboard or ping DNServ's address | macvlan never lets the host reach its own container | Use another computer. This is expected |

## Bridge network instead

If you don't need per-device history or settings, the bridge network
works without the interface step. DSM already uses 8080 and 443, so map
them to free host ports, and port 53 must be free on the NAS:

```yaml
services:
  dnserv:
    image: prezmcmahon/dnserv:stable
    # Check Docker Hub for a newer image on every Build (Compose otherwise
    # reuses the copy already on the NAS).
    pull_policy: always
    container_name: dnserv
    restart: unless-stopped
    ports:
      - "53:53/udp"
      - "53:53/tcp"
      - "853:853/tcp"
      - "8090:8080/tcp"      # dashboard: http://<NAS>:8090
      - "8443:443/tcp"       # dashboard over HTTPS and DNS over HTTPS
      - "8081:8081/tcp"      # only with 2+ DNServ servers
    volumes:
      - /volume1/docker/dnserv/data:/data
    environment:
      - TZ=Europe/London
      # - DNSERV_CLUSTER_ADVERTISE=192.168.1.10:8081   # with 2+ servers: the NAS's address
```

Every device will show up as Docker's gateway address (such as
`172.20.0.1`), so device names, groups and per-device schedules can't
work. Your devices point at the NAS's own address.
