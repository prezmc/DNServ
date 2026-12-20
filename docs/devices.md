# Devices that change IP address

DNServ sees each lookup's IP address. When your router's DHCP hands a
device a different address, DNServ would otherwise treat it as a new
device: its name, group, schedules and history stay with the old address,
and whichever device gets that address next is counted as the old one.

There are three ways to keep a device's identity:

| Way | Good for | What you do |
| --- | --- | --- |
| A fixed address (DHCP reservation) | Anything | Set it in your router |
| An encrypted DNS ID | Phones and laptops, also away from home | Set an ID on the device's dialog and point the device at its own DNS address ([features](features.md)) |
| **Hardware (MAC) addresses** | Every device on the same network as your servers, with nothing to set up on the devices | Turn it on under **Devices & groups** |

## Hardware addresses

Turned on (an admin does it, under **Devices & groups → Tell devices apart
by hardware address**), DNServ knows a device by its hardware (MAC)
address when one is known for its IP address:

- **Names and groups follow the device.** A device saved with a hardware
  address keeps its group, schedules and `$client=` rules on any IP
  address. Its saved IP addresses are only used while its hardware address
  isn't known (the helper is off, or the device hasn't been seen yet), and
  never while another device holds them.
- **History follows the device.** Top devices, the traffic map, device
  reports, repeating lookups and the Performance page count a device once,
  whatever addresses it used. An address that moved to another device
  isn't counted as the old one. The Query log still shows the IP address
  each lookup came from.
- **Unnamed devices** are listed once per hardware address, with every IP
  address (IPv4 and IPv6) they used. **Name it** saves the hardware
  address; for devices you named before, **Save the one each has now**
  adds their current hardware address in one go.
- **Turning it off** goes back to IP addresses. Saved hardware addresses
  and the history recorded with them are kept.

### What it can and can't see

The helper reads the server's own neighbor (ARP and IPv6) table, so it
knows the devices on the same network (VLAN) as the server. A device
behind another router (a mesh node in router mode, a second VLAN routed to
the server, a VPN) reaches the server from that router's address, so it
keeps using its IP address. Mesh Wi-Fi in access point (bridge) mode is
fine.

Phones, tablets and laptops use a **private (random) hardware address**
for each Wi-Fi network. It stays the same for your network, so it works
like a real one, unless you reset the device's network settings, "forget"
the network, or set it to change regularly (Android's "Non-persistent
randomization", iOS's "Rotating" Private Wi-Fi Address). The device's
dialog says when an address is a private one.

### Servers with their own address (no helper)

When DNServ has its own address on your network (a macvlan or ipvlan
Docker network, as in the [Synology guide](install-synology.md), or
DNServ running without a container), devices talk to it directly, so it
reads hardware addresses from its own neighbor table and needs no helper.
The Devices page says **Sees devices directly** for that server. Only
rows learned on a network interface count; Docker's own plumbing (veth
pairs, Docker bridges), loopback and tunnels are ignored.

### The helper

On the usual Docker bridge network, DNServ can't see the server's
neighbor table itself. A small helper container does: `dnserv -neighbors`,
on the same image.

- **The updater starts it.** When the setting is turned on, the updater on
  each server starts `dnserv-neighbors` next to DNServ, removes it when
  the setting is turned off, and moves it to DNServ's version after every
  update. Updaters from before this feature can't, and the Devices page
  says so: update the server once from the Updates page.
- **Minimal access.** It uses the host's network (that is where the table
  is), but runs with every capability dropped, a read-only file system and
  `no-new-privileges`. It opens no ports and needs no Docker socket.
  Reading the neighbor table needs no privileges on Linux. Its only volume
  is the one DNServ already shares with the updater, where it writes the
  table every few seconds (`neighbors.json`).
- **Off the answer path.** DNServ reads that file when it changes and
  keeps the table in memory. Answering a lookup costs one map lookup; if
  the helper stops, DNServ stops using the table within two minutes and
  falls back to IP addresses.

#### Without the updater

If you removed the updater, or installed from a GUI (Synology, Portainer,
Unraid), add the helper to that server's `docker-compose.yml` (the Devices
page has the same snippet with a Copy button) and run
`docker compose up -d`. Use the same image as your `dnserv` service. The
helper shares its table through the `dnserv-updater` volume, so the
`dnserv` service needs that volume too, and the file needs it under
`volumes:` at the end (the standard compose file already has both):

```yaml
  # Lets DNServ tell devices apart by hardware (MAC) address.
  dnserv-neighbors:
    image: ghcr.io/prezmc/dnserv:stable
    container_name: dnserv-neighbors
    restart: unless-stopped
    command: ["-neighbors"]
    network_mode: host     # to read this server's neighbor (ARP) table
    user: "0:0"            # owner of the shared volume; no capabilities
    cap_drop: [ALL]
    read_only: true
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      disable: true
    volumes:
      - dnserv-updater:/run/dnserv-updater

  # In the dnserv service's volumes (skip if it's already there):
      - dnserv-updater:/run/dnserv-updater

# At the end of the file (skip if it's already there):
volumes:
  dnserv-updater:
```

On a Synology set up as in the [Synology guide](install-synology.md)
(macvlan), DNServ needs no helper.

A helper added by hand is kept up to date by the updater (if you add one
later) but never removed by it.

### History

Hardware addresses are saved in their own table in `history.db`
(`client_mac`: IP address, hour, hardware address), kept as long as the
longer of the two histories. Nothing else in the history changes, so
statistics from before you turned it on read exactly as they did, by IP
address. Clearing all history clears it too.

### API

- `GET /devices/macs`: `on`, and each server's helper: `running`,
  `entries`, `updated`, `helper` (the container, as the updater sees it)
  and `note` (what's wrong when it isn't running).
- `PATCH /settings {"device_macs": true}` turns it on (admins).
- Devices take `macs` (`aa:bb:cc:dd:ee:ff`, any common spelling); leave it
  out on `PUT` to keep them. `GET /devices` also gives `mac`, the hardware
  address seen now, and `private_mac`.
- `client=` on analytics, the Query log and the traffic map also takes a
  hardware address.
