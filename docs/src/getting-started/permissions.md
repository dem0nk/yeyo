# Permissions

Capturing live traffic lets a program read everything that crosses the
network interface, including other programs' data. Every operating system
restricts it, so yeyo needs extra rights for live capture.

Reading a saved file with `-r` needs none, and neither does `yeyo -D` on most
systems.

## Linux

The simplest option is to run yeyo with `sudo`:

```bash
sudo yeyo
```

To capture without `sudo`, give the binary the two capabilities capture
needs, once:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v yeyo)"
```

- `cap_net_raw` lets it open a raw socket, which is how packets are read.
- `cap_net_admin` lets it put the interface into promiscuous mode.

Capabilities belong to the file, so you need to run this again after every
upgrade, since upgrading replaces the file. Anyone who can run that binary
can then capture, so only do this on a machine you control.

## macOS

Run yeyo with `sudo`:

```bash
sudo yeyo
```

macOS captures through `/dev/bpf*` devices, which only root can open by
default. If you've installed [Wireshark](https://www.wireshark.org), its
**ChmodBPF** helper makes these devices readable by the `access_bpf` group.
Add yourself to that group and you can capture without `sudo`:

```bash
sudo dseditgroup -o edit -a "$USER" -t user access_bpf
```

Log out and back in for the group change to apply.

## Windows

Install [Npcap](https://npcap.com/#download) first. With its default
settings, any user can capture and no extra step is needed.

If Npcap was installed with **Restrict Npcap driver's access to
Administrators only**, run Windows Terminal as Administrator: right-click it
and choose **Run as administrator**.

## Without permission

If yeyo can't open the interface, it stops before capturing and says so:

```
yeyo: cannot open en0: ... Permission denied
hint: capturing needs extra privileges; try running with sudo (on Windows, as Administrator)
```

<div class="next">

**Next:** [The live view](../guide/live-view.md).

</div>
