# Security Onion 3.4.0 — Installation Guide

| | |
|---|---|
| **Result** | Installed. `so-status` shows all 20 containers as `running`, and the web console login page responds. Setup still reported "Install had a problem", and five packages failed to download (section 9.6). |
| **Platform** | Windows 11 Home PC · VirtualBox 7.2.22 · Oracle Linux 9.9 · Security Onion 3.4.0 in EVAL mode, hostname `so-eval` |
| **Date** | 9 December 2026 |
| **Times** | UTC, as the logs record them |

> **Privacy:** No passwords appear in this guide. IP addresses, MAC addresses and email addresses are hidden with black boxes in the screenshots, and written as `<placeholders>` in the text. Put your own values in place of each placeholder.

**Contents**

1. What you are building
2. Placeholders used in this guide
3. Before you start
4. Virtual machine settings
5. Create the virtual machine
6. Install the operating system from the ISO
7. Run Security Onion Setup
8. Watching the install
9. Problems we hit and how they were fixed
10. Network workaround after a VM restart
11. After the install
12. Known limitations
13. Command cheat sheet
14. Timeline

---

## 1. What you are building

- **Security Onion 3.4.0** is a network security monitoring platform. Its 20 containers include Suricata (intrusion detection), Strelka (file analysis), Elasticsearch and Kibana (storage and dashboards), and SOC (the web console).
- **Why a VM:** Security Onion ships as an operating-system ISO, not as a Docker Desktop image, so this install runs in a VirtualBox virtual machine (VM).
- **EVAL mode** is for evaluation only. Setup labels it "Evaluation mode (not for production)".
- **Where it lives:** the VM `SecurityOnion` is stored on the external drive `G:`.
- **Two network cards inside the VM:**
  - `enp0s3` is the **management** card. It serves the web console and admin access.
  - `enp0s8` is the **monitoring** card. It receives the traffic that Security Onion analyses. Its promiscuous mode is set to **Allow All**.
- **Access:** only one PC, `<PC_IP>`, may open the web console, at `https://<SOC_IP>`.

## 2. Placeholders used in this guide

| Placeholder | What it stands for |
|---|---|
| `<SOC_IP>` | The fixed IP address of the management card. Typed with `/24` in Setup |
| `<GATEWAY_IP>` | Your router's IP address |
| `<PC_IP>` | The IP address of the one PC allowed to open the web console |
| `<ADMIN_EMAIL>` | The email address you choose as the web console login |
| `<WEB_PASSWORD>` | The password you choose for the web console login |
| `<VM_PASSWORD>` | The password for the Linux user `admin` on the VM |

Never paste real passwords into a chat, a ticket or a document.

## 3. Before you start

- [ ] **Windows 11 PC with administrator rights.** Needed to install VirtualBox, and for the optional change in section 10.
- [ ] **VirtualBox 7.2** (this build used 7.2.22).
- [ ] **The Security Onion 3.4.0 ISO.** This build used `securityonion-3.4.0-20261102.iso` (12.10 GB). Verify the download before you use it. The Security Onion download page provides a `.iso.sig` signature file, the signing key and a `gpg --verify` command.
- [ ] **Disk space.** The VM disk may grow to 200 GB. This build used about 52 GB at the end.
- [ ] **Memory.** The VM gets 12 GB of RAM. Docker Desktop was closed for this install.
- [ ] **Time.** From ISO boot (03:52 UTC) to a healthy status check (07:20 UTC) took about three and a half hours in this build, including the troubleshooting in section 9.
- [ ] **The license.** Setup shows the Elastic License v2 for the Elastic Stack and Security Onion components, and asks you to type `AGREE`. Read it first. Only you can accept it.
- [ ] **Values decided in advance:** hostname, static IP, gateway, DNS servers, your PC's IP for web access, admin email, web password, VM password, and the telemetry choice (this build chose **No**).
- [ ] **Documentation:** https://securityonion.net/docs

## 4. Virtual machine settings

These are the settings this build used.

| Setting | Value |
|---|---|
| Name | `SecurityOnion` |
| Type / version | Linux / Oracle Linux 9.x (64-bit) |
| Processors | 4 |
| Memory | 12,288 MB (12 GB) |
| Firmware / chipset | BIOS / PIIX3 |
| Boot order | Optical drive first, then hard disk |
| Autostart | Off |
| Graphics | VMSVGA, 16 MB video memory |
| Storage | SATA controller (AHCI). System disk `G:\VMs\SecurityOnion\SecurityOnion.vdi`, VDI, dynamically allocated, 200 GB maximum. Optical drive: the ISO during install, empty afterwards |
| Network adapter 1 (management) | Bridged to `Intel(R) Wi-Fi 6E AX211 160MHz`. Adapter type 82540EM. Cable connected. Promiscuous mode: Deny (default) |
| Network adapter 2 (monitoring) | Bridged to the same Wi-Fi adapter. Adapter type 82540EM. Cable connected. **Promiscuous mode: Allow All** |
| Pointing device | USB tablet (absolute pointing), so the mouse moves in and out of the VM window without capture. See section 9.9 |
| USB | USB 1.1 (OHCI) controller on. Only the virtual tablet is attached. No Extension Pack needed |
| Audio / clipboard | None / disabled |

Wi-Fi limits what the monitoring card can see. See section 12.

## 5. Create the virtual machine

1. Install **VirtualBox 7.2** for Windows.
2. Create a folder for the VM on the external drive: `G:\VMs\SecurityOnion`.
3. Click **New**. Set **Name** to `SecurityOnion`, **Folder** to `G:\VMs`, **Type** to **Linux**, and **Version** to **Oracle Linux 9.x (64-bit)**.
4. Set **Memory** to 12288 MB and **Processors** to 4.
5. Create a virtual hard disk: VDI format, dynamically allocated, 200 GB, at `G:\VMs\SecurityOnion\SecurityOnion.vdi`.
6. Open **Settings → Storage**. On the SATA controller, attach the Security Onion 3.4.0 ISO to the optical drive.
7. Open **Settings → System**. Keep the firmware as **BIOS**. Make sure the optical drive comes before the hard disk in the boot order. On the **Motherboard** tab, set **Pointing Device** to **USB Tablet** (section 9.9).
8. Open **Settings → Display**. Set the graphics controller to **VMSVGA** and video memory to **16 MB**.
9. Open **Settings → Network**:
   - **Adapter 1:** attached to **Bridged Adapter**, with your Wi-Fi adapter selected. Adapter type **Intel PRO/1000 MT Desktop (82540EM)**.
   - **Adapter 2:** the same bridged adapter and adapter type. Under **Advanced**, set **Promiscuous Mode** to **Allow All**.
10. Open **Settings → Audio** and turn it off. Open **Settings → USB**, turn the controller on, and choose **USB 1.1 (OHCI)** only (section 9.9).
11. Click **Start**.

## 6. Install the operating system from the ISO

1. The VM boots from the ISO. The installer warns that the disk will be destroyed and asks you to type the entire word `yes` to proceed. Type `yes` and press Enter.

   ![The installer warns that the disk will be erased and asks you to type yes](images/01-iso-install-warning.png)

2. The Anaconda installer copies and configures the system. Wait until it finishes.

   ![Operating system installation in progress](images/02-os-install-progress.png)

3. Create the user `admin`. Type `<VM_PASSWORD>` yourself. Choose a long password that you do not use anywhere else.
4. When the installer finishes, remove the ISO before the reboot. In VirtualBox, choose **Devices → Optical Drives → Remove disk from virtual drive**. Then reboot the VM.
5. Log in at the VM console as `admin` with `<VM_PASSWORD>`.

## 7. Run Security Onion Setup

Setup starts by itself after your first login as `admin`. If it has exited, start it again from the console:

```bash
sudo SecurityOnion/setup/so-setup iso
```

Type `<VM_PASSWORD>` at the sudo prompt.

**Keys.** Setup's welcome screen explains them. The arrow keys move around, the Space bar selects items in a list, and Enter goes to the next screen. On the summary screen, press **Tab** to choose **Yes** or **No**.

**License (not numbered).** Setup shows the Elastic License v2 and asks you to type `AGREE` in capitals and press Enter. Pressing Enter without typing `AGREE` ended Setup once in this build, so type `AGREE` first. Read the license before you accept it.

Work through the numbered steps in order. Step 1 appears only when Setup finds an earlier install.

**Step 1: Previous install (only on a re-run).** Setup says: "Setup has detected a previous install. Continuing the install will remove the previous install configuration. Selecting continue is a destructive action." Choose **Continue** only if you intend to reinstall. Choose **Exit** to leave the existing install alone.

![Setup warns about a previous install](images/03-setup-previous-install.png)

**Step 2: Welcome.** Choose **Yes**.

![Setup welcome screen, with the keyboard instructions](images/04-setup-welcome.png)

**Step 3: Select an option.** Choose **Install** ("Run the standard Security Onion installation"). Do not choose **Configure Network**, which only configures networking.

![Select an option: Install](images/05-setup-select-install.png)

**Step 4: Installation type.** Choose **EVAL** ("Evaluation mode (not for production)"). The other choices are IMPORT, STANDALONE, DISTRIBUTED and DESKTOP.

![Installation type: EVAL selected](images/06-setup-install-type-eval.png)

**Step 5: How should this node be installed?** Choose **Standard** ("This node has access to the Internet"). Choose **Airgap** only if the node has no Internet access.

![Node install type: Standard](images/07-setup-node-type-standard.png)

**Step 6: Hostname.** Replace the default `securityonion` with `so-eval`.

![Hostname set to so-eval](images/08-setup-hostname.png)

**Step 7: Management interface.** Select `enp0s3`. The list also shows each card's MAC address, which is hidden in the screenshot. `enp0s8` is reserved for monitoring.

![Management NIC selection, MAC addresses hidden](images/09-setup-management-nic.png)

**Step 8: How should the management interface get its address?** Choose **STATIC**. Setup marks it "recommended". DHCP is the other choice.

![Choose STATIC for the management interface](images/10-setup-ip-method-static.png)

**Step 9: IPv4 address.** Enter `<SOC_IP>/24`. Pick an address on your home network that your router will not hand to other devices. Reserving it in the router is the most reliable option.

![IPv4 address entry, hidden](images/11-setup-static-ip.png)

**Step 10: Gateway.** Enter `<GATEWAY_IP>`, your router's address.

![Gateway entry, hidden](images/12-setup-gateway.png)

**Step 11: DNS servers.** Setup pre-fills `8.8.8.8,8.8.4.4`. Replace it with your router's address and `1.1.1.1`, separated by a comma, as the prompt asks: `<GATEWAY_IP>,1.1.1.1`.

![DNS entry, router address hidden](images/13-setup-dns.png)

**Step 12: DNS search domain.** Setup pre-fills `searchdomain.local`. This build kept the default. Enter your own domain if you have one.

![DNS search domain, pre-filled with searchdomain.local](images/14-setup-dns-search-domain.png)

**Step 13: How would you like to connect to the Internet?** Choose **Direct**. Proxy is for networks where a separate proxy server carries traffic for git, Docker, wget, curl, yum and other Security Onion components. This build had no proxy.

![Internet connection: Direct](images/15-setup-internet-access.png)

**Step 14: Docker IP range.** Setup asks whether to keep the default Docker IP range. Choose **Yes**. Setup advises accepting Yes if you are unsure.

![Keep the default Docker IP range](images/16-setup-docker-range.png)

**Step 15: Monitor interface.** Press **Space** to tick `enp0s8`, which shows "Link UP", then choose **Ok**.

![Monitor interface: enp0s8 ticked, MAC address hidden](images/17-setup-monitor-nic.png)

**Step 16: Admin email for the web console.** Enter `<ADMIN_EMAIL>`. Setup says this account is also used for Elasticsearch and Kibana. Allowed characters are letters, numbers and `+ - _ % . @`, and capital letters are converted to lowercase.

![Admin email entry, hidden](images/18-setup-admin-email.png)

**Step 17: Web console password.** Type `<WEB_PASSWORD>` yourself. Keep it in a password manager.

![Password prompt for the admin account, email hidden](images/19-setup-web-password.png)

**Step 18: How would you like to access the web interface?** Choose **IP**. Setup says whichever option you choose is the only way to reach the web interface.

![Web access method: IP](images/20-setup-web-access-method.png)

**Step 19: Allow access to the web interface.** Choose **Yes**.

![Allow access to the web interface: Yes](images/21-setup-allow-web-access.png)

**Step 20: Allowed IP.** Enter `<PC_IP>`. Setup asks for "a single IP address or an IP range, in CIDR notation". Add more addresses later with `sudo so-allow`.

![Allowed IP entry, hidden](images/22-setup-allowed-ip.png)

**Step 21: SOC telemetry.** Choose **No**. This build declined telemetry. Setup says you can change the setting later on the SOC Configuration screen.

![SOC telemetry: No selected](images/23-setup-telemetry.png)

**Step 22: Review the summary.** Check each line:
- Node Type: **EVAL**
- Hostname: **so-eval**
- Network: **STATIC**, Management NIC: **enp0s3**
- Gateway, DNS, DNS Domain and Allowed IP match your plan
- Proxy: **N/A**
- SOC Telemetry: **disabled**

Setup asks whether to proceed and says to press **Tab** to select Yes or No. Select **Yes** and press Enter.

![Summary screen, addresses and email hidden](images/24-setup-summary.png)

**Step 23: The install runs.** Setup logs lines such as `2026-12-09T05:05:44Z | INFO | Executing command: ...`. During "Syncing Repos", the meter can read `0:00:01` for a long time. See section 8.

![Install starts; the Syncing Repos meter reads 0:00:01](images/25-install-starts.png)

## 8. Watching the install

### 8.1 Do not interrupt the repo sync

The repo sync can look frozen for a long time while packages download. Setup writes its detail to `/root/sosetup.log`. Do not press **Ctrl+C** to "unfreeze" it. Check progress from the second console instead. In the VM window, press **Alt+F2**, then run:

```bash
pgrep -a dnf                    # the running dnf reposync process, if any
sudo du -sh /nsm/repo           # the size should keep growing
sudo tail -n 20 /root/sosetup.log
```

Press **Alt+F1** to return to the first console.

### 8.2 What is normal

- The **Syncing Repos** meter reads `0:00:01` in the screenshot, and it can stay there while the download runs in the background. Judge progress by the size of `/nsm/repo` and the log, not by the meter.
- In this build, the first run was stopped during the repo sync. See section 9.1.

## 9. Problems we hit and how they were fixed

### 9.1 The first run was interrupted

- **What happened:** the first run reached the repo sync at about 04:38 UTC. The console looked stuck, with the meter at `0:00:01`. At 04:52 UTC Ctrl+C was sent to stop the run, and a shell prompt returned at 04:53. Setup was restarted at 04:58, and the previous-install screen (image 03) appeared.
- **Lesson:** check the second console (section 8.1) before you interrupt anything. Stopping Setup forced a restart. It did not fix the slow downloads, which had a separate cause (section 9.2).

### 9.2 Downloads were slow

- **Symptom:** the package downloads crawled, and the log filled with retries.
- **Measured before the fix:**
  - Two packet captures, analysed with a script: about **93 KB/s** (39% of segments retransmitted) and about **96 KB/s** (49% retransmitted).
  - A 20-second curl test timed out after receiving 1,023,991 of 4,000,000 bytes, an average of **51,176 B/s**. The MTU was already 9000 at that point.
  - The connection-tracking counter `ct_invalid` rose from **12,089 to 12,384** during the 20-second test.

  ![Speed test before the fix: 51 KB/s, MTU 9000, ct_invalid rising](images/29-speed-before-fix.png)

- **Cause found on this PC:**
  1. **Receive Segment Coalescing (RSC)** was enabled on the Wi-Fi adapter for both IPv4 and IPv6. RSC merges several incoming TCP packets into one large frame. Check it in PowerShell with `Get-NetAdapterRsc -Name 'Wi-Fi'`.
  2. **The checksums of the merged frames were wrong.** In one capture, none of the 390 large merged segments had a valid TCP checksum. All 1,719 normal segments were valid.
  3. At MTU 1500, VirtualBox's virtual card drops frames larger than 1,522 bytes. At MTU 9000 the frames reach the VM, but connection tracking marks them **INVALID**, and the firewall drops them. The TCP stack's checksum-error counter (`TcpInCsumErrors`) stayed at 0 in the same test, which fits with the firewall dropping the packets before TCP sees them. The server then resends the data, so downloads crawl.

### 9.3 The fix that worked (inside the VM, no Windows change)

The fix makes two changes on the management card, `enp0s3`:

1. **MTU 9000.** The large merged frames can then reach the VM.
2. **A traffic-control rule** that recalculates the TCP checksum of each incoming packet, for IPv4 and IPv6, so the firewall accepts it:

```bash
sudo tc qdisc replace dev enp0s3 clsact
sudo tc filter add dev enp0s3 ingress protocol ip prio 1 matchall action csum tcp
sudo tc filter add dev enp0s3 ingress protocol ipv6 prio 2 matchall action csum tcp
```

The rule needs the `iproute-tc` package, which was not installed. The fix installed it from the local repo:

```bash
sudo rpm -ivh /nsm/repo/iproute-tc-6.17.0-2.el9.x86_64.rpm
```

![The fix applied on the VM console](images/30-fix-applied.png)

**Results:**

| Measurement | Result |
|---|---|
| 20-second curl test, before the fix (05:49 UTC) | Timed out after 1,023,991 of 4,000,000 bytes, **51,176 B/s** |
| 30 MB test download, after the fix (05:54 UTC) | **5,141,388 B/s (5.1 MB/s)**. `ct_invalid` stayed at 14,802 |
| 25-second packet capture on the management card, after the fix | 34.2 MB, **1.36 MB/s**, 20.6% of segments retransmitted |
| Repo folder growth, 06:03:14 to 06:03:39 UTC (after the IPv6 change in 9.5) | 4,697 MB to 5,106 MB: **409 MB in 25 seconds, about 16 MB/s** |

The numbers differ because each row measures something different: one file download, a capture of all traffic on the card, and the growth of the whole repo folder across several connections. The repo growth is the figure that matters for the install.

![Speed test after the fix: 5.1 MB/s](images/31-speed-after-fix.png)

![Repo growth after the fix: 409 MB in 25 seconds](images/31b-repo-growth-speed.png)

**Trade-off:** the rule rewrites each incoming packet's checksum, so the VM no longer rejects packets for checksum errors. Corruption on the network is still caught by HTTPS (TLS) and by package signature checks. The changes are lost when the VM restarts (see section 10).

### 9.4 Things that did not work

- **MTU 9000 on its own.** The MTU was already 9000 during the 05:49 test, and the transfer still ran at 51,176 B/s while `ct_invalid` kept rising. The firewall still dropped the frames. The checksum rule is needed too.
- **A TCP window limit on two split routes.** An earlier attempt added two more-specific routes, `0.0.0.0/1` and `128.0.0.0/1`, via the gateway, with `window 1448` and `quickack 1`, to limit the receive window. It did not fix the slow transfer. By the time of the fix those routes were already gone, so the fix's `ip route del` commands reported `No such process`.

### 9.5 A reposync process got stuck on the IPv6 path

- **Symptom:** a `dnf reposync` process (PID 7963) was stuck, and the IPv6 path was the suspect.

  ![Failed downloads and retries from the stuck reposync, PID 7963](images/28-dnf-retry-progress.png)

- **Fix at 06:01 UTC:** IPv6 was turned off on the management card, and the stuck process was stopped:

  ```bash
  sudo nmcli dev modify enp0s3 ipv6.method disabled
  pgrep -a dnf                  # find the PID of the stuck reposync
  sudo kill <PID>               # stop only that stuck process
  ```

- Setup's retry then ran over IPv4 as a new reposync process, **PID 20473**. Image 31b shows it running at 06:03 UTC.
- **Note:** this change is made to the running device, not saved to the connection profile. It may return after a reconnect or reboot. Check the address state with `ip -6 addr show dev enp0s3 scope global`.

### 9.6 "Install had a problem" at the end

![Setup reports that the install had a problem](images/26-install-had-problem.png)

The dialog reads: *"Install had a problem. Please see /root/sosetup.log for details. A summary of errors can be found in /root/errors.log. Select Ok to exit."*

`/root/errors.log` (image 27) contains:

- Two retry messages: a command failed with exit code 1 (retry 1 of 5), and another with exit code 143 (retry 2 of 5).
- **Five packages that failed with "No more mirrors to try":** `gawk-all-langpacks`, `gcc`, `gcc-plugin-annobin`, `gdm` and `geoclue2`.

  ![Summary of errors.log: five packages with "No more mirrors to try"](images/27-error-summary.png)

Checks after Setup:

- `sudo so-status` showed all **20 containers running** (image 32).
- The local repo held **1,991 RPM packages**, and **none was zero bytes**.

**Not confirmed:** this guide does not show that the five failed packages were downloaded later. They may be the reason for the "Install had a problem" message, but that is not proven. To check whether they are in the repo:

```bash
sudo find /nsm/repo -name '*.rpm' | grep -E 'gawk-all-langpacks|gcc-11|gcc-plugin-annobin|gdm-|geoclue2'
```

If they are missing, do not re-run Setup just to fix them. Setup's previous-install screen (image 03) warns that continuing removes the existing install configuration. Read `/root/sosetup.log` first.

![All 20 containers running](images/32-so-status-all-running.png)

### 9.7 The web console did not answer right away

- At 06:57 UTC a request to the web console returned **HTTP 302**, a redirect to the login page, while Setup was still running.
- A later check returned **HTTP 200** with the login page.
- If the console does not open, run `sudo so-status` and check that `so-nginx` and `so-soc` are `running`. Check the allowed address with `sudo so-allow`.

### 9.8 Some admin scripts need sudo

Running `so-firewall` without `sudo` fails with a `PermissionError` on `/opt/so/log/so-firewall.log`. Run Security Onion's admin scripts with `sudo`.

### 9.9 The mouse did not work with the VM window

- **Symptom:** the host mouse was trapped in the VM window, or moved poorly between the host and the VM.
- **Cause:** the VM used a PS/2 mouse, which only reports relative movement, and its USB controller was off. VirtualBox needs an absolute pointing device to integrate the mouse without capture. Here that is a USB tablet, which needs the USB controller on. This guide does not install Guest Additions.
- **Fix** (VM settings only; power the VM off first):

  ```powershell
  & 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' modifyvm SecurityOnion --mouse usbtablet --usb-ohci on
  ```

  The command sets the pointing device to USB tablet and turns on the USB 1.1 (OHCI) controller. OHCI needs no Extension Pack. No host USB devices are attached, so the virtual tablet is the only device on the controller.

- **Check:** the VirtualBox log for the VM (`G:\VMs\SecurityOnion\Logs\VBox.log`) shows the device attached to the USB 1.1 controller in absolute mode (`Mode = "absolute"`). VirtualBox names the tablet `HidMouse` in its log, so look for the `Mode` line. The log should have no PS/2 mouse entry.
- **Test:** move the pointer into and out of the VM window. If the pointer is still captured, tick **Mouse Integration** in the VM window's **Input** menu. The host key, Right Ctrl by default, releases a captured pointer. The VM runs a text console, so the mouse only moves the pointer in and out of the window.
- **Revert:** power the VM off, then run `& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' modifyvm SecurityOnion --mouse ps2 --usb-ohci off`. Mouse integration will stop working.

## 10. Network workaround after a VM restart

The VM-side changes in section 9.3 are lost when the VM restarts. Check them after each restart:

```bash
ip link show enp0s3 | grep -o 'mtu [0-9]*'
tc -s filter show dev enp0s3 ingress
rpm -q iproute-tc
```

If the MTU is not `9000`, or the `csum` filters are missing, re-apply the fix. Install `iproute-tc` only if the check says it is missing. It stays installed across restarts:

```bash
rpm -q iproute-tc || sudo rpm -ivh /nsm/repo/iproute-tc-6.17.0-2.el9.x86_64.rpm
```

Then apply the changes. Type your VM password when sudo asks:

```bash
sudo ip link set dev enp0s3 mtu 9000
sudo tc qdisc replace dev enp0s3 clsact
sudo tc filter add dev enp0s3 ingress protocol ip prio 1 matchall action csum tcp
sudo tc filter add dev enp0s3 ingress protocol ipv6 prio 2 matchall action csum tcp
```

To remove all ingress filters, for example before you add them again, run:

```bash
sudo tc filter del dev enp0s3 ingress
```

To confirm the rule works, run `tc -s filter show dev enp0s3 ingress` before and after a download. The `Sent` counters should rise.

### Optional permanent fix on Windows

This removes the cause on the PC itself. It is **not** applied in this guide. Open **PowerShell as administrator** and run:

```powershell
Disable-NetAdapterRsc -Name 'Wi-Fi'
```

Wi-Fi may drop for a few seconds. The `-NoRestart` switch skips the adapter restart, so the change may only take effect at the next Wi-Fi reconnect or reboot. Check the result with:

```powershell
Get-NetAdapterRsc -Name 'Wi-Fi'
```

Both `IPv4Enabled` and `IPv6Enabled` should read `False`. To undo the change, run `Enable-NetAdapterRsc -Name 'Wi-Fi'`. Test a download in the VM after you make the change.

## 11. After the install

1. Run `sudo so-status`. All 20 containers should show `running`.
2. From the allowed PC, open `https://<SOC_IP>`. Browsers usually warn about the certificate, because Security Onion creates its own certificate by default. Continue only for this address.
3. Log in with `<ADMIN_EMAIL>` and `<WEB_PASSWORD>`.
4. If the VM password was ever typed into a chat, a ticket or a shared document, change it with `passwd`.
5. Log out of the VM console with `exit`, or leave it at the login prompt.
6. Before you unplug drive `G:`, shut the VM down with `sudo poweroff`, then wait until VirtualBox shows it as powered off.
7. For the disk repair after a Windows Update restart, and for enrolling the Kali Elastic Agent, see [Kali-Agent-Setup-Guide.md](../kali-elastic-agent-setup/Kali-Agent-Setup-Guide.md).

## 12. Known limitations

- **Evaluation only.** For production, use Security Onion's STANDALONE or DISTRIBUTED install, and follow its documentation.
- **Wi-Fi limits monitoring.** The monitoring card is bridged to a Wi-Fi adapter, which normally delivers only the PC's own traffic, plus broadcast and multicast traffic. Sensors therefore do not see most traffic between other devices. For real monitoring, use a wired mirror (SPAN) port or a network tap.
- **Promiscuous mode** is set to **Allow All** on the monitoring card. On Wi-Fi this helps only with the traffic the adapter delivers.
- **Some retransmissions remain.** After the fix, one post-fix capture still counted 20.6% of segments as retransmitted (section 9.3).
- **The web console only accepts the allowed address.** Setup asks for the allowed IP or CIDR range. If your PC's address changes, reserve it in the router, or run `sudo so-allow` in the VM console and add the new address.
- **VM-side network changes reset on restart.** See section 10.
- **The certificate is self-signed by default.** Browsers warn about it until you install a trusted certificate.

## 13. Command cheat sheet

Run these in the VM console, unless the table says otherwise.

| Task | Command |
|---|---|
| Service health | `sudo so-status` |
| Restart Setup | `sudo SecurityOnion/setup/so-setup iso` |
| Allow another PC | `sudo so-allow` |
| Setup log | `sudo tail -n 50 /root/sosetup.log` |
| Error summary | `sudo cat /root/errors.log` |
| Is a download running? | `pgrep -a dnf` |
| Size of the package folder | `sudo du -sh /nsm/repo` |
| Check the MTU | `ip link show enp0s3 \| grep -o 'mtu [0-9]*'` |
| Check the checksum filters | `tc -s filter show dev enp0s3 ingress` |
| Change a password | `passwd` |
| Shut down safely | `sudo poweroff` |
| Windows: check RSC (PowerShell) | `Get-NetAdapterRsc -Name 'Wi-Fi'` |

## 14. Timeline

All times are UTC, from the screenshots, the logs and the session notes.

| Time | Event |
|---|---|
| 03:52 | The VM boots from the Security Onion ISO |
| 03:54 | The installer's disk-erase warning appears. Type `yes` to continue |
| 04:06 | Operating system installation in progress |
| 04:38 | The first Setup run reaches the repo sync |
| 04:52 | The console looks stuck. Ctrl+C stops the run. A shell prompt returns at 04:53 |
| 04:58 | Setup is restarted, and the previous-install screen appears |
| 05:05:44 | The summary is confirmed and the install starts (log time) |
| 05:49 | Pre-fix test: a 20-second download times out at 51,176 B/s. `ct_invalid` rises from 12,089 to 12,384 |
| 05:54 | The fix is applied (`FIX-APPLIED`). Post-fix test: 30 MB at 5.1 MB/s, `ct_invalid` unchanged |
| 06:01 | IPv6 is turned off on the management card, and the stuck reposync process (PID 7963) is stopped |
| 06:03 | The retry runs over IPv4 as PID 20473. Repo growth: 4,697 MB to 5,106 MB in 25 seconds |
| 06:57 | A web console request returns HTTP 302 (redirect to the login page) |
| 07:16 | Setup reports "Install had a problem" |
| 07:20 | `errors.log` lists five failed packages. `so-status` shows all 20 containers running. 1,991 RPMs, none zero bytes |

---

*Screenshots come from the VirtualBox console. Black boxes hide the management IP address, the router's address, the MAC addresses of the network cards, the admin email address, the web-login user, and the allowed IP address. Public DNS servers and the default search domain are not hidden.*
