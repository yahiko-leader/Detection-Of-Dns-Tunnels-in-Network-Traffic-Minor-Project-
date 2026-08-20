# Data Collection Guide

This document outlines the process for collecting the two types of network traffic required for this project: benign DNS queries and malicious DNS tunneling queries.

**Important:** The `.pcap` files you generate will be large. The `.gitignore` file in this repository is already configured to ignore `*.pcap` and `*.pcapng` files, so they will not be committed to Git. This is the correct behavior.

## Environment Setup

The recommended setup uses three machines, which can be your main computer and two virtual machines (e.g., using VirtualBox or VMware):

1.  **Your Host Machine (e.g., your Mac):** Used to capture **benign** traffic.
2.  **VM 1 (Linux - Server):** Runs the `iodined` server.
3.  **VM 2 (Linux - Client):** Runs the `iodine` client and connects to the server.

---

## Part 1: Capturing Benign DNS Traffic

The goal is to capture the DNS queries your computer makes during normal web browsing.

### Using Wireshark (GUI Method)

1.  **Install Wireshark:** If you don't have it, install it on your host machine.
2.  **Select Network Interface:** Open Wireshark and double-click the interface you use for internet (e.g., `Wi-Fi: en0`).
3.  **Apply Capture Filter:** In the filter bar at the top, type `udp port 53` and press Enter. This ensures you only capture standard DNS traffic.
4.  **Start Capturing:** Click the blue shark fin icon to begin.
5.  **Generate Traffic:** Use your computer normally for 15-30 minutes. Browse various websites (news, social media, forums) to generate thousands of legitimate DNS queries.
6.  **Stop and Save:** Click the red square icon to stop. Go to **File -> Save As...** and save the capture as `benign_traffic.pcap`.

### Using `tcpdump` (Command-Line Method)

1.  **Find Your Network Interface:** Run `ifconfig` or `networksetup -listallhardwareports` to find your active interface name (e.g., `en0`).
2.  **Run Capture Command:** Open your terminal and run the following, which will require your password.

    ```bash
    # Replace 'en0' with your actual network interface
    sudo tcpdump -i en0 -w benign_traffic.pcap 'udp port 53'
    ```
3.  **Generate Traffic:** Browse the web as described above.
4.  **Stop Capture:** Press `Ctrl + C` in the terminal. The `benign_traffic.pcap` file will be saved in your current directory.

---

## Part 2: Capturing DNS Tunneling Traffic

This process uses `iodine` to create a real DNS tunnel between two Linux VMs.

### Prerequisites: Domain and DNS Records

`iodine` requires you to **own a domain name** and have access to its DNS settings. Let's assume your domain is `your-domain.com`.

In your domain registrar's DNS management panel, create two records:

1.  **`A` Record:** Points a subdomain to your server VM's public IP address.
    *   **Type:** `A`
    *   **Name/Host:** `ns` (This creates `ns.your-domain.com`)
    *   **Value/Points to:** `[Public_IP_Address_of_VM_1]`

2.  **`NS` Record:** Delegates another subdomain to the `A` record you just created. This tells the internet that `ns.your-domain.com` is the authority for `tunnel.your-domain.com`.
    *   **Type:** `NS`
    *   **Name/Host:** `tunnel` (This creates `tunnel.your-domain.com`)
    *   **Value/Nameserver:** `ns.your-domain.com`

*Note: DNS changes can take several minutes to hours to propagate across the internet.*

### Step-by-Step Tunnel Setup and Capture

1.  **Install `iodine` on Both VMs:**
    ```bash
    # On both VM 1 (Server) and VM 2 (Client)
    sudo apt-get update
    sudo apt-get install iodine
    ```

2.  **Start the `iodined` Server (on VM 1):**
    This command starts the server, which listens for DNS queries directed at your special subdomain.

    ```bash
    # The 10.0.0.1 is the IP the server will use inside the tunnel.
    # The -f flag runs it in the foreground so you can see logs.
    sudo iodined -f -c 10.0.0.1 tunnel.your-domain.com
    ```

3.  **Start Capture and Client (on VM 2):**
    On the client VM, you'll use two separate terminal windows.

    *   **In Terminal 1 (Start the capture):**
        ```bash
        # Replace 'eth0' with your VM's network interface name
        sudo tcpdump -i eth0 -w tunneling_traffic.pcap 'udp port 53'
        ```

    *   **In Terminal 2 (Start the client):**
        ```bash
        sudo iodine -f tunnel.your-domain.com
        ```
        If successful, a new network interface (e.g., `dns0`) will be created on both VMs.

4.  **Generate Traffic Through the Tunnel:**
    The tunnel is now active. Use a third terminal on VM 2 to send data through it. This is what generates the tunneling queries you need to capture.

    *   **Continuous Ping:**
        ```bash
        # Ping the server's internal tunnel IP from the client
        ping -c 1000 10.0.0.1
        ```
    *   **File Transfer (SCP):** Transferring a file generates a large burst of traffic.
        ```bash
        # Create a 5MB dummy file
        dd if=/dev/urandom of=dummy_file.bin bs=1M count=5
        # Copy it through the tunnel to the server
        scp dummy_file.bin root@10.0.0.1:/tmp/
        ```

5.  **Stop and Save:**
    *   Stop the `ping` or `scp` command.
    *   Stop the `iodine` client (`Ctrl + C` in Terminal 2).
    *   Stop `tcpdump` (`Ctrl + C` in Terminal 1).

You will now have a `tunneling_traffic.pcap` file on VM 2 containing thousands of DNS queries used for tunneling, completing your dataset collection.
