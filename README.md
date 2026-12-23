# ClearPass Traffic Generator

A single container that acts as one network device and sends real RADIUS and TACACS+ to ClearPass. Use it two ways:

- **Demo.** Play repeats every ticked request on its own interval, so Access Tracker keeps filling while you talk.
- **Troubleshooting.** Send fires one request and leaves the others alone. Change a field, send again, and read the result on the tape. A line is the result and the request name. Open it for what this host sent and what ClearPass sent back. Passwords stay hidden.

ClearPass matches the device by the source address of the packet plus the shared secret. NAS-IP-Address is only an attribute inside the request.

<img src="images/page.png" width="840" alt="The page. ClearPass is on the left and the tape is on the right.">

<img src="images/wireless-mac.png" width="720" alt="A wireless MAC-auth request.">

<img src="images/teap.png" width="720" alt="A TEAP request. The machine certificate is the computer and the user certificate is the person.">

<img src="images/tape.png" width="640" alt="The tape opened. A line is the result and the request name. Sent and Received are inside.">

## Quick start

On ClearPass, add one network device for the address these packets will come from. Use the same RADIUS secret and TACACS+ key you will type on the page.

```bash
git clone https://github.com/zemerick1/cppm-traffic-generator.git
cd cppm-traffic-generator
docker compose up --build
```

Open `http://localhost:8080`. Type the ClearPass address and the secret, press one of the **Add a request** buttons, then **Send**. **Play** repeats every ticked request.

The compose file uses host networking so ClearPass sees the VM address and Disconnect reaches UDP 3799. Docker Desktop on Windows does not present the Windows LAN address. Add the source address Access Tracker actually shows.

PAP, CHAP, MAC-auth, and TACACS+ also run without the image:

```bash
cd app && python3 server.py
```

PEAP, EAP-TLS, and TEAP need `eapol_test`, which the image builds. The image also includes `openssl` for the lab CA.

## What a request sends

The RADIUS secret, TACACS+ key, passwords, the lab CA, and client certificates are saved in this browser. They are not written into the container.

**RADIUS**

- MAC-auth is one PAP request. Username, User-Password, and Calling-Station-Id are the same client MAC. A new MAC on each send changes all three. The format has to match the service. `AA-BB-CC-DD-EE-FF` is the default.
- PAP and CHAP send the username and password you type.
- PEAP-MSCHAPv2 uses `eapol_test`. The outer identity is the username. Leave the server CA empty to skip server-certificate checks, or paste the CA that signed the ClearPass RADIUS certificate. Time checks are off.
- EAP-TLS uses a client certificate. Generate the lab CA, download `lab-ca.crt`, and add it to the ClearPass Trust List with Usage set to EAP. Then issue a certificate for the username on that request. A pasted certificate and key are used as-is.
- TEAP uses the same server CA. The outer identity is `anonymous`. Inner methods are EAP-MSCHAPv2, EAP-TLS, or a machine certificate followed by a user password or a user certificate. wpa_supplicant 2.12 speaks TEAP as updated by RFC 9930. ClearPass implements RFC 7170, so the first TEAP attempt is the interoperability check.
- Wireless requests use NAS-Port-Type 19, NAS-Identifier, Aruba-Essid-Name, and Aruba-Port-Identifier. The access request and the accounting start send the same Aruba vendor attributes: Essid-Name when an SSID is set, Port-Identifier when an AP MAC is set. Called-Station-Id is the AP MAC with no separators. The SSID is not appended to it.
- Wired requests use NAS-Port-Type 15.
- Service-Type defaults to Login. Call-Check is there for services that match on it.
- Message-Authenticator is always on.
- Accounting start is optional, and only after an Access-Accept. That includes MAC-auth, PAP, CHAP, PEAP, EAP-TLS, and TEAP. Every Class from the accept is echoed. Extra attributes are copied onto that start, which is how a Framed-IP-Address reaches the active session. The start also sends Service-Type, Acct-Authentic (RADIUS), Acct-Delay-Time 0, and Event-Timestamp. Called-Station-Id is included when the AP MAC is set. One Interim-Update follows a successful start, with Acct-Session-Time 1. Octet counters stay empty.
- Extra attributes come from the IETF, Aruba, HPE, Cisco, and Juniper dictionaries. User-Password, CHAP-Password, Message-Authenticator, and EAP-Message cannot be set that way.
- PEAP, EAP-TLS, and TEAP can set an EAP fragment size from 200 to 1400.

**TACACS+**

- ASCII or PAP login, then shell authorization, then accounting. A failed stage stops the chain.
- Each stage opens its own TCP connection, which is how an AOS-CX switch talks to ClearPass.
- Shell login sends `cmd*`. The command request sends `cmd=show`, `cmd-arg=running-config`, `cmd-arg=<cr>`, and accounts `configure terminal <cr>` with `task_id` and `priv-lvl`.
- `service=shell` is added when the arguments do not already set a service.
- Privilege 15 is administrators. The client port defaults to `vty0`.

## CoA and Disconnect

Turn on CoA for the network device, port 3799, with the same secret as authentication. After an Access-Accept the generator listens there and answers Disconnect and CoA.

Leave NAS-IP-Address empty. ClearPass sends the packet to that attribute, so the page fills it with this host. Any other address sends the packet somewhere else. On 802.1X an empty field also stops `eapol_test` from advertising 127.0.0.1 as the NAD.

On a Linux VM the compose file uses host networking. A published UDP port stays on docker-proxy and the packet never reaches the listener. Docker Desktop on Windows does not present the Windows LAN address.

The tape line is the ACK or NAK. Open it to see what ClearPass sent and what this host answered. Disconnect forgets the session. A bounce or role change keeps it. Reauthorize needs a role in Filter-Id. Uncheck Listen for CoA to close the port.

## Packet capture

Download capture on the tape saves a pcap. Each request is appended. Send one request and download it when you want that exchange by itself.

## Timers

Timeout, seconds is how long one exchange waits for a reply. The default is 8. It is sent when you press Play or Update. The every box on a request is how often Play starts a new attempt. TACACS+ defaults to 20 seconds and wireless RADIUS to 8. The shortest interval is 3 seconds.

Play captures the sheet when you press it. Update sends the edited sheet into a show that is already running. Requests are staggered by about a second so they do not land together. Raise the timeout when a login waits on a push approval.

## TODO

Top priority: Cert customization for both user and machine.

RadSec, TACACS+ single-connect, and unencrypted TACACS+ bodies. MPSK on ClearPass is a MAC-auth result. This does not run a WPA handshake.
