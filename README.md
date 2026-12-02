# LanRoom

LanRoom lets devices on the same local network share files, images, links, and text through a password-protected room. Run the Hub on one computer and open its address in a browser on each device. The Hub, embedded web interface, discovery tool, and command-line sync client ship in one Go executable.

**For a first run, you only need Go and a writable directory.** The Hub creates its SQLite database and keys on startup. You can use the defaults without editing source files, creating an `.env` file, configuring a database server, or installing Node.js.

[Quick start](#quick-start) · [Launch options](#launch-options) · [Docker](#docker) · [Sync and discovery](#sync-and-discovery) · [Configuration reference](#configuration-reference) · [Troubleshooting](#troubleshooting)

## Quick start

1. Install Git and Go **1.27.1 or newer**, as specified in [go.mod](go.mod). Get this repository's clone URL from GitHub's **Code** menu. Replace the quoted placeholder below, including its angle brackets. The final argument gives the checkout a predictable directory name.

   ```sh
   git clone '<YOUR_REPOSITORY_CLONE_URL>' LanRoom
   cd LanRoom
   go version
   ```

2. From the repository root, start the Hub directly from source. The first build needs access to the Go module dependencies unless they are already cached.

   ```sh
   go run ./core/cmd/lanroom-hub
   ```

3. Open **http://127.0.0.1:8080** on that computer. Enter a room ID, a room password, and a device name. A room ID accepts 2–64 ASCII letters, digits, underscores, or hyphens. The web form requires at least four characters for the password. The first device to join a new room becomes its owner. Use **Ctrl+C** in the terminal to stop the Hub.

This first run listens on loopback. To join from a phone, restart the Hub using one of the LAN options below and open the **LAN Web** address on the phone. The current web interface is in Chinese. The room form fields, in order, are room ID, room password, and device name.

## Launch options

Choose one Hub command at a time. Run it from the same working directory on subsequent starts, or pass the same absolute `--data-dir`. Relative paths are resolved against the process's working directory.

| Goal | How to start | Where to connect |
| --- | --- | --- |
| Try it on one computer | `go run ./core/cmd/lanroom-hub` | `http://127.0.0.1:8080` |
| Run a reusable native binary | Build once, then run the executable | Localhost by default |
| Share across a trusted LAN temporarily | Start the Hub with `--allow-http-lan` | `http://<HUB_LAN_IP>:8080` |
| Share across a LAN using HTTPS | Supply a certificate chain and corresponding private key | `https://<CERTIFICATE_HOST>:8443` with the example below |
| Run on a server or NAS | Use `hub --headless` with your chosen network and storage flags | Same URLs as the equivalent native command |
| Run in a container | Build the Docker image, mount a data volume, and publish a port | The Docker **host's** address and published port |

### Build and run a native binary

**Windows PowerShell**

```powershell
go build -trimpath -o lanroom-hub.exe ./core/cmd/lanroom-hub
.\lanroom-hub.exe hub
```

**macOS or Linux**

```sh
go build -trimpath -o lanroom-hub ./core/cmd/lanroom-hub
./lanroom-hub hub
```

The `hub` subcommand is optional. The examples below use `./lanroom-hub`. On Windows, substitute `.\lanroom-hub.exe`. To run any example from source, substitute `go run ./core/cmd/lanroom-hub` for the executable.

### Share on a trusted LAN using HTTP

```sh
./lanroom-hub hub --allow-http-lan --http-port 8080
```

On your second device, open the **LAN Web** URL printed by the Hub. In a browser room you can also open **Scan to join** and select the computer's Wi-Fi or Ethernet address. The QR code carries the address and room ID. Enter the room password on the joining device. Send a short message in each direction to check the connection.

Use plain HTTP only on a network you trust. Someone able to modify the HTTP page in transit could replace its encryption code and capture the password. For repeat use across devices, choose HTTPS.

### Share using HTTPS

```sh
./lanroom-hub hub --http-port 8443 --tls-cert '<CERT_CHAIN_PEM_PATH>' --tls-key '<PRIVATE_KEY_PEM_PATH>'
```

Provide both PEM files. Each client must trust the issuer, and the hostname or IP in the URL must match the certificate. Open `https://<CERTIFICATE_HOST>:8443`. The same `--http-port` flag controls the HTTPS listener. Supplying both TLS flags enables TLS 1.3 or newer and defaults the bind address to `0.0.0.0`.

### Run headless or pre-create a room

```sh
./lanroom-hub hub --headless --data-dir '<PERSISTENT_DATA_DIRECTORY>' --http-port 8443 --tls-cert '<CERT_CHAIN_PEM_PATH>' --tls-key '<PRIVATE_KEY_PEM_PATH>'
```

`--headless` changes the startup banner. The Hub still runs in the foreground and serves the browser UI. To provision a room at startup, append `--init-room '<ROOM_ID>' --room-password '<ROOM_PASSWORD>'`. These flags create a missing room and leave an existing room's password intact. Prefer entering the password in the browser for interactive use. Command-line secrets can be visible in shell history or process listings.

## Docker

Run Docker commands from the repository root so the build can see `go.mod`, `core/`, and `web/`. Docker must be running in Linux-container mode.

**Check the builder version first.** The checked-in [Dockerfile](docker/Dockerfile) starts with `FROM golang:1.23-alpine AS builder`, while [go.mod](go.mod) requires Go 1.27.1. For a Docker build, set the first line to a published Alpine Go image providing Go 1.27.1 or newer, keeping the `AS builder` alias. This avoids depending on an older image's automatic toolchain download settings.

```sh
docker build -f docker/Dockerfile -t lanroom:local .
```

**Local browser only.** Publish the port on host loopback. The HTTP opt-in below lets Docker reach the process on the container interface. The host-side address limits the published port to the local machine.

```sh
docker run --rm --name lanroom -p 127.0.0.1:8080:8080 -v lanroom-data:/data lanroom:local --allow-http-lan --mdns=false
```

**LAN over HTTPS.** Put the PEM chain and key in a host directory, mount it read-only, and pass their **container paths** to the Hub. Replace the host path and adjust the two filenames to match your files.

```sh
docker run --rm --name lanroom -p 8443:8443 -v lanroom-data:/data --mount 'type=bind,source=<ABSOLUTE_CERT_DIRECTORY>,target=/certs,readonly' lanroom:local --http-port 8443 --tls-cert /certs/hub-chain.pem --tls-key /certs/hub-key.pem --mdns=false
```

For temporary trusted-LAN HTTP, use the local HTTP example with `-p 8080:8080` in place of `-p 127.0.0.1:8080:8080`. Open the Docker host's LAN address from your phone. Port publishing may expose the service on all host interfaces. These examples disable mDNS because bridge networks may not forward LAN multicast. Stop the container with `docker stop lanroom` from another terminal. Reuse the named volume `lanroom-data` to keep the Hub identity and rooms.

## Sync and discovery

Start the Hub first. Run these commands in a second terminal. The sync client receives and decrypts eligible files and images shared by other devices. To send a local file, use `--upload`.

```sh
# Pair once and receive files continuously. Stop with Ctrl+C.
./lanroom-hub sync --server 'https://<CERTIFICATE_HOST>:8443' --room '<ROOM_ID>' --password '<ROOM_PASSWORD>' --sync-dir '<LOCAL_SYNC_DIRECTORY>'

# Reconnect using the same directory and saved device credentials.
./lanroom-hub sync --server 'https://<CERTIFICATE_HOST>:8443' --room '<ROOM_ID>' --sync-dir '<LOCAL_SYNC_DIRECTORY>'

# Upload one file using the paired device and exit.
./lanroom-hub sync --server 'https://<CERTIFICATE_HOST>:8443' --room '<ROOM_ID>' --sync-dir '<LOCAL_SYNC_DIRECTORY>' --upload '<LOCAL_FILE_PATH>'

# Scan the LAN for hubs advertising via mDNS.
./lanroom-hub discover --timeout 5s
```

For a local-only Hub, use `--server http://127.0.0.1:8080`. For plain HTTP to a remote LAN IP, add `--allow-http-lan` to **both** the Hub and the sync command. Give each Hub/room pairing its own sync directory since each directory holds one device state file.

## Configuration reference

**After cloning:** replace the clone URL once. For the local quick start, all application defaults work as supplied. For LAN HTTPS, supply your two PEM paths and the matching address. For Docker, also check the builder and volume mapping. For CLI pairing, choose the room, password, and local output directory. Substitute each `<PLACEHOLDER>` with your value before running a command. Keep the quotes around paths with spaces.

### Runtime flags

The executable defines the flags in [core/cmd/lanroom-hub/main.go](core/cmd/lanroom-hub/main.go). Pass flags **after** their subcommand. LanRoom reads its application settings from CLI flags. No application-specific environment variables or configuration file are required.

| Hub flag | Default | When to set it |
| --- | --- | --- |
| `--bind` | `127.0.0.1` locally; `0.0.0.0` with TLS or LAN HTTP | Bind a specific interface IP on a multi-interface host. Clients use a reachable address. |
| `--http-port` | `8080` | Choose the single TCP listener for HTTP or HTTPS. Update client URLs and any port mapping. |
| `--data-dir` | `./data` | Store the database, encrypted blobs, and Hub identity keys in a persistent writable directory. |
| `--tls-cert`, `--tls-key` | Unset | Provide both paths to enable HTTPS. |
| `--allow-http-lan` | `false` | Explicitly permit HTTP on a non-loopback interface. |
| `--mdns` | `true` | Advertise a LAN listener. Set `--mdns=false` to disable multicast discovery. |
| `--headless` | `false` | Select the headless startup banner for server or NAS runs. |
| `--init-room`, `--room-password` | Unset | Provide both to pre-create a room. Choose an ID accepted by the web form. |
| `--gc-interval` | `1m` | Set a positive cleanup interval, e.g. `5m`. |

| Client command and flag | Default | What it controls |
| --- | --- | --- |
| `sync --server` | `http://127.0.0.1:8080` | Hub URL including scheme and port. |
| `sync --room` | `home` | Room ID. Match the browser or pre-created room. |
| `sync --password` | Unset | Room password for first pairing. Subsequent runs use the saved state. |
| `sync --device-name` | System hostname; fallback `LanRoom-Desktop` | Name shown to other room members. |
| `sync --sync-dir` | `./lanroom_sync` | Local decrypted files and saved pairing state. |
| `sync --max-mb` | `500` | Size limit in MiB for automatic downloads. |
| `sync --upload` | Unset | Encrypt and upload one local file, then exit. |
| `sync --allow-http-lan` | `false` | Allow the client to connect to a remote Hub over HTTP. |
| `discover --timeout` | `3s` | How long to listen for discovery replies. |

### Where settings and data live

| Location | What you will find there |
| --- | --- |
| [CLI entry point](core/cmd/lanroom-hub/main.go) | `runHubCLI`, `runSyncCLI`, and `runDiscoverCLI` define the defaults above. Normal deployment overrides them on the command line. |
| [Storage policy](core/internal/storage/models.go) | Compiled defaults for room quota (20 GiB), retention (168 hours), and chunk size (4 MiB). Changing source defaults requires rebuilding. |
| [Sync client](core/internal/syncclient/client.go) | `NewClient` chooses the device name and state file. `<SYNC_DIR>/.lanroom_state.json` holds the device secret and room key. Keep the directory private. |
| [Frontend](web/public/) and [Go embed entry point](web/embed.go) | Browser UI, browser-side encryption, and the service worker. The frontend uses the Hub's origin; rebuild the executable after editing web assets. |
| [Dockerfile](docker/Dockerfile) | Builder image, binary entry point, container port, and persistent `/data` path. |
| `<DATA_DIR>/` | Created at runtime. Holds `lanroom.db`, stored files, `server_id`, and Hub key files. Back up the whole directory together. |
| [Browser vault](web/public/vault.js) | Device credentials are saved per browser origin. Changing the scheme, hostname, or port can require pairing again. |

The clients encrypt shared text, filenames, and file chunks before upload. HTTPS also protects delivery of the browser application. On HTTPS or localhost the browser stores credentials using a non-exportable key. On LAN HTTP it uses a password-protected vault and asks you to unlock it again. The Hub, embedded frontend, and sync CLI use the same signing protocol version and should be upgraded together.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| The computer opens the UI but the phone cannot | Start in a LAN mode. Use the computer's LAN IP or certificate hostname on the phone. Check the host firewall, chosen TCP port, and guest Wi-Fi/client isolation. |
| HTTPS shows a certificate warning | Verify the issuing CA is trusted by the client and the URL hostname or IP appears in the certificate's subject alternative names. |
| Discovery returns no hubs | Confirm the Hub has a LAN listener with mDNS enabled. Try the direct host address if multicast is unavailable. |
| The room or saved identity seems to have disappeared | On the Hub, check the working directory or Docker volume. In the browser, reopen the original origin. For CLI pairing, check the sync directory. |
| Docker reports that the module requires a newer Go version | Compare the first `FROM` in the Dockerfile with the `go` directive in `go.mod`, then rebuild the image with a compatible builder. |
| The port is already in use | Stop the previous Hub or select another `--http-port`. Adjust the URL, firewall rule, and Docker mapping together. |

For Windows firewall commands and phone-pairing steps, see the [Windows LAN guide (Chinese)](LanRoom-LAN-Guide.md).

## Development

Run from the repository root. The API integration tests open temporary loopback connections and require permission to connect to localhost.

```sh
go test ./...
go vet ./...
go run ./core/cmd/lanroom-hub hub --help
go run ./core/cmd/lanroom-hub sync --help
go run ./core/cmd/lanroom-hub discover --help
```
