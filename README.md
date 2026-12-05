# Oraforge Linux SSH MCP

A remote SSH coding-agent bridge for ChatGPT, Claude and Gemini.

The AI clients connect to this service over MCP + OAuth. The MCP service then makes a real SSH connection to the configured Ubuntu/Linux target using a private key stored on the MCP host. It does not execute the shell locally.

## What your coding models can do

| Tool | What it does |
| --- | --- |
| ssh_exec | Run arbitrary Bash commands on the remote server |
| ssh_read_file | Read remote source/configuration files over SFTP |
| ssh_write_file | Create or atomically replace remote text files over SFTP |
| ssh_write_files | Stage and replace up to 50 remote text files in one tool call |
| ssh_list_directory | Browse remote directories, including hidden files |
| ssh_get_file_info | Inspect file type, size, owner IDs and permissions |
| get_remote_host_info | Verify the remote hostname, OS, SSH user and UID |

This gives a coding-capable model the primitives to inspect a repository, read and edit code, run tests, use Git, install dependencies, inspect logs and restart services. The model/agent is the coding brain; this MCP supplies the remote SSH and file-operation tools.

## Architecture

    ChatGPT / Claude / Gemini
              |
              | HTTPS + MCP Streamable HTTP + OAuth
              v
    linux-mcp.oraforgetech.com/mcp
              |
              | AsyncSSH (Ed25519 private key + verified host key)
              v
    SSH target: root@127.0.0.1:22
              |
              +-- Bash command execution
              +-- SFTP read / write / directory listing
              +-- Git / tests / packages / services

If the MCP service is deployed on the same Ubuntu server it manages, SSH_HOST=127.0.0.1 deliberately makes it SSH into that machine over loopback. If you later move the MCP gateway to a separate host, set SSH_HOST to the target server's DNS name or IP and install the gateway's public key in the target account's authorized_keys.

The requested target account is root. Successful root SSH authentication means connected models can administer the operating system. Only connect AI accounts you control and trust.

## Security — read before deployment

- Do not commit an SSH private key, real .env, OAuth tokens or passwords.
- The private identity is stored outside the repository at /etc/linux-mcp/ssh/id_ed25519.
- Its matching public key is installed in the target root account's authorized_keys.
- SSH host-key verification is enabled and uses /etc/linux-mcp/ssh/known_hosts. The service will not silently trust an unknown host.
- The systemd process runs as a dedicated unprivileged local user named linux-mcp. It gets remote root access only through the dedicated SSH key.
- Keep port 5000 bound to 127.0.0.1; expose the service only through HTTPS.
- The OAuth approval flow is one-owner. Anyone who knows the owner passphrase can authorize a client. All authorized clients receive equivalent SSH root access.
- The command audit log records a SHA-256 command hash and metadata, not command text or output.
- Output and file operations are bounded: 2 MiB per text file, 50 files and 20 MiB per batch. These limits do not restrict what commands the remote root account can execute.
- `ssh_write_files` stages all files before replacement and uses atomic rename per file. A multi-file batch is not a transaction; a failure during the replacement phase can leave earlier files committed.
- Existing deployments must also change `MAX_FILE_BYTES` in `/opt/linux-mcp/.env` to `2097152`; an explicit old environment value overrides the new code default.
- A command timeout sends TERM and then KILL to the SSH process channel as best effort. Some detached/background processes can survive a client timeout.
- AI-readable server content is untrusted. A malicious README, log or script can contain prompt injection intended to trick the model into executing unsafe commands.

### Important: the SSH private key previously pasted into chat

Treat that key as exposed. Do not copy it into this deployment. Generate a new dedicated key on the MCP host and remove the old key's public-key entry from root's authorized_keys once the replacement has been verified.

## Requirements

- Ubuntu or another Linux server with OpenSSH server enabled
- Python 3.11+
- DNS hostname pointing to the MCP host
- Nginx + Certbot for HTTPS
- A persistent writable directory for OAuth state and audit logs

## Deploy on the Ubuntu server

The examples use linux-mcp.oraforgetech.com and a gateway installed on the same machine as the SSH target. Replace the hostname with the actual DNS name you use.

### 1. Point DNS to the server

Create an A record:

| Type | Name | Value |
| --- | --- | --- |
| A | linux-mcp | Public IP of the Ubuntu server |

Wait until linux-mcp.oraforgetech.com resolves to the server.

### 2. Install system packages and create the service user

    sudo apt update
    sudo apt install -y git python3-venv openssh-client openssh-server nginx certbot python3-certbot-nginx
    id -u linux-mcp >/dev/null 2>&1 || sudo useradd --system --home-dir /opt/linux-mcp --shell /usr/sbin/nologin linux-mcp
    sudo systemctl enable --now ssh

If the service user already exists, do not create it again.

### 3. Clone and install the MCP

    sudo git clone https://github.com/SK108045/Linux_MCP.git /opt/linux-mcp
    sudo chown -R root:root /opt/linux-mcp
    sudo python3 -m venv /opt/linux-mcp/.venv
    sudo /opt/linux-mcp/.venv/bin/python -m pip install --upgrade pip
    sudo /opt/linux-mcp/.venv/bin/pip install /opt/linux-mcp
    sudo install -d -o linux-mcp -g linux-mcp -m 0700 /opt/linux-mcp/data

### 4. Generate the dedicated SSH key on the MCP host

This creates a new identity for the MCP service. The private half stays on the server and never enters GitHub.

    sudo install -d -o linux-mcp -g linux-mcp -m 0700 /etc/linux-mcp/ssh
    sudo -u linux-mcp ssh-keygen -t ed25519 -N '' \
      -f /etc/linux-mcp/ssh/id_ed25519 \
      -C linux-mcp-root-access
    sudo chmod 0600 /etc/linux-mcp/ssh/id_ed25519
    sudo chmod 0644 /etc/linux-mcp/ssh/id_ed25519.pub

Authorize only the new public key for root SSH:

    sudo install -d -o root -g root -m 0700 /root/.ssh
    sudo touch /root/.ssh/authorized_keys
    sudo chmod 0600 /root/.ssh/authorized_keys
    sudo sh -c 'cat /etc/linux-mcp/ssh/id_ed25519.pub >> /root/.ssh/authorized_keys'

Do not replace the existing authorized_keys file; this command appends the MCP public key and preserves other keys.

For a separate MCP gateway host, copy only id_ed25519.pub to the target server and append it to the target root account's authorized_keys. Keep the private key on the gateway.

### 5. Pin and verify the SSH server host key

For a gateway connecting to itself over loopback:

    sudo -u linux-mcp ssh-keyscan -H -t ed25519 127.0.0.1 \
      | sudo tee /etc/linux-mcp/ssh/known_hosts >/dev/null
    sudo chown linux-mcp:linux-mcp /etc/linux-mcp/ssh/known_hosts
    sudo chmod 0600 /etc/linux-mcp/ssh/known_hosts

Compare the host fingerprint from sshd with the pinned known-hosts entry:

    sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
    sudo ssh-keygen -lf /etc/linux-mcp/ssh/known_hosts

The SHA256 fingerprints must match. Do not continue if they differ. For a remote gateway, obtain the fingerprint from the target server's trusted console or administrator and compare it before trusting the ssh-keyscan result.

Test that the service account can SSH as root:

    sudo -u linux-mcp ssh \
      -i /etc/linux-mcp/ssh/id_ed25519 \
      -o IdentitiesOnly=yes \
      -o BatchMode=yes \
      -o UserKnownHostsFile=/etc/linux-mcp/ssh/known_hosts \
      root@127.0.0.1 'whoami && id -u'

Expected output:

    root
    0

If it fails, check SSH server policy without weakening it blindly:

    sudo sshd -T | grep -E 'permitrootlogin|pubkeyauthentication'
    sudo journalctl -u ssh -n 100 --no-pager

Root public-key login must be allowed by the server's SSH policy. Do not enable root password login to make this MCP work.

### 6. Configure .env

    sudo cp /opt/linux-mcp/.env.example /opt/linux-mcp/.env
    sudo nano /opt/linux-mcp/.env

Generate an OAuth approval passphrase:

    openssl rand -base64 32

Set these values (use the exact DNS hostname you pointed at the server):

    MCP_TRANSPORT=streamable-http
    MCP_HOST=127.0.0.1
    MCP_PORT=5000
    MCP_PUBLIC_URL=https://linux-mcp.oraforgetech.com
    MCP_ALLOWED_HOSTS=linux-mcp.oraforgetech.com
    OAUTH_OWNER_PASSWORD=<paste a newly generated unique passphrase>
    OAUTH_DB_PATH=/opt/linux-mcp/data/oauth.sqlite3
    OAUTH_ALLOWED_REDIRECT_HOSTS=chatgpt.com,chat.openai.com,platform.openai.com,claude.ai,claude.com,anthropic.com,console.anthropic.com,localhost,127.0.0.1,gemini.google.com,aistudio.google.com,oauth-redirect.googleusercontent.com,oauth-redirect-sandbox.googleusercontent.com,oauth-redirect-test.googleusercontent.com

    SSH_HOST=127.0.0.1
    SSH_PORT=22
    SSH_USERNAME=root
    SSH_KEY_PATH=/etc/linux-mcp/ssh/id_ed25519
    SSH_KNOWN_HOSTS_PATH=/etc/linux-mcp/ssh/known_hosts
    SSH_CONNECT_TIMEOUT_SECONDS=15

    DEFAULT_WORKING_DIRECTORY=/root
    COMMAND_TIMEOUT_SECONDS=120
    COMMAND_MAX_TIMEOUT_SECONDS=1800
    MAX_COMMAND_LENGTH=32768
    MAX_OUTPUT_BYTES=65536
    MAX_FILE_BYTES=2097152
    COMMAND_AUDIT_LOG=/opt/linux-mcp/data/command_audit.jsonl

Set ownership so only root can edit the environment and the service can read it:

    sudo chown root:linux-mcp /opt/linux-mcp/.env
    sudo chmod 0640 /opt/linux-mcp/.env

### 7. Install and start systemd

    sudo cp /opt/linux-mcp/deploy/linux-mcp.service /etc/systemd/system/linux-mcp.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now linux-mcp
    sudo systemctl status linux-mcp
    sudo journalctl -u linux-mcp -f

The app listens only on 127.0.0.1:5000. The process runs as local user linux-mcp, but its SSH identity authenticates as remote user root.

### 8. Nginx and HTTPS

    sudo cp /opt/linux-mcp/deploy/nginx-linux-mcp.conf /etc/nginx/sites-available/linux-mcp
    sudo ln -s /etc/nginx/sites-available/linux-mcp /etc/nginx/sites-enabled/linux-mcp
    sudo nginx -t
    sudo systemctl reload nginx
    sudo certbot --nginx -d linux-mcp.oraforgetech.com

Open inbound ports 80 and 443. Do not expose 5000 publicly.

Verify:

    curl -fsS https://linux-mcp.oraforgetech.com/health
    curl -fsS https://linux-mcp.oraforgetech.com/.well-known/oauth-authorization-server

MCP URL: https://linux-mcp.oraforgetech.com/mcp

## Connect the AI coding clients

### ChatGPT

Add a custom remote MCP connector with URL https://linux-mcp.oraforgetech.com/mcp, select OAuth, complete the owner approval page, and approve the connection. Then use a coding-capable ChatGPT workflow and ask it to inspect the remote repository through the SSH tools.

### Claude

Add a custom remote connector with the same /mcp URL and OAuth. Use automatic registration / DCR when offered. If manually configuring OAuth, the Claude callback is https://claude.ai/api/mcp/auth_callback; claude.ai is included in the default redirect allowlist.

### Gemini CLI

Add the following under mcpServers in ~/.gemini/settings.json:

    {
      "mcpServers": {
        "linux-server": {
          "url": "https://linux-mcp.oraforgetech.com/mcp"
        }
      }
    }

Restart Gemini CLI and complete the OAuth flow when prompted. This guide describes Gemini CLI's remote MCP integration; availability differs across Gemini app surfaces.

## Example coding workflow

A coding model can use the tools in this sequence:

1. get_remote_host_info — confirm it reached pawatax-prod as UID 0.
2. ssh_list_directory("/var/www") — discover the application folders.
3. ssh_list_directory("/var/www/my-app") and ssh_read_file(...) — inspect the project.
4. ssh_write_file(...) — change one file, or `ssh_write_files(files=[{"path": "/var/www/my-app/app.py", "content": "..."}, {"path": "/var/www/my-app/config.py", "content": "..."}])` — stage and replace several files in one tool call. Each item may also specify `file_mode`.
5. ssh_exec("git status --short && ...", working_directory="/var/www/my-app") — run tests, Git, package managers and service commands.

The models are not receiving a desktop or terminal UI; they are using MCP tools to perform the same kinds of remote operations a terminal coding agent performs.

## Operations

- Follow-up command logs: sudo journalctl -u linux-mcp -f
- Restart after config changes: sudo systemctl restart linux-mcp
- Update application: `sudo -u linux-mcp git -C /opt/linux-mcp pull --ff-only origin main && sudo /opt/linux-mcp/.venv/bin/pip install --force-reinstall --no-deps /opt/linux-mcp && sudo systemctl restart linux-mcp` (run Git as the checkout owner, then force-reinstall the package so the service imports the pulled source).
- Revoke all registered clients: stop the service and securely remove /opt/linux-mcp/data/oauth.sqlite3, then restart. This forces all clients to register/authorize again.
- SSH key rotation: create a new key, add its public half to root's authorized_keys, update SSH_KEY_PATH, test the connection, then remove the old public-key line.

## Development

    python -m pip install -e ".[dev]"
    ruff check src tests
    pytest

GitHub Actions runs Ruff and Pytest on Python 3.11, 3.12, 3.13 and 3.14.

## License

MIT
