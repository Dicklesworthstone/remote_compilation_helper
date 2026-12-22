# SSH Setup Guide

This guide walks you through setting up SSH access to RCH workers, from key
creation to troubleshooting.

## 1. Generate SSH Keys

Use modern Ed25519 keys (fast and secure). You can use your default key or
create a dedicated key for RCH.

```bash
# Default key
ssh-keygen -t ed25519 -a 64 -C "rch-worker-access"

# Optional: dedicated key for RCH
ssh-keygen -t ed25519 -a 64 -f ~/.ssh/rch_worker -C "rch-worker-access"
```

Notes:
- Default key path is `~/.ssh/id_ed25519`.
- Use a passphrase when possible; SSH agents make this painless.
- `-a 64` increases KDF rounds for better protection if the key is stolen.

## 2. Copy Your Public Key to the Worker

### Option A: ssh-copy-id (Linux or macOS with Homebrew)

```bash
# If you used a dedicated key
ssh-copy-id -i ~/.ssh/rch_worker.pub user@worker-host

# If you used the default key
ssh-copy-id -i ~/.ssh/id_ed25519.pub user@worker-host
```

On macOS, `ssh-copy-id` is available via Homebrew:

```bash
brew install ssh-copy-id
```

### Option B: Manual authorized_keys

```bash
# Create ~/.ssh on the worker and set permissions
ssh user@worker-host "mkdir -p ~/.ssh && chmod 700 ~/.ssh"

# Append your public key
cat ~/.ssh/id_ed25519.pub | ssh user@worker-host "cat >> ~/.ssh/authorized_keys"

# Fix permissions on the worker
ssh user@worker-host "chmod 600 ~/.ssh/authorized_keys"
```

If you used a dedicated key, replace `id_ed25519.pub` with your key name.

## 3. Test the Connection

```bash
ssh -i ~/.ssh/id_ed25519 user@worker-host "echo OK"
```

If this prints `OK`, SSH is working.

Tip: Use an SSH alias in `~/.ssh/config` so you can use short names in
`workers.toml`.

## 4. SSH Agent Setup (Recommended)

### macOS

```bash
# Start agent for this shell
eval "$(ssh-agent -s)"

# Add key to agent and keychain
ssh-add --apple-use-keychain ~/.ssh/id_ed25519
```

Add to `~/.ssh/config`:

```
Host *
  UseKeychain yes
  AddKeysToAgent yes
```

### Linux

```bash
# Start agent for this shell
eval "$(ssh-agent -s)"

# Add key
ssh-add ~/.ssh/id_ed25519
```

### Windows (PowerShell)

```powershell
# Enable and start the agent service
Get-Service ssh-agent | Set-Service -StartupType Automatic
Start-Service ssh-agent

# Add key
ssh-add $env:USERPROFILE\.ssh\id_ed25519
```

## 5. Advanced Configurations

### SSH Config Shortcuts

`~/.ssh/config`:

```
Host rch-worker-1
  HostName 203.0.113.10
  User ubuntu
  IdentityFile ~/.ssh/rch_worker
```

Then in `workers.toml` you can use:

```toml
host = "rch-worker-1"
```

### Bastion / Jump Hosts (ProxyJump)

```
Host rch-bastion
  HostName bastion.example.com
  User admin
  IdentityFile ~/.ssh/bastion_key

Host rch-worker-*
  ProxyJump rch-bastion
  User ubuntu
  IdentityFile ~/.ssh/rch_worker

Host rch-worker-1
  HostName 10.0.1.10
```

### SSH Multiplexing (Faster Connections)

Each dispatch to a Unix worker opens one SSH connection and shares it among its
commands. This needs no setup. `ssh_control_persist_secs` in the `[transfer]`
section turns it off (`0`) or also borrows the daemon's open connection (a
positive value); see [configuration.md](configuration.md).

Do not give worker hosts a `ControlMaster` in your own `~/.ssh/config`. A
shared master carries every concurrent RCH session over one connection, and the
worker's sshd refuses sessions beyond its `MaxSessions` limit (10 by default;
the worker logs `error: no more sessions`). OpenSSH then connects directly but
prints `mux_client_request_session: session request failed: Session open
refused by peer` and `ControlSocket ... already exists, disabling multiplexing`
on stderr. RCH's control-plane checks require empty stderr, so the attempt
fails, and once retries run out the build runs locally. If you keep a shared
master for a worker, raise `MaxSessions` in that worker's `sshd_config` well
above your peak number of concurrent RCH sessions.

RCH's own connections use private sockets under `~/.ssh/rch/rch-*/master`
and an owned foreground SSH process. A guardian closes these connections if
their owner exits unexpectedly. On Linux and macOS, the normal daemon also
scans this directory at startup and once a minute for foreground RCH masters
orphaned by older daemons. Isolated worker pools do not run this recovery.

Recovery requires matching socket ownership, kernel peer credentials, process
birth identity, parent PID 1, and RCH's exact foreground command. It sends
OpenSSH's stop-listening request over the verified connection, allowing active
sessions to finish. The log reports `Requested drain of orphaned RCH SSH
master`; this confirms the drain request, not that every session has exited.
Each socket probe has a one-second deadline, and scanning continues in batches.
Unverifiable or deliberately backgrounded connections are left alone, as are
legacy log files and directory remnants. Linux recovery also requires a
readable, verified system init executable for PID 1; application containers or
restricted procfs views do not prove orphan ownership. On macOS, ambiguous command display
paths (for example, a home directory containing spaces) are conservatively
excluded from automatic recovery.

## 6. Troubleshooting

### Permission denied (publickey)

- Ensure the right key is used: `ssh -i ~/.ssh/id_ed25519 user@host`
- Verify server file permissions:
  - `~/.ssh` is `700`
  - `~/.ssh/authorized_keys` is `600`
- Check that the correct user is listed in `workers.toml`.

### Host key verification failed

```bash
ssh-keygen -R worker-host
ssh user@worker-host
```

### Connection timeout

- Verify the host is reachable and port 22 is open.
- Run a verbose SSH command:

```bash
ssh -vvv user@worker-host
```

### Agent forwarding not working

- Use `ssh -A` to forward your agent.
- Or add to `~/.ssh/config`:

```
Host rch-worker-*
  ForwardAgent yes
```

## 7. Next Steps

- [Configure workers](./workers.md)
- [Troubleshoot SSH and RCH issues](../TROUBLESHOOTING.md)
