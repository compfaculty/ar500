# AR500 lab infrastructure (Ansible)

Ansible playbooks deploy a **Docker Compose** stack on an **authorized lab** Linux target (default inventory: Kali at `192.168.1.129`; change `ansible_host` in [ansible/inventory/hosts.yml](ansible/inventory/hosts.yml) for your lab): Prometheus, Grafana, cAdvisor, **node_exporter** (host `/proc`/`/sys`/`/` bind-mounts, scraped on the lab bridge as `node_exporter:9100`), **nginx-prometheus-exporter** (scrapes nginx `stub_status`), and an **nginx + whoami** HTTP target on **non-default ports** to avoid colliding with existing services.

**Terraform is out of scope** for this tree (see project plan).

## Prerequisites

- Control node: Ansible 2.14+ (`ansible-core`). **Recommended:** install via [uv](https://docs.astral.sh/uv/) from [ansible/pyproject.toml](ansible/pyproject.toml) (`cd ansible && uv sync`); repo root [Makefile](../Makefile) runs playbooks with `uv run`.
- Target: Debian/Kali with `sudo` over SSH. Prefer **SSH keys** (see [SSH key login](#ssh-key-login-recommended)); **password** is optional ([SSH password login](#ssh-password-login)).
- Operator sets inventory and variables so **only lab systems** are touched.

## SSH key login (recommended)

### Repo-local key (default for this playbook)

1. From the repo root: **`make iac-ssh-bootstrap`** — creates **`infra/ansible/.ssh/ar500_lab_ed25519`** (gitignored) and prints a one-liner.
2. Install the **public** key on the lab target (password OK for this step only), e.g.  
   **`ssh-copy-id -i infra/ansible/.ssh/ar500_lab_ed25519.pub …`** as printed.
3. Run **`make iac-apply`** — you will be prompted for the target’s **sudo** password (see [ansible/ansible.cfg](ansible/ansible.cfg) `become_ask_pass`).

Ansible picks up the private key via [ansible/group_vars/targets/_ssh_lab_key.yml](ansible/group_vars/targets/_ssh_lab_key.yml) (`IdentitiesOnly` + `ForwardAgent`). To use your normal **`~/.ssh`** keys instead, delete **`_ssh_lab_key.yml`**. To override SSH settings, use **`group_vars/targets/connection.secret.yml`** (see [connection.secret.yml.example](ansible/group_vars/targets/connection.secret.yml.example)).

### Other options

- **`~/.ssh/config`** / default keys / **ssh-agent** — remove **`_ssh_lab_key.yml`** so Ansible does not force the repo-local key.
- **SSH `Host` alias** (e.g. `kali-z570`): [ansible/ssh_config.example](ansible/ssh_config.example) + **`ansible_host: kali-z570`** in `hosts.yml` (and usually delete **`_ssh_lab_key.yml`** if the config supplies **`IdentityFile`**).

## SSH password login

If you do **not** use key auth, password login needs **`sshpass`** on the control node. Inventory should set **`ansible_user`** (default file already uses `kali`):

```bash
sudo apt install sshpass
```

**Interactive prompt** (no password stored in the repo):

```bash
make iac-dry-run ASK_PASS=1
make iac-apply ASK_PASS=1
```

**Sudo:** this repo’s [ansible/ansible.cfg](ansible/ansible.cfg) sets **`become_ask_pass = True`**, so `make iac-apply` prompts for the target’s sudo password when needed. For non-interactive runs, set **`ansible_become_password`** in `connection.secret.yml` or use **`BECOME_PASS=1`** if you disabled the config default.

**Non-interactive:** copy [ansible/group_vars/targets/connection.secret.yml.example](ansible/group_vars/targets/connection.secret.yml.example) to `ansible/group_vars/targets/connection.secret.yml` (gitignored), set `ansible_user`, `ansible_password`, and optionally `ansible_ssh_common_args` to prefer password over local SSH keys. Example:

```yaml
ansible_ssh_common_args: '-o PreferredAuthentications=password -o PubkeyAuthentication=no'
```

Then run `make iac-apply` without `ASK_PASS=1`.

## High-risk tooling reminder

`mhdos-rs` / `lab-http-hammer` load generation is for **authorized targets only**. Use env acks and Cargo features per [docs/mhdos-rust/HIGH-RISK-FEATURES.md](../docs/mhdos-rust/HIGH-RISK-FEATURES.md) and [docs/mhdos-rust/PDR.md](../docs/mhdos-rust/PDR.md).

## Layout

| Path | Purpose |
|------|---------|
| [compose/docker-compose.yml](compose/docker-compose.yml) | Upstream Compose definition (profiles `observe`, `web`). |
| [ansible/](ansible/) | Playbook, inventory, `group_vars`, roles, [ssh_config.example](ansible/ssh_config.example), `scripts/bootstrap-lab-ssh-key.sh`. |
| [LAB-RUNBOOK.md](LAB-RUNBOOK.md) | Mode matrix, ramp guidance, Grafana hints. |

## Quick start

From the **repository root** (uses uv-managed `ansible-core` in `infra/ansible/.venv`):

```bash
make iac-sync          # once: uv sync in infra/ansible
make iac-syntax        # syntax check
make iac-dry-run ASK_PASS=1   # dry run + SSH password prompt (see SSH password login)
make iac-apply ASK_PASS=1     # live run + SSH password prompt
```

Or from `infra/ansible` after `uv sync`:

```bash
cd infra/ansible
uv run ansible-playbook site.yml --check --diff   # dry run (see note below)
uv run ansible-playbook site.yml
```

With a system `ansible-playbook` on `PATH` (same flags; inventory defaults via `ansible.cfg`):

```bash
cd infra/ansible
ansible-playbook site.yml --check --diff
ansible-playbook site.yml
```

Override Grafana password (avoid default `changeme`):

```bash
# uv
uv run ansible-playbook site.yml -e ar500_lab_grafana_admin_password='your-secret'
# or system ansible-playbook
ansible-playbook site.yml -e ar500_lab_grafana_admin_password='your-secret'
```

### Tags (partial apply)

| Tag | Effect |
|-----|--------|
| `always` | Lab prefix, Docker sanity, `docker-compose.yml`, `.env` (applied whenever playbook runs with tag selection that includes dependencies — see Ansible tag rules). |
| `lab_observe` | Prometheus, Grafana, cAdvisor, node_exporter (profile `observe`). |
| `lab_web` | nginx + whoami + **nginx_exporter** (profile `web`). |
| `lab_firewall` | Only when `ar500_lab_deploy_firewall_sample: true`: writes example nft fragment under the lab prefix. |

Examples:

```bash
ansible-playbook -i inventory/hosts.yml site.yml --tags lab_observe
ansible-playbook -i inventory/hosts.yml site.yml --tags lab_web
```

To run **only** observe or web while still refreshing common files, use:

```bash
ansible-playbook -i inventory/hosts.yml site.yml --tags always,lab_observe
ansible-playbook -i inventory/hosts.yml site.yml --tags always,lab_web
```

### Coexistence defaults

- Files live under **`/opt/ar500-lab`** (override `ar500_lab_prefix`).
- HTTP target listens on **`18080`** by default (`ar500_lab_http_port`).
- Grafana on **`13000`**; Prometheus UI bound to **`127.0.0.1:19090`** by default (SSH tunnel if you need the UI from another host).
- **No** `apt upgrade` / dist-upgrade; only explicit package installs when Docker is missing (`ar500_lab_docker_packages`).
- Set `lab_skip_web: true` or `lab_skip_observe: true` in `group_vars` to skip roles.

### `--check` caveat

Check mode still executes some lookups; `docker compose up` is **not** check-safe. Expect possible noise or skips for container tasks after validating templates and files.

## After deploy

- Load target: `http://<target>:18080/` (static), `http://<target>:18080/api/` (whoami JSON).
- Grafana: `http://<target>:13000/` — two dashboards are **provisioned automatically** (JSON under `roles/observability/files/dashboards/`):
  - **AR500 Lab — mhdos-rs target impact** (`ar500-mhdos-lab-target`): **host-first** (CPU % gauge, load, memory used/available, root FS %, CPU by mode, RAM series, disk throughput/util), then nginx RPS/connections, cAdvisor for victim containers, NIC/TCP/socket pressure for flood signatures.
  - **Node Exporter Full (lab)** (`ar500-node-exporter-full`): upstream [dashboard 1860](https://grafana.com/grafana/dashboards/1860) patched to use datasource UID `ar500-prometheus`.
- Prometheus jobs: `prometheus`, `node`, `cadvisor`, `nginx` (the `nginx` target is **down** until the `web` profile is up).

Datasource UID is fixed as **`ar500-prometheus`** so dashboards resolve without manual import steps.

## Variables

See [ansible/group_vars/targets/lab.yml](ansible/group_vars/targets/lab.yml) for ports, bind addresses, Docker install toggle, and skip flags.
