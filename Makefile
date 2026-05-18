# AR500 lab — build, test, lint, and Ansible (IaC).
# Run from repository root. Ansible recipes cd into infra/ansible so ansible.cfg applies.

.DEFAULT_GOAL := help

ANSIBLE_DIR := infra/ansible
# Ansible runs via `uv` from $(ANSIBLE_DIR); see infra/ansible/pyproject.toml (first run: `cd infra/ansible && uv sync`).

# Optional Ansible passthroughs (examples):
#   make iac-apply TAGS=always,lab_observe
#   make iac-apply EXTRA_VARS='-e ar500_lab_grafana_admin_password=secret'
#   make iac-apply ASK_PASS=1              # prompt SSH password (needs: sudo apt install sshpass)
#   make iac-apply BECOME_PASS=1           # prompt sudo password (-K)
ANSIBLE_TAG_ARGS := $(if $(TAGS),--tags $(TAGS),)
ANSIBLE_SSH_PASS := $(if $(ASK_PASS),--ask-pass,)
ANSIBLE_BECOME_PASS := $(if $(BECOME_PASS),--ask-become-pass,)

.PHONY: help \
	build build-release build-release-perf clean \
	fmt fmt-check clippy test check \
	iac-sync iac-ssh-bootstrap iac-syntax iac-dry-run iac-apply iac-lint

help:
	@echo "AR500 — common targets"
	@echo ""
	@echo "Rust (mirrors .github/workflows/ci.yml for check):"
	@echo "  make build / build-release   cargo build --release --workspace"
	@echo "  make build-release-perf      cargo build --profile release-perf --workspace"
	@echo "  make fmt                     cargo fmt --all"
	@echo "  make fmt-check               cargo fmt --all -- --check"
	@echo "  make clippy                  clippy workspace, all targets/features, -D warnings"
	@echo "  make test                    cargo test --workspace --all-features"
	@echo "  make check                   fmt-check + clippy + test"
	@echo "  make clean                   cargo clean"
	@echo ""
	@echo "Ansible (uv + infra/ansible/.venv; authorized lab inventory only):"
	@echo "  make iac-sync                uv sync in $(ANSIBLE_DIR) (install/update tools)"
	@echo "  make iac-ssh-bootstrap       generate infra/ansible/.ssh/ar500_lab_ed25519 + ssh-copy-id hint"
	@echo "  make iac-syntax              uv run ansible-playbook --syntax-check"
	@echo "  make iac-dry-run             --check --diff (Docker tasks may be noisy; see infra/README.md)"
	@echo "  make iac-apply               live playbook run"
	@echo "  make iac-lint                uv run ansible-lint"
	@echo "  Optional: TAGS=tag1,tag2  EXTRA_VARS='-e key=value'"
	@echo "  SSH password: ASK_PASS=1 (install sshpass) or group_vars/targets/connection.secret.yml"
	@echo "  Sudo password: prompted by default (ansible.cfg); or BECOME_PASS=1, or connection.secret.yml"
	@echo "  Lab host: infra/scripts/lab-fix-prometheus-node-scrape.sh fixes node scrape -> Docker GW + reload"

build-release:
	cargo build --release --workspace

build: build-release

build-release-perf:
	cargo build --profile release-perf --workspace

clean:
	cargo clean

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
	cargo test --workspace --all-features

check: fmt-check clippy test

iac-sync:
	cd $(ANSIBLE_DIR) && uv sync

iac-ssh-bootstrap:
	bash $(ANSIBLE_DIR)/scripts/bootstrap-lab-ssh-key.sh

iac-syntax:
	cd $(ANSIBLE_DIR) && uv run ansible-playbook site.yml --syntax-check

iac-dry-run:
	cd $(ANSIBLE_DIR) && uv run ansible-playbook site.yml --check --diff $(ANSIBLE_TAG_ARGS) $(ANSIBLE_SSH_PASS) $(ANSIBLE_BECOME_PASS) $(EXTRA_VARS)

iac-apply:
	cd $(ANSIBLE_DIR) && uv run ansible-playbook site.yml $(ANSIBLE_TAG_ARGS) $(ANSIBLE_SSH_PASS) $(ANSIBLE_BECOME_PASS) $(EXTRA_VARS)

iac-lint:
	cd $(ANSIBLE_DIR) && uv run ansible-lint
