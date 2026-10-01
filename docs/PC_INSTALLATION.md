# Guia de Instalação e Execução para PC / Servidores

Este guia descreve os passos para compilar, instalar e implantar o Arkhe OS e o Servidor MCP de IA em ambientes Desktop e Servidor (Linux, macOS, Windows).

---

## 1. Métodos de Instalação

### Opção A: Instalação Automática via Script (Recomendado)

O script `scripts/install-pc.sh` compila os binários em modo release, copia-os para o diretório executável do sistema e cria o arquivo de configuração de referência.

```bash
# Executar o instalador
bash scripts/install-pc.sh
```

Arquivos instalados:
- `/usr/local/bin/arkhe-os` — Executável do Kernel e serviços do SO
- `/usr/local/bin/arkhe-mcp` — Executável do Servidor MCP de IA
- `/etc/arkhe/config.toml` — Configuração do nó

---

### Opção B: Compilação Manual via Cargo

```bash
# 1. Compilar todo o workspace em modo release
cargo build --release --workspace

# 2. Os binários estarão disponíveis em:
# ./target/release/arkhe-os
# ./target/release/arkhe-mcp
```

---

### Opção C: Implantação via Docker / Docker Compose

Para ambientes de produção ou servidores VPS sem dependência direta do ambiente do sistema hospedeiro:

```bash
# Iniciar os contêineres do Arkhe OS e Servidor MCP
docker compose up -d

# Verificar o status dos serviços
docker compose ps

# Verificar logs em tempo real
docker compose logs -f
```

---

## 2. Configuração de Serviço no Systemd (Linux)

Para manter o Arkhe OS rodando continuamente em segundo plano em servidores Linux, crie os seguintes serviços systemd:

### `/etc/systemd/system/arkhe-os.service`
```ini
[Unit]
Description=Arkhe OS Kernel Daemon
After=network.target

[Service]
Type=simple
User=arkhe
ExecStart=/usr/local/bin/arkhe-os
Restart=always
RestartSec=5
Environment=ARKHE_TRUST_ANCHOR=arkhe:reference-node-2026
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

### `/etc/systemd/system/arkhe-mcp.service`
```ini
[Unit]
Description=Arkhe AI MCP Server
After=arkhe-os.service
Requires=arkhe-os.service

[Service]
Type=simple
User=arkhe
ExecStart=/usr/local/bin/arkhe-mcp
Restart=always
RestartSec=5
Environment=ARKHE_TRUST_ANCHOR=arkhe:reference-node-2026
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

Ativar e iniciar os serviços:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now arkhe-os
sudo systemctl enable --now arkhe-mcp
```

---

## 3. Criação de Mídia Bootável (ISO / Ventoy)

O Arkhe possui suporte para criação de imagens ISO inicializáveis bare-metal utilizando o bootloader Limine ou discos multiboot Ventoy.

### Criar ISO Bootável
```bash
# Compilar e gerar a imagem ISO
cargo run -p arkhe-iso -- build
```

A imagem criada estará pronta para gravação em pendrive USB ou execução em máquinas virtuais (QEMU / VirtualBox / VMware).

### Testar a ISO no QEMU
```bash
qemu-system-x86_64 -cdrom target/arkhe.iso -m 2048M -enable-kvm
```
