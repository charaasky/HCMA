# LLM inside the microVM (local boundary)

Run the **model inside** the Firecracker microVM, instead of calling an external API. The LLM stays
**contained** in the hardware boundary: its runtime lives in the guest (ring -1), like the agent,
and `px-motor` keeps watching the subject on the host.

> This does **not** replace work-product verification (`work_verification.py`): the model runs
> inside (good), but its *output* still needs governance and deterministic verification.

## Already wired

The gateway (`dashboard/llm_gateway.py`) already distinguishes a **local** vs **external** provider:

- `_provider_is_local(base)` -> `localhost`/`127.0.0.1`/`.local`/`.internal` is local.
- `_scheme_allowed(url)` -> allows `http` **only** for loopback/local.
- `_egress_facts(...)` -> with a local provider, **all** facts (including `secret`) stay local; with
  an external provider they are filtered.

A first-class config block was added to `dashboard/llm_config.py`:

```json
"local_llm": { "enabled": false, "port": 8080, "model": "local" }
```

With `enabled=true`, `_conn()` resolves to `http://127.0.0.1:<port>/v1` (provider `local`), without
an API key, and forces the local `model`. The gateway **circuit** becomes:
`client -> gateway -> 127.0.0.1:<port> -> LLM in the guest`.

## Requirements (honest)

- **CPU-only.** Firecracker does no GPU passthrough; inference runs on CPU. A 7B Q4 model needs
  ~4-5 GB resident RAM; add headroom for KV-cache and the OS.
- The default microVM is **512 MiB / 1 vCPU** (`config.json`) - for an LLM you must raise
  `mem_size_mib` and `vcpu_count` (e.g. 8192 MiB / 4 vCPU for a 7B).
- **Large rootfs** for the weights (several GB) or, better, mount the weights as a **second
  read-only block device** (`drives` in `config.json`) rather than inside the rootfs.

## How to build it

El runtime CPU está implementado (Fase 3.5, sin driver de GPU):

1. **llama-server**: `HCMA_LLAMA_URL=<url> HCMA_LLAMA_SERVER_SHA256=<sha256> sudo sh
   build_llama_server.sh` descarga y verifica el binario estático a `./llama-server` (o proveé tu
   propio binario vía `HCMA_LLAMA_SERVER`). `build_rootfs_firecracker.sh` lo instala en
   `usr/local/bin/llama-server` del rootfs.
2. **Pesos**: `HCMA_MODEL_URL=<url> HCMA_MODEL_SHA256=<sha256> sudo sh build_weights_disk.sh` crea
   `weights.ext4` (segundo disco read-only). `generate_config.py` lo agrega como drive `weights`
   (env `HCMA_LLM_WEIGHTS`) y `guest_init` lo monta en `/mnt/weights`.
3. **Arranque**: `agent_supervisor.py` levanta `llama-server --model /mnt/weights/model.gguf
   --host 127.0.0.1 --port 8080` bajo uid 101 (no-root), junto al agente y al shim.

## Transport (how to expose the port to the host)

### Option A - tap device (standard, any HTTP server)

Add a `network-interfaces` to `config.json` with a `tap` (e.g. `tap0`), bring up a bridge/NAT on the
host, and the guest gets an IP. The host reaches the LLM at `http://<guest-ip>:<port>` (or a
port-forward to loopback).

- **Honest tradeoff:** this reintroduces a network path to the microVM (previously
  `network-interfaces: []`). That surface is **only** the LLM port, still covered by `px-motor` +
  the local gateway. The "no network" claim is relaxed on purpose.

### Option B - vsock (keeps the microVM network-free) — BUILT (Fase 3.6)

The vsock transport is now implemented and unit-tested:

- **Host** `architecture/scripts/llm_vsock_forward.py` — escucha en `127.0.0.1:<port>` (default
  8080) y reenvía cada conexión por vsock al shim del guest, vía el UDS `/run/hcma/vsock.sock_5001`.
  Unidad systemd: `hcma-llm-vsock-forward.service`.
- **Guest** `architecture/scripts/llm_vsock_shim.py` — escucha en el puerto vsock 5001 y reenvía a
  `127.0.0.1:<llm_port>` (llama.cpp `server` / ollama). Lo instala `build_rootfs_firecracker.sh` y lo
  supervisa `agent_supervisor.py` (uid 101, igual que el agente).

Puertos: el LLM TCP (default 8080) es `local_llm.port` en AMBOS lados (host y guest); el puerto
vsock (5001) es interno y distinto del 5000 del agente. Cadena completa:
`gateway -> 127.0.0.1:8080 (forwarder) -> vsock:5001 -> shim -> 127.0.0.1:8080 (llama)`.

**Pendiente (requiere VM + modelo):** la verificación end-to-end con el llama-server corriendo en el
guest; los componentes y sus tests (forwarder + shim) ya están verdes.

## Configure from the dashboard

Via `llm_config.save()` (which already persists the block):

```python
llm_config.save({"local_llm": {"enabled": True, "port": 8080, "model": "my-model-7b"}})
```

Or equivalently via `provider`/`base_url`/`model` in the panel (the gateway treats it the same if the
host is loopback). With `enabled`, the gateway **requires no API key** and forces the local `model`.

The dashboard LLM tab has a "**Local LLM (inside the microVM)**" block (enable checkbox + port +
model).

## Honest limits

- **CPU-only** -> latency/throughput bounded by the machine; not a GPU replacement.
- The model is still **a binary you can verify** with `work_verification.py` (output does not
  self-certify).
- "LLM inside" **reduces** dependence on the external vendor, but does **not** eliminate the output
  governance problem (the model can still hallucinate or drift).

See also: `README.md` (boundary), `../scripts/work_verification.md` (work-product verification).
