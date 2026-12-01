**A. Sí, con un ajuste: el que escribe es el helper root, no el dashboard.**

- Si `charasky` puede escribir `config.json`, un dashboard comprometido puede tocar `boot-source` y `drives`. Además, el drop-in de systemd requiere root igual.
- Agregá un subcomando `hcma-ctl vm-set <vcpu> <mem> <smt>` que reciba solo 3 escalares (nunca JSON).
- El helper revalida (él es la frontera de confianza; la validación del dashboard es solo UX), reescribe únicamente `machine-config`, regenera el drop-in de límites y reinicia.
- `hcma-install.sh` llama al mismo subcomando, así hay un solo camino de código.
- En sudoers, cuidado con los comodines: parseo estricto en el helper (`^[0-9]+$`).

**B. No aportan nada.**

- El control-plane cuesta milisegundos, y el dashboard ya está corriendo.
- Lo que el usuario percibe es parar la VM, arrancar Firecracker y bootear el guest. Eso es independiente del lenguaje, y Firecracker ya es Rust.
- Si "rápido" es el arranque, medilo y optimizá el guest (kernel, rootfs, init) o usá snapshots.

**C. Cotas y derivación.**

- **Tipos:** entero estricto (`type(x) is int`, porque en Python `True` pasa por int).
- **`vcpu_count`:** entre 1 y `min(32, nproc del host)`; 32 es el tope de Firecracker. Con `smt=true` debe ser 1 o par.
- **`smt`:** default `false`, solo x86_64. Yo no lo expondría en el dashboard salvo necesidad real.
- **`mem_size_mib`:** piso igual a lo que tu guest necesita para bootear (por ejemplo 256). Techo igual a `MemTotal` del host menos una reserva (por ejemplo 1–2 GiB). Múltiplos de 64.
- **Límites derivados**, generados por el helper en `hcma-firecracker.service.d/10-limits.conf` más `daemon-reload`, nunca a mano:
  - `MemoryMax = mem_size_mib + 64M`
  - `CPUQuota = (vcpu_count + 1) × 100%` (reproduce tu 200% actual)
- **Bug latente hoy:** `MemoryMax=512M` con guest de 512 MiB deja overhead cero. Si el guest toca toda su RAM, el cgroup mata a Firecracker por OOM.

**D. Riesgos y mitigación.**

Con `Restart=no`, systemd no hace loop; el riesgo es que el monitor relance un config roto. Firecracker no tiene dry-run, así que la validación es tuya, pero cambiar 3 enteros acotados sobre una base conocida deja poco margen. La secuencia en el helper, bajo `flock`:

1. Validar los 3 valores.
2. Copiar el config actual a `.bak`.
3. Escribir a un temporal en el mismo directorio, `fsync`, y `os.replace` (atómico).
4. Escribir el drop-in y hacer `daemon-reload`.
5. Reiniciar el servicio.
6. Hacer health-check: `is-active` más un ping por vsock si lo tenés.
7. Si falla, restaurar `.bak` y el drop-in, reiniciar y devolver error al dashboard.

Además:

- `lanzar.py` revalida al arrancar (fail-closed), como defensa en profundidad.
- El POST necesita rol admin, CSRF, confirmación explícita (reiniciar mata lo que corre adentro) y log de auditoría.
- Verificá que el monitor no compita con el restart.

**E. No uses el API-sock.**

- `PUT /machine-config` solo funciona pre-boot. Firecracker no cambia vCPU en caliente, y en memoria solo ofrece balloon, que no sube el techo.
- El restart es inevitable de todos modos.
- Pasar a API-sock sería reemplazar `--config-file` por una secuencia de PUTs más `InstanceStart`: más estados y un socket que proteger, sin ganancia.
- Los cgroups de systemd tampoco se enterarían del cambio.

**Veredicto Go/Rust: overkill.** Son unas 150 líneas de Python sobre lo que ya tenés. Reescribir agrega toolchain, build y superficie de mantenimiento para ahorrar milisegundos que nadie va a percibir frente al boot de la VM.