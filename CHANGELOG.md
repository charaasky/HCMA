# CHANGELOG

## selector: objetivo lexicográfico (2026-11-29)

- Corrección: 10 targets fuera de banda (grilla fina 0.1 µF, banda 189.5–190.4 µF),
  por la regla de "una sola pieza de ajuste".
- Política: mínimas piezas dentro de banda (Fable §7duodecies) + descomposición
  determinista. 90/357 de la grilla de referencia cambian de lista; ninguno de esos
  90 corrige un fallo de tolerancia en esa grilla.
- Regeneración: un golden actualizado en el commit del fix (1f/190). Nada más pendiente.
  Los tests de pipeline no se ejecutaron (ngspice ausente); su independencia se
  verificó por lectura.
