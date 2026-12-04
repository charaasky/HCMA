import Lake
open Lake DSL

package hcma

-- Mathlib (opcional: los teoremas de HCMA.lean usan core Lean; Mathlib se necesita para
-- refinements/estructuras más ricas en R3). Construir con `lake build` (lento).
require mathlib from git
  "https://github.com/leanprover-community/mathlib4.git" @ "v4.36.0"
