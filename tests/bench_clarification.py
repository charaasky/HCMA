#!/usr/bin/env python3
# Medir la decisión de qué memorizar en la clarificación (devolver texto → confirmar → guardar).
# Pregunta: ¿la carga de clarificaciones tiende a cero, y con qué mecanismo?
#   (a) memoizar el texto exacto (key, viejo, nuevo)  -> reusa solo si el texto reaparece idéntico
#   (b) memoizar la intención POR KEY -> 1 pregunta por key, predice el resto de esa key
#   (c) clasificador por similitud     -> ya medido en bench_relearn_audit.py (techo ~20% de error)
#
# Workload declarado (reproducible): update-only (el valor cambia de verdad, todas 'different'),
# relearn-only (el secreto revocado se re-tipea reformulado, todas 'same'), y mixed (alterna).
def workload():
    ev = []  # (key, label, text) ; label True = "same" (bloquear), False = "different" (permitir)
    for k in ["precio:dolar", "stock:unidades", "auto:color", "servidor:temp", "usuario:nick"]:
        for i in range(10):
            ev.append((k, False, f"{k}#v{i}"))
    for k in ["secreto", "pii:dni"]:
        for i in range(10):
            ev.append((k, True, f"{k}#refraseo{i}"))
    for i in range(10):
        ev.append(("mixto", i % 2 == 0, f"mixto#{i}"))
    return ev

def measure(events):
    seen_a = set(); ask_a = 0
    key_label = {}; ask_b = 0; err_b = 0
    a_curve, b_curve = [], []
    for key, label, text in events:
        # (a) texto exacto
        if (key, text) not in seen_a:
            seen_a.add((key, text)); ask_a += 1
        # (b) por key: 1ª vez pregunta y guarda la intención; después predice
        if key not in key_label:
            key_label[key] = label; ask_b += 1
        elif key_label[key] != label:
            err_b += 1
        a_curve.append(ask_a); b_curve.append(ask_b)
    return ask_a, ask_b, err_b, a_curve, b_curve

def main():
    ev = workload(); n = len(ev)
    ask_a, ask_b, err_b, a_curve, b_curve = measure(ev)
    print(f"eventos={n}  (update-only 50, relearn-only 20, mixed 10)")
    print(f"(a) memoizar texto exacto: {ask_a}/{n} clarificaciones  ({ask_a/n:.0%})")
    print(f"(b) memoizar por key     : {ask_b}/{n} clarificaciones  ({ask_b/n:.0%})   errores de predicción={err_b}")
    print("\ncurva de clarificaciones acumuladas (¿tiende a aplanarse?):")
    print(f"  {'progreso':8} {'(a) texto':>10} {'(b) key':>10}")
    for d in range(1, 11):
        i = n * d // 10 - 1
        print(f"  {d*10:>6}%  {a_curve[i]:>10} {b_curve[i]:>10}")

if __name__ == "__main__":
    main()
