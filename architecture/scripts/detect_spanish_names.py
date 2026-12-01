#!/usr/bin/env python3
"""Find possibly Spanish words in file and directory names without changing them.

This is a conservative, offline vocabulary check, not a language classifier. Review
all results: shared words and proper names can be false positives, and words absent
from the vocabulary will be missed.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import unicodedata

# Individual filename components, not substrings: avoids matching e.g. "escala"
# inside the English word "escalation". Extend with --wordlist as needed.
SPANISH_WORDS = frozenset('''
abrir acceso accion acciones activo agente agentes alerta alertas alta ancla aprobar
aprobador archivo archivos auditoria auditar autoridad autorizacion autenticacion
balance benignas benignos borrado buscar busqueda cálculo calculo calibrar capacidad
capacidades chequeo cierre cliente codigo cola componente componentes comprobacion
concurrencia condicion conector conectores confiable configuracion constructor consumo
consulta contenido corte crear creado cuenta cuarentena datos declaracion demostracion
depuracion deontica derivados derivado derechos descarga desinstalar diseño diseno
 distribucion documento dominio dominios dorado ejecutar ejecucion ejemplo elegible
entrada entregable envio epoca errores escaneo escala escalada esquema esquematico
escritura estado estimacion evaluar evaluacion evidencia experimento exploracion
extraccion extraer fachada falso falsacion fecha firma firmante firmas flujo forma
frontera fuente fuentes generar generacion gestion gobernada gobernado gobernanza grado guardar
herramienta herramientas humano humana humana identidad imagenes indice informe ingesta
inicial inicio instalacion instalar integridad intento invariantes invariante inventario
juez latencia lectura libro libros ligado ligada linaje lista llamada llamadas llave
logica manifiesto medicion memoria mensaje mensajes migracion migrar modelo modelos
monitorizar necesidad necesidades nombre nombres observacion observador objetivo operacion
orquestacion orquestador parametros pendiente pedir perplejidad permisos persistencia
persistente poda politica procedimiento procedencia produccion propiedades
propuesta protocolo prueba pruebas publica publicado ratificacion
realizado reconciliacion registro registrar relacionado resultados resultado
revision revocacion riesgo salida salud seguridad semillar señal senal servicio
servicios sesion sesiones similitud sistema sistemas solicitud solicitudes tarea tareas
texto tipo topologia trabajo transaccion usuarios usuario validacion valor valores
verificacion verificador vigilancia vigente ventana vinculo vulnerabilidades
autoratificacion equivalencia explicita tipadas prototipo calidad referencia glyphos
'''.split())

DEFAULT_EXCLUDED = frozenset({'.git', '.hg', '.svn', '__pycache__', '.pytest_cache',
                              '.mypy_cache', '.venv', 'venv', 'node_modules', '.deps'})


def normalize(word):
    return ''.join(c for c in unicodedata.normalize('NFKD', word.casefold())
                   if not unicodedata.combining(c))


def tokens(name):
    # Split separators, digits and camel case before normalizing accents.
    name = re.sub(r'(?<=[a-záéíóúñ])(?=[A-ZÁÉÍÓÚÑ])', ' ', name)
    name = re.sub(r'(?<=[A-Z])(?=[A-Z][a-z])', ' ', name)
    return [normalize(part) for part in re.findall(r'[^\W\d_]+', name, re.UNICODE)]


def find_names(root, vocabulary, excluded=DEFAULT_EXCLUDED, onerror=None):
    """Yield each matching path once, examining each basename independently."""
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        dirs[:] = sorted(d for d in dirs if d not in excluded)
        for name in dirs + sorted(files):
            matched = sorted(set(tokens(name)) & vocabulary)
            if matched:
                path = Path(directory) / name
                yield {'path': path.relative_to(root).as_posix(),
                       'type': 'directory' if name in dirs else 'file',
                       'matched_words': matched}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', nargs='?', type=Path,
                        default=Path(__file__).resolve().parents[2],
                        help='Directory to scan (default: repository root)')
    parser.add_argument('--wordlist', type=Path,
                        help='Additional UTF-8 words, one per line; # starts a comment')
    parser.add_argument('--json', action='store_true', help='Output machine-readable JSON')
    args = parser.parse_args(argv)
    root = args.root.expanduser().resolve()
    if not root.is_dir():
        parser.error(f'not a directory: {root}')
    vocabulary = {normalize(word) for word in SPANISH_WORDS}
    if args.wordlist:
        try:
            extra = args.wordlist.read_text(encoding='utf-8').splitlines()
        except (OSError, UnicodeError) as exc:
            parser.error(f'cannot read wordlist: {exc}')
        vocabulary.update(normalize(line.split('#', 1)[0].strip()) for line in extra
                          if line.split('#', 1)[0].strip())
    errors = []
    def onerror(error):
        errors.append(str(error))
    # Surface permission failures instead of silently claiming a complete scan.
    matches = list(find_names(root, vocabulary, onerror=onerror))
    if args.json:
        print(json.dumps({'root': str(root), 'matches': matches, 'errors': errors},
                         ensure_ascii=False, indent=2))
    else:
        print(f'Scanned: {root}\nPossible Spanish names: {len(matches)}')
        print('Review matches manually; vocabulary-based detection can miss words and flag shared terms.')
        for item in matches:
            print(f"{item['type']:9} {item['path']}  [{', '.join(item['matched_words'])}]")
        for error in errors:
            print(f'Scan error: {error}', file=sys.stderr)
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
