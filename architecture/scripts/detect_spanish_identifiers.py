#!/usr/bin/env python3
"""Report possible Spanish Python identifiers for human review, without edits."""
import argparse
import ast
import json
import os
from pathlib import Path
import sys
import unicodedata

from detect_spanish_names import DEFAULT_EXCLUDED, SPANISH_WORDS, tokens

# Include common code-specific terms absent from the filename vocabulary.
EXTRA_WORDS = '''abrir aceptado actualizar acunado ancla aplicar aprobar arriba arreglo
asignar autenticar baja bloqueado calcular cancelar cantidad cargar cerrar clave claves
comparar comprobar configurado conectar confirmar construir costo crear crudo datos
decidir declarar deduplicar defecto devolver disponible disponible edad elegir eliminar
entrada enviar error errores escribir estado existente expiracion extraer fecha firmado
firmar guardar hash indice inicializar insertar interpretar izquierda listar limpio
llave logica mayor menor mensaje modelo monto mostrar negar nombre normalizar numero
obtener origen otorgar pago parar pendiente preparar privada publico publica recibir
rechazar registrar resolver respuesta resultado rol ruta rutas salir seleccionar senal
similitud siguiente solicitudes tarjeta tarjetas tasa texto tomar unico unidad uso usos
validar valor valores vigente versionado verificar vacio vacia''' .split()


def normal(word):
    return ''.join(c for c in unicodedata.normalize('NFKD', word.casefold())
                   if not unicodedata.combining(c))


def scan(root):
    vocab = ({normal(w) for w in SPANISH_WORDS} | {normal(w) for w in EXTRA_WORDS})
    # These are ordinary English technical terms and produce excessive noise.
    vocab -= {'error', 'hash', 'version', 'demo', 'normal', 'actual', 'resolver'}
    results, errors = [], []
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=lambda e: errors.append(str(e))):
        dirs[:] = sorted(d for d in dirs if d not in DEFAULT_EXCLUDED and not (Path(directory) / d).is_symlink())
        for filename in sorted(files):
            path = Path(directory) / filename
            if path.is_symlink():
                continue
            try:
                if path.suffix != '.py':
                    with open(path, 'rb') as source:
                        first_line = source.readline(512).lower()
                    if not (first_line.startswith(b'#!') and b'python' in first_line):
                        continue
                with open(path, encoding='utf-8') as source:
                    tree = ast.parse(source.read(), filename=str(path))
            except (SyntaxError, UnicodeError, OSError) as error:
                errors.append(f'{path}: {error}')
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    kind, name = ('class' if isinstance(node, ast.ClassDef) else 'function'), node.name
                elif isinstance(node, ast.arg):
                    kind, name = 'parameter', node.arg
                elif isinstance(node, ast.Attribute):
                    kind, name = 'attribute', node.attr
                elif isinstance(node, ast.Name):
                    kind, name = 'identifier', node.id
                else:
                    continue
                matched = sorted(set(tokens(name)) & vocab)
                if matched:
                    results.append({'path': path.relative_to(root).as_posix(), 'line': node.lineno,
                                    'kind': kind, 'name': name, 'matched_words': matched})
    results.sort(key=lambda x: (x['path'], x['line'], x['kind'], x['name']))
    return results, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', nargs='?', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f'not a directory: {root}')
    results, errors = scan(root)
    if args.json:
        print(json.dumps({'root': str(root), 'matches': results, 'errors': errors}, ensure_ascii=False, indent=2))
    else:
        print(f'Possible Spanish identifiers: {len(results)} (review manually; results may be incomplete or ambiguous)')
        for r in results:
            print(f"{r['path']}:{r['line']}: {r['kind']} {r['name']} [{', '.join(r['matched_words'])}]")
        for error in errors:
            print(f'ERROR: {error}', file=sys.stderr)
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
