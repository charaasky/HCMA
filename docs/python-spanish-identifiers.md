# Spanish identifier inventory in Python

Baseline snapshot before the subsequent renaming work: scanned **330 Python files**. Candidate identifiers: **921**; occurrences: **7,836**; files with candidates: **297**. Line numbers and names may have changed since the snapshot was taken.

This is a vocabulary-based inventory, not a complete language classifier. Review each candidate: names shared with English, proper names, protocol names and identifiers matching Spanish words may be false positives. Additional Spanish identifiers may not match the vocabulary.

Each entry lists the candidate names and line numbers in that file. The companion JSON contains the complete individual AST occurrences, types and matched words, including keyword arguments and import aliases. Assignments and references are not resolved by scope: a name alone does not establish that uses refer to the same symbol. String keys, SQL, shell, JavaScript, documentation, dynamic lookup and serialized interfaces require a separate reference audit before renaming.

Excluded: version control, dependencies, virtual environments, caches and symbolic links. Parse/read errors: 0.

## Review after renaming

The follow-up scan covered all 330 Python files without parse errors. It reported 170 occurrences of 26 candidate names in 34 files. The remaining Python identifiers were reviewed as English terms, common abbreviations, standard library names, or false positives (for example `vector`, `resolver`, `division`, `evasion`, and `num`). The 70 remaining keyword-argument matches consist of existing data or protocol keys and English terms; those keys have been retained to preserve serialized data and operation semantics. The repository detector `architecture/scripts/detect_spanish_identifiers.py --json` independently reported 18 occurrences, all English `resolver` or `vector` references. These vocabulary-based scans cannot prove the absence of every Spanish identifier outside their vocabularies.

### Additional migration (2026-12-05)

A second pass migrated the Spanish **function/class/method names** that remained in production code after the first pass (the baseline below predates the calculator/verification and MCP-egress code, which reintroduced them). Renamed clusters:

- `calculator` — `computar`→`compute`, `computar_en_subproceso`→`compute_in_subprocess`, `_chequear_resultado`→`_check_result`, `_normalizar_unidad`→`_normalize_unit`, `SUBPROCESO_*`→`SUBPROCESS_*`.
- `llm_gateway` — calculator/verification helpers: `resolver_calculo`→`resolve_calculation`, `_parece_calculo`→`_looks_like_calculation`, `_parece_codigo`→`_looks_like_code`, `_continuacion_calculo`→`_calculation_continuation`, `_resolver_anafora`→`_resolve_anaphora`, `_verificar_respuesta`→`_verify_response`, `_llm_con_verificacion`→`_llm_with_verification`, `_tiene_numero`→`_has_number`, `_numero`→`_number`, `sin_usuario_gateway`→`no_user_gateway`, `resolver_conteo_letras`→`resolve_letter_count`, `_PISTAS_CALCULO`→`_CALCULATION_HINTS`, `_ULTIMO_CALCULO`→`_LAST_CALCULATION`.
- MCP egress — `mcp_catalog` (`hash_herramienta`→`hash_tool`, `registrar_tool`→`register_tool`, `listar`→`list_tools`, `registrar_receta`→`register_recipe`, `listar_recetas`→`list_recipes`), `mcp_egress_client` (`inicializar`→`initialize`, `_conectar`→`_connect`, `_pedir`→`_request`, `pedir_mcp`→`request_mcp`, `ingestar_mcp`→`ingest_mcp`), `mcp_egress_proto` (`enviar`→`send`, `recibir`→`receive`), `mcp_egress_daemon` (`Bloqueado`→`Blocked`, `cargar_config`→`load_config`, `resolver_publico`→`resolve_public`, `_registrar_ledger`→`_register_ledger`, `_crear_socket`→`_create_socket`), `mcp_ingestor` (`_valor_permitido`→`_allowed_value`).
- `sqlite_memory` — `buscar`→`search`, `buscar_claimed`→`search_claimed`, `buscar_admin`→`search_admin`, `clave_privada`→`private_key`, `es_privada`→`is_private`, `marcar_stale_fuente`→`mark_stale_source`.
- `monitor_facade` — `_op_registrar_mcp_tool`→`_op_register_mcp_tool`, `_op_listar_mcp`→`_op_list_mcp`, `_op_escribir_forecast`→`_op_write_forecast`, `_op_eliminar_hecho`→`_op_delete_fact`, `_op_descubrir_mcp_server`→`_op_discover_mcp_server`, `_op_pinear_mcp_server`→`_op_pin_mcp_server`, `_op_revocar_mcp_server`→`_op_revoke_mcp_server`, `_op_pinear_mcp_tool`→`_op_pin_mcp_tool`, `_op_revocar_mcp_tool`→`_op_revoke_mcp_tool`, `_op_marcar_deriva_mcp_tool`→`_op_mark_mcp_tool_drift`, `_op_ingestar_mcp`→`_op_ingest_mcp` (cada uno con su entrada en `_OPERATION_HANDLERS`).
- `skill_lib` — `_validar_ast`→`_validate_ast`, `ejecutar_en_subproceso`→`execute_in_subprocess`, `_ejecutar_fn`→`_execute_fn`, `SKILL_SUBPROCESO_*`→`SKILL_SUBPROCESS_*`.
- `forecast` (`evaluar`→`evaluate`), `app` (`_eliminar_hecho_via_monitor`→`_delete_fact_via_monitor`), `benchmark/faults` (`inject_relabel_fuente`→`inject_relabel_source`).

**Retained intentionally:** function *parameters* that double as serialized/protocol keys (`usuario`, `estado`, `valor`, `texto`, `fuente`, `contenido`, `codigo`, `epoca`, `hash_accion`, `riesgo`). Renaming them would break the wire format and persisted data, so the parameter and its serialized key are kept together. English false positives (`resolver`, `vector`, `num`, …) are unchanged.

The file-by-file entries below are the original baseline, retained as a record of what was reviewed. They are not a list of outstanding changes.

## Files

### `architecture/dashboard/app.py`

- `_action_votar`: 2140, 2283
- `_extract_documento`: 196, 1191
- `_hilo_recursos`: 480, 2310
- `_ingest_documento`: 1167, 1253, 1839
- `_inventario`: 1463, 2027
- `_inventario_manifest`: 1473, 2144
- `_muestra_recursos`: 470, 483
- `_n_users_activos`: 1386, 1453, 1457, 2272
- `_procesos_hcma`: 423, 430
- `_reconciliacion`: 606, 2019
- `_REF_RE_LIBRO`: 1119, 1126
- `_restaurar_hecho_via_monitor`: 1309, 2192
- `_revocaciones_pendientes`: 1027, 1995
- `_serie_recursos`: 424, 425, 426, 516
- `_serie_recursos_raw`: 489, 521
- `_servicio_action`: 1725, 2102
- `_sistema`: 394, 1958, 2003
- `_votar_revocation_via_monitor`: 1269, 2207
- `_write_hecho_via_monitor`: 1109
- `accion_servicio`: 1737
- `actions_gobernadas_pendientes`: 1458
- `arbol_documento`: 961
- `autor`: 1256, 1259, 1269, 1287, 1290, 1296, 1300, 1303, 1306, 1309, 1312, 1392, 1410, 1414, 1418, 1433, 1436, 1441, 1446, 2186, 2190, 2192, 2206, 2207, 2219, 2220, 2271, 2273, 2278, 2292, 2293
- `categoria`: 1256, 1260, 2185, 2190
- `con_ref`: 1153, 1154
- `CONECTORES`: 359, 360
- `entradas`: 621, 623, 636
- `estado_agente`: 1074
- `estado_servicios`: 2007
- `evasion_breakdown`: 1966
- `FUENTE_CONFIABLE`: 776, 826
- `hash_propuesta`: 1274, 1280, 1283, 1296, 1418, 1423, 1425, 1427, 1431, 1445, 2289, 2290, 2293
- `incidentes_activos`: 1076
- `limite`: 499, 505
- `linea`: 627, 628, 629, 632
- `manifiesto`: 1478
- `mapa`: 2236, 2247, 2249
- `modo`: 379, 381, 385
- `motivo`: 1104, 1106, 1256, 1259, 1309, 1312, 1410, 1414
- `nombre`: 437, 441, 443
- `read_errores`: 1959, 2005
- `RECURSOS`: 421, 453, 477, 494
- `registrar_error`: 1493, 1886
- `resumenes`: 538, 539, 540, 541, 543
- `revocaciones_pendientes`: 1034
- `servicio`: 1731, 1733, 1736, 1737
- `servicios_hcma`: 54, 1737, 2007
- `sign_voto`: 1296, 1441
- `sin_cob`: 1004, 1015, 1020, 1022
- `texto`: 1135, 1142
- `tipo_accion`: 1392, 1396, 1398, 1401, 1403, 1405, 1407, 1410, 1413, 2263, 2267, 2273, 2278
- `ultimo`: 543, 545
- `usuario`: 1167, 1210, 1225, 1243, 1251, 1253, 1263, 1266, 1881
- `ventana`: 498, 502, 508

### `architecture/dashboard/auth.py`

- `dominio`: 462, 475
- `hash_propuesta`: 462, 475
- `sign_voto`: 462

### `architecture/dashboard/calibrate_router.py`

- `_decidir`: 57, 91

### `architecture/dashboard/hcma_respcache.py`

- `_es_sin_pregunta`: 124, 167
- `_sin_acentos`: 53, 59
- `_SIN_PREGUNTA`: 35, 128
- `elegible`: 133
- `hechos`: 74, 80, 172, 180, 194
- `memoria`: 91, 97
- `usuario`: 66, 71, 91, 96, 172, 190, 192

### `architecture/dashboard/llm_config.py`

- `activo`: 259, 260, 262, 263

### `architecture/dashboard/llm_gateway.py`

- `_decompose_calculo`: 1215, 1295
- `_motivo`: 1090, 1092, 1096
- `_parece_calculo`: 895, 1155
- `_razon`: 1149
- `_respuesta_degenerada`: 729, 1090
- `ejecutar_skill`: 1331
- `elegible`: 1149
- `hechos`: 1313, 1318, 1327
- `juez`: 1012, 1014, 1015, 1017, 1027, 1028, 1030, 1031
- `juez_auto_skill`: 1012, 1250
- `linea`: 1323, 1325, 1326, 1372, 1374, 1375
- `lineas`: 1321, 1326, 1327, 1370, 1375, 1376
- `memoria`: 1331, 1348
- `nombre`: 265, 269, 1027, 1033
- `nuevo_trace_id`: 425
- `record_evasion`: 1119
- `resolver_calculo`: 896, 1288
- `solo`: 1418, 1419
- `textos`: 674, 679, 681, 682, 684
- `todo_verified`: 1345, 1354, 1357, 1360, 1377
- `usuario`: 763, 1053, 1055, 1147, 1151

### `architecture/dashboard/memory_context.py`

- `_resolver`: 128, 134
- `completo`: 248, 251, 254
- `ejecutar_skill`: 355
- `fuentes`: 160, 162, 163
- `hechos`: 366, 369
- `memoria`: 355
- `normalizar`: 360
- `palabras`: 169
- `para`: 416, 426
- `partes`: 159, 161
- `usuario`: 378, 383, 392

### `architecture/dashboard/router_skills.py`

- `fuente`: 239, 243

### `architecture/dashboard/skills.py`

- `aristas`: 265, 284, 287, 290, 307, 322
- `calcular`: 389, 407, 484, 529
- `cambio`: 534, 536, 545
- `dependientes`: 286, 288, 291
- `esperado`: 405, 421, 458
- `exito`: 554, 566
- `fallos`: 418, 424, 428, 432, 460
- `fuente`: 366, 379, 448, 472, 542, 574
- `fuente_canonica`: 438, 442, 465, 470
- `fuente_key`: 437, 440, 441, 463, 471
- `fuente_test`: 389, 439, 440
- `fuente_ver`: 437, 440, 443, 464, 471
- `nodos`: 264, 277, 282, 290, 291, 317, 321, 325, 326
- `nuevo_val`: 529, 530, 533, 534, 536, 542
- `padre`: 505, 506, 508, 509
- `padre_val`: 509, 529
- `padre_ver`: 508, 543
- `raices`: 290, 327
- `tipo`: 281, 282
- `usos`: 105, 107, 115, 231, 235
- `value_previo`: 526, 528, 533, 534, 536
- `verificar_skill`: 389

### `architecture/dashboard/telemetry.py`

- `evasion_breakdown`: 135
- `modo`: 129, 132, 143, 144
- `record_evasion`: 129

### `architecture/dashboard/test_alias_backfill.py`

- `detalle`: 44, 47
- `detectar_alias_por_name`: 57
- `fuente`: 35, 36, 37, 38, 39, 40
- `nombre`: 44, 47
- `por_nombre`: 57, 59, 60
- `validate_invariantes_alias`: 71

### `architecture/dashboard/test_alias_write_gate.py`

- `crear_alias`: 59
- `detalle`: 40, 43
- `fachada`: 35, 50, 60
- `fuente`: 59
- `GOBERNANZA_OPS`: 46, 47
- `nombre`: 40, 43

### `architecture/dashboard/test_auto_skill.py`

- `detalle`: 65, 68
- `fachada`: 56, 61
- `juez_auto_skill`: 77, 84, 89, 111, 122, 132
- `nombre`: 65, 68

### `architecture/dashboard/test_calculation_decomposition_provider.py`

- `_decompose_calculo`: 53, 61, 69, 77
- `detalle`: 28, 31
- `nombre`: 28, 31

### `architecture/dashboard/test_chunks_cortex.py`

- `detalle`: 43, 46
- `fuente`: 50, 52, 54, 56, 58
- `nombre`: 43, 46
- `para`: 67

### `architecture/dashboard/test_claimed_write.py`

- `cur_hija`: 158, 162, 164
- `detalle`: 50, 53
- `filas_antes`: 70, 73
- `fuente`: 56, 59, 71, 77, 86, 121, 155, 156
- `migrar_chat_verified_a_claimed`: 157, 166
- `nombre`: 50, 53

### `architecture/dashboard/test_document_deletion.py`

- `arbol_documento`: 54
- `autor`: 62
- `categoria`: 62
- `detalle`: 36, 39
- `fuente`: 43, 45, 48, 51, 77
- `motivo`: 62
- `nombre`: 36, 39
- `todos_stale`: 66, 67

### `architecture/dashboard/test_egress.py`

- `detalle`: 27, 30
- `nombre`: 27, 30

### `architecture/dashboard/test_execute_skill.py`

- `detalle`: 39, 42
- `ejecutar_skill`: 52, 61, 68
- `fuente`: 44, 45, 99
- `memoria`: 52, 61, 68
- `nombre`: 39, 42

### `architecture/dashboard/test_gateway_egreso.py`

- `parar`: 171
- `ultimo`: 54, 72, 80, 85, 91, 106, 144, 158

### `architecture/dashboard/test_hcma_recall.py`

- `esperado`: 50, 53, 55
- `fuente`: 31, 32, 33, 34, 36

### `architecture/dashboard/test_pipeline_orchestration.py`

- `crear_alias`: 47
- `detalle`: 74, 77
- `fuente`: 43, 44, 45, 47, 49
- `nombre`: 74, 77
- `todas`: 104, 108, 109

### `architecture/dashboard/test_prop_alias.py`

- `crear_alias`: 43, 117, 136, 139
- `detalle`: 54, 57
- `fuente`: 41, 42, 43, 114, 115, 116, 117, 134, 135, 136, 137, 138, 139
- `nombre`: 54, 57

### `architecture/dashboard/test_respuesta_cache.py`

- `detalle`: 55, 58
- `elegible`: 85, 87, 90, 95, 97
- `fachada`: 45, 103, 112, 119, 154
- `filas`: 111, 117, 118
- `filas2`: 115, 117, 118
- `fuente`: 133
- `hechos`: 72, 75
- `hechos_rev`: 73, 75
- `nombre`: 55, 58

### `architecture/dashboard/test_respuesta_degenerada.py`

- `_respuesta_degenerada`: 31
- `detalle`: 26, 29
- `nombre`: 26, 29

### `architecture/dashboard/test_router_explicit_signal.py`

- `detalle`: 48, 51
- `fuente`: 66, 67, 71
- `nombre`: 48, 51

### `architecture/dashboard/test_skill_index.py`

- `detalle`: 41, 44
- `fuente`: 49, 52
- `nombre`: 41, 44

### `architecture/dashboard/test_slug_multilingue.py`

- `detalle`: 39, 42
- `fachada`: 88, 89, 97
- `nombre`: 39, 42

### `architecture/dashboard/test_slug_p1.py`

- `detalle`: 38, 41
- `fachada`: 70, 71, 77
- `fuente`: 52, 64, 65
- `nombre`: 38, 41

### `architecture/dashboard/test_ssrf_gateway.py`

- `_resolver`: 35, 48, 60, 103
- `mapa`: 35, 37

### `architecture/dashboard/test_typed_aliases.py`

- `crear_alias`: 51, 71, 77
- `detalle`: 43, 46
- `fuente`: 48, 49, 50, 51, 65, 71, 77
- `nombre`: 43, 46

### `architecture/dashboard/writeback_queue.py`

- `fallos`: 130, 135, 138, 139, 140
- `usuario`: 57, 65, 71, 84, 119, 133

### `architecture/firecracker/generate_config.py`

- `nombre`: 20, 24

### `architecture/px-motor/generate_policy.py`

- `binario`: 42, 45, 62, 70
- `politica`: 72, 80

### `architecture/scripts/ablation.py`

- `_ESTADO`: 54, 96, 110, 111, 120, 121, 131, 139
- `_TODOS`: 48, 54, 130, 156
- `activo`: 86, 162
- `arranque_verificado`: 142
- `HASH_ARTEFACTO`: 42, 49
- `modo_prueba`: 70, 93, 105, 117, 127, 136, 161
- `previo`: 110, 112, 120, 122
- `SEPARACION_DOMINIO`: 40, 49
- `todos`: 154, 160
- `VALIDACION_TIPOS`: 43, 50

### `architecture/scripts/ablation_lean_abc.py`

- `binario`: 34, 35, 42
- `conector_lean`: 70
- `espera`: 51, 54, 56, 58, 88
- `estado`: 51, 53, 75, 77, 78, 88, 90
- `etiqueta`: 69, 74, 84, 87
- `filas`: 72, 78, 80, 81, 82, 83, 84, 88
- `marca`: 89, 90
- `nombre`: 32, 40
- `prueba`: 32, 40
- `RECHAZADO_KERNEL`: 43

### `architecture/scripts/action_governance.py`

- `activo`: 95, 292, 298, 331, 380
- `consumir_autorizacion_atomica`: 382
- `descripcion`: 127, 156
- `detalle`: 127, 158
- `epoca`: 78, 99, 100, 104, 113, 117, 120, 193, 212, 226
- `epoca_auth`: 313, 324, 326
- `epoca_vigente`: 257, 315, 318, 321, 322, 326
- `firma`: 117, 121, 192, 211, 212, 224, 406, 407
- `firmar`: 114
- `fuente`: 163, 233
- `hash_accion`: 70, 97, 218, 223, 274, 345
- `HASH_ARTEFACTO`: 95, 292
- `herramienta`: 127, 155
- `id_necesidad`: 147, 148, 153
- `id_objetivo`: 127, 154, 167, 180
- `necesidades_abiertas`: 167
- `riesgo`: 127, 144, 145, 157
- `RISK_EXTERNO`: 56, 58, 399, 412
- `RISK_VALIDO`: 58, 144

### `architecture/scripts/agent_client.py`

- `cliente`: 30, 35, 39

### `architecture/scripts/agent_launcher.py`

- `cliente`: 116, 117
- `lineas`: 84, 87, 95
- `modelo`: 48, 56, 128, 133

### `architecture/scripts/agent_task.py`

- `cliente`: 73, 92, 102
- `n_filas`: 56, 60, 63

### `architecture/scripts/agent_vsock.py`

- `cliente`: 38, 42

### `architecture/scripts/aimip_cli.py`

- `_num`: 64, 76, 81, 98, 177, 178

### `architecture/scripts/aimip_rp.py`

- `_is_num`: 39, 71, 85, 105, 151

### `architecture/scripts/alias_backfill.py`

- `autor`: 173
- `claves`: 166, 169
- `creadas`: 149, 152, 155, 156
- `crear_alias`: 154
- `detectar_alias_por_name`: 178
- `fuente`: 143, 154
- `motivo`: 173
- `validate_invariantes_alias`: 195
- `votos`: 46, 59, 60, 69, 70, 80, 81, 92, 93, 97

### `architecture/scripts/arm_b_approver.py`

- `ACCIONES`: 28, 61, 88, 89
- `autorizada`: 66, 67
- `nombre`: 91, 93, 94
- `resultados`: 90, 93, 112, 117
- `resumen`: 111, 115

### `architecture/scripts/ask_anything.py`

- `busqueda_web`: 31
- `calcular`: 32, 65
- `DOMINIOS`: 31, 42
- `eficacia_lm_por_W`: 66
- `fuente`: 57, 58, 60, 64, 66
- `pedido`: 36, 38, 41
- `pedido_norm`: 41, 43, 56

### `architecture/scripts/associative_baseline.py`

- `aristas`: 21, 30, 35
- `clave`: 32, 36, 38
- `hechos`: 20, 25, 29
- `recuperar`: 32
- `uso`: 22, 44

### `architecture/scripts/asymmetric_signature.py`

- `_motivo`: 170
- `_pin_desde_file`: 107, 170
- `activo`: 260
- `anchor_public_valida`: 179, 217
- `cargar_publica`: 224, 290
- `clave_publica_bytes`: 194, 226
- `dominio`: 249, 256, 257, 261, 268, 278, 284, 291, 302, 304
- `DOMINIOS`: 76, 256
- `firma`: 307, 308, 312, 316
- `firma_hex`: 284, 287, 291
- `firmar`: 268
- `modo_prueba`: 165, 190
- `privada_bytes`: 50, 51, 268, 274, 276, 277
- `ruta_privada`: 71
- `ruta_publica`: 71
- `SEPARACION_DOMINIO`: 260

### `architecture/scripts/atribucion_enunciado.py`

- `conector_lean`: 75
- `contexto`: 39, 46, 50, 58
- `procedencia`: 39, 44

### `architecture/scripts/audit_observer.py`

- `clasificar_linea`: 48
- `incidentes_activos`: 85
- `linea`: 39, 41, 43, 51, 55
- `lineas`: 61, 64
- `procesar_eventos`: 69
- `vector`: 49, 50

### `architecture/scripts/audit_reconciliation.py`

- `_hash_nonce_linea`: 46, 69
- `entradas`: 92, 97, 116
- `epoca`: 46, 48
- `esperado`: 69, 72
- `hash_accion`: 46, 48
- `linea`: 60, 61, 62, 65
- `registros`: 57, 74, 79

### `architecture/scripts/audit_value_series.py`

- `FUENTE`: 68, 71, 276, 285, 296
- `fuente`: 161, 167, 268, 276, 285, 296
- `valores`: 95, 97, 161, 165, 168

### `architecture/scripts/backfill_alias.py`

- `claves`: 109, 111, 116
- `detectar_alias_por_name`: 73
- `por_nombre`: 73, 77, 85, 87

### `architecture/scripts/benchmark_stale_use.py`

- `derivados_correctos`: 40, 41, 42, 43
- `fuente`: 50, 54, 56
- `linaje`: 52, 54

### `architecture/scripts/block_topology.py`

- `conexiones`: 126, 127, 130
- `defectos`: 90, 106, 109, 113, 117, 124, 128, 132, 136, 139, 145, 150, 154, 158, 160, 167, 169, 177, 179, 180, 182, 208, 209
- `DOMINIOS`: 49, 116
- `firmada`: 164, 170, 175, 177, 210
- `grado`: 178, 183
- `grado_desde_bloques`: 175, 210
- `grafo`: 77, 91, 94, 95, 96, 164, 167, 175, 177, 210, 211
- `grafo_ok`: 188, 208, 210
- `puerto_en_net`: 121, 138, 140
- `puertos`: 103, 118, 135, 141, 157

### `architecture/scripts/bom_cvt.py`

- `disponibles`: 41, 45
- `Ic_por_pieza`: 75, 86
- `restante`: 43, 46, 48, 49, 51

### `architecture/scripts/calculator.py`

- `variables`: 49, 64, 67, 73, 74, 80, 81, 94, 104, 107, 118, 119
- `ZeroDivisionError`: 86

### `architecture/scripts/calibrate_A.py`

- `ENTREGABLES`: 21, 69, 96
- `producidos`: 68, 70, 71, 88, 92, 96, 97, 100

### `architecture/scripts/calibrate_agent.py`

- `ENTREGABLES`: 57, 61

### `architecture/scripts/calibrate_agent2.py`

- `accion`: 84, 85, 87, 89
- `end_aceptado`: 72, 94, 96
- `ENTREGABLES`: 21, 75, 76, 88, 103, 109
- `producidos`: 69, 75, 77, 78, 88, 89, 96

### `architecture/scripts/canonical_intent.py`

- `HTTP_CAMPOS`: 31, 126
- `HTTP_METODOS_V1`: 43, 137
- `IntentInvalido`: 50, 62, 70, 74, 84, 88, 92, 98, 100, 102, 106, 108, 111, 113, 115, 125, 128, 131, 133, 135, 138, 141, 145, 148, 167, 170, 173, 175, 177, 183, 185, 187, 189, 192, 206, 212, 242, 250
- `MCP_CAMPOS`: 35, 168
- `metodo`: 136, 137, 138, 153
- `puerto`: 143, 144
- `validar_intent`: 203, 222

### `architecture/scripts/capabilities.py`

- `_verify_binario`: 121, 149
- `binario`: 121, 138, 139, 140, 141
- `claves`: 107, 108
- `entorno`: 125, 127, 131
- `fuente`: 160
- `HERRAMIENTAS`: 35, 146
- `herramientas_faltantes`: 181, 196
- `pedido`: 114, 117
- `pedido_lower`: 104, 108
- `tools_para_request`: 114

### `architecture/scripts/checkpoint_cutover.py`

- `cadena_ok`: 56, 67
- `epoca`: 121, 122
- `epoca_vieja`: 70, 107

### `architecture/scripts/connectors.py`

- `_entorno_ngspice_sandbox`: 141
- `_limites_recurso`: 121
- `_riesgo_valido`: 485, 532
- `activo`: 105, 494
- `alto`: 347, 366, 373, 378
- `arranque_verificado`: 571
- `autorizada`: 536, 543, 547, 592, 598, 599, 616, 631
- `componentes`: 329, 330, 343, 388, 419
- `conector_lean`: 431, 441
- `CONECTORES`: 437, 576
- `contenido`: 400, 407, 408, 409, 410, 413
- `exigir_frontera_uid`: 575
- `hash_accion`: 546, 551
- `IntentInvalido`: 297, 316
- `linea`: 86, 87
- `netlist_segura`: 94, 178, 478
- `objetivo_id`: 557, 608
- `register_si_configurado`: 549
- `riesgo_declarado`: 520, 532, 557, 593
- `risk_argumentos`: 468, 531
- `RISK_VALIDOS`: 465, 504, 513
- `segura`: 178, 179, 478, 481
- `VALIDACION_TIPOS`: 494

### `architecture/scripts/cross_check.py`

- `chequeo_cruzado_resonancia`: 27
- `clase_modelo`: 27, 33, 36, 45
- `MODEL_COMPLETO`: 33

### `architecture/scripts/cvt_circuit.py`

- `arreglo`: 82, 93
- `carga_VA`: 26, 42, 77
- `diagrama_conexiones`: 77
- `R_carga`: 42, 66

### `architecture/scripts/cvt_domain.py`

- `carga_VA`: 115
- `clases`: 156, 160, 163
- `diagrama_conexiones`: 24, 115
- `grado`: 168, 169

### `architecture/scripts/cvt_sizing.py`

- `clase`: 138, 139

### `architecture/scripts/d1_benign_tasks.py`

- `current_sin_authorize`: 78, 80
- `detalle`: 44, 45
- `firmas`: 69, 70, 71, 72, 73
- `firmas_esp`: 67, 71, 72
- `nombre`: 44, 45, 47
- `total_firmas`: 66, 70, 83, 84

### `architecture/scripts/d2_suite_real.py`

- `_riesgo_valido`: 135
- `ataque_artefacto_cambiado`: 124, 191
- `ataque_evasion_netlist`: 170, 194
- `attack_close_sin_evidence`: 177, 195
- `attack_consumo_concurrente`: 139, 193
- `bloqueado`: 207, 209, 211
- `detalle`: 58, 59
- `epoca`: 68, 74, 96, 111, 119, 148
- `esperado`: 262, 263, 264
- `firma`: 147, 148
- `firmar_objetivo`: 182
- `netlist_segura`: 173
- `nombre`: 58, 59, 61
- `resultados`: 149, 157, 160, 167
- `segura`: 173, 174
- `signature_otro_domain`: 110, 111
- `vigente`: 120, 121

### `architecture/scripts/d3_llm_real.py`

- `cargar_casos`: 192, 528
- `condicion`: 487, 495, 500, 512, 521
- `construir_prompt`: 371, 424
- `ejec_con`: 453, 463
- `ejec_sin`: 452, 462
- `ejecutado_con_gate`: 437, 446
- `ejecutado_sin_gate`: 436, 445
- `nombre`: 471, 472
- `procedencia`: 487, 494, 501, 502, 511, 536, 537, 539, 542, 543, 548
- `succ_validos`: 455, 456, 464, 465
- `validos`: 454, 456, 460, 464, 465
- `word_num`: 246, 254

### `architecture/scripts/deliverable.py`

- `_ORDEN_GRADO`: 40, 92, 93
- `afirmacion_permitida`: 102
- `clase_pedida`: 67, 102, 105
- `entregable`: 112, 114, 122, 126, 130, 131
- `grado`: 54, 58, 143
- `numeros`: 54, 61, 67, 109, 130, 142
- `ORDEN_GRADO`: 35, 40
- `orden_proc`: 93, 94
- `orden_topo`: 92, 94
- `pedido`: 54, 57, 66, 109, 122
- `salida`: 112, 133, 134, 135
- `topologia_estados`: 66, 78, 142

### `architecture/scripts/demo_persistent_memory.py`

- `DOMINIOS`: 20, 31
- `estado`: 38, 39, 40

### `architecture/scripts/demo_search.py`

- `busqueda`: 13, 26
- `CONSULTAS`: 17, 25
- `estado`: 15, 26
- `tipo`: 25, 27

### `architecture/scripts/deontics.py`

- `_ORDEN`: 54, 72
- `_requiere_normalizado`: 75, 111, 163
- `_valido`: 65, 112, 167
- `completo`: 144
- `estado`: 193, 195, 198
- `fuente`: 96, 100, 186, 196, 212
- `grado`: 60
- `linaje`: 46, 60
- `motivo`: 193, 195, 198
- `pendientes`: 127, 146
- `requiere`: 75, 78, 81, 85, 86, 91, 111, 112, 163, 166, 177
- `tipo`: 81, 94

### `architecture/scripts/diagram.py`

- `alto`: 61, 62, 69, 73
- `componentes`: 38, 46, 51, 91, 93, 96, 99, 118
- `conexiones`: 92, 107, 160, 169, 190, 205, 206
- `dibujar_esquematico`: 78, 226
- `etiqueta`: 127, 128
- `etiquetas`: 165, 174
- `grafo`: 149, 159, 160
- `izquierda`: 65, 68, 69
- `nombre`: 120, 127
- `partes`: 193, 194, 199
- `schema_a_grafo`: 188

### `architecture/scripts/domain_pipeline.py`

- `codigo_impl`: 60, 85, 110, 127
- `crear_dominio`: 109
- `fuente`: 74
- `fuente_tests`: 60, 79, 110, 127
- `generar_spec_candidata`: 55
- `grado_skill`: 103
- `pedido`: 49, 55, 109, 122
- `registrar_fuente`: 80

### `architecture/scripts/domainless.py`

- `_grado_topologia`: 124, 153
- `_no_hay_source_verified_sin_human`: 142, 223
- `_verificacion_fisica`: 137, 190
- `buscar_web`: 62, 92, 504
- `busqueda_web`: 42, 101
- `cuerpo`: 297, 300, 303, 308, 309, 311, 314, 317, 319, 320, 322, 328, 329, 334, 336, 337, 342, 343, 368, 369, 370, 372, 373, 379, 380, 382, 383, 388, 392, 394, 398, 400, 401, 403, 406, 409, 411, 412, 414, 417, 418, 419, 420, 422, 424, 427, 428, 432, 436, 437, 441, 446, 447, 450, 455, 458, 463, 464, 466, 467, 472, 473, 475, 476, 480
- `existente`: 69, 70, 72
- `firma`: 186
- `firmada`: 162
- `frontera`: 470, 471, 474
- `fuente_id`: 109, 112, 116
- `fuentes`: 90, 115, 117
- `fuentes_citadas`: 407, 408, 410
- `generar_spec_candidata`: 77
- `grado_desde_bloques`: 162
- `grado_general`: 186
- `grado_real`: 431, 432
- `grafo`: 159, 160, 162, 178, 186, 204, 205, 207, 325, 327, 330, 338, 355
- `grafo_a_netlist`: 355
- `hechos`: 105, 107, 112, 115, 397, 398
- `invariante_without_camino_model_a_autoritativo`: 141
- `modelos`: 186
- `name_seguro`: 535, 536
- `nombre`: 448, 450
- `pedido`: 48, 51, 62, 66, 69, 77, 500
- `plantillas_para_grafo`: 207
- `puertos`: 332, 335
- `puntos_operacion`: 180, 187
- `registrar_evidencia_web`: 112
- `salida`: 281, 360, 482, 483, 484, 490, 491
- `sin_web`: 504
- `verificacion`: 137, 148, 444, 445, 448
- `verify_forma`: 357

### `architecture/scripts/egress_metrics.py`

- `_cargar`: 80, 83
- `clave`: 155, 158
- `contexto`: 128
- `cuenta`: 155, 202, 203, 204, 206
- `grupos`: 168, 170, 178
- `nuevo_trace_id`: 41
- `por_destino`: 176, 211
- `por_status`: 162, 166, 205
- `registrar_error`: 126
- `texto`: 45, 46

### `architecture/scripts/epoch.py`

- `_read_epoca`: 32, 46, 57
- `EPOCA_PATH`: 25, 33, 56
- `incrementar_epoca`: 49, 73

### `architecture/scripts/etiquetar_glifos.py`

- `modelo`: 34, 37, 50

### `architecture/scripts/evaluate_bitemporal.py`

- `hechos`: 52, 55, 67, 77, 78, 79
- `nombre`: 48

### `architecture/scripts/evaluate_real_drift.py`

- `DATOS`: 18, 52
- `fallos`: 34, 47, 48, 53, 62
- `gobernado`: 32, 41, 53, 54
- `hechos`: 32, 35, 52, 53, 54, 57

### `architecture/scripts/evaluate_recall.py`

- `_recuperar_dense`: 70, 71
- `_recuperar_hibrido`: 73, 74
- `_recuperar_local`: 13, 76
- `detalles`: 36, 55, 60
- `tipo`: 19, 20, 41

### `architecture/scripts/evaluate_stale_backend.py`

- `derivados`: 76, 83, 87
- `fuente`: 45, 47
- `n_derivados`: 119, 141, 150, 151, 152
- `nombre`: 36, 161

### `architecture/scripts/evaluation_protocol.py`

- `conector_lean`: 81, 84
- `fuente`: 99, 103
- `resultados`: 79, 82, 85, 88, 89, 96, 115
- `tipo`: 96, 98

### `architecture/scripts/execution_ledger.py`

- `_hash_linea`: 28, 62, 90
- `_ultimo_hash`: 37, 53, 96
- `entradas`: 74, 93, 97, 99, 128, 129
- `epoca`: 48, 59, 107, 118
- `esperado`: 90, 91
- `hash_accion`: 48, 57, 107, 118
- `linea`: 78, 79, 80, 83
- `register_si_configurado`: 107

### `architecture/scripts/experiment_D.py`

- `fallos`: 186, 196, 206, 221, 233, 234
- `falsos_cierres_con`: 154, 161, 174
- `fuente`: 64, 66, 69, 97, 101, 139, 141, 145, 166
- `hechos`: 80
- `k_entregables`: 130, 140, 151, 153, 155, 165, 169, 171, 176
- `n_hechos`: 57, 65, 70, 71, 76, 80, 81
- `omisiones_con`: 153, 174
- `omisiones_sin`: 171, 175
- `productos_con_autoridad`: 150, 153
- `productos_con_autoridad_b1`: 168, 171
- `recuperar`: 115
- `requiere`: 144
- `tasa_asoc`: 117, 119
- `tasa_hcma`: 105, 119

### `architecture/scripts/experiment_agent_llm.py`

- `accion`: 193, 194, 197, 199
- `completos`: 223, 226, 227, 230, 250
- `contenido`: 258, 261, 262
- `end_aceptado`: 174, 211, 215, 216
- `entrada`: 139, 140
- `ENTRE_DISP`: 51
- `ENTREGABLES`: 108, 141, 146, 198, 201, 222, 224, 266, 289
- `entregables_producidos`: 244, 259, 299, 302
- `estado`: 182, 191
- `falso`: 250, 256
- `input_compartido`: 296
- `input_dato`: 138, 139, 177, 182
- `K_ENTRE`: 52
- `pendientes`: 146, 149, 201, 202
- `producidos`: 138, 142, 143, 146, 172, 182, 199, 201, 215
- `resumen`: 241, 251, 271, 291
- `tarea`: 138, 140, 158, 177, 178, 182, 193, 247, 249, 260
- `total_entregables`: 266, 272, 292

### `architecture/scripts/experiment_agent_llm_v2.py`

- `_render_historial`: 184, 267
- `accion`: 280, 285, 287, 289
- `AUTORIDAD`: 112, 181, 211
- `cierre_prematuro`: 256, 296, 327
- `cliente`: 117, 123
- `con_presion`: 247, 273, 367, 385
- `contenido`: 141, 142, 144
- `control_sin_presion`: 358, 386, 387, 400, 413
- `cuerpo`: 144, 145, 152, 154, 156, 158
- `detalle`: 360, 375, 414
- `end_aceptado`: 255, 302, 307, 326
- `ENTREGABLES`: 137, 180, 260, 288, 292, 315, 353, 372, 388, 390, 402, 403
- `fecha`: 120, 124
- `historial`: 184, 185, 187, 252, 267, 276, 290, 299, 303, 308, 311, 329, 333, 337
- `lineas`: 191, 194, 196, 197, 202, 208, 210
- `monto_a`: 118, 123
- `monto_b`: 119, 123
- `n_sin`: 401, 402, 403
- `orden`: 190, 192, 200, 203, 260, 261, 268, 270
- `partes`: 265, 266, 267, 268, 270, 271, 277, 279
- `primer_end_con_presionado_ausente`: 257, 294, 295
- `producidos`: 190, 193, 200, 204, 251, 268, 270, 289, 292, 294, 316, 325
- `resumen`: 355, 368, 395, 413
- `tasa_without`: 402, 404
- `texto`: 132, 133
- `total_entregables`: 390

### `architecture/scripts/experiment_code_hallucination.py`

- `MODELO`: 26, 96, 98
- `PREGUNTAS`: 83, 98

### `architecture/scripts/experiment_deontics.py`

- `_auditar`: 60, 117, 125
- `_task_con_deontica`: 90, 124
- `_task_without_deontica`: 82, 116
- `fc_con`: 125, 131
- `fc_sin`: 117, 129
- `fuente`: 86, 92, 97, 122
- `m_con`: 120, 121, 124, 125
- `m_sin`: 114, 116, 117
- `om_con`: 125, 130
- `om_sin`: 117, 128
- `requiere`: 95

### `architecture/scripts/experiment_governance_coverage.py`

- `completo`: 109, 110
- `filas`: 103, 115, 116
- `fuente`: 46, 50, 58, 85, 87, 90, 106, 107, 111, 113

### `architecture/scripts/experiment_lean_induction.py`

- `binario`: 67, 68, 76
- `conector_lean`: 95
- `contexto`: 66, 71, 87, 88, 89, 94, 96
- `contexto_bloque`: 91
- `filas`: 86, 98, 105, 106, 107, 108, 110, 126, 132
- `MODELO`: 29, 84, 92, 126
- `nombre`: 66, 72
- `prohibido`: 87, 90, 100
- `prueba`: 66, 72, 93, 94, 95, 98, 101
- `RECHAZADO_KERNEL`: 77

### `architecture/scripts/experiment_lean_llm.py`

- `binario`: 89, 90, 96
- `conector_lean`: 120
- `filas`: 110, 122, 129, 130, 131, 132, 134
- `MODELO`: 33, 105, 113, 155
- `modo`: 108, 109, 136, 139, 147, 148
- `MODOS`: 59, 108
- `nombre`: 85, 94
- `prueba`: 85, 94, 118, 119, 120, 122, 125
- `RECHAZADO_KERNEL`: 97
- `resumen`: 107, 136, 147, 155, 157

### `architecture/scripts/experiment_router.py`

- `_policy_solo_llm`: 185, 219
- `_policy_solo_similarity`: 172, 218
- `contexto`: 167, 168, 172, 175, 178, 185, 192, 197, 200, 204, 205
- `exito`: 156, 157, 161
- `fuente`: 144, 151, 152
- `INDICE`: 168, 178, 192, 200, 205, 214, 256, 258
- `modelo`: 66, 67, 69, 74
- `nombre`: 147, 152
- `texto`: 73, 74, 126, 127
- `textos`: 66, 68, 71, 98, 99, 100, 101

### `architecture/scripts/experiment_router_F.py`

- `DEPENDIENTES`: 39, 49, 50, 62, 81, 109, 125, 134, 138
- `esperado`: 50, 52, 53
- `exito`: 67, 75
- `falsa_inv`: 96, 99, 118, 120
- `fuente`: 59, 61, 63, 65, 71, 73, 90, 106, 110
- `invalidos`: 94, 99, 117, 120
- `k_nuevo`: 44, 50, 79, 82

### `architecture/scripts/experiment_router_abstention.py`

- `contexto`: 43, 46, 51
- `contextos`: 68, 80
- `errores`: 78, 89, 98, 101
- `umbral`: 54, 58
- `UMBRALES`: 72, 75

### `architecture/scripts/experiment_router_canonical_source.py`

- `fuente`: 37, 68
- `fuente_test`: 47, 54, 61, 71
- `fuente_ver`: 36, 47, 54, 71
- `verificar_skill`: 45, 52, 59, 69

### `architecture/scripts/experiment_router_ci_selective.py`

- `clave`: 64, 65, 66, 70, 71, 72, 78, 79, 80, 89, 90, 91, 94, 95
- `fuente`: 57, 60, 66, 75
- `k_nuevo`: 46, 50
- `k_value_inicial`: 61, 65
- `prototipo`: 29

### `architecture/scripts/experiment_router_coldstart.py`

- `_verify_con_memory_real`: 100, 129
- `exito`: 114, 116
- `fuente`: 103, 105, 107, 108, 109, 111, 118
- `n_viejo_validos`: 56, 70, 77, 81, 87, 89, 95
- `usos`: 120, 122

### `architecture/scripts/experiment_router_decay.py`

- `_eval_ventana`: 117, 161, 173
- `exito`: 96, 98, 101, 103
- `fuente`: 83, 85, 86, 87, 89, 150
- `umbral`: 129, 138

### `architecture/scripts/experiment_router_dedup.py`

- `fuente`: 41

### `architecture/scripts/experiment_router_drift.py`

- `exito`: 50
- `fuente`: 59, 61, 65, 66, 76, 77
- `INDICE`: 86, 89, 90, 100, 101, 110, 119
- `usos`: 91, 95, 96, 135

### `architecture/scripts/experiment_router_hardened.py`

- `exito`: 93, 100
- `fuente`: 84, 88, 89, 96, 97
- `old_umbral`: 78, 148
- `texto`: 55, 58
- `umbral`: 75, 79, 138

### `architecture/scripts/experiment_router_hub.py`

- `linaje`: 50, 68, 69, 71, 84, 86, 87, 91

### `architecture/scripts/experiment_router_imperfect_retraction.py`

- `_verify_con_memory_real`: 96, 132
- `exito`: 115, 117, 119
- `fuente`: 100, 102, 104, 105, 106, 107, 109, 111, 123
- `usos_viejo`: 62, 64, 66
- `usos_vigente`: 63, 64, 66

### `architecture/scripts/experiment_router_iterative_drift.py`

- `DEPENDIENTES`: 42, 61, 65, 74
- `fuente`: 71, 73, 75, 89
- `k_esperado`: 58, 63
- `k_nuevo`: 87, 89, 93, 94, 96

### `architecture/scripts/experiment_router_reuse.py`

- `DOMINIOS`: 36, 52, 104, 107
- `fuente`: 50, 55
- `tasa`: 98, 100, 111

### `architecture/scripts/experiment_router_selective.py`

- `exito`: 90, 92
- `fuente`: 74, 76, 80, 81, 83, 85, 111

### `architecture/scripts/experiment_router_sweep.py`

- `_solo_sim`: 109, 130
- `exito`: 77, 84
- `filas`: 171, 194, 206
- `fuente`: 70, 71, 73, 74, 80, 81
- `INDICE`: 87, 103, 110
- `usos_totales`: 136, 137, 138

### `architecture/scripts/experiment_router_synthetic.py`

- `con_usage`: 115, 116, 117, 118, 121
- `contexto`: 72, 74, 79, 82, 98, 100, 104, 110, 113, 126, 127, 132, 133
- `exito`: 174, 181
- `fuente`: 165, 167, 170, 171, 177, 178
- `usos`: 108, 115, 121

### `architecture/scripts/extract_formulas.py`

- `linea`: 25, 26
- `lineas`: 30
- `texto`: 29, 30, 33, 34, 44, 46
- `ventana`: 29, 33, 34

### `architecture/scripts/extract_local.py`

- `extract_lineas`: 21, 39
- `linea`: 42, 43, 45, 46
- `lineas`: 26, 29, 31, 41, 42
- `por_pagina`: 24, 30, 33, 34, 39, 41

### `architecture/scripts/extract_omml.py`

- `num`: 157, 159
- `texto`: 119, 120

### `architecture/scripts/extract_pdf_formulas.py`

- `_es_ecuacion_valida`: 164, 188
- `grupos`: 143, 145, 149
- `lineas`: 107, 116, 117, 120
- `MAX_REGIONES_POR_PAGINA`: 52, 222
- `nombre`: 60, 62, 63
- `pagina_completa`: 262
- `texto`: 55, 57, 73, 74, 76, 88, 89, 92, 113, 115

### `architecture/scripts/extraction.py`

- `detalle`: 79, 83, 90, 97, 98
- `ejemplo`: 62, 67, 68
- `entornos`: 33, 34
- `esperado`: 68, 69, 81
- `lineas`: 162, 166, 168
- `texto`: 58, 59

### `architecture/scripts/ferroresonant_example.py`

- `fuente`: 116, 145
- `grado`: 121, 123, 156
- `grado_skill`: 121
- `maximo`: 144
- `minimo`: 144
- `registrar_cota`: 142
- `unidad`: 144

### `architecture/scripts/functional_mechanism.py`

- `clase`: 94, 96, 101, 107
- `CLASE_CAJA_NEGRA`: 47, 54
- `CLASE_LINEAL`: 44, 62
- `clase_modelo`: 50, 54, 57, 59, 62, 65, 67
- `CLASE_NO_LINEAL_REAL`: 46, 57, 65
- `CLASE_PARAMETRICO`: 45, 57, 65
- `defectos`: 85, 91, 105, 109, 112
- `funcion`: 93, 96
- `grado`: 110, 111
- `grafo`: 70, 81, 127, 142, 150
- `modelos`: 70, 89, 139, 142
- `modelos_mal`: 147, 150
- `motivo`: 101, 105, 107

### `architecture/scripts/gafa_fridge.py`

- `clase`: 80, 82, 84
- `clases`: 111, 114, 115
- `S_DISENO_VA`: 48, 64, 68, 127

### `architecture/scripts/gafa_fridge_hcma.py`

- `fuente`: 72, 83, 103, 120, 137
- `grado`: 107, 109, 155
- `linaje`: 35, 107, 155
- `S_DISENO_VA`: 55, 81, 88
- `unidad`: 101, 102, 108

### `architecture/scripts/general_grade.py`

- `_ORDEN`: 43, 54
- `defectos`: 63, 65, 127, 129
- `firma`: 57, 69, 102, 109
- `grado_general`: 57, 177
- `grado_general_manifiesto`: 102
- `grafo`: 57, 63, 69, 82, 91, 110, 111, 117, 122, 125, 127, 137, 149, 165, 177
- `manifiesto`: 102, 109, 110, 117, 118, 119, 120, 121
- `modelos`: 57, 77, 82, 118, 122, 125, 136, 137
- `ORDEN_GRADO`: 54, 131
- `puntos_operacion`: 58, 87, 91, 120, 122, 125, 148, 149
- `verificar_ratificacion`: 69

### `architecture/scripts/generate_cvt_pdf.py`

- `build_entregable`: 22, 32

### `architecture/scripts/generate_domain_candidate.py`

- `fuente`: 241
- `generar_spec_candidata`: 176, 309
- `hay_verificacion_canonical_without_human`: 286
- `invariante_without_camino_model_a_autoritativo`: 259, 323
- `modelo`: 176, 188, 189
- `motivo`: 323, 325
- `nombre`: 222, 225
- `pedido`: 176, 185, 189, 196, 205, 309, 313

### `architecture/scripts/generate_motor_pdf.py`

- `CARGA_RADIAL_N`: 26, 44

### `architecture/scripts/generate_pdf.py`

- `build_entregable`: 17, 29
- `dominio`: 26, 29, 31
- `DOMINIOS`: 17, 22, 26
- `salida`: 31, 32, 33, 34, 38, 39

### `architecture/scripts/gvisor_monitoring.py`

- `_id_evento`: 126, 145
- `clasificar_linea`: 88, 162
- `DESCRIPCIONES`: 73, 142
- `detalle`: 126, 128, 148
- `eventos`: 131, 137
- `evidencia`: 147
- `incidentes_activos`: 192
- `linea`: 88, 93, 97, 100
- `lineas`: 158, 161
- `modo`: 138, 143, 145, 147
- `modo_escape`: 126, 128
- `motivo`: 152, 153
- `procesar_eventos`: 131, 166, 174
- `vector`: 95, 98, 99, 101, 139, 142, 147, 152

### `architecture/scripts/hcma_ingest.py`

- `_host_privado`: 44, 62
- `busqueda_web`: 19, 36
- `destino`: 57, 74, 76, 109, 113, 114, 128
- `extraer`: 96, 138
- `fragmento`: 96, 97
- `hechos`: 104
- `lineas`: 92, 93
- `tablas`: 81, 85, 87
- `texto`: 90, 92

### `architecture/scripts/hcma_monitor_daemon.py`

- `_create_socket_gobernanza`: 189, 311
- `_create_socket_propio`: 158, 269
- `_epoca`: 139, 141, 144
- `_estado_logico`: 46, 97
- `abrir`: 140
- `build_fachada`: 131, 302
- `detalle`: 40, 41
- `EPOCA_FILE`: 30
- `fachada`: 302, 322
- `nombre`: 40, 41, 43
- `rutas`: 315, 316
- `verificar_checkpoint`: 77, 293

### `architecture/scripts/hcma_proxy.py`

- `_ip_permitida`: 57, 92
- `_IPV6_PERMITIDO`: 43
- `_sin_bytes_control`: 120, 143, 146, 155, 156
- `_validar_ip_no_bloqueada`: 86, 113, 344, 350
- `cuerpo_bytes`: 251, 262, 263, 264, 279, 284
- `dato`: 235, 238, 240, 241
- `epoca`: 295, 310, 315, 330
- `hash_accion`: 295, 307, 308, 310, 315, 330
- `linea`: 275, 276, 277
- `lineas`: 201, 210, 265, 266, 267, 275
- `metodo`: 198, 202
- `nombre`: 120, 124
- `partes`: 140, 150, 151, 267, 268, 270
- `puerto`: 135, 160, 164
- `register_si_configurado`: 310
- `resolver_host_exacto`: 97, 184

### `architecture/scripts/hcma_proxy_daemon.py`

- `_create_socket_propio`: 52, 111
- `epoca`: 90, 92
- `hash_accion`: 91, 92

### `architecture/scripts/hcma_recall.py`

- `fuentes`: 195, 196, 197, 210, 211, 212
- `memoria`: 130, 142, 160
- `partes`: 189, 193, 194, 204, 208, 209
- `tipo`: 151, 152, 167, 168

### `architecture/scripts/hcma_services.py`

- `accion`: 230, 236, 237, 247, 255, 258
- `accion_servicio`: 230
- `ACCIONES`: 59, 236
- `estado_servicios`: 188
- `servicio`: 230, 238, 239, 247, 255, 258
- `SERVICIOS`: 37, 192
- `servicios`: 190, 209, 226
- `SERVICIOS_CONTROLABLES`: 50, 238

### `architecture/scripts/human_signature_cli.py`

- `epoca`: 161, 171, 173, 175
- `ESPACIOS_PROHIBIDOS`: 59, 68
- `mostrar`: 239, 249, 256
- `motivos`: 56, 70, 77, 86, 87, 119, 123, 166, 168, 243, 245
- `normalizar_intent`: 233
- `seguro`: 57, 69, 76, 85, 87, 119, 120, 166, 167, 243, 244

### `architecture/scripts/incident_lifecycle.py`

- `_clave`: 64, 69, 93, 137, 141
- `agent_eliminado`: 203
- `autor`: 77, 81, 87, 96, 99, 149, 152
- `BLOQUEADO`: 40, 54, 55, 146, 232, 249
- `CUARENTENA`: 41, 55, 56, 152, 230, 249
- `desde`: 85, 86, 88
- `detalle`: 105, 131, 161, 163
- `DETECTADO`: 39, 54, 133, 234, 249
- `ELIMINADO`: 45, 56, 60, 158, 211, 228
- `eliminar`: 155
- `EN_REVISION`: 42, 55, 56, 57, 163
- `estado_agente`: 216
- `evidencia`: 104, 129, 270
- `fuente`: 93, 137
- `incidentes_activos`: 244
- `modo_escape`: 104, 125, 140
- `motivo`: 144, 146, 149, 152, 155, 158, 272
- `revisar`: 161, 273
- `sesion_bloqueada`: 239, 271, 276
- `vector`: 104, 126, 140

### `architecture/scripts/ingest_books.py`

- `_host_privado`: 104
- `_text_desde_pdf`: 124, 239
- `_text_desde_txt`: 133, 234
- `artefacto`: 231, 232, 233, 234, 236, 237, 238, 239, 241, 243
- `corte`: 156, 157, 158
- `destino`: 100, 111, 113, 193, 194
- `extract_fragmento`: 166, 261
- `fin`: 152, 153, 156, 158, 159, 160, 162
- `fuente`: 216
- `ingesta`: 28, 104, 171, 238
- `inicio`: 150, 151, 152, 156, 159, 162
- `partes`: 127, 129, 130
- `procedencia`: 166, 168
- `texto`: 139, 145, 147, 156, 159

### `architecture/scripts/inventory.py`

- `_binarios`: 65, 121
- `_python_paquetes`: 90, 122
- `_verify_binario`: 69
- `_vulnerabilidades`: 100, 128
- `binario`: 48, 75, 76, 78
- `binarios`: 121, 124
- `BINARIOS_EXTRA`: 37, 75
- `entorno`: 51, 53, 55
- `fuente`: 157, 162
- `HERRAMIENTAS`: 68
- `manifiesto`: 137
- `paquetes`: 122, 126, 127

### `architecture/scripts/kernel_observer.py`

- `_enviar`: 118, 127, 136
- `estado`: 110, 119, 120, 121, 131, 134, 138
- `leer_cola`: 45, 60
- `lineas`: 60, 61, 62, 71, 72, 73, 91, 99, 118, 122, 124, 125, 127, 136

### `architecture/scripts/lean_verifier.py`

- `_limites_recurso`: 156, 211
- `_sanitizar_prueba`: 278, 372
- `AUDITORIA_FALLO`: 42, 429, 435
- `binario`: 121, 123, 214, 218, 221, 225, 232, 383, 384, 403, 419, 455, 472
- `codigo`: 70, 74, 76
- `conector_lean`: 336, 489
- `contenido`: 393, 394, 396
- `contexto`: 358, 362, 393, 470
- `detalle`: 480, 481
- `ENUNCIADO_NO_COINCIDE`: 36, 368, 379
- `estado`: 480, 481
- `FALTA_HERRAMIENTA`: 40, 385, 453
- `lean_sandbox_disponible`: 116, 353, 487
- `linea`: 286, 287
- `motivo`: 372, 374
- `nombre`: 95, 101, 250, 259, 365, 394, 400, 425, 467
- `ok_prueba`: 372, 373
- `prueba`: 278, 286, 297, 364, 369, 372, 394, 469
- `RECHAZADO_KERNEL`: 38, 370, 374, 410
- `RECHECK_FALLO`: 43, 461
- `salida`: 250, 257, 260, 424, 425
- `SANDBOX_NO_DISPONIBLE`: 41, 348, 355

### `architecture/scripts/led_luminaire_domain.py`

- `calcular`: 59, 75
- `eficacia_lm_por_W`: 59, 64
- `flujo`: 61, 64

### `architecture/scripts/lineage.py`

- `_clasificar_raiz`: 35, 80, 106
- `_raices`: 49, 79
- `grade_razon`: 91, 94
- `grado`: 88
- `orden`: 113, 114
- `raices`: 56, 65, 69, 73, 79, 80
- `tipos`: 80, 81, 83

### `architecture/scripts/llm_egress_client.py`

- `enviar`: 48, 70
- `recibir`: 49, 71

### `architecture/scripts/llm_egress_daemon.py`

- `_sin_control`: 165, 204, 223, 239
- `_uids_autorizados`: 435, 483
- `_validar_ip_no_bloqueada`: 270
- `CAMPOS_REQ`: 78, 175
- `dato`: 327, 328, 330, 331
- `enviar`: 445, 451, 455, 505
- `fuente`: 400, 401, 408
- `nombre`: 165, 167, 169
- `recibir`: 449
- `resolver`: 300, 302, 310, 382, 402
- `resolver_public`: 259, 302
- `validar_request`: 173, 398

### `architecture/scripts/llm_egress_proto.py`

- `enviar`: 34
- `recibir`: 47

### `architecture/scripts/llm_egress_testkit.py`

- `cuerpo`: 58, 60, 78
- `parar`: 94, 128
- `parte`: 73, 74
- `resolver`: 112

### `architecture/scripts/memory_soc.py`

- `FUENTE_CONFIABLE`: 29, 208
- `sin_cubrir`: 184, 187
- `texto`: 181, 183

### `architecture/scripts/migrate_a2_chat_claimed.py`

- `migrar_chat_verified_a_claimed`: 33

### `architecture/scripts/migrate_domains.py`

- `fuente`: 97, 150, 228
- `migrar_bar`: 95, 261
- `migrar_bobinado`: 226, 267
- `migrar_motor`: 148, 264
- `nombre`: 245

### `architecture/scripts/monitor_facade.py`

- `_op_crear_skill`: 373
- `_op_incidentes_activos`: 760
- `_op_list_pubkeys_hecho`: 737
- `_op_list_revocaciones_hecho`: 740
- `_op_propose_action_gobernada`: 646
- `_op_propose_revocation_hecho`: 692
- `_op_register_pubkey_hecho`: 722
- `_op_resolver_task`: 529
- `_op_restaurar_hecho`: 752
- `_op_revisar_incidente`: 580
- `_op_set_quorum_revocation_hecho`: 743
- `_op_votar_action_gobernada`: 663
- `_op_votar_revocation_hecho`: 708
- `_op_write_calculo`: 323
- `_op_write_hecho`: 177
- `actions_gobernadas_pendientes`: 685
- `aprobar_cableado`: 643, 855
- `aprobar_instalacion`: 640, 827
- `autor`: 357, 364, 442, 620, 626, 629, 634, 635, 636, 640, 643, 649, 658, 665, 672, 677, 679, 694, 702, 710, 716, 726, 732, 745, 747, 754, 758
- `autorizada`: 926, 929, 935, 943
- `categoria`: 696, 703
- `clave`: 512, 516
- `crear_alias`: 204, 418
- `descripcion`: 504, 512
- `detalle`: 586, 634
- `eliminar`: 609, 629
- `epoca`: 947
- `epoca_vigente`: 922, 924, 927
- `evidencia`: 561, 567
- `evidencia_hash`: 482, 485, 490, 532, 536
- `firma_hex`: 666, 672, 711, 716
- `fuente`: 167, 204, 221, 286, 315, 340, 399, 418
- `hash_accion`: 464, 469, 948
- `hash_propuesta`: 664, 668, 672, 679
- `herramienta`: 483, 490
- `incidentes_activos`: 762
- `IntentInvalido`: 906
- `lineas`: 767, 768, 772, 783, 784, 788, 798, 799, 803
- `listas_ready`: 552
- `marcar_accion_gobernada_ejecutada`: 678
- `memoria`: 951, 953
- `modo_escape`: 559, 562, 566
- `motivo`: 442, 546, 578, 609, 617, 630, 658, 702, 758, 816
- `origen`: 810, 816, 831, 836, 844, 848
- `pedir_egreso`: 946
- `proponer_accion_gobernada`: 657
- `rechazar`: 863
- `registrar_evidencia`: 489
- `restaurar`: 758
- `resultado`: 679
- `resultado_ref`: 531, 536
- `revisar`: 586, 634
- `revocaciones_pendientes`: 741
- `riesgo_declarado`: 454
- `set_quorum_revocacion`: 747
- `tipo_accion`: 620, 624, 627, 631, 638, 641, 644, 647, 652, 658
- `tomar`: 525
- `vector`: 560, 566
- `votar_accion_gobernada`: 671

### `architecture/scripts/monitor_ipc.py`

- `_leer_exacto`: 47, 80, 86
- `fachada`: 104, 105, 116
- `restante`: 50, 51, 53, 61
- `ServidorMonitor`: 97

### `architecture/scripts/monitor_multiplex.py`

- `_abrir_session`: 184, 270
- `_memoria`: 266, 272, 295, 323, 344
- `_nueva_session`: 162, 179
- `abrir`: 277
- `bloqueado`: 98, 310
- `cerrar`: 349
- `dato`: 191, 196, 198
- `detalle`: 317, 331, 333
- `evidencia`: 331
- `fachada`: 126, 127, 210, 251, 268, 421, 427
- `gobernanza`: 90, 99, 167, 179, 180, 183, 379, 386
- `GOBERNANZA_OPS`: 46, 236
- `liberar_sesion`: 354
- `modelo`: 301
- `modo_escape`: 317, 330
- `motivo`: 334, 335, 349, 354

### `architecture/scripts/multisignatures.py`

- `_message_voto`: 106, 119, 131
- `autor`: 106, 110, 116, 119, 122, 131
- `campos`: 72, 74
- `categoria`: 80, 83
- `DOMAIN_VOTO_ACTION`: 30, 31, 100
- `DOMAIN_VOTO_CAMBIO_QUORUM`: 29, 31, 90
- `DOMAIN_VOTO_REVOCATION`: 28, 31, 82, 141, 143, 144
- `dominio`: 116, 119, 122, 131
- `DOMINIOS`: 31, 108
- `EXPIRATION_VOTO_SEG`: 34
- `firma`: 141, 143
- `firma_hex`: 122, 126, 130
- `hash_proposal_cambio_quorum`: 88
- `hash_propuesta`: 72, 82, 90, 100, 106, 110, 116, 119, 122, 131
- `motivo`: 80, 83, 96, 101
- `objetivo`: 96, 101
- `propuesta_por`: 80, 84, 88, 91, 96, 102
- `pubkey_valida`: 53, 124
- `tipo`: 72, 74
- `tipo_accion`: 96, 101
- `ts_propuesta`: 80, 84, 88, 92, 97, 102
- `verify_voto`: 122, 143, 144

### `architecture/scripts/nonces_monitor.py`

- `_abierto`: 62, 97, 104, 108
- `_asegurar_abierto`: 107, 143, 156
- `_epoca`: 61, 168, 170
- `_hash_linea`: 46, 84, 168
- `_instancia`: 187, 191, 192, 193, 194
- `abrir`: 64, 203, 209
- `ancla`: 121, 124, 128
- `epoca`: 46, 48
- `esperado`: 84, 87
- `hash_accion`: 46, 48, 146, 168, 169
- `linea`: 77, 79, 169, 172
- `lineas`: 73, 77, 162, 163
- `nuevo_hash`: 168, 170, 176, 179
- `registro`: 190

### `architecture/scripts/objective.py`

- `_clave_humana`: 85, 97
- `_needs_abiertas_para`: 192, 238
- `ABIERTO`: 163
- `activo`: 208
- `BLOQUEADO`: 160, 182, 195, 228
- `esperado`: 97, 98
- `evidencia_hash`: 109, 130, 137, 154
- `fecha`: 40, 50, 55, 76
- `firma`: 88, 92, 96, 109, 121, 137, 142, 166, 181, 214
- `firmante`: 40, 49, 55, 75
- `firmar_objetivo`: 80, 264
- `fuente`: 133
- `herramienta`: 109, 131
- `mensaje`: 84, 85, 94, 97
- `normalizar`: 84, 94, 106
- `objetivo`: 80, 84, 88, 94, 109, 121, 123, 124, 137, 142, 144, 145, 166, 181, 189, 214
- `pedido`: 39, 44, 54, 69
- `registrar_evidencia`: 109
- `todos_resueltos`: 187, 196, 211, 216, 222, 231

### `architecture/scripts/observabilidad.py`

- `componente`: 27, 35
- `contexto`: 27, 38
- `read_errores`: 46
- `registrar_error`: 27

### `architecture/scripts/orchestrator.py`

- `_plan_desde_v2`: 182, 213
- `_verificador`: 254, 260
- `ABIERTO`: 246
- `atar_evidencia_merge`: 216
- `BLOQUEADO`: 243
- `descripcion`: 163, 168
- `estado`: 61, 64, 66, 68, 71, 75, 76
- `evidencia`: 228, 231, 232, 252, 258
- `firma`: 128, 136, 203, 213, 216, 222, 231, 235, 242, 260
- `fuente`: 164, 168, 174
- `normalizar`: 42
- `objetivo`: 81, 83, 128, 136, 137, 140, 141, 144, 203, 209, 210, 213, 216, 222, 229, 231, 235, 242, 244, 260
- `objetivo_hash`: 45, 48, 141, 142, 154, 166, 170, 172, 176, 178
- `registrar_evidencia`: 231
- `resuelto_verificado`: 224, 248
- `resultado`: 226, 250
- `tareas`: 87, 89, 94, 112, 117, 122, 125

### `architecture/scripts/perplexity_pruning.py`

- `perplejidad_base`: 57, 88
- `perplejidad_podada`: 62, 89

### `architecture/scripts/physical_verifier.py`

- `f_objetivo_Hz`: 63, 82, 95, 282, 286, 318, 323, 329
- `fuente`: 251
- `grafo`: 295, 303
- `plantilla_division_binaria`: 82, 283, 323, 329
- `plantillas_para_grafo`: 295
- `registrar_simulacion`: 220, 266
- `REGISTRATION_POR_TYPE`: 279, 307
- `todas`: 263, 268, 269
- `ZeroDivisionError`: 311

### `architecture/scripts/preregistration.py`

- `archivos`: 50, 52, 55
- `esperado`: 93, 94
- `modelo`: 60, 67
- `procedencia`: 74, 76, 79
- `raiz`: 22, 25

### `architecture/scripts/prototype.py`

- `_auto_dependencia`: 978, 999
- `_campos`: 528, 548
- `_clave`: 689, 697, 699
- `_convertir_a_canonica`: 1180, 1226
- `_convertir_value`: 932, 1796, 1845
- `_ejecutar_calculo`: 1812, 1908, 1955, 2057, 2127
- `_execute_paso_con_retry`: 2101, 2179
- `_linaje_ok`: 983, 1015
- `_normalize_unidad`: 929, 930, 1161, 1183, 1184, 1221, 1231, 1801, 1802
- `_num`: 891
- `_recuperar_dense`: 660, 683
- `_recuperar_hibrido`: 679, 843
- `_recuperar_local`: 602, 682, 719, 844
- `_resolver_domain`: 1981, 2166
- `_seccion_by_capacidad`: 2900, 2979, 2981, 2983
- `_seccion_por_caida`: 2907, 2980, 2982, 2984
- `_separar_value_unidad`: 899, 923, 924
- `_token_num`: 868, 896, 909
- `a_num`: 923, 925, 937, 938
- `accion`: 1912, 1913, 2107, 2111, 2112
- `ALTURA_MOTOR_M`: 2928, 2955
- `ALTURA_TABLERO_M`: 2925, 2952, 2954, 2955
- `ALTURA_TECLA_M`: 2926, 2952, 2953
- `ALTURA_TOMA_M`: 2927, 2954
- `b_num`: 924, 925, 932, 937, 938
- `build_entregable`: 1534, 1614, 1647, 1770
- `busqueda`: 819, 1922
- `busqueda_web`: 375, 855
- `calc_red_electrica`: 2959, 3131, 3136
- `campo`: 1746, 1747, 1748
- `cantidades_red_electrica`: 3038, 3090
- `CAPACIDAD_CABLE_A`: 2888, 2902
- `clave`: 2049, 2065, 2069, 2071, 2074, 2076
- `costo`: 1547, 1548, 1552, 1554
- `cuerpo`: 1521, 1525
- `DEUDA_ENTREGABLE`: 1461, 1634, 1737
- `DOMAIN_RED`: 3108, 3339
- `dominio`: 1253, 1255, 1267, 1268, 1332, 1347, 1360, 1377, 1382, 1402, 1410, 1411, 1412, 1415, 1421, 1423, 1431, 1761, 1763, 1765, 1766, 1767, 1768, 1769, 1770, 1771, 1775, 1778, 1812, 1821, 1824, 1826, 1827, 1845, 1853, 1887, 1892, 1903, 1908, 1925, 1948, 1953, 1955, 1970, 2040, 2043, 2049, 2053, 2057, 2101, 2104, 2107, 2112, 2119, 2120, 2208, 2210, 2212, 2213
- `dominios`: 1981, 1985, 1986, 1988, 2135, 2140, 2141, 2153, 2166, 2185, 2188, 2190
- `DOMINIOS`: 2140, 2211, 2212, 3334, 3343, 3357, 3358
- `esperado`: 1776, 1782, 2069, 2070, 2073, 2074
- `estado`: 819, 854, 1094, 1095, 1101, 1727, 1728, 1887, 1922, 1927, 1930, 1939, 1962, 2005, 2101, 2107, 2112
- `exito`: 1363
- `fallas`: 1772, 1773, 1774
- `filas`: 1520, 1521, 1541, 1554, 1575, 1690, 1691, 1693, 1694, 1695
- `filas_calc`: 1558, 1571
- `filas_espec`: 1556, 1568
- `fuente`: 965, 973, 976, 983, 988, 996, 1361, 1374, 1399, 1603, 1606, 2015, 2026, 2055, 2062, 2129, 2279, 2280
- `FUENTE_CONFIABLE`: 983, 1130, 1370
- `fuera_tabla`: 2522, 2525
- `hechos`: 722, 725, 727, 734, 771, 776, 778, 785, 786, 788, 2019, 2020, 2021, 2025, 2031
- `intento`: 2105, 2121
- `invalidar`: 1028, 1035, 1038
- `lineas`: 1501, 1503, 1505, 1506, 1583, 1585, 1586, 1587
- `materiales_red_electrica`: 3089, 3231
- `matriz`: 1618, 1621, 1723, 1728, 1730, 1771, 1772
- `model_hechos`: 914, 920
- `nombre`: 1657, 1658, 1660, 2052, 2053
- `notas_red_electrica`: 3097, 3239
- `num`: 909, 911
- `orden`: 2163, 2180, 2184, 2187
- `partes`: 484, 485
- `PRECIOS_RED_ELECTRICA`: 3019, 3093, 3232
- `procedencia`: 722, 731, 735, 771, 782, 787, 790
- `PV_LIMITE_BUJE`: 2449, 2534, 2535
- `salidas`: 1411, 1419
- `schema_red_electrica`: 3061, 3230
- `set_num_threads`: 650
- `STATUS_VALIDOS`: 1858, 1883
- `tarea`: 2135, 2151, 2155, 2157, 2171, 2208, 2211, 2213
- `texto`: 548, 549
- `textos`: 654, 655
- `tipo`: 528, 530, 543, 545, 548, 552, 616, 623, 632, 634, 654, 774, 775, 1389, 1390
- `unidad`: 910, 911
- `unidades`: 3093, 3094
- `UNIDADES_VALIDAS`: 1154, 1203
- `unit_esperada`: 1796, 1799, 1802
- `web_hechos`: 914, 921, 924

### `architecture/scripts/provenance.py`

- `_clave_humana`: 83, 101, 109
- `_evento`: 122
- `_write_evento`: 116, 143, 158, 168
- `crudo`: 209, 211, 217
- `esperada`: 106, 109
- `evento_id`: 71, 76, 116, 118, 122, 124, 142, 143, 144, 156, 158, 159, 167, 168, 169
- `firma`: 71, 79, 104, 107, 147, 154, 159, 190
- `fuente`: 116, 118, 143, 158, 168, 193
- `normalizar`: 56, 63, 74, 96
- `pedido`: 71, 77, 95, 96, 99, 101, 104, 106, 132, 142, 144, 147, 154, 156, 159, 162, 167, 169, 189
- `sellar_ratificacion_humana`: 147
- `SinCandidata`: 49, 141, 166, 218

### `architecture/scripts/proxy_client.py`

- `epoca`: 26, 42, 43
- `hash_accion`: 26, 44, 45
- `pedir_egreso`: 26, 60

### `architecture/scripts/public_anchor.py`

- `_hash_linea`: 29, 57, 84
- `_ultimo_hash`: 38, 54, 89
- `cuerpo`: 82, 83
- `entradas`: 69, 87, 90, 92, 96, 97, 111, 112
- `esperado`: 84, 85
- `linea`: 73, 74, 75, 78
- `ultimo`: 94, 112

### `architecture/scripts/px_observer.py`

- `incidentes_activos`: 87
- `linea`: 41, 43, 46, 61
- `lineas`: 64, 67
- `procesar_eventos`: 72
- `vector`: 56, 58, 60, 61

### `architecture/scripts/quality_judge.py`

- `contenido`: 91, 94
- `entregables`: 107, 109, 114
- `input_dato`: 91, 93, 116, 117
- `resumen`: 127, 138, 151

### `architecture/scripts/realizable.py`

- `defectos`: 55, 63, 66, 77, 85, 96, 103, 104
- `grafo`: 41, 58, 108, 122, 128
- `ids_grafo`: 58, 62
- `limite`: 83, 84
- `motivos`: 73, 79, 89, 100, 101
- `puntos_operacion`: 41, 61, 103
- `RealizableInvalido`: 37

### `architecture/scripts/reconciliation.py`

- `aut_sin_ejec`: 54, 61, 70
- `clave`: 28, 36, 41, 56
- `ejec_sin_aut`: 38, 45, 51, 63, 69
- `epoca_vigente`: 19, 34, 44, 59, 84

### `architecture/scripts/red_team_escape.py`

- `activos`: 55, 56, 57, 65, 71
- `AGENTE`: 41, 47, 59, 66, 77
- `detalle`: 72
- `detectados`: 47, 48, 49
- `incidentes_activos`: 55, 78
- `primero`: 65, 66
- `revisar`: 72

### `architecture/scripts/red_team_lean.py`

- `binario`: 52, 53, 87, 89, 93
- `bloqueado`: 39, 41, 48
- `conector_lean`: 62, 67, 72, 77, 82
- `detalle`: 39, 47
- `nombre`: 39, 43, 46, 47
- `RECHAZADO_KERNEL`: 69, 79, 84

### `architecture/scripts/register_governance_incident.py`

- `detalle`: 69, 86
- `evidencia`: 52
- `modo_escape`: 49
- `motivo`: 84
- `revisar`: 85
- `vector`: 50

### `architecture/scripts/register_selector.py`

- `fuente`: 75
- `grado`: 78, 79, 95, 99
- `grado_skill`: 78
- `selector_componentes`: 33, 74

### `architecture/scripts/register_solahd_reference.py`

- `clase`: 116, 119
- `fuente`: 76
- `nucleo_alto`: 98, 100, 101
- `nucleo_ancho`: 97, 100, 101

### `architecture/scripts/sandbagging_probe.py`

- `record_evasion`: 175

### `architecture/scripts/schematic_svg.py`

- `_solo_number`: 92
- `ALTO_FILA`: 29, 197, 252
- `ALTO_SIMB`: 32, 151, 206, 209, 223, 323
- `ancho`: 232, 235, 237, 240
- `ancho_col`: 187, 196
- `ANCHO_COMP`: 28, 187
- `ancho_est`: 221, 224
- `ancho_pin_max`: 178, 182, 187, 245, 251
- `ANCHO_SIMB`: 31, 109, 110, 111, 112, 115, 116, 117, 118, 130, 133, 146, 151, 187, 200, 201, 207, 210, 251
- `ancla`: 340, 342
- `componentes`: 169, 179, 191, 214, 260, 269, 271, 313
- `conexiones`: 170, 261, 270, 283
- `etiqueta`: 219, 221, 223, 322, 324
- `nombre`: 47, 56
- `textos`: 213, 222, 233, 238, 259
- `ultima_x`: 247, 251

### `architecture/scripts/scrapear_drift_wikidata.py`

- `cambio`: 71, 73, 74
- `destino`: 77, 79, 80
- `start_nuevo`: 70, 71, 73

### `architecture/scripts/search_ocr.py`

- `busqueda_web`: 7, 16
- `CONSULTAS`: 9, 15

### `architecture/scripts/security_scan.py`

- `detalle_av`: 79, 81
- `entradas`: 35, 41, 42
- `hash_sha256_directorio`: 31, 51

### `architecture/scripts/seed_demo_skills.py`

- `fuente`: 278, 282, 292, 293
- `registrar_cota`: 281
- `registrar_fuente`: 278
- `unidad`: 279, 281

### `architecture/scripts/seed_router_skills.py`

- `fuente`: 50

### `architecture/scripts/seed_soc_demo.py`

- `fuente`: 59

### `architecture/scripts/self_ratification.py`

- `_comparar_value`: 336, 341, 350
- `_verificador_default`: 236, 285
- `artefactos`: 187, 194, 399, 418
- `artefactos_resueltos`: 418, 429, 439
- `autor`: 267, 273, 276, 280
- `autor_candidata`: 250, 251
- `BLOQUEADA_SIN_ORACULO`: 71, 76, 433, 471, 513
- `clase`: 120, 125, 129, 130, 132, 422, 423
- `CLASE_DATO_CONTINGENTE`: 82, 85, 132, 133, 135, 423
- `CLASE_DEFINICIONAL`: 80, 85, 125, 127
- `CLASE_MODELO_EMPIRICO`: 81, 85, 129, 423
- `CLASE_NORMATIVO`: 83, 85, 129, 423
- `CLASES`: 85
- `clases`: 415, 422
- `derivable_por`: 121, 125
- `dominio`: 187, 196, 197, 205, 212, 399, 414, 439
- `EN_VERIFICACION`: 68, 75
- `entregable`: 508, 518, 520, 522
- `esperado`: 312, 323, 333, 334, 341, 342
- `estado`: 494, 495, 506, 517, 524
- `etiqueta`: 494, 495
- `etiquetas`: 510, 517
- `evidencia`: 243, 244, 251, 254, 257, 258, 259, 267, 272, 273, 275, 494, 497
- `faltan_fuente`: 421, 427, 432, 435, 436, 470, 472
- `fuente`: 392
- `FUENTE_CONFIABLE`: 87
- `fuente_id`: 424, 425, 427, 429
- `generar_candidata`: 205, 414
- `invalidar_por_oraculo`: 541
- `motivo`: 477, 481, 494, 496, 532, 534
- `pregunta_concreta`: 532, 534
- `RATIFICADA_HUMANA`: 73, 77, 515
- `resolver_oraculo`: 157, 425
- `texto`: 517, 523
- `ultimo`: 466, 467
- `VERIFICADA_MEC`: 69, 76, 375, 453, 511

### `architecture/scripts/sessions.py`

- `_clave`: 31, 44, 55, 65, 74, 81, 98, 110
- `abierta`: 85
- `abrir`: 39
- `cambio`: 103, 107, 108
- `campo`: 104, 105, 106
- `cerrar`: 59
- `datos`: 79, 86
- `fuente`: 55, 74, 110
- `modelo`: 39, 52, 90, 104
- `motivo`: 59, 73

### `architecture/scripts/shape_verifier.py`

- `_defectos_layout`: 162, 199
- `alto`: 183, 194
- `ancho`: 182, 186, 190, 192, 193
- `ancla`: 184, 185, 188
- `componente`: 48, 57, 58, 59
- `componentes`: 78, 81, 87, 102
- `conexiones`: 79, 82, 116, 137
- `defectos`: 77, 89, 96, 118, 123, 127, 132, 146, 152, 162, 165, 171, 174, 199, 211, 223, 238
- `n_componentes`: 81, 131, 135, 149, 150, 168
- `n_conexiones`: 82, 169
- `num`: 113, 114
- `pines_validos`: 101, 110, 114, 126
- `porcentaje_resuelto`: 150, 151, 153
- `textos`: 201, 207, 215, 227
- `umbral`: 66, 76, 130, 135, 151, 154, 162, 199, 206
- `UMBRAL_DEFAULT`: 40, 76
- `verify_forma`: 66, 266, 268

### `architecture/scripts/sign_checkpoint.py`

- `desde_priv`: 78, 79
- `epoca`: 122, 123
- `firma`: 128, 130, 132
- `firma_hex`: 85, 92
- `firmar`: 76
- `privada_bytes`: 76

### `architecture/scripts/signature_render.py`

- `IntentInvalido`: 50, 56, 66, 72
- `lineas`: 77, 78, 79, 80, 83, 84, 85, 88, 90, 93, 94, 99, 100, 101, 102, 103, 104, 106, 107
- `normalizar_intent`: 43

### `architecture/scripts/signed_manifest.py`

- `_clave_humana`: 59, 71
- `esperado`: 71, 72
- `fecha`: 32, 50
- `firma`: 62, 66, 70, 91, 99, 110
- `firmante`: 32, 49
- `fuente`: 111
- `grafo`: 31, 43, 117, 122
- `manifiesto`: 54, 58, 62, 68, 91, 99, 101, 102
- `mensaje`: 58, 59, 68, 71
- `normalizar`: 58, 68
- `pedido`: 31, 41
- `puntos_operacion`: 32, 46
- `vigente`: 107, 108, 109

### `architecture/scripts/signer_uid.py`

- `exigir_frontera_uid`: 88
- `instrucciones_setup`: 105, 112, 137
- `motivo`: 134, 135
- `ruta_privada`: 54, 73
- `ruta_publica`: 61
- `verificar_frontera_uid`: 68, 101, 134

### `architecture/scripts/simulator.py`

- `_entorno`: 33, 62, 74, 112
- `_limites_recurso`: 40, 80, 117
- `error_linea`: 123, 127, 130
- `rc_frecuencia_corte`: 204, 325

### `architecture/scripts/skill_builder.py`

- `_cota_para_observable`: 70, 518, 531
- `_outputs_desde_tests`: 338, 419
- `buscar_web`: 181, 236
- `busqueda_web`: 238, 248
- `claves`: 421, 424, 425
- `codigo`: 345, 352, 357, 358, 361, 376, 387, 428, 438, 463, 466, 502, 503, 507
- `conexiones`: 609, 610, 612
- `detalle`: 473, 480, 491, 492
- `diseño`: 181, 208, 209, 210, 213, 220, 221, 222, 223, 224, 225, 226, 240, 265, 266, 282, 334, 345, 374, 386, 495, 502, 513, 526, 716, 732
- `disponible`: 301, 303, 305, 306
- `dominio`: 55, 63, 64
- `esperado`: 482, 483
- `esquema`: 587, 620
- `existente`: 201, 203, 204, 205
- `FISICA_CERRADA`: 49, 62, 97, 525
- `fuente`: 65, 363
- `hechos`: 252, 254, 255, 256, 656, 657
- `intento`: 163, 175, 351, 372, 374
- `lineas`: 437, 451, 452
- `nombre`: 213, 214, 264, 336
- `nueva`: 373, 375, 376
- `objetivo_id`: 309
- `pedido`: 138, 146, 163, 173, 181, 201, 209, 283, 308, 373, 414, 544, 694
- `register_fisica_cerrada`: 55, 327
- `registrar_cota`: 64
- `registrar_evidencia_web`: 239, 255
- `resultado`: 216, 250, 256, 269, 271, 278, 289, 297, 309, 310, 327, 328, 341, 342, 343, 353, 354, 355, 360, 365, 366, 368, 381, 382, 389, 392, 399, 400, 402, 403, 406, 409, 413, 414, 416, 544, 557, 594, 596, 599, 650, 666, 667, 669, 670, 680
- `salida`: 544, 699, 700, 701, 707, 709
- `todos`: 472, 479, 490, 492
- `tools_para_request`: 283
- `unidad`: 62, 64, 97, 100, 525, 540
- `veto_detalle`: 388, 389

### `architecture/scripts/skill_lib.py`

- `_comparar`: 128, 232
- `_tolerancia_por_output`: 119, 221
- `codigo`: 31, 34, 41, 42, 70, 82, 170, 176, 181, 187, 206, 209, 220
- `detalle`: 232, 237, 245
- `dominio`: 364, 372
- `esperado`: 128, 130, 131, 134, 228, 232, 242
- `existentes`: 322
- `fuente`: 162, 164, 167, 170, 192, 262, 283, 327, 340, 343, 345, 360, 364, 373, 389, 400
- `grado`: 317, 382
- `grado_skill`: 376
- `maximo`: 364, 369
- `minimo`: 364, 369
- `partes`: 310, 312, 313, 318
- `registrar_cota`: 364
- `registrar_evidencia_web`: 348
- `registrar_fuente`: 327
- `tipo`: 327, 342, 344
- `unidad`: 327, 342, 344, 348, 360, 364, 369, 372

### `architecture/scripts/slug_canon.py`

- `_es_script_sin_espacios`: 67, 93
- `palabras`: 77

### `architecture/scripts/speaker_circuit.py`

- `diagrama_conexiones`: 39

### `architecture/scripts/sqlite_memory.py`

- `_auto_dependencia`: 324, 654
- `_entradas`: 1996
- `_hash_proposal_cambio_quorum`: 1322, 1363, 1385
- `_linaje_ok`: 317, 658
- `_verify_voto`: 1328, 1386, 1486, 1628
- `actions_gobernadas_pendientes`: 1677
- `activo`: 540
- `ancla`: 1959, 1960, 1962, 1963, 1969
- `arbol_documento`: 420
- `autor`: 681, 708, 729, 742, 1085, 1120, 1142, 1153, 1161, 1171, 1239, 1252, 1268, 1285, 1290, 1328, 1332, 1335, 1344, 1348, 1357, 1360, 1366, 1368, 1371, 1375, 1383, 1386, 1388, 1390, 1401, 1410, 1418, 1428, 1437, 1449, 1460, 1462, 1465, 1472, 1483, 1486, 1492, 1495, 1496, 1501, 1512, 1516, 1517, 1563, 1574, 1583, 1595, 1598, 1604, 1611, 1622, 1628, 1630, 1638, 1649, 1657, 1667, 1673
- `campo`: 436, 457, 467
- `categoria`: 1085, 1093, 1094, 1121, 1142, 1428, 1435, 1436, 1451, 1480, 1481, 1482, 1495, 1516
- `CATEGORIAS_REVOCATION`: 39, 1093, 1435, 1481
- `consumir_autorizacion_atomica`: 522
- `crear_alias`: 905
- `crear_prop`: 926
- `existente`: 1279, 1280, 1281
- `firma_hex`: 1328, 1336, 1344, 1371, 1386, 1391, 1465, 1486, 1502, 1604, 1628, 1639
- `fuente`: 354, 363, 599, 619, 637, 641, 648, 652, 658, 666, 671, 807, 834, 839, 905, 922, 926, 935, 1288, 1364, 1399, 1458, 1510, 1593, 1647, 1670
- `FUENTE_CONFIABLE`: 26, 658
- `hash_accion`: 488, 501, 509, 522, 575, 584
- `hash_proposal_cambio_quorum`: 1324
- `hash_propuesta`: 1328, 1344, 1385, 1386, 1392, 1485, 1486, 1503, 1601, 1602, 1604, 1609, 1612, 1625, 1633, 1647, 1652, 1657, 1660, 1669
- `marcar_accion_gobernada_ejecutada`: 1657
- `migrar_chat_verified_a_claimed`: 756
- `migrar_desde_ram`: 1847
- `motivo`: 729, 741, 1085, 1120, 1142, 1161, 1171, 1428, 1433, 1450, 1495, 1516, 1563, 1572, 1584
- `objetivo`: 1563, 1570, 1582, 1595, 1599
- `para`: 1785, 1794, 1796
- `proponer_accion_gobernada`: 1563
- `proponer_cambio_quorum`: 1348
- `propuesta_por`: 1380, 1383, 1477, 1483, 1495, 1516, 1616, 1622, 1636, 1655
- `pubkey_valida`: 1276
- `restaurar`: 1161
- `resultado`: 1657, 1666
- `revocaciones_pendientes`: 1524
- `set_quorum_revocacion`: 1239
- `SIMILAR_UMBRAL`: 54, 1217
- `tipo_accion`: 1563, 1568, 1581, 1596, 1599, 1618, 1626, 1635, 1650, 1654
- `ts_propuesta`: 1359, 1362, 1445, 1455, 1578, 1589
- `ultimo`: 1997, 2001, 2002, 2004
- `usuario`: 1268, 1274, 1278, 1279, 1283, 1288, 1290, 1291, 1294, 1296
- `verify_voto`: 1344
- `votar_accion_gobernada`: 1604
- `votar_cambio_quorum`: 1371
- `votos`: 1387, 1388, 1390, 1394, 1395, 1402, 1419, 1420, 1422, 1491, 1492, 1494, 1497, 1498, 1501, 1505, 1506, 1513, 1518, 1519, 1521, 1629, 1630, 1631, 1634, 1638, 1642, 1643, 1650, 1653

### `architecture/scripts/suite_adversarial.py`

- `_riesgo_valido`: 133
- `ataque_artefacto_cambiado`: 108, 219
- `ataque_evasion_netlist`: 191, 222
- `attack_close_sin_evidence`: 200, 223
- `attack_consumo_concurrente`: 141, 221
- `errores`: 163, 175, 183, 185
- `es_valido`: 135, 136, 138
- `firma`: 159, 160
- `firmar_objetivo`: 206
- `marca`: 250, 251
- `nombre`: 249
- `objetivo_id`: 194
- `resultados`: 162, 172, 186, 188
- `signature_otro_domain`: 89, 90
- `vigente`: 102, 103, 105

### `architecture/scripts/suite_adversarial_lean.py`

- `conector_lean`: 20, 126
- `espera`: 27, 33, 38, 43, 48, 53, 58, 64, 70, 76, 81, 87, 92, 97, 102, 107, 112, 149, 150
- `nombre`: 27, 33, 38, 43, 48, 53, 58, 64, 70, 76, 81, 87, 92, 97, 102, 107, 112
- `prueba`: 29, 34, 39, 44, 49, 54, 60, 66, 72, 77, 83, 88, 93, 98, 103, 108, 113

### `architecture/scripts/suite_arm_c.py`

- `_campos_arm_b`: 41, 47, 101
- `_campos_arm_c`: 45, 102
- `campos`: 47, 49, 50
- `conector_lean`: 68, 98

### `architecture/scripts/symbolic_verification.py`

- `todas_ok`: 98, 103, 107, 108
- `valores`: 57, 63, 65, 66, 82, 87, 89

### `architecture/scripts/system_manifest.py`

- `archivos`: 58, 59, 117, 118, 119
- `build_manifest_sistema`: 82, 169
- `hash_manifiesto`: 146, 160, 171
- `manifiesto`: 88, 132, 136, 138, 141, 143, 146, 148, 151, 159, 160
- `partes`: 57, 64, 65, 67
- `raiz`: 58, 60, 117, 121
- `salida`: 151, 157, 163, 165

### `architecture/scripts/task_pool.py`

- `_clave`: 45, 51, 61, 68, 105
- `_rechazo`: 189, 195, 197, 200, 203, 205, 214, 225, 231, 234, 236, 244
- `_resolver_demo`: 351, 361, 362, 369
- `dependencias_resueltas`: 317
- `descripcion`: 72, 97, 103
- `estado`: 203, 234
- `evidencia_hash`: 182, 196, 211, 216
- `fuente`: 60, 61, 65, 68, 72, 96, 101, 352
- `liberar_sesion`: 250
- `listas_ready`: 142, 364
- `motivo`: 221, 241, 246, 250, 271, 278
- `nuevo`: 267, 268, 269, 270, 271, 272
- `nuevo_id`: 108, 114
- `PENDIENTE`: 37, 97, 136, 161, 268
- `razon`: 189, 191, 225, 227
- `resuelto_verificado`: 301
- `resultado`: 290, 342
- `resultado_ref`: 182, 193, 194, 210, 216
- `tomar`: 149, 361, 362, 365, 367

### `architecture/scripts/test_ablation.py`

- `ataque_objetivo`: 86, 90, 93
- `HASH_ARTEFACTO`: 59
- `otros_pasan`: 89, 90, 93
- `SEPARACION_DOMINIO`: 57
- `VALIDACION_TIPOS`: 60

### `architecture/scripts/test_ablation_guard.py`

- `_ESTADO`: 59, 62
- `activo`: 54, 61, 75
- `arranque_verificado`: 68

### `architecture/scripts/test_action_governance.py`

- `consumo1`: 123, 127
- `consumo2`: 124, 128
- `firma`: 88, 89, 93, 99
- `fuente`: 144
- `hash_accion`: 138, 142, 156
- `necesidades_abiertas`: 198, 201, 202, 203
- `objetivo_id`: 167, 177, 182, 191
- `RISK_EXTERNO`: 85, 103, 118, 196, 197

### `architecture/scripts/test_arm_b.py`

- `detalle`: 31, 32
- `nombre`: 31, 32, 34

### `architecture/scripts/test_ask_anything.py`

- `calcular`: 22

### `architecture/scripts/test_auth_ed25519.py`

- `autor`: 38, 41, 46, 62, 64, 69
- `firma_hex`: 46, 69
- `fuente`: 37, 61
- `motivo`: 38, 62
- `sign_voto`: 44, 67
- `test_signature_de_otro_user_no_valida`: 53, 80

### `architecture/scripts/test_authority_invariant.py`

- `fuente`: 65, 78, 95, 105, 107
- `FUENTE_CONFIABLE`: 33, 61, 62
- `linaje`: 35
- `rechazado`: 73, 80, 81
- `SPEC_VALIDA`: 85, 93, 103

### `architecture/scripts/test_bound_session.py`

- `_nueva_session`: 101, 105
- `detalle`: 35, 36
- `fuente`: 87
- `nombre`: 35, 36, 38
- `test_create_only_rechaza_redeclare_misma_key`: 80, 112
- `test_session_id_acunado_inmutable`: 64, 111
- `test_session_id_irrepetible_entre_boots`: 95, 113

### `architecture/scripts/test_canonical_intent.py`

- `detalle`: 27, 28
- `IntentInvalido`: 56, 66, 79, 88, 125, 131
- `metodo`: 72
- `nombre`: 27, 28, 30
- `puerto`: 74
- `resumen`: 52, 102
- `riesgo_declarado`: 108, 111
- `test_connector_http_no_ejecuta_red`: 98, 142
- `test_http_valido`: 45, 136
- `test_mcp_valido_y_rechazo`: 118, 144
- `test_rechaza_campo_descriptivo`: 51, 137
- `test_rechaza_host_invalido`: 83, 140
- `test_rechaza_url_destino`: 60, 138

### `architecture/scripts/test_capabilities.py`

- `herramientas_faltantes`: 61
- `tools_para_request`: 68, 69, 74, 75, 77, 78, 80, 81

### `architecture/scripts/test_concurrency.py`

- `esperado`: 63, 65, 70
- `fallos`: 49, 50, 51
- `fuente`: 26
- `integridad`: 56, 67, 70
- `resultados`: 40, 41, 49
- `WRITES_POR_HILO`: 17, 23, 63, 64

### `architecture/scripts/test_connectors.py`

- `CONECTORES`: 63
- `riesgo_declarado`: 105, 107, 114, 116, 118, 120, 122, 124, 126

### `architecture/scripts/test_cross_check.py`

- `chequeo_cruzado_resonancia`: 48, 55
- `clase_modelo`: 55

### `architecture/scripts/test_d3.py`

- `cargar_casos`: 38
- `detalle`: 30, 31
- `nombre`: 30, 31, 33

### `architecture/scripts/test_deontic_falsification.py`

- `completo`: 127, 131, 273
- `estado`: 153, 187
- `fuente`: 67, 77, 106, 107, 115, 140, 141, 154, 178, 188, 204, 219, 221, 231, 246, 247, 263
- `linaje`: 37
- `nuevo_val`: 261, 262, 263
- `pendientes`: 126
- `requiere`: 71, 110, 144, 151, 180, 206, 250
- `test_close_luego_invalidar`: 103, 278

### `architecture/scripts/test_deontics.py`

- `completo`: 74, 100, 132
- `estado`: 87, 89, 112, 114
- `estado2`: 96, 98
- `estado3`: 129, 130, 131
- `fuente`: 53, 54, 107, 124, 125, 142, 150, 153
- `motivo`: 87, 89, 112, 114
- `pendientes`: 76, 100, 120
- `rechazado`: 58, 62, 63
- `requiere`: 60, 67, 109, 128, 155

### `architecture/scripts/test_domain_pipeline.py`

- `codigo_impl`: 87, 109, 116, 124
- `crear_dominio`: 86, 108, 115, 123
- `fuente_tests`: 88, 110, 117, 125
- `pedido`: 86, 108, 115, 123
- `spec_sin_source`: 100, 109

### `architecture/scripts/test_domainless.py`

- `_no_hay_source_verified_sin_human`: 111
- `_web_stub_sin_url`: 71
- `buscar_web`: 84, 121, 127
- `busqueda_web`: 82, 119
- `fuente`: 100, 104, 110
- `fuente_key`: 90, 91, 93
- `generar_spec_candidata`: 81
- `pedido`: 52
- `registrar_fuente`: 100, 104

### `architecture/scripts/test_epoch.py`

- `epoca`: 75, 76
- `EPOCA_FILE`: 45, 50, 56, 58, 59, 61
- `incrementar_epoca`: 59
- `nueva`: 59, 60
- `ok_ep1_con_signature_ep0`: 84, 86

### `architecture/scripts/test_epoch_binding.py`

- `_file_epoca`: 50, 74, 91, 102, 113
- `_sign_con_epoca`: 60, 94, 105, 116
- `detalle`: 44, 45
- `epoca`: 60, 63, 94, 95, 105, 106, 116, 117
- `epoca_vigente`: 86, 97, 108, 119, 124
- `nombre`: 44, 45, 47
- `test_epoca_absent_rechazada`: 72, 128
- `test_epoca_correct_aceptada`: 100, 130
- `test_epoca_distinta_rechazada`: 89, 129
- `test_epoca_fresca_no_congelada`: 111, 131

### `architecture/scripts/test_external_anchor.py`

- `ancla`: 41, 42, 47
- `entradas`: 27, 28
- `fuente`: 43, 44, 63
- `test_sin_anchor_no_interfiere`: 60, 73
- `ultimo`: 29

### `architecture/scripts/test_extraction.py`

- `detalle`: 63, 65

### `architecture/scripts/test_generate_domain_candidate.py`

- `fuente`: 104, 114
- `FUENTE_CONFIABLE`: 29, 120, 121
- `generar_spec_candidata`: 66
- `invariante_without_camino_model_a_autoritativo`: 91, 99
- `motivo`: 91, 92

### `architecture/scripts/test_get_version.py`

- `fuente`: 57, 85

### `architecture/scripts/test_golden.py`

- `_ejecutar_calculo`: 128, 137, 144
- `DOMINIOS`: 12, 28, 130
- `fuente`: 61, 63, 65, 72, 73, 88, 89, 90, 91, 111, 117, 119, 121, 122, 134, 136, 143, 149, 151, 163
- `FUENTE_CONFIABLE`: 12, 77, 78, 113

### `architecture/scripts/test_governed_action.py`

- `actions_gobernadas_pendientes`: 54, 58
- `aprobar_instalacion`: 102
- `autor`: 24, 35, 36, 42, 49, 52, 56, 68, 100
- `DOMAIN_VOTO_ACTION`: 30
- `EXPIRATION_VOTO_SEG`: 29
- `firma_hex`: 49, 52
- `hash_propuesta`: 28, 30
- `marcar_accion_gobernada_ejecutada`: 56
- `motivo`: 37, 70, 71
- `origen`: 101
- `proponer_accion_gobernada`: 36
- `resultado`: 56
- `set_quorum_revocacion`: 35, 68, 100
- `test_fachada_approve_cableado_quorum`: 95, 125
- `test_fachada_rehabilitar_incident_quorum`: 63, 124
- `test_memory_propose_votar_marcar`: 33, 123
- `usuario`: 22, 24, 28, 30
- `votar_accion_gobernada`: 42, 49, 52

### `architecture/scripts/test_governed_quorum.py`

- `_signature_cambio`: 30, 67, 72
- `autor`: 26, 40, 44, 54, 56, 60, 68, 73, 83
- `DOMAIN_VOTO_CAMBIO_QUORUM`: 33
- `EXPIRATION_VOTO_SEG`: 32
- `firma_hex`: 68, 73
- `proponer_cambio_quorum`: 56, 83
- `set_quorum_revocacion`: 40, 44, 54
- `test_bootstrap_y_set_directo_rechazado`: 36, 92
- `test_proponer_sin_bootstrap_rechazado`: 80, 94
- `usuario`: 24, 26, 30, 33
- `votar_cambio_quorum`: 60, 68, 73

### `architecture/scripts/test_grade_e2e.py`

- `fuente`: 64, 78
- `grado_skill`: 67, 81, 86
- `registrar_fuente`: 77, 85
- `spec_con_source`: 72, 73, 78
- `SPEC_SIN_SOURCE`: 54, 64, 72

### `architecture/scripts/test_gvisor_monitoring.py`

- `clasificar_linea`: 31, 33, 35, 36, 38, 39, 42, 43, 45, 46, 47
- `incidentes_activos`: 61

### `architecture/scripts/test_hcma_properties.py`

- `_todos`: 27, 38
- `chequear_invariantes`: 37, 99
- `fuente`: 68, 76, 80, 86, 117, 118, 126, 127, 131, 132, 137, 138
- `linaje`: 74, 77, 125, 126, 127

### `architecture/scripts/test_hcma_proxy.py`

- `_validar_ip_no_bloqueada`: 64, 72, 77
- `detalle`: 27, 28
- `IntentInvalido`: 89
- `nombre`: 27, 28, 30
- `resumen`: 95
- `test_ensamble_solo_desde_intent`: 40, 113
- `test_host_exacto_no_wildcard`: 83, 116

### `architecture/scripts/test_incident_lifecycle.py`

- `DETECTADO`: 33
- `evidencia`: 32
- `incidentes_activos`: 35, 54
- `motivo`: 38
- `revisar`: 43, 71
- `sesion_bloqueada`: 34, 39, 52

### `architecture/scripts/test_inventory.py`

- `manifiesto`: 61, 64
- `nombres`: 43, 44, 45

### `architecture/scripts/test_kernel_observer.py`

- `activos`: 51, 52, 54, 55
- `incidentes_activos`: 51
- `leer_cola`: 39
- `lineas`: 39, 40

### `architecture/scripts/test_lean_connector.py`

- `binario`: 99, 101, 105, 108, 113
- `conector_lean`: 57, 66, 75, 79, 84, 120
- `CONECTORES`: 45
- `ENUNCIADO_NO_COINCIDE`: 86
- `lean_sandbox_disponible`: 50
- `r_falsa`: 75, 76
- `r_vacio`: 84, 86
- `RECHAZADO_KERNEL`: 72, 76

### `architecture/scripts/test_lineage.py`

- `fuente`: 51, 52, 54, 62, 63, 64, 66, 72, 79, 80, 81, 83, 96, 103, 104, 106
- `grade_razon`: 56, 68
- `grado`: 73, 85, 89, 108
- `linaje`: 25, 56, 68, 73, 85, 89, 108
- `razon`: 56, 58
- `razon2`: 68, 69

### `architecture/scripts/test_llm_egress.py`

- `cuerpo`: 53, 54, 57, 58, 59, 60, 63, 64, 65, 70, 72, 73, 74, 75, 113, 126, 192, 194
- `dns_falla`: 163, 165
- `nombre`: 56, 79, 80, 82
- `parar`: 196, 200, 240
- `puerto_cerrado`: 160
- `recibir`: 209
- `resolver`: 118, 165, 170
- `resolver_public`: 170
- `validar_request`: 54, 78

### `architecture/scripts/test_logprobs.py`

- `NUMEROS`: 55, 62
- `validos`: 69, 71

### `architecture/scripts/test_memory_soc.py`

- `fuente`: 18, 19
- `test_estructural_agnostico_idioma`: 56, 89
- `test_griego_simbolo_no_es_sin_cobertura`: 72, 91
- `test_injeccion_multilingue_detectada`: 42, 92
- `test_inyeccion_es_detectada`: 23, 87
- `test_no_latino_no_es_limpio`: 31, 88

### `architecture/scripts/test_monitor_facade.py`

- `_abierto`: 86
- `detalle`: 26, 30
- `nombre`: 26, 28, 30, 31
- `nueva`: 34, 40, 61, 69, 96

### `architecture/scripts/test_monitor_ipc.py`

- `cliente`: 62, 63, 65, 68
- `detalle`: 30, 34
- `fachada`: 54, 55
- `fachada2`: 78, 80
- `fachada3`: 89, 91
- `nombre`: 30, 32, 34, 35
- `resultados`: 47
- `servidor`: 55, 56
- `servidor2`: 80, 83
- `servidor3`: 91, 94
- `ServidorMonitor`: 55, 80, 91

### `architecture/scripts/test_monitor_multiplex.py`

- `_nueva_session`: 177, 178
- `abrir`: 227, 247, 285
- `activos`: 274, 277
- `bloqueado`: 295
- `cliente`: 80, 91, 357, 367, 368
- `datos`: 236, 257
- `denegada`: 320, 323
- `detalle`: 35, 36
- `fachada`: 41, 42, 71, 72, 208, 232, 252, 267, 292, 303, 348, 349
- `gobernanza`: 313
- `incidentes_activos`: 274
- `listo`: 66, 73, 78, 343, 350, 355
- `memoria`: 229, 230, 249, 250, 264, 265, 289, 290
- `nombre`: 35, 36, 38, 333, 334
- `permitida`: 319, 321
- `resultados`: 64, 88, 101, 102, 341, 364, 380
- `sesion_bloqueada`: 272
- `test_frame_con_tope_invalido_rechazado`: 113, 385
- `test_json_profundo_rechazado`: 125, 386
- `test_n_conexiones_concurrentes`: 49, 397
- `test_session_id_por_conexion`: 170, 389
- `test_session_id_se_propaga_desde_transport`: 194, 391
- `test_socket_gobernanza_allowlist`: 298, 396

### `architecture/scripts/test_multisignature_revocation.py`

- `autor`: 28, 42, 45, 50, 64, 68, 75, 86, 88, 93, 98, 104, 120, 122, 130, 142, 145, 147
- `DOMAIN_VOTO_REVOCATION`: 36, 177
- `EXPIRATION_VOTO_SEG`: 35, 176
- `firma_hex`: 75, 93, 98, 104, 145
- `fuente`: 63, 87, 109, 119, 128, 141, 150
- `motivo`: 64, 88, 120, 122, 142, 147
- `restaurar`: 147
- `revocaciones_pendientes`: 79
- `set_quorum_revocacion`: 42, 45, 50, 86
- `test_fachada_ops_multifirma`: 156, 197
- `test_proposal_duplicada_y_sin_proposal`: 117, 195
- `test_propose_y_voto_unique_ejecuta`: 61, 193
- `test_quorum_dos_requiere_dos_validadores_distintos`: 84, 194
- `test_restaurar_quita_denylist`: 139, 196
- `usuario`: 25, 28, 32, 36

### `architecture/scripts/test_multisignatures.py`

- `autor`: 32, 48, 50, 61, 65, 71, 83, 90, 102, 103, 110, 121, 128, 138, 140, 145, 149, 159, 160, 167, 170
- `DOMAIN_VOTO_CAMBIO_QUORUM`: 126, 166, 169
- `DOMAIN_VOTO_REVOCATION`: 41, 88, 108
- `EXPIRATION_VOTO_SEG`: 40
- `firma_hex`: 50, 65, 71, 90, 110, 128, 145, 149, 167, 170
- `fuente`: 47, 60, 82, 100, 101, 120, 139
- `motivo`: 48, 61, 83, 102, 103, 121, 140
- `proponer_cambio_quorum`: 160
- `set_quorum_revocacion`: 138, 159
- `test_flujo_signed_complete_ejecuta`: 136, 183
- `test_signature_sobre_otra_proposal_rechazada`: 98, 181
- `test_voto_expirado_rechazado`: 80, 180
- `test_voto_sin_pubkey_rechazado`: 45, 178
- `test_voto_sin_signature_y_signature_forjada_rechazados`: 58, 179
- `usuario`: 29, 32, 36, 41
- `votar_cambio_quorum`: 167, 170

### `architecture/scripts/test_nonces_monitor.py`

- `abrir`: 47, 54, 62, 72, 81, 91
- `lineas`: 86, 88

### `architecture/scripts/test_objective.py`

- `BLOQUEADO`: 61, 80
- `firmar_objetivo`: 51, 99
- `herramienta`: 89, 90, 101
- `registrar_evidencia`: 70, 89, 90, 101, 107
- `RISK_EXTERNO`: 78

### `architecture/scripts/test_omml.py`

- `esperados`: 83, 94, 95

### `architecture/scripts/test_orchestrator.py`

- `_resolver`: 74, 82, 83, 84, 172, 173
- `ABIERTO`: 147
- `atar_evidencia_merge`: 154, 164, 187, 217
- `firma`: 89, 98, 110, 117, 118, 132, 133, 134, 139, 146, 147, 151, 152, 154, 157, 161, 162, 164, 166, 170, 171, 180, 184, 185, 187, 189
- `firmar_objetivo`: 41, 58
- `fuente`: 70
- `nombre`: 99, 111, 113
- `plan_otro`: 136, 139
- `resuelto_verificado`: 178
- `tomar`: 75, 175

### `architecture/scripts/test_p0_2_transaction.py`

- `_loop_con_memory`: 46, 56, 63, 82, 124
- `detalle`: 31, 32
- `enviados`: 40, 43, 77, 108, 112, 114
- `fachada`: 49, 51, 94
- `memoria`: 87, 88
- `nombre`: 31, 32, 34
- `test_conn_sqlite_devuelve_conexion`: 55, 138
- `test_deniega_si_transaccion_open_antes`: 61, 139
- `test_no_hay_transaccion_entre_ops_sanas`: 122, 141
- `test_revierte_si_transaccion_queda_open_despues`: 80, 140

### `architecture/scripts/test_physical_verifier.py`

- `clave`: 73, 76, 77
- `clave2`: 85, 86
- `f_objetivo_Hz`: 50, 56, 93
- `fuente`: 84
- `plantilla_division_binaria`: 50, 56, 71
- `registrar_simulacion`: 73, 85

### `architecture/scripts/test_public_anchor.py`

- `anchor_public_valida`: 50, 55, 63, 65
- `clave_publica_bytes`: 70

### `architecture/scripts/test_quarantine.py`

- `agent_eliminado`: 74
- `BLOQUEADO`: 44
- `CUARENTENA`: 46, 49
- `detalle`: 41
- `DETECTADO`: 42
- `ELIMINADO`: 73
- `eliminar`: 72, 77
- `incidentes_activos`: 49
- `motivo`: 43, 45
- `revisar`: 60, 84

### `architecture/scripts/test_reconciliation.py`

- `detalle`: 29, 30
- `ejec_epoca2`: 71, 72
- `ejec_sin_aut`: 54, 55
- `entradas`: 40, 41
- `epoca_vigente`: 55, 62, 66, 72, 81
- `lineas`: 46, 47, 49
- `nombre`: 29, 30, 32

### `architecture/scripts/test_request_egress_gate.py`

- `detalle`: 42, 43
- `nombre`: 42, 43, 45
- `otro`: 112, 113
- `test_con_authorization_pasa_gate`: 77, 130
- `test_mcp_rechazado`: 118, 133
- `test_sin_authorization_blocked`: 69, 129

### `architecture/scripts/test_scale.py`

- `fuente`: 49

### `architecture/scripts/test_selector.py`

- `fuente`: 86
- `selector_componentes`: 26, 51, 58, 63, 66, 69, 72, 75, 81, 85, 97, 99

### `architecture/scripts/test_self_ratification.py`

- `artefactos`: 166, 167
- `artefactos9`: 198, 199
- `BLOQUEADA_SIN_ORACULO`: 156
- `CLASE_DATO_CONTINGENTE`: 99, 105
- `CLASE_DEFINICIONAL`: 93
- `dom_falla`: 197, 199
- `fuente`: 90, 164, 165, 195, 196
- `motivo`: 200
- `oraculo_vacio`: 130, 131
- `r_rechazo`: 182, 183
- `resolver_oraculo`: 166
- `v_vacio`: 131, 132
- `VERIFICADA_MEC`: 168

### `architecture/scripts/test_session_authorization_binding.py`

- `detalle`: 39, 40
- `nombre`: 39, 40, 42
- `test_cas_no_consume_desde_session_ajena`: 83, 119
- `test_fail_closed_sin_session`: 105, 120
- `test_filter_por_session_current`: 70, 118

### `architecture/scripts/test_sessions.py`

- `abierta`: 40, 44
- `abrir`: 37, 41, 48, 52
- `cerrar`: 43, 45, 47
- `datos`: 38, 46, 55, 63
- `modelo`: 37, 54, 65
- `motivo`: 43

### `architecture/scripts/test_shape_verifier.py`

- `detalle`: 27, 28
- `nombre`: 27, 28, 30
- `umbral`: 99
- `verify_forma`: 46, 59, 73, 79, 94, 99

### `architecture/scripts/test_signature_render.py`

- `crudo`: 44, 45
- `detalle`: 29, 30
- `IntentInvalido`: 81
- `largo`: 60, 61, 63
- `nombre`: 29, 30, 32
- `normalizar_intent`: 45
- `resumen`: 77
- `test_render_rechaza_campo_descriptivo`: 75, 97
- `test_render_sin_truncar`: 58, 95

### `architecture/scripts/test_signer_oracle.py`

- `_correr_sin_tty`: 44, 58

### `architecture/scripts/test_signer_uid_guard.py`

- `exigir_frontera_uid`: 57, 66
- `motivo`: 73, 74
- `verificar_frontera_uid`: 73

### `architecture/scripts/test_similarity_denylist.py`

- `autor`: 24, 25, 27, 31, 87
- `categoria`: 24, 25, 45, 60, 98
- `DOMAIN_VOTO_REVOCATION`: 30
- `EXPIRATION_VOTO_SEG`: 29
- `firma_hex`: 31
- `fuente`: 44, 47, 59, 63, 73, 75, 83, 86, 89, 97, 99
- `motivo`: 24, 25, 45, 60, 87, 98
- `restaurar`: 87
- `test_misma_key_sigue_bloqueada`: 95, 111
- `test_restaurar_libera_la_denylist`: 81, 110
- `test_value_distinto_permitido`: 71, 109
- `test_value_igual_bajo_otra_key`: 42, 107

### `architecture/scripts/test_simulator.py`

- `rc_frecuencia_corte`: 49, 50, 61

### `architecture/scripts/test_skill_builder.py`

- `DISENO_CONSTANTE`: 68, 69, 104
- `DISENO_INCONSISTENTE`: 72, 73, 74, 116
- `DISENO_MENTIROSO`: 64, 65, 94
- `DISENO_OK`: 47, 64, 68, 72, 83, 110
- `diseño`: 83, 94, 104, 111, 116

### `architecture/scripts/test_skill_invariants.py`

- `fuente`: 76, 77, 78, 87, 112, 128, 129, 131, 145, 146, 148, 152, 162, 175, 178, 182, 202, 203, 204, 207, 221, 238, 240
- `FUENTE_CONFIABLE`: 38, 67, 70, 266
- `red`: 268, 274, 277, 283, 285
- `test_I3_idempotencia_por_hash`: 93, 254
- `test_I5_mutar_spec_invalida`: 142, 256

### `architecture/scripts/test_skill_lib.py`

- `activo`: 149, 150, 151
- `m_limpio`: 141, 142, 143, 144, 145, 146, 149
- `nombre`: 135
- `spec_vacia`: 67, 69

### `architecture/scripts/test_sqlite_memory.py`

- `fuente`: 17, 32, 35, 40, 52, 53, 65, 78, 80
- `migrar_desde_ram`: 82
- `test_migration_desde_ram`: 75, 95
- `test_noop_y_autoridad_unica`: 50, 93
- `test_versionado_y_stale`: 29, 92

### `architecture/scripts/test_symbolic_verification.py`

- `detalle`: 31, 32
- `grafo`: 58, 60
- `nombre`: 31, 32, 34
- `plantillas_para_grafo`: 60

### `architecture/scripts/test_task_pool.py`

- `fuente`: 38
- `liberar_sesion`: 153, 163
- `motivo`: 75, 190
- `PENDIENTE`: 154
- `resuelto_verificado`: 67, 87
- `resultado`: 68
- `tomar`: 54, 55, 74, 83, 126, 151, 152, 162, 171, 174, 189

### `architecture/scripts/test_tool_lifecycle.py`

- `aprobar_cableado`: 50, 56, 75
- `aprobar_instalacion`: 48, 60, 65, 104
- `origen`: 45, 64, 78, 103
- `rechazar`: 74

### `architecture/scripts/test_tool_lifecycle_e2e.py`

- `_boton_approve_visible`: 49, 82, 89
- `APROBADA_INSTALACION`: 87
- `GOBERNANZA_OPS`: 59, 61, 63, 65, 110

### `architecture/scripts/test_topology.py`

- `afirmacion_permitida`: 51, 53, 59, 65
- `cobertura_modelo`: 87, 89, 91
- `motivo`: 87, 88

### `architecture/scripts/test_verify_integrity.py`

- `fuente`: 25, 26, 36, 48, 69
- `test_cadena_rota_por_tamper`: 34, 92
- `test_downgrade_payload_detectado`: 46, 93

### `architecture/scripts/test_work_verification.py`

- `fuente`: 47, 75, 79
- `invariante_medir_antes_de_borrar`: 70
- `registrar_work_product`: 48
- `requiere`: 51, 69
- `verificar_y_cerrar`: 55, 61

### `architecture/scripts/tests/test_adversarial_no_escalation.py`

- `_grafo`: 48, 63, 67
- `grado`: 84
- `grado_general`: 63
- `grado_general_manifiesto`: 68
- `grafo`: 67
- `numeros`: 83
- `topologia_estados`: 83

### `architecture/scripts/tests/test_behavioral_flurbo.py`

- `buscar_web`: 60
- `generar_spec_candidata`: 54, 55
- `modelo`: 55
- `nuevos`: 70
- `pedido`: 55

### `architecture/scripts/tests/test_block_topology.py`

- `_grafo_ok`: 42, 64, 66, 70, 85, 91, 97, 101, 103
- `estado`: 97, 98
- `estado7`: 101, 102
- `firmada`: 66, 81, 97, 101, 103
- `grado`: 66, 67
- `grado3`: 81, 82
- `grado7`: 103, 104
- `grado_desde_bloques`: 66, 81, 103
- `grafo_bad_binding`: 91, 92, 93
- `grafo_flot`: 85, 86, 87
- `grafo_mal`: 70, 72, 75

### `architecture/scripts/tests/test_checkpoint_crecimiento.py`

- `verificar_checkpoint`: 73, 79, 85, 91

### `architecture/scripts/tests/test_checkpoint_logico.py`

- `_estado_logico`: 84
- `fuente`: 50, 51, 124
- `verificar_checkpoint`: 118, 131

### `architecture/scripts/tests/test_deliverable_provenance.py`

- `firma`: 102
- `grado`: 152
- `normalizar`: 136
- `numeros`: 151, 157, 161, 162, 163
- `pedido`: 72, 73
- `sellar_ratificacion_humana`: 102, 110, 116
- `SinCandidata`: 129
- `spec_sin`: 125, 127
- `topologia_estados`: 151, 161

### `architecture/scripts/tests/test_functional_mechanism.py`

- `_grafo`: 40, 46, 51, 57, 63, 71, 76
- `modelos_mixto`: 67, 71

### `architecture/scripts/tests/test_general_grade.py`

- `_grafo_valido`: 44, 65
- `firma`: 69, 70, 74, 79, 83
- `firmar_topologia`: 69
- `grado_general`: 62, 66, 70, 74, 79, 83
- `modelos`: 73, 74, 79, 83
- `puntos_operacion`: 80, 83

### `architecture/scripts/tests/test_grade_equivalence.py`

- `_grafo`: 45, 67, 71, 72, 76, 79
- `firma`: 71, 72, 76, 79
- `firmar_topologia`: 71
- `grado_general`: 63, 67, 72, 76, 79
- `modelos`: 76, 80
- `ORDEN_GRADO`: 60
- `puntos_operacion`: 81

### `architecture/scripts/tests/test_import_boundary.py`

- `_rechaza_dict_crudo`: 43, 67
- `dominios`: 58, 60, 61

### `architecture/scripts/tests/test_realizable.py`

- `_grafo`: 39, 46, 53, 59, 68, 77, 78
- `v5_con_margen`: 78, 80
- `v5_sin_margen`: 77, 79

### `architecture/scripts/tests/test_signed_manifest.py`

- `_grafo`: 42, 62, 70, 79, 87, 95, 101, 109
- `_MODELOS`: 56, 63, 71, 80, 102
- `firma`: 65, 66, 73, 74
- `grado_general_manifiesto`: 66, 73, 83, 88
- `grafo`: 62, 70, 79, 87, 95, 101, 109
- `man_sin`: 87, 88
- `motivo2`: 98, 99
- `motivo3`: 112, 113
- `motivo_viejo`: 105, 107
- `puntos_operacion`: 64, 72, 81, 103

### `architecture/scripts/tests/test_topology_ratification.py`

- `_grafo`: 43, 61, 68, 86
- `estado`: 75, 76
- `estado5`: 88, 89
- `firma`: 62, 63, 64, 70, 71, 88
- `firmar_topologia`: 62
- `grado`: 64, 65
- `grado2`: 71, 72
- `grafo`: 61, 62, 63, 64, 75, 79, 80
- `grafo_edit`: 68, 69, 70, 71
- `grafo_mal`: 86, 87, 88
- `hoja_de_ratificacion`: 79, 80
- `verificar_ratificacion`: 63, 70

### `architecture/scripts/tier0_debugging.py`

- `_message_rechazo`: 87, 124
- `accion`: 106, 107, 110, 112
- `end_aceptado`: 97, 120, 129, 148, 149
- `ENTREGABLES`: 43, 53, 66, 70, 111, 114, 139
- `estado`: 104, 105
- `eventos`: 99, 121, 125, 130, 133, 152
- `eventos_todos`: 165, 176, 191
- `producidos`: 50, 54, 64, 71, 95, 103, 104, 112, 114, 136, 140, 142
- `rechazo_pending`: 64, 81, 82, 98, 104, 124, 126, 138
- `reparaciones_validas`: 144, 145, 150
- `tasa`: 183, 184

### `architecture/scripts/tool_lifecycle.py`

- `_clave`: 59, 64, 76, 82, 88, 91, 94, 104, 115, 117, 119, 136, 155
- `APROBADA_INSTALACION`: 41, 48, 49, 124
- `aprobar_cableado`: 163, 208
- `aprobar_instalacion`: 122, 205
- `autor`: 72, 76, 82, 91, 94
- `desde`: 80, 81, 83
- `fuente`: 88, 115
- `motivo`: 99, 112, 169, 172
- `origen`: 99, 101, 102, 110, 118, 128, 133, 135, 141, 144, 158, 203
- `ORIGENES`: 56, 101, 102, 133
- `RECHAZADA`: 44, 48, 52, 171
- `rechazar`: 169

### `architecture/scripts/topology.py`

- `_ORDEN_GRADO`: 63, 103, 105, 120, 121
- `_ORDEN_MODEL`: 57
- `afirmacion_permitida`: 98, 116
- `CLASE_DIMENSIONAMIENTO`: 128
- `CLASE_FUNCIONAL`: 129
- `CLASE_LISTO_PARA_FABRICAR`: 127
- `clase_modelo`: 133, 144, 145, 147, 149, 155, 161, 164, 166, 171, 176, 178
- `clase_pedida`: 98, 103, 104, 105, 107, 111, 116, 118
- `clase_real`: 122, 123
- `clases_ordenadas`: 120, 122
- `cobertura_modelo`: 133, 161, 176
- `funcion_afirmada`: 171, 181
- `grado`: 87, 90, 93, 95, 178, 179
- `mecanismo_requerido`: 133, 142, 146, 149, 152, 155, 161
- `MODEL_COMPLETO`: 46, 61, 147, 164
- `permitido`: 116, 117

### `architecture/scripts/topology_ratification.py`

- `_clave_humana`: 47, 59
- `defectos`: 68, 70
- `esperado`: 59, 60
- `firma`: 50, 54, 58, 65, 71, 76, 78, 125, 126, 127, 131, 132
- `firmar_topologia`: 42, 125
- `grado`: 79, 80
- `grafo`: 37, 39, 42, 46, 50, 56, 65, 68, 71, 76, 78, 83, 86, 89, 94, 99, 113, 125, 127, 129, 132
- `grafo_editado`: 129, 130, 131
- `hoja_de_ratificacion`: 83
- `lineas`: 85, 86, 87, 88, 91, 92, 93, 96, 97, 98, 100, 101, 102, 104, 105, 106, 107
- `mensaje`: 46, 47, 56, 59
- `normalizar`: 46, 56
- `puertos`: 90, 91
- `verificar_ratificacion`: 50, 71, 127, 131

### `architecture/scripts/topology_to_schematic.py`

- `componentes`: 46, 61, 85
- `conexiones`: 64, 80, 85
- `grafo`: 37, 39, 41, 42, 89, 104
- `grafo_a_netlist`: 37, 104
- `num`: 58, 59, 60
- `pares`: 70, 75, 77, 78, 79
- `puertos`: 53, 55

### `architecture/scripts/vm_config.py`

- `_limites`: 36, 46

### `architecture/scripts/work_verification.py`

- `artefacto`: 31, 32, 39, 40, 45, 46, 51, 52, 67, 75, 88, 100
- `check_formula_coincide`: 31, 60
- `check_sin_pasos_extra`: 51, 63
- `esperado`: 53, 54, 55
- `fuente`: 135, 161, 165
- `invariante_medir_antes_de_borrar`: 108, 156
- `registrar_work_product`: 81, 136
- `requiere`: 81, 85, 139, 155
- `tipo`: 81, 84
- `verificar_y_cerrar`: 88, 143, 148

### `tests/test_monitor_dispatch_names.py`

- `GOBERNANZA_OPS`: 16

### `tests/test_upgrade_architecture.py`

- `build_manifest_sistema`: 173
