# Evaluación y regresión interna

`run.py` ejecuta Basset, Gitleaks 8.30.1, TruffleHog 3.100.1 y Kingfisher 2.20.0 sin verificación remota sobre un corpus sintético escrito por el proyecto. El informe lo identifica como `internal-regression`: sus resultados sirven para detectar regresiones en esos casos, no como evidencia independiente de calidad comparativa. Los umbrales heredados de la versión 1.0 no cambian en esta tarea.

## Uso

```bash
cargo build --release --locked
python3 bench/run.py /tmp/bench              # escribe report.json y report.md
python3 bench/noise.py /tmp/bench            # añade el bloque noise a report.json
python3 bench/gate.py /tmp/bench/report.json # exit 0 solo si se cumplen los umbrales
```

El orden es `run.py`, `noise.py` y después `gate.py`, con el mismo directorio de salida. `noise.py` usa por defecto `target/release/basset` y `kingfisher` del `PATH`; `--basset` y `--kingfisher` cambian esas rutas.

`run.py` exige las versiones fijadas de `gitleaks`, `trufflehog` y `kingfisher` en el `PATH`, o en `--gitleaks`, `--trufflehog` y `--kingfisher`. Si falta alguna, o no coincide la versión, falla sin producir informe. En CI, el job `benchmark` las descarga y verifica su SHA-256.

### Instalar Kingfisher 2.20.0

```bash
curl -fsSL -o kingfisher.tgz https://github.com/mongodb/kingfisher/releases/download/v2.20.0/kingfisher-linux-x64.tgz &&
  echo "825a5e89cdf6c0d52e85bf029061f76ad6ba7cc6e55406c6eb9f68572ee6b774  kingfisher.tgz" | sha256sum -c - &&
  tar xzf kingfisher.tgz kingfisher &&
  python3 bench/run.py /tmp/bench --kingfisher ./kingfisher &&
  python3 bench/noise.py /tmp/bench --kingfisher ./kingfisher
```

El SHA-256 se comprueba antes de extraer el binario. Los workflows `check.yml` y `release.yml` hacen lo mismo con `fetch`, así que `kingfisher` queda en el `PATH` sin opciones.

## Corpus `internal-regression`

`generate.py` crea, a partir de una semilla, credenciales sintéticas sin uso real y casos negativos, y escribe `labels.json`. El corpus incluye:

- archivos de configuración;
- contenido codificado (`base64`, `hex`, `base64>hex`);
- archivos comprimidos (zip, `tar.gz`);
- un repositorio Git con secretos en archivos, mensajes, notas, una rama importada por merge y una resolución de conflicto;
- claves RSA PKCS#1 válidas de 2048 bits y pares sintéticos de credenciales AWS.

El corpus no se versiona: se genera en cada ejecución. Los valores solo se guardan en archivos temporales del benchmark para comprobar que Basset no los imprime; no se incluyen en el informe.

Kingfisher se ejecuta con `--no-validate --no-update-check --no-dedup --format json --redact`: en archivos añade `--git-history none` y en Git escanea el historial completo. Solo se puntúan los hallazgos del primer documento JSON (`findings`); el resumen que lo sigue se ignora. Cada hallazgo da una ubicación con la ruta relativa a la raíz del escaneo, la línea y, si existe, el SHA de `git_metadata.commit.id`. Los códigos de salida 0 y 200 son válidos solo para Kingfisher; cualquier otro código, o una salida sin lista `findings`, falla sin producir informe.

Un hallazgo cuenta si coincide con la ruta y la línea etiquetadas. Varias reglas sobre el mismo secreto cuentan una sola vez. En los archivos comprimidos basta con que el hallazgo esté dentro del archivo. Todo hallazgo que no coincide con un positivo es un falso positivo. Gitleaks se ejecuta con `--max-archive-depth 3` para compararlo con su mejor configuración.

## Corpus de ruido (`noise.py`)

`noise.py` cuenta las ubicaciones que reportan Basset y Kingfisher en tres repositorios públicos de GitHub, fijados por commit. No verifica credenciales remotamente ni actualiza nada.

| Repositorio | Commit | Escaneo |
|---|---|---|
| `schollz/croc` | `91f07e7cecf0dce2951f3f58a5c6313f3b69ef8d` | historial completo: `basset git`, Kingfisher con `--git-history full` |
| `rails/rails` | `3f290b759c8e2ffe7c257951b1255740751355e4` | instantánea: `basset fs`, Kingfisher con `--git-history none` |
| `django/django` | `47fe39af56ecd0ad73b9c7562511015e96b91b80` | instantánea: `basset fs`, Kingfisher con `--git-history none` |

Cada repositorio se obtiene en un repositorio temporal nuevo, sin referencias. `git fetch --no-tags` trae solo el SHA fijado (con `--depth 1` en las instantáneas) y se hace checkout separado. Antes de escanear se comprueba que `git rev-parse HEAD` coincide con el SHA. Los hooks están desactivados y no se ejecuta contenido del checkout. Un clon ordinario no sirve: `basset git` recorre todas las ramas, y el resultado dependería de las ramas del clon.

La métrica son las ubicaciones únicas (ruta relativa y línea), sin commit y con el mismo cálculo para ambas herramientas. Basset usa sus valores por defecto. Kingfisher usa `--no-validate --no-update-check --no-dedup --format json --redact`, con los modos de historial de la tabla.

Si falla un fetch, un checkout, una versión, un código de salida distinto de los aceptados, o Kingfisher informa de un escaneo incompleto, `noise.py` termina con código distinto de 0 y no escribe el bloque. Un escaneo incompleto de Basset (código 2) no se puntúa.

El bloque `noise` de `report.json` tiene las versiones de cada binario y, por repositorio, el commit y los conteos de `basset` y `kingfisher`. Si el directorio no existe, `report.json` contiene solo ese bloque. Si existe, por ejemplo el de `run.py`, se conservan sus campos y se reemplaza cualquier bloque `noise` anterior. El informe no guarda salidas crudas: solo conteos y metadatos.

## Umbrales de la release (`gate.py`)

Las herramientas de comparación (Gitleaks, TruffleHog y Kingfisher) siguen en el informe como dato informativo y no deciden el gate.

1. Sensibilidad 1,0 de Basset en cada familia del corpus interno (`internal-regression`): la release anterior los detectaba todos.
2. Ningún valor secreto en stdout ni stderr de Basset.
3. Ruido: el bloque `noise` debe tener los tres repositorios de `noise.py` con su SHA fijado y un conteo entero no negativo de `basset`. Las ubicaciones únicas de Basset no pueden superar las de la línea base v1.0.2 (`bench/eval/baseline/v1.0.2-linux-x86_64.json`) en ningún repositorio; el empate cumple. Si falta el bloque, un repositorio o un conteo, el gate falla. El fallo nombra el repositorio y los dos conteos.

Sin comprobar todavía: el tiempo frente a la última release publicada, y la precisión (las etiquetas manuales de la línea base están pendientes).

El gate no escribe `gate.json` si falla. Al pasar, guarda el SHA-256 del informe usado.

## Línea base v1.0.2 frente a Kingfisher

Medición local con el [binario publicado de Basset v1.0.2](https://github.com/dfc-coder/basset-hunt/releases/tag/v1.0.2) para Linux x86-64, Kingfisher 2.20.0, Gitleaks 8.30.1 y TruffleHog 3.100.1. Para reproducirla desde la raíz del repo, con las tres herramientas comparadas en el `PATH`:

```bash
(
  set -e
  work=$(mktemp -d)
  asset=basset-1.0.2-x86_64-unknown-linux-gnu.tar.gz
  gh release download v1.0.2 --repo dfc-coder/basset-hunt --dir "$work" --pattern "$asset" --pattern "$asset.sha256"
  (cd "$work" && sha256sum -c "$asset.sha256" && tar -xzf "$asset" "${asset%.tar.gz}/basset")
  basset="$work/${asset%.tar.gz}/basset"
  python3 bench/run.py "$work/bench" --seed 1 --basset "$basset"
  python3 bench/noise.py "$work/bench" --basset "$basset"
  rc=0
  python3 bench/gate.py "$work/bench/report.json" || rc=$?
  test "$rc" -eq 1 # v1.0.2 supera los límites de ruido
  printf 'Informe: %s\n' "$work/bench/report.json"
)
```

### Ubicaciones con alertas

Cada par ruta relativa + línea cuenta una vez, aunque aparezca en varios commits. Se usan los SHA del [corpus de ruido](#corpus-de-ruido-noisepy). Son conteos de alertas, no conteos de credenciales confirmadas ni una clasificación de falsos positivos.

| Repositorio | Basset | Kingfisher | Límite para Basset |
|---|---:|---:|---:|
| `schollz/croc` (historial fijado) | 189 | 0 | 0 |
| `rails/rails` (instantánea) | 78 | 12 | 12 |
| `django/django` (instantánea) | 252 | 2 | 2 |

### Sensibilidad en el corpus sintético (semilla 1)

| Familia | Basset | Gitleaks | TruffleHog | Kingfisher |
|---|---:|---:|---:|---:|
| `api-key` | 1,0000 | 1,0000 | 0,7500 | 0,7083 |
| `db-connection` | 1,0000 | 0,0000 | 0,5000 | 1,0000 |
| `private-key` | 1,0000 | 1,0000 | 1,0000 | 1,0000 |
| `token` | 1,0000 | 0,8947 | 0,8947 | 0,8947 |
| **Total** | **1,0000** | **0,8462** | **0,7885** | **0,8269** |

| Categoría | Basset | Gitleaks | TruffleHog | Kingfisher |
|---|---:|---:|---:|---:|
| `archive` | 1,0000 | 1,0000 | 1,0000 | 1,0000 |
| `encoded` | 1,0000 | 1,0000 | 0,3333 | 0,3333 |
| `git-file` | 1,0000 | 1,0000 | 1,0000 | 1,0000 |
| `git-message` | 1,0000 | 0,0000 | 1,0000 | 0,0000 |
| `git-notes` | 1,0000 | 1,0000 | 1,0000 | 1,0000 |
| `merge-resolution` | 1,0000 | 0,0000 | 0,0000 | 1,0000 |
| `plain` | 1,0000 | 0,8571 | 0,8095 | 0,8571 |

Basset detectó los **52 positivos**. Volvimos a puntuar sus salidas JSONL sintéticas con `bench/run.py`, excluyendo `generic-api-key` y las 16 reglas importadas cuya descripción indicaba `confidence: low`. Siguió en **52/52**: ningún caso dependía exclusivamente de esas 17 reglas. Esta comprobación filtra resultados ya generados; no mide aún un binario con `--confidence` ni garantiza la misma cobertura fuera del corpus.

## Evaluación independiente de la release v1.0.2 (Linux x86_64)

Informe agregado reproducible del archivo publicado de [Basset v1.0.2](https://github.com/dfc-coder/basset-hunt/releases/tag/v1.0.2), no de un binario compilado desde `develop`. El archivo solo contiene métricas agregadas; el muestreo de 100 hallazgos sin etiqueta fue provisional, no una clasificación manual. No se verificaron credenciales ni se guardaron valores de hallazgos. Esta medición usa lectura estática de los repositorios públicos fijados en `noise.py`.

Desde la raíz del repositorio, reproduce `bench/eval/baseline/v1.0.2-linux-x86_64.json` con semilla 1:

```bash
(
  set -e
  work=$(mktemp -d)
  asset=basset-1.0.2-x86_64-unknown-linux-gnu.tar.gz
  url=https://github.com/dfc-coder/basset-hunt/releases/download/v1.0.2/$asset
  curl -fsSL "$url" -o "$work/$asset"
  echo "55a63cea41a7f257d66e7f226353cc21aec321c96f49e64197dbb400730a9750  $work/$asset" | sha256sum -c -
  tar -xzf "$work/$asset" -C "$work" "${asset%.tar.gz}/basset"
  basset="$work/${asset%.tar.gz}/basset"
  echo "3cec4e0cb8049d4af9875198068f8c599f497cd4fd4dadd3b2b36a028a851821  $basset" | sha256sum -c -
  python3 bench/eval.py "$work/report.json" --binary "$basset" --seed 1 --sample-out "$work/sample.json"
  diff -u bench/eval/baseline/v1.0.2-linux-x86_64.json "$work/report.json"
  printf 'Temporary sample: %s/sample.json\n' "$work"
)
```

El SHA-256 del archivo se valida **antes de extraer**; `tar` solo extrae el ejecutable, cuyo propio SHA-256 también se comprueba. El informe registra 9/31 vectores documentados, 703 hallazgos y 703 claves con repo, ruta, línea, columna, regla y revisión; ubicaciones únicas: croc 189, Rails 78 y Django 252. Sin etiquetas publicadas, la muestra reporta 100 sin etiquetar como falsos positivos provisionales y precisión 0,0; la clasificación manual corresponde a la tarea 1.16 y no se inventó para esta referencia. Conserve `sample.json` solo en el directorio temporal, nunca en el repositorio.

La sección de medición local más abajo describe otro binario compilado de `develop`; no es esta referencia publicada ni el informe de un build actual.

## Rendimiento del motor transitorio (`throughput.py`)

Con el binario publicado verificado arriba, compilá la candidata y ejecutá:

```bash
cargo build --release --locked
python3 bench/throughput.py /ruta/al/basset-v1.0.2 target/release/basset
```

El informe incluye los hashes de ambos binarios y la mediana de tres ejecuciones alternadas en la misma máquina. Mide MB/s de entrada lógica: archivos de la instantánea o blobs Git únicos, sin sumar metadatos ni bytes extraídos de archivos codificados o comprimidos. El umbral es **0,8× en cada repositorio fijado y en la entrada con palabras genéricas**. El control sintético del mismo tamaño es informativo; la comparación no aísla el tiempo de una sola regla.

Medición local (Linux x86-64, compilación transitoria, 1 de diciembre de 2026):

| Entrada | v1.0.2 (MB/s) | Motor propio (MB/s) | Relación |
|---|---:|---:|---:|
| `schollz/croc` (Git) | 82,33 | 81,60 | 0,991× |
| `rails/rails` (archivos) | 51,42 | 65,29 | 1,270× |
| `django/django` (archivos) | 57,99 | 68,05 | 1,173× |
| Palabras genéricas | 33,93 | 34,03 | 1,003× |
| Control sintético | 42,13 | 33,61 | 0,798× |

## Medición local con umbral de confianza (no publicada)

Medición del binario local de `develop` en `b9c0e18` (todavía informa la versión `1.0.2`; no es el binario publicado ni un artefacto de CI). Se usaron las herramientas y los SHA fijados arriba, semilla 1 y el umbral predeterminado `medium`. `basset rules` informa 988 reglas en el catálogo y 968 compiladas con `medium`; `--confidence low` compila las 988 y `--confidence high`, 311.

| Repositorio | Basset | Kingfisher |
|---|---:|---:|
| `schollz/croc` (historial fijado) | 0 | 0 |
| `rails/rails` (instantánea) | 12 | 12 |
| `django/django` (instantánea) | 1 | 2 |

Son ubicaciones con alertas, no credenciales confirmadas ni falsos positivos clasificados. El gate local pasó: Basset obtuvo recall 1,0000 (52/52), precisión 1,0000 y cero falsos positivos sintéticos; Kingfisher obtuvo recall 0,8269. En esa ejecución el tiempo fue Basset 0,066 s, Gitleaks 0,065 s. El umbral del gate es 2× Gitleaks; los tiempos son locales y variables. No hubo verificación remota de credenciales.

La safe-list se aplica solo a reglas `medium` y `low`, y solo inspecciona el valor capturado. No examina el contexto de la línea; la categoría de URL requiere que la regla capture la URL completa con usuario, contraseña y un host reservado. Las reglas `high` no se filtran, por lo que el ruido contextual puede permanecer. También puede descartar valores reales débiles como `password`; `--confidence low` incluye reglas de baja confianza, pero no desactiva la safe-list.

El bloque `noise` y las métricas no temporales ni RSS coinciden con el artifact `benchmark-report` del [CI 46330171180](https://github.com/dfc-coder/basset-hunt/actions/runs/46330171180), commit `f67657a`. Los tiempos y la memoria varían entre el equipo local y el runner de CI; no son una comparación de rendimiento reproducible.

## Línea base v0.1.0

> Histórica: es anterior a la compilación diferida, a la decodificación y a los archivos comprimidos. Las cifras de tiempo y memoria de esta sección ya no describen el binario actual; las vigentes están en «Compilación diferida» y «Repos reales».

Informe del job `benchmark` de la ejecución [45943494163](https://github.com/dfc-coder/basset-hunt/actions/runs/45943494163), para el commit `d2c4626`, en un runner `ubuntu-latest`. El gate falla en `recall[api-key]`, `recall[token]` y el tiempo.

### Recall by family

| | basset | gitleaks | trufflehog |
|---|---|---|---|
| api-key | 0.9167 | 1.0 | 0.75 |
| db-connection | 1.0 | 0.0 | 0.5 |
| private-key | 1.0 | 1.0 | 1.0 |
| token | 0.7895 | 0.8947 | 0.8947 |

### Recall by category

| | basset | gitleaks | trufflehog |
|---|---|---|---|
| archive | 0.0 | 1.0 | 1.0 |
| encoded | 0.0 | 1.0 | 0.3333 |
| git-file | 1.0 | 1.0 | 1.0 |
| git-message | 0.0 | 0.0 | 1.0 |
| git-notes | 1.0 | 1.0 | 1.0 |
| merge-resolution | 1.0 | 0.0 | 0.0 |
| plain | 1.0 | 0.8571 | 0.8095 |

### Overall

| | precision | recall | false positives | time (s) | peak RSS (MB) |
|---|---|---|---|---|---|
| basset | 1.0 | 0.8846 | 0 | 3.984 | 670 |
| gitleaks | 1.0 | 0.8462 | 0 | 0.565 | 66 |
| trufflehog | 1.0 | 0.7885 | 0 | 2.665 | 207 |

### Missed cases

- **basset**: arc-tar, arc-zip, enc-github, enc-gitlab, enc-stripe, git-message
- **gitleaks**: git-merge-resolution, git-message, pos-mysql-0, pos-mysql-1, pos-mysql-2, pos-postgres-0, pos-postgres-1, pos-postgres-2
- **trufflehog**: enc-gitlab, enc-stripe, git-merge-resolution, pos-azure-0, pos-google-0, pos-google-1, pos-google-2, pos-mysql-0, pos-mysql-1, pos-mysql-2, pos-openai-2

Basset no imprimió ningún valor secreto. Gitleaks (con `--redact`) tampoco. TruffleHog incluyó valores en su salida JSON; el runner no publica sus salidas sin procesar.

## Perfilado de compilación de reglas

Perfil local de la compilación de cada regex de las reglas empaquetadas (987 reglas con patrón), usando `regex` 1.13.2, `RegexBuilder` con el mismo límite de 100 MiB que `secrets_scanner`, compilación `--release` y un asignador que registra el pico de bytes vivos por regla. Se midió en tres pasadas: el total de compilación fue 3,072–3,133 s; las 987 regex compilaron correctamente. Los tiempos absolutos son de esta máquina (Rust 1.99.0, Linux x86_64), no del runner de CI.

| Regla | Compilación | Pico de asignaciones de esa regex |
|---|---:|---:|
| `pypi-upload-token` | 364 ms | 105,8 MB |
| `vault-batch-token` | 87 ms | 25,9 MB |
| `generic-api-key` | 69 ms | 27,0 MB |
| `okta-access-token` | 54 ms | 13,0 MB |
| `sumologic-access-id` | 43 ms | 13,4 MB |
| `cisco-meraki-api-key` | 40 ms | 13,4 MB |
| `privateai-api-token` | 38 ms | 13,4 MB |
| `cohere-api-token` | 35 ms | 13,4 MB |
| `vault-service-token` | 34 ms | 13,3 MB |
| `kingfisher.anthropic.1` | 27 ms | 13,6 MB |

Los tres mayores outliers de memoria/tiempo son `pypi-upload-token`, `vault-batch-token` y `generic-api-key`; después aparece un grupo de reglas de unos 13 MB cada una. El patrón de PyPI admite hasta 1000 caracteres (`[\\w-]{50,1000}`), y el `size_limit` de 100 MiB no impide que compile con un pico ligeramente mayor. Los picos por regla son mediciones aisladas y **no se suman como RSS del proceso**; la cifra acumulada de asignaciones independientes fue 1.198 GB. La medición del proceso Basset completo en CI fue 670 MB RSS. La evidencia apunta a que la compilación eager de regex domina el arranque y justifica probar compilación diferida; no demuestra por sí sola qué optimización dará el mejor resultado.

## Compilación diferida

El motor empaquetado usa `OnceLock` por regla: el Aho-Corasick selecciona candidatos y la regex de contenido se compila al primer uso, después de comprobar también el filtro de ruta. La construcción explícita de reglas conserva el camino eager y estricto. Un test del motor compara los hallazgos eager y lazy y comprueba que reglas no candidatas o filtradas por ruta siguen sin compilarse.

Comparación local en Linux x86_64 (Rust 1.99.0), sobre el corpus determinista `bench/generate.py --seed 321`, midiendo un escaneo de directorio o de Git con `/usr/bin/time`. Se comparó el binario eager anterior con el binario lazy; la salida JSONL fue byte por byte idéntica en ambos modos. Los casos positivos devuelven exit 1 en ambas versiones.

| Modo | Eager (s / MiB RSS) | Lazy (s / MiB RSS) |
|---|---:|---:|
| `fs` | 2,87 / 669,5 | 0,24 / 77,0 |
| `git` | 2,84 / 654,4 | 0,13 / 45,2 |

Estas cifras locales incluyen el arranque y un escaneo pequeño; no reemplazan el benchmark comparativo ni garantizan el mismo rendimiento en CI.

### Reproducibilidad y limitaciones

Los casos de RSA son claves válidas y los casos AWS contienen access key ID y secret access key sintéticos. Los valores usan aleatoriedad determinista con semilla; no son credenciales reales. Las métricas funcionales son reproducibles; tiempo y memoria dependen del runner. Esta línea base corresponde al corpus de la semilla 1 y versiones fijadas indicadas arriba.

## Repos reales (medición local, sin TruffleHog)

Escaneo de historial completo con `basset git` (release) y `gitleaks git --redact`, en Linux x86_64, tres ejecuciones por caso (el tiempo varió menos de 0,02 s). TruffleHog no estaba instalado, así que no hay comparación con él. No se compararon los hallazgos entre herramientas: solo tiempo y memoria. Son repositorios privados del autor y no se publican sus nombres ni sus salidas.

| Repo | Commits | Pack | Basset (s / MB RSS) | Gitleaks (s / MB RSS) |
|---|---:|---:|---:|---:|
| pequeño | 99 | 9 MB | 0,27 / 24 | 1,03 / 64 |
| mediano (incluye `vendor/`) | 56 | 5 MB | 1,15 / 163 | 23,2 / 69 |
| grande | 1.376 | 37 MiB | 0,35 / 47 | 0,50 / 60 |

Antes de cambiar el recorrido del historial, Basset lanzaba un `git diff-tree` por commit y en el repo grande tardaba 1,65 s (3,3 veces Gitleaks, por encima del objetivo de 2×). Ahora usa una sola llamada a `git log --raw -m`, y la salida JSONL es byte por byte idéntica en los tres repos y en un repo sintético con commits vacíos, un merge y una ruta con salto de línea. Sigue pendiente un escenario sintético de miles de commits.
