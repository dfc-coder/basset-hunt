# Evaluación y regresión interna

El benchmark ejecuta solo Basset, sin verificación remota. El corpus sintético, identificado como `internal-regression`, mide regresiones, no precisión independiente en repositorios reales.

## Uso

```bash
cargo build --release --locked
python3 bench/run.py /tmp/bench              # escribe report.json y report.md
python3 bench/noise.py /tmp/bench            # añade el bloque noise a report.json
python3 bench/gate.py /tmp/bench/report.json # exit 0 solo si se cumplen los umbrales
```

Usa el mismo directorio de salida y ejecuta los comandos en ese orden. `run.py` y `noise.py` usan `target/release/basset` salvo que indiques otro binario con `--basset`.

## Corpus `internal-regression`

`generate.py` crea, a partir de una semilla, credenciales sintéticas sin uso real y casos negativos, y escribe `labels.json`. El corpus incluye:

- archivos de configuración;
- contenido codificado (`base64`, `hex`, `base64>hex`);
- archivos comprimidos (zip, `tar.gz`);
- un repositorio Git con secretos en archivos, mensajes, notas, una rama importada por merge y una resolución de conflicto;
- claves RSA PKCS#1 válidas de 2048 bits y pares sintéticos de credenciales AWS.

El corpus no se versiona: se genera en cada ejecución. Los valores solo se guardan en archivos temporales del benchmark para comprobar que Basset no los imprime; no se incluyen en el informe.

Un hallazgo cuenta si coincide con la ubicación etiquetada. Varias reglas sobre el mismo secreto cuentan una vez. En archivos comprimidos basta con que el hallazgo esté dentro del archivo. Todo hallazgo que no coincide con un positivo cuenta como falso positivo en este corpus.

## Corpus de ruido (`noise.py`)

`noise.py` cuenta ubicaciones únicas (ruta y línea, sin commit) con la configuración por defecto de Basset. Los repositorios y los SHA fijados se mantienen en `REPOSITORIES` en `bench/noise.py`: historial completo de `schollz/croc` e instantáneas de `rails/rails` y `django/django`.

Cada repositorio se obtiene en un repositorio temporal nuevo, sin referencias. `git fetch --no-tags` trae solo el SHA fijado (con `--depth 1` en las instantáneas) y se hace checkout separado. Antes de escanear se comprueba que `git rev-parse HEAD` coincide con el SHA. Los hooks están desactivados y no se ejecuta contenido del checkout. Un clon ordinario no sirve: `basset git` recorre todas las ramas, y el resultado dependería de las ramas del clon.

Si falla la descarga, no coincide el SHA o el escaneo es incompleto, no se publica el bloque `noise`. El bloque conserva la versión de Basset y, por repositorio, el commit y el conteo; no incluye valores ni salidas crudas.

## Umbrales de la release (`gate.py`)

1. Sensibilidad 1,0 de Basset en cada familia del corpus interno (`internal-regression`): la release anterior los detectaba todos.
2. Ningún valor secreto en stdout ni stderr de Basset.
3. Ruido: el bloque `noise` debe tener los tres repositorios de `noise.py` con su SHA fijado y un conteo entero no negativo de `basset`. Las ubicaciones únicas de Basset no pueden superar las de la línea base v1.0.2 (`bench/eval/baseline/v1.0.2-linux-x86_64.json`) en ningún repositorio; el empate cumple. Si falta el bloque, un repositorio o un conteo, el gate falla. El fallo nombra el repositorio y los dos conteos.

Sin comprobar todavía: el tiempo frente a la última release publicada, y la precisión (las etiquetas manuales de la línea base están pendientes).

El gate no escribe `gate.json` si falla. Al pasar, guarda el SHA-256 del informe usado.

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

## Medición de rendimiento (`throughput.py`)

Con el binario publicado verificado arriba, compilá la candidata y ejecutá:

```bash
cargo build --release --locked
python3 bench/throughput.py /ruta/al/basset-v1.0.2 target/release/basset
```

El informe incluye los hashes de ambos binarios y la mediana de tres ejecuciones alternadas en la misma máquina. Mide MB/s de entrada lógica: archivos de la instantánea o blobs Git únicos, sin sumar metadatos ni bytes extraídos de archivos codificados o comprimidos. El umbral es **0,8× en cada repositorio fijado y en la entrada con palabras genéricas**. El control sintético del mismo tamaño es informativo; la comparación no aísla el tiempo de una sola regla.
