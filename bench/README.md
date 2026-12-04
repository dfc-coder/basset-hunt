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

1. Sensibilidad 1,0 de Basset en cada familia del corpus interno (`internal-regression`).
2. Ningún valor secreto en stdout ni stderr de Basset.
3. Ruido: el bloque `noise` debe tener los tres repositorios de `noise.py` con su SHA fijado y un conteo entero no negativo de `basset`. Los topes son los de [`reference-linux-x86_64.json`](eval/baseline/reference-linux-x86_64.json): croc 0, Rails 21 y Django 5. Si falta el bloque, un repositorio o un conteo, el gate falla. Al superar un tope, el fallo nombra el repositorio y los dos conteos.

El gate todavía no compara el rendimiento ni la precisión de la candidata con la referencia.

El gate no escribe `gate.json` si falla. Al pasar, guarda el SHA-256 del informe usado.

## Línea base de evaluación independiente (Linux x86_64)

La referencia es Basset `0.2.0-beta.1`, compilado desde el commit `1d26352099cc345a4c269bc85b1fcf97efaf5fb3`. El informe agregado registra ese commit y el SHA-256 del binario medido; una recompilación con otro toolchain no tiene por qué dar el mismo SHA-256. Diego Cano clasificó los 40 hallazgos de la referencia como `true-positive`. El 100 % describe ese conjunto, no otros repositorios ni la vigencia de credenciales; no hubo verificación remota.

Desde la raíz del repositorio, compilá la referencia en un clon temporal y ejecutá la evaluación con semilla 1:

```bash
set -e
work=$(mktemp -d)
git clone --quiet --no-local --no-checkout . "$work/reference"
git -C "$work/reference" checkout --quiet --detach 1d26352099cc345a4c269bc85b1fcf97efaf5fb3
cargo build --manifest-path "$work/reference/Cargo.toml" --release --locked --target-dir "$work/target"
reference="$work/target/release/basset"
(cd "$work/reference" && python3 bench/eval.py "$work/report.json" --binary "$reference" --seed 1)
```

Esto reproduce la medición de ruido y detección. Para recalcular la precisión, añadí `--labels /ruta/privada/etiquetas.json` a la evaluación. Conservá los listados de hallazgos y las etiquetas detalladas fuera del repositorio; solo se versionan métricas agregadas.

## Medición de rendimiento (`throughput.py`)

Con la referencia compilada arriba, compilá la candidata y medí ambos binarios en la misma máquina:

```bash
cargo build --release --locked
python3 bench/throughput.py "$reference" target/release/basset
```

El informe incluye los hashes de ambos binarios y la mediana de tres ejecuciones alternadas en la misma máquina. Mide MB/s de entrada lógica: archivos de la instantánea o blobs Git únicos, sin sumar metadatos ni bytes extraídos de archivos codificados o comprimidos. El umbral es **0,8× en cada repositorio fijado y en la entrada con palabras genéricas**. El control sintético del mismo tamaño es informativo; la comparación no aísla el tiempo de una sola regla.
