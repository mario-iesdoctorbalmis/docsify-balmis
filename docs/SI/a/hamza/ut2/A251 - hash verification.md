# A251 - Verificación de integridad con hash SHA-256

**Alumno:** Hamza Lagtiy Benabd · **Grupo:** DAM A · **Unidad:** UT2

## Objetivo

Comprobar que un archivo no ha sido alterado calculando su huella criptográfica (hash) con el algoritmo SHA-256 y comparándola con la huella original. Una modificación casi invisible (un espacio, una letra) cambia por completo el hash, algo que la inspección visual no detecta.

## Entorno

- Sistema: Windows (host) con Windows PowerShell.
- Algoritmo: SHA-256 (`Get-FileHash -Algorithm SHA256`). No se usan MD5 ni SHA-1.
- Carpeta de trabajo: `C:\Users\pc\a251-hash`.

## Ejercicio 1 - Documentos y huellas originales

### 1. Crear la carpeta y los tres ficheros

Se crea la carpeta `a251-hash` y, dentro, tres ficheros de texto plano: `nombre.txt` con el nombre de pila, `apellido1.txt` con el primer apellido y `apellido2.txt` con el segundo apellido.

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\a251-hash" | Out-Null
Set-Location "$HOME\a251-hash"
Set-Content -Path .\nombre.txt -Value "Hamza"
Set-Content -Path .\apellido1.txt -Value "Lagtiy"
Set-Content -Path .\apellido2.txt -Value "Benabd"
```

Se comprueba que los ficheros existen y que su contenido es el esperado:

```powershell
Get-ChildItem
Get-Content .\nombre.txt, .\apellido1.txt, .\apellido2.txt
```

![Creación de la carpeta y de los tres ficheros](img/01-crear-ficheros.png)

### 2. Calcular el SHA-256 y guardarlo en `firmas.sha256`

Se calcula el hash de los tres ficheros y se escribe cada línea con el formato `hash  nombre` (hash en minúsculas, dos espacios y el nombre del fichero). `Tee-Object` muestra el resultado por pantalla y lo guarda a la vez en `firmas.sha256`.

```powershell
Get-FileHash -Algorithm SHA256 .\nombre.txt, .\apellido1.txt, .\apellido2.txt | ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path $_.Path -Leaf)" } | Tee-Object -FilePath .\firmas.sha256
Get-ChildItem
Get-Content .\firmas.sha256
```

![Cálculo de los hashes y contenido de firmas.sha256](img/02-calcular-hashes.png)

Contenido de `firmas.sha256`:

```text
dbb18d217b530d60b3b7345592071e5d85a9eb5dc3cb74fdb65e947329e7c064  nombre.txt
6d09b974c00386e508b09b748982f88b2515e25505fe713536b98ef2782e86af  apellido1.txt
c3e72df853b1211693e7bad0a6dc6dbcfdfb42fe116b0a21f26d290edbf373e3  apellido2.txt
```

### 3. Comprobación de las firmas originales

Antes de alterar nada, se verifica que los tres ficheros coinciden con las firmas guardadas. El script lee cada línea de `firmas.sha256`, recalcula el hash del fichero y lo compara con el guardado.

```powershell
Get-Content .\firmas.sha256 | ForEach-Object { $h, $f = $_ -split "\s+", 2; $n = (Get-FileHash -Algorithm SHA256 ".\$f").Hash.ToLower(); "$f : " + $(if ($n -eq $h) { "OK" } else { "FALLO" }) }
```

![Verificación de las firmas originales](img/03-verificar-firmas.png)

Los tres ficheros devuelven `OK`: el contenido no se ha modificado desde que se calculó la huella.

### Conclusiones del Ejercicio 1

- Cada fichero tiene una huella SHA-256 de 64 caracteres hexadecimales que depende de todo su contenido.
- `firmas.sha256` vincula cada huella al nombre literal del fichero, por eso hay que conservar los nombres exactos al compartirlos.
- Esta verificación sirve de punto de partida: en el Ejercicio 2 se alterará un fichero sin regenerar las firmas para comprobar que el hash detecta el cambio.

## Ejercicio 2 - Archivo infiltrado

Este ejercicio se hizo sin pareja: se simularon los dos papeles, preparando un lote con un fichero alterado, "recibiéndolo" en `a251-recibidos` y verificándolo con las firmas originales. No se pudo contrastar el resultado con un compañero.

### 1. Modificar un solo fichero sin regenerar las firmas

Se copian los cuatro ficheros a la carpeta `a251-recibidos` y en uno de ellos (`apellido1.txt`) se añade un único espacio al final. `firmas.sha256` **no** se vuelve a generar, así que conserva las huellas originales.

```powershell
Copy-Item "$HOME\a251-hash\*" "$HOME\a251-recibidos\"
[IO.File]::AppendAllText("$HOME\a251-recibidos\apellido1.txt", " ")
```

### 2. Verificar el lote recibido

```powershell
Set-Location "$HOME\a251-recibidos"
Get-Content .\firmas.sha256
Get-FileHash -Algorithm SHA256 .\nombre.txt, .\apellido1.txt, .\apellido2.txt | Select-Object @{n='Archivo';e={Split-Path $_.Path -Leaf}}, Hash | Format-List
```

![Verificación del lote con un fichero alterado](img/04-ejercicio2-verificar.png)

### Resultado y conclusiones del Ejercicio 2

- `nombre.txt` y `apellido2.txt` mantienen su huella original (`OK`).
- `apellido1.txt` devuelve `FALLO`: su hash pasó de `6d09b974…86af` a `ae56ad5e…3281`, aunque el único cambio es un espacio invisible al final.
- Un cambio mínimo, imperceptible para quien lee el fichero, produce una huella completamente distinta: el hash detecta cualquier alteración, no solo las grandes.
- El hash indica **que** un fichero cambió y **cuál**, pero no **qué** se modificó. Para saberlo hay que contrastarlo con quien lo envió (en este caso la modificación es conocida: un espacio añadido al final de `apellido1.txt`).
- Para que la comprobación sea de fiar, `firmas.sha256` debe llegar por un canal fiable; si un atacante cambia el fichero y también su firma, el hash por sí solo no lo delataría.

## Ejercicio 3 - Verificación de una utilidad real

Se verifica **Rufus 4.16**, una utilidad real para crear USB arrancables.

### 1. Descarga desde el origen oficial

La web oficial (<https://rufus.ie>) enlaza el ejecutable en las *releases* de su autor en GitHub (`pbatard/rufus`), y esa misma página de la release publica el SHA-256 de cada fichero. El fichero descargado es `rufus-4.16.exe` (1,89 MB). No se ha ejecutado, solo se ha comprobado su integridad.

- Descarga: <https://github.com/pbatard/rufus/releases/download/v4.16/rufus-4.16.exe>
- SHA-256 publicado por el autor: `8351a56c134aa6dd26a930d702cc3fd57f11ef90b17e55a8de960d5a73d46cfc`

### 2. Calcular el hash y compararlo

```powershell
Get-FileHash -Algorithm SHA256 .\rufus-4.16.exe
```

![Comparación del hash de Rufus con el oficial](img/05-ejercicio3-rufus.png)

### Conclusiones del Ejercicio 3

- El hash calculado localmente es idéntico al publicado por el autor: el fichero no se corrompió en la descarga ni fue alterado.
- La comprobación solo es fiable si la firma procede de un canal oficial distinto del simple fichero descargado; aquí se toma de la página de la release del autor, enlazada desde su web oficial.
- Si el hash no coincidiera, no habría que ejecutar el fichero y habría que volver a descargarlo desde el sitio oficial.
