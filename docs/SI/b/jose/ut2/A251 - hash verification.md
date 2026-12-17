# A251 - Hash verification

**Alumno:** Jose Navarro Quiroga · **Grupo:** DAM B · **GitHub:** NvrrooJose
**Entorno:** Windows 10 Pro (PowerShell 5.1) · **Fecha:** 17/12/2026

## Objetivo

Comprobar que la inspección visual no basta para detectar ficheros corruptos o manipulados y automatizar su verificación con huellas **SHA-256**, tanto en ficheros propios como en software real descargado de Internet.

> [!NOTE]
> Se usa siempre SHA-256 (`Get-FileHash -Algorithm SHA256`). MD5 y SHA-1 tienen colisiones demostradas y no sirven para validar integridad frente a modificaciones maliciosas.

---

## Ejercicio 1. Creación de documentos y huellas originales

Se crea el directorio de la práctica y los tres ficheros de texto plano:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\a251-hash" | Out-Null
Set-Location "$HOME\a251-hash"
Set-Content -Path .\nombre.txt -Value "Jose"
Set-Content -Path .\apellido1.txt -Value "Navarro"
Set-Content -Path .\apellido2.txt -Value "Quiroga"
```

Se calcula la huella SHA-256 de los tres ficheros y se guarda en `firmas.sha256`:

```powershell
Get-FileHash -Algorithm SHA256 .\nombre.txt, .\apellido1.txt, .\apellido2.txt |
  ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path $_.Path -Leaf)" } |
  Tee-Object -FilePath .\firmas.sha256
```

Salida obtenida:

```text
9ddd03291761fe93464c7c2431db4ac5d659d7ec85cbaec10e52e1148ae84e5e  nombre.txt
b7324cc3897cdb94cffae62c9d5fa6e88e006dd373fedd66e72b537d62279ee3  apellido1.txt
feaf43d4016e2e359f22ad52c2ce7bb587a8aef73998b9fbc0a0d670d2bd53cf  apellido2.txt
```

> [!WARNING]
> `Tee-Object` guardó `firmas.sha256` con BOM UTF-8 (bytes `EF BB BF`). Un compañero que use `sha256sum -c` en GNU/Linux podría ver la primera línea como inválida. Para que el fichero sea portable se reescribe en ASCII con saltos de línea LF:
>
> ```powershell
> $lineas = Get-Content .\firmas.sha256
> [IO.File]::WriteAllText("$PWD\firmas.sha256", (($lineas -join "`n") + "`n"), [Text.Encoding]::ASCII)
> ```

---

## Ejercicio 2. El «archivo infiltrado» (auditoría por parejas)

### 2.1 Modificación casi imperceptible

Se elige **`apellido1.txt`** y se añade **un único espacio en blanco al final** de la palabra. **No** se regenera `firmas.sha256`.

```powershell
Set-Content -Path .\apellido1.txt -Value "Navarro "
```

A simple vista (`Get-Content .\apellido1.txt`) el contenido sigue siendo `Navarro`.

### 2.2 Comprobación del propio lote antes de enviarlo

```powershell
$firmas = @{}
Get-Content .\firmas.sha256 | ForEach-Object { $h,$n = $_ -split '\s+',2; $firmas[$n.Trim()] = $h }
Get-FileHash -Algorithm SHA256 .\nombre.txt, .\apellido1.txt, .\apellido2.txt | ForEach-Object {
  $n = Split-Path $_.Path -Leaf
  [pscustomobject]@{ Archivo=$n; Estado= if ($_.Hash.ToLower() -eq $firmas[$n]) {'OK'} else {'FAILED'}; HashActual=$_.Hash.ToLower() }
} | Format-Table -AutoSize
```

```text
Archivo       Estado HashActual
-------       ------ ----------
nombre.txt    OK     9ddd03291761fe93464c7c2431db4ac5d659d7ec85cbaec10e52e1148ae84e5e
apellido1.txt FAILED 79f48b65766d324e82911bd52183b6ce335ac0b41884d03bc536a951f2fe6598
apellido2.txt OK     feaf43d4016e2e359f22ad52c2ce7bb587a8aef73998b9fbc0a0d670d2bd53cf
```

Un solo espacio cambia por completo la huella (**efecto avalancha**): `b7324cc3…` pasa a `79f48b65…`.

### 2.3 Verificación del lote «recibido»

> [!IMPORTANT]
> **Justificación:** no tengo compañero/a asignado para esta práctica, así que no he podido intercambiar los ficheros. Para seguir el procedimiento lo más fielmente posible, he simulado la recepción: he copiado mi propio lote (los tres `.txt` y `firmas.sha256`) en `~/a251-recibidos` y lo he auditado como si viniera de otra persona, con los mismos comandos que se usarían con el lote de un compañero/a.

Simulación del envío (copia del lote a la carpeta de recepción):

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\a251-recibidos" | Out-Null
Copy-Item "$HOME\a251-hash\nombre.txt","$HOME\a251-hash\apellido1.txt","$HOME\a251-hash\apellido2.txt","$HOME\a251-hash\firmas.sha256" "$HOME\a251-recibidos\"
```

Verificación sobre el lote recibido:

```powershell
Set-Location "$HOME\a251-recibidos"
Get-Content .\firmas.sha256
Get-FileHash -Algorithm SHA256 .\nombre.txt, .\apellido1.txt, .\apellido2.txt |
  Select-Object @{Name="Archivo";Expression={Split-Path $_.Path -Leaf}}, Hash
```

```text
9ddd03291761fe93464c7c2431db4ac5d659d7ec85cbaec10e52e1148ae84e5e  nombre.txt
b7324cc3897cdb94cffae62c9d5fa6e88e006dd373fedd66e72b537d62279ee3  apellido1.txt
feaf43d4016e2e359f22ad52c2ce7bb587a8aef73998b9fbc0a0d670d2bd53cf  apellido2.txt

Archivo       Hash
-------       ----
nombre.txt    9DDD03291761FE93464C7C2431DB4AC5D659D7EC85CBAEC10E52E1148AE84E5E
apellido1.txt 79F48B65766D324E82911BD52183B6CE335AC0B41884D03BC536A951F2FE6598
apellido2.txt FEAF43D4016E2E359F22AD52C2CE7BB587A8AEF73998B9FBC0A0D670D2BD53CF
```

Equivalente en GNU/Linux (con el que se marcaría `apellido1.txt: FAILED`):

```bash
cd ~/a251-recibidos
sha256sum -c firmas.sha256
```

### 2.4 Contraste de la modificación

Al no haber compañero/a que confirme el cambio, lo confirmo inspeccionando los bytes del fichero señalado:

```powershell
Format-Hex .\apellido1.txt
```

```text
           00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
00000000   4E 61 76 61 72 72 6F 20 0D 0A                    Navarro ..
```

El byte `20` (espacio) tras `Navarro` es justo la modificación introducida en el apartado 2.1.

| Lote auditado | Archivo detectado como erróneo | Modificación confirmada |
|---|---|---|
| Propio (simulación, sin compañero/a) | `apellido1.txt` | Espacio en blanco añadido al final de «Navarro» (byte `0x20`) |

---

## Ejercicio 3. Verificación real de una utilidad ligera de sistemas

1. Portal oficial: [ventoy.net](https://www.ventoy.net/en/download.html), que enlaza a las *releases* oficiales del autor en [github.com/ventoy/Ventoy](https://github.com/ventoy/Ventoy/releases).
2. Paquete descargado: `ventoy-1.1.19-windows.zip` (16 644 654 bytes ≈ 15,9 MB) y el fichero `sha256.txt` publicado por el autor en la misma release.

```powershell
$d = "$HOME\a251-ventoy"; New-Item -ItemType Directory -Force -Path $d | Out-Null
$base = 'https://github.com/ventoy/Ventoy/releases/download/v1.1.19'
Invoke-WebRequest "$base/ventoy-1.1.19-windows.zip" -OutFile "$d\ventoy-1.1.19-windows.zip" -UseBasicParsing
Invoke-WebRequest "$base/sha256.txt" -OutFile "$d\sha256.txt" -UseBasicParsing
Set-Location $d
Get-Content .\sha256.txt
```

```text
7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9  ventoy-1.1.19-linux.tar.gz
3ef9d79c62c266f1eaadcd992b7c60fd77f2ec317e47a1fe1ad5359eb8685cc3  ventoy-1.1.19-livecd.iso
08c5b2ffabcb81da89eb24fc3607842cb58ada3ee67579f16682208aef685b00  ventoy-1.1.19-windows.zip
```

3. Cálculo del hash SHA-256 del paquete descargado:

```powershell
Get-FileHash -Algorithm SHA256 .\ventoy-*.zip
```

```text
Algorithm : SHA256
Hash      : 08C5B2FFABCB81DA89EB24FC3607842CB58ADA3EE67579F16682208AEF685B00
Path      : C:\Users\Jose\a251-ventoy\ventoy-1.1.19-windows.zip
```

4. Comparación automática con la firma oficial:

```powershell
$oficial = ((Get-Content .\sha256.txt | Select-String 'windows.zip').Line -split '\s+')[0]
$calc    = (Get-FileHash -Algorithm SHA256 .\ventoy-1.1.19-windows.zip).Hash
"Coinciden: $($calc -eq $oficial)"
```

```text
Coinciden: True
```

La huella calculada (`08c5b2ff…5b00`) coincide con la publicada por el desarrollador: el paquete está íntegro y no ha sido alterado.

---

## Conclusiones

- Una modificación invisible (un espacio al final) produce una huella SHA-256 totalmente distinta, así que la comparación de hashes detecta cualquier cambio, por pequeño que sea.
- Automatizar la verificación (`sha256sum -c` o un script con `Get-FileHash`) evita errores al comparar 64 caracteres a ojo.
- Antes de volcar una ISO o preparar un USB hay que descargar solo del dominio oficial y comparar con el hash que publica el autor.
- El hash garantiza **integridad**, pero no **autenticidad** por sí solo: si un atacante controla la web, puede cambiar también el hash. Para eso existen las firmas GPG.
- Hay que cuidar la codificación del fichero de firmas (BOM/UTF-16 en PowerShell 5.1) para que se pueda verificar en otros sistemas.
