# Windows Server Baseline

[Read in English](README.md)

Revisa diez ajustes básicos de seguridad de un Windows Server, explica por qué importa cada uno y corrige los que apruebes. Es un script de PowerShell y no hay que instalar nada.

Nació de la lista de cosas que hay que hacer en un VPS con Windows recién contratado antes de dejarlo en internet.

![Informe de ejemplo](docs/report.png)

*Informe de ejemplo con datos inventados.*

## Cómo se usa

Abre PowerShell como administrador en la carpeta del proyecto.

```powershell
# Mirar sin cambiar nada
.\Invoke-ServerBaseline.ps1

# Lo mismo, con un informe HTML
.\Invoke-ServerBaseline.ps1 -HtmlReport informe.html

# Ver qué se corregiría
.\Invoke-ServerBaseline.ps1 -Apply -WhatIf

# Corregir, preguntando antes de cada cambio
.\Invoke-ServerBaseline.ps1 -Apply
```

## Qué revisa

Cortafuegos, Escritorio remoto, bloqueo de cuentas, longitud de las contraseñas, cuenta de invitado, SMBv1, SSH solo con llave, registro de PowerShell, Defender y actualizaciones. Los dos últimos solo se informan.

## Lo más interesante

- **No cambia nada por defecto.** Hay que pedirlo con `-Apply` y confirmar cada cambio.
- **Lo que no se puede leer sale como desconocido**, nunca como correcto.
- **Evita dejarte fuera.** Antes de quitar las contraseñas de SSH busca una llave de administrador, guarda una copia y comprueba la configuración nueva.

## Límites

Probado en Windows 11 en modo de lectura y de simulación. `-Apply` todavía no se ha probado en un servidor: úsalo antes en una máquina de pruebas. El resto de los límites está en el [README en inglés](README.md).

Hecho con ayuda de asistentes de programación con IA. Licencia: [MIT](LICENSE).
