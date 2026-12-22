# nopeday

**¿Qué vulnerabilidades conocidas afectan a este equipo y qué hago hasta que esté el parche?**

[English](../README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | [中文](README.zh.md) | Español

La IA ya encuentra vulnerabilidades más rápido de lo que la gente puede leer sobre ellas. Las grandes empresas tienen un
equipo para eso. Una tienda, una clínica, un taller o un estudio con un solo servidor, no. nopeday quiere ayudarles: una
orden, una lista corta en palabras sencillas y qué escribir después. Es gratis y siempre lo será.

El nombre: un 0-day debería ser un nope-day.

## Instalación

Linux con Python 3.11 o posterior ([uv](https://docs.astral.sh/uv/) trae uno adecuado). En Windows funciona dentro de WSL y solo ve el lado Linux.

```console
$ uv tool install git+https://github.com/rlawltnrj/nopeday
$ nopeday                          # revisa este equipo y muestra qué hacer primero
$ nopeday check CVE-2026-140097    # una vulnerabilidad en detalle, con las medidas temporales publicadas
```

El primer análisis descarga hasta 350 MB de listas públicas; los siguientes tardan menos de un minuto. Revisar solo
lee: no cambia, ataca ni prueba nada. Lo único que cambia algo es `nopeday fix`: pregunta por cada actualización de apt,
nvm, conda, etc. y ejecuta en el terminal solo aquellas a las que usted dice que sí. Lo que podría estropear un sitio o un
proyecto (WordPress, Composer, contenedores) solo se muestra.

Además: `nopeday scan --all` (todos los detalles), `nopeday scan --html report.html` (un informe para el navegador) y
`nopeday ignore CVE-...` (omitir; siempre se dice cuánto oculta).

Funciona sin root y entonces indica qué carpetas y programas de otros usuarios no pudo examinar. En un servidor, para
verlo todo: `sudo "$(command -v nopeday)" scan`.

## Qué revisa

| Dónde | Qué |
|---|---|
| Paquetes del sistema | Ubuntu, Debian, Alpine |
| Programas y proyectos en el disco | npm, Python, PHP (Composer), Java (jar y war), Ruby |
| WordPress | el núcleo, los plugins y los temas |
| Python, Node.js y PHP en sí | también instalados con nvm, uv o conda, y si aún tienen soporte |
| Contenedores | imágenes de los contenedores Docker o Podman en ejecución (`--images` las lee todas) |
| El equipo | el kernel, reinicios pendientes, actualizaciones automáticas, fin del soporte |

## Idioma

La salida sigue el idioma del equipo (en WSL, el de Windows). Con `--lang es` o `NOPEDAY_LANG=es` se elige otro.

## Privacidad

Lo que hay instalado nunca sale de este equipo. nopeday descarga listas públicas, iguales para todos, y compara aquí. Las
fuentes solo ven qué listas se descargan y el identificador que usted consulta con `nopeday check`; si usted define `GITHUB_TOKEN`,
GitHub ve también esa cuenta. `--show-queries` muestra cada petición.

## Precisión y límites

Las mediciones, lo que aún no se ha medido y lo que no se revisa están en el
[README en inglés](../README.md#how-well-does-it-work). La lista pública de vulnerabilidades de
plugins de WordPress empieza en 2022; los plugins que dicen haberse probado por última vez con un WordPress anterior se nombran aparte. "No encontrado" no significa seguro, sino que no apareció nada
conocido en los lugares revisados.

Licencia: Apache-2.0
