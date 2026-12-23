# nopeday

**¿Qué vulnerabilidades conocidas afectan a este equipo y qué hago hasta que esté el parche?**

[English](../README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | [中文](README.zh.md) | Español

La IA ya encuentra vulnerabilidades más rápido de lo que la gente puede leer sobre ellas. Las grandes empresas tienen un
equipo para eso. Una tienda, una clínica, un taller o un estudio con un solo servidor, no. nopeday quiere ayudarles: una
ventana, una lista corta en palabras sencillas y un botón que actualiza. Es gratis y siempre lo será.

El nombre: un 0-day debería ser un nope-day.

![La ventana de nopeday: qué actualizar, por qué importa y un botón para todo](window.es.png)

## Instalación

Linux con Python 3.11 o posterior ([uv](https://docs.astral.sh/uv/) trae uno adecuado). En Windows funciona dentro de WSL y solo ve el lado Linux.

```console
$ uv tool install git+https://github.com/rlawltnrj/nopeday
$ nopeday                          # abre la ventana: revisa este equipo y actualiza lo que usted elija
$ nopeday tui                      # lo mismo dentro del terminal (para servidores)
$ nopeday cli                      # lo mismo como texto
$ nopeday scan --server root@203.0.113.7    # revisa un servidor suyo por ssh
$ nopeday check CVE-2026-140097    # una vulnerabilidad en detalle, con las medidas temporales publicadas
```

El primer análisis descarga hasta 350 MB de listas públicas; los siguientes solo descargan lo nuevo (normalmente unos MB) y tardan menos de un minuto. Revisar solo
lee: no cambia, ataca ni prueba nada. Solo cambia algo cuando usted elige una actualización (de apt, nvm, conda, etc.) y dice que sí a los comandos que nopeday le ha mostrado. Lo que podría estropear un sitio o un
proyecto (WordPress, Composer, contenedores) solo se muestra.

Además: `nopeday scan --all` (todos los detalles), `nopeday scan --html report.html` (un informe para el navegador) y
`nopeday ignore CVE-...` (omitir; siempre se dice cuánto oculta).

Funciona sin root y entonces indica qué carpetas y programas de otros usuarios no pudo examinar. En un servidor, para
verlo todo: `sudo "$(command -v nopeday)" scan`.

## Una ventana, el terminal o texto

`nopeday` solo abre una **ventana**: qué está mal, por qué importa, qué pasa al actualizar y un botón. **Actualizar todo** muestra primero todos los
comandos que se ejecutarían, pregunta una sola vez y los instala uno tras otro; si uno no termina bien, se detiene y pregunta si debe seguir. Con el
interruptor de al lado se deja fuera lo que no se quiera. **Más detalles** muestra lo que quiere un profesional: identificadores, versiones, rutas,
comandos y toda la salida. Los colores pueden ser claros, oscuros o como los del equipo, y la elección se recuerda.

Donde no se puede abrir una ventana, como en un servidor, `nopeday tui` abre lo mismo dentro del terminal, para el ratón o las flechas. Como texto, ponga
`cli` delante (`nopeday cli`, `nopeday cli fix`). `nopeday history` muestra lo que se ha actualizado y `nopeday self-update` actualiza nopeday.

La ventana la dibuja un navegador que usted ya tiene: Chrome, Edge, Chromium, Brave o Vivaldi (en WSL, el de Windows). No es un sitio web: solo se
ve en este equipo, en la ventana que nopeday ha abierto y mientras está abierta ([SECURITY.md](../SECURITY.md), en inglés).

## Cada día hay nuevas

Si las listas tienen más de una hora, antes de mirar se descarga solo lo nuevo, modificado o retirado desde la última vez; el resultado es el mismo
que con una descarga completa. La pantalla dice de cuándo son las listas y marca lo que es nuevo en este equipo desde ayer. Para mirar cada día:
`nopeday schedule --install`; el resultado se ve con `nopeday last`.

## Sus servidores

Elija **Servidores** en la ventana (`s` en el terminal), o dé a `--server` lo que escribe después de `ssh`. `nopeday server add root@203.0.113.7` lo añade a la
lista. Usa el `ssh` que ya tiene. Cuando ssh pide la contraseña, la ventana muestra la pregunta y entrega la respuesta solo a ssh, sin guardarla. **Los servidores solo se leen**: no se instala, deja ni cambia nada en ellos. Solo para leer
imágenes de contenedores, Docker hace una copia temporal que se borra enseguida (`--no-images` las omite). El
comando para actualizar solo se muestra; ejecútelo allí después de una copia de seguridad. La comparación necesita alrededor de 1 GB de memoria y se hace en su
equipo. El servidor necesita Python 3.9 o posterior.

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

Lo que hay instalado nunca sale de este equipo, y lo que se encuentra en un servidor suyo llega solo a este equipo, por ssh. nopeday descarga listas públicas, iguales para todos, y compara aquí. Las
fuentes solo ven qué listas se descargan, el identificador que usted consulta con `nopeday check` y, una vez al día, que alguien pregunta a GitHub por la última versión de nopeday; si usted define `GITHUB_TOKEN`,
GitHub ve también esa cuenta. `--show-queries` muestra cada petición.

## Precisión y límites

Las mediciones, lo que aún no se ha medido y lo que no se revisa están en el
[README en inglés](../README.md#how-well-does-it-work). La lista pública de vulnerabilidades de
plugins de WordPress empieza en 2022; los plugins que dicen haberse probado por última vez con un WordPress anterior se nombran aparte. "No encontrado" no significa seguro, sino que no apareció nada
conocido en los lugares revisados.

Licencia: Apache-2.0
