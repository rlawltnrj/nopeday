# nopeday

**哪些已知漏洞与这台电脑有关？补丁装好之前该做什么？**

[English](../README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | 中文 | [Español](README.es.md)

如今 AI 发现漏洞的速度已经超过人们阅读的速度。大公司有专门的团队，而只有一台服务器的店铺、诊所、作坊或小办公室往往没有
安全负责人。nopeday 就是想帮助他们：一个窗口，一份简短易懂的清单，以及一个更新按钮。它是免费的，以后也一直免费。

名字的含义：0-day 应该变成 nope-day。

![nopeday 的窗口：要更新什么、为什么重要，以及全部更新的按钮](window.zh.png)

## 安装

需要 Linux 和 Python 3.11 或更高版本（[uv](https://docs.astral.sh/uv/) 会自动下载合适的 Python）。在 Windows 上可在 WSL 中运行，但只能看到 Linux 一侧。

```console
$ uv tool install git+https://github.com/rlawltnrj/nopeday
$ nopeday                          # 打开窗口：检查这台电脑，并更新您选择的项目
$ nopeday tui                      # 在终端中打开同样的界面（适合服务器）
$ nopeday cli                      # 以文字显示同样的内容
$ nopeday scan --server root@203.0.113.7    # 通过 ssh 检查您的服务器
$ nopeday check CVE-2026-140097    # 详细查看一个漏洞，包括已公布的临时办法
```

首次扫描最多下载 350 MB 的公开清单，之后只获取新增内容（通常几 MB），每次不到一分钟。检查只读取，不更改、不攻击、不测试任何东西。
只有当您选择更新，并对显示出来的命令回答“是”之后才会更改（apt、nvm、conda 等的更新）。可能影响网站或项目的更新
（WordPress、Composer、容器等）只显示命令。

此外还有 `nopeday scan --all`（全部详情）、`nopeday scan --html report.html`（浏览器报告）和 `nopeday ignore CVE-...`
（排除；始终会说明隐藏了多少）。

没有 root 权限也能运行，此时会列出无法查看的文件夹和其他用户的程序。在服务器上请用
`sudo "$(command -v nopeday)" scan` 查看全部内容。

## 窗口、终端或文字

只输入 `nopeday` 会打开一个**窗口**。它用简单的话说明有什么问题、为什么重要、更新会发生什么，并用一个按钮完成更新。**全部更新**会先列出将要运行的所有命令，
只询问一次，然后逐个安装；如果有一个没有顺利完成，就会停下来询问是否继续。不想更新的项目可以用旁边的开关去掉。打开**详细信息**会切换为面向专业人员的视图，
显示编号、版本、路径、命令和全部输出。颜色可以选浅色、深色或跟随电脑，选择会被记住。

在无法打开窗口的地方（例如服务器），用 `nopeday tui` 可在终端中打开同样的界面，可用鼠标或方向键操作。想用文字方式，请在前面加上 `cli`（`nopeday cli`、
`nopeday cli fix`）。`nopeday history` 显示更新记录，`nopeday self-update` 更新 nopeday 本身。

窗口由您已有的浏览器绘制：Chrome、Edge、Chromium、Brave 或 Vivaldi（在 WSL 中使用 Windows 的浏览器）。它不是网站：只在这台电脑上、只对 nopeday 打开的
那个窗口、只在窗口打开期间显示（见 [SECURITY.md](../SECURITY.md)，英文）。

## 每天都有新的漏洞

如果列表超过一小时，检查前会先获取上次之后新增、更改或撤回的记录，而不是重新下载全部；结果与重新下载完全相同。界面会显示列表的时间，
并标出昨天以来这台电脑上新出现的内容。要每天自动检查，请运行 `nopeday schedule --install`，用 `nopeday last` 查看结果。

## 您的服务器

在窗口中选择**服务器**（终端界面中按 `s`），或在 `--server` 后填写您平时在 `ssh` 后面输入的内容。`nopeday server add root@203.0.113.7` 会把它加入列表。
使用的是您现有的 `ssh`。ssh 询问密码等问题时，窗口会显示该问题，并把您的回答只交给 ssh，不保存也不记录。**服务器只会被读取**：不安装、不留下、不更改任何内容。只有读取容器镜像时，Docker 会临时生成一份副本并立即删除（可用 `--no-images` 跳过）。更新命令只会显示出来，请先备份，再在服务器上运行。
比较需要约 1 GB 内存，因此在您的电脑上进行。服务器需要 Python 3.9 或更高版本。

## 检查内容

| 位置 | 对象 |
|---|---|
| 系统软件包 | Ubuntu、Debian、Alpine |
| 磁盘上的程序和项目 | npm、Python、PHP (Composer)、Java (jar、war)、Ruby |
| WordPress | 核心、插件和主题 |
| Python、Node.js、PHP 本身 | 包括用 nvm、uv、conda 安装的，并检查是否已停止支持 |
| 容器 | 正在运行的 Docker 或 Podman 容器的镜像（`--images` 检查全部） |
| 电脑 | 运行中的内核、是否需要重启、自动更新、系统支持期限 |

## 语言

输出跟随电脑的语言设置（在 WSL 中跟随 Windows 的语言）。也可以用 `--lang zh` 或 `NOPEDAY_LANG=zh` 指定。

## 隐私

安装了什么不会离开这台电脑；在服务器上查到的内容只会通过 ssh 传到这台电脑。nopeday 下载对所有人都相同的公开清单，然后在本机比较。来源方只能看到下载了哪些清单，以及您用
`nopeday check` 查询的编号，以及每天一次向 GitHub 询问 nopeday 的最新版本；如果您自己设置了 `GITHUB_TOKEN`，GitHub 还会知道是哪个账号。`--show-queries` 会列出每一个请求。

## 准确度与局限

测量结果、尚未测量的内容以及不支持的范围，请见[英文 README](../README.md#how-well-does-it-work)。WordPress 插件漏洞的公开清单从 2022 年开始，自述最后测试于更早版本 WordPress 的插件会单独列出名称。“未找到”不等于安全，只表示在检查过的
位置没有发现已知漏洞。

许可证：Apache-2.0
